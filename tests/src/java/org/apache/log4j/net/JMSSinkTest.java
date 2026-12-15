/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.net;

import junit.framework.TestCase;
import org.apache.log4j.Logger;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.ThrowableInformation;

import javax.jms.Topic;
import javax.jms.TopicConnection;
import javax.jms.TopicConnectionFactory;
import javax.jms.TopicSession;
import javax.jms.TopicSubscriber;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.naming.spi.InitialContextFactory;
import javax.naming.spi.InitialContextFactoryBuilder;
import javax.naming.spi.NamingManager;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Hashtable;
import java.util.Vector;

/**
 * Tests that JMSSink only performs JNDI lookups in the java: namespace,
 * so that the TopicConnectionFactory and Topic binding names cannot be
 * used to reach remote (ldap:, rmi:, ...) JNDI providers.
 */
public class JMSSinkTest extends TestCase {

  private static final String TCF_BINDING_NAME =
    "java:comp/env/jms/TopicConnectionFactory";
  private static final String TOPIC_BINDING_NAME = "java:comp/env/jms/Topic";

  /** Names JMSSink requested from its JNDI context. */
  private static final Vector lookups = new Vector();

  /** Message listeners JMSSink registered on its topic subscriber. */
  private static final Vector listeners = new Vector();

  private VectorAppender appender;

  /**
   * Context that records requested names instead of resolving them and
   * hands out JMS stubs for the java: binding names used by the tests.
   */
  private static final class RecordingContext extends InitialContext {
    public RecordingContext() throws NamingException {
      super(true);
    }

    public Object lookup(final String name) {
      lookups.addElement(name);
      if (TCF_BINDING_NAME.equals(name)) {
        return jmsStub(TopicConnectionFactory.class);
      }
      if (TOPIC_BINDING_NAME.equals(name)) {
        return jmsStub(Topic.class);
      }
      return name;
    }
  }

  /**
   * Minimal JMS provider: just enough for JMSSink to subscribe to a topic.
   */
  private static final class JMSStubHandler implements InvocationHandler {
    private final Class type;

    JMSStubHandler(final Class type) {
      this.type = type;
    }

    public Object invoke(final Object proxy, final Method method,
                         final Object[] args) {
      String name = method.getName();
      if ("createTopicConnection".equals(name)) {
        return jmsStub(TopicConnection.class);
      }
      if ("createTopicSession".equals(name)) {
        return jmsStub(TopicSession.class);
      }
      if ("createSubscriber".equals(name)) {
        return jmsStub(TopicSubscriber.class);
      }
      if ("setMessageListener".equals(name)) {
        listeners.addElement(args[0]);
        return null;
      }
      if ("hashCode".equals(name)) {
        return new Integer(System.identityHashCode(proxy));
      }
      if ("equals".equals(name)) {
        return proxy == args[0] ? Boolean.TRUE : Boolean.FALSE;
      }
      if ("toString".equals(name)) {
        return "stub " + type.getName();
      }
      return null;
    }
  }

  private static Object jmsStub(final Class type) {
    return Proxy.newProxyInstance(JMSSinkTest.class.getClassLoader(),
                                  new Class[] { type },
                                  new JMSStubHandler(type));
  }

  /**
   * Routes every InitialContext created in this JVM, including those used
   * for ldap:, rmi: and other URL names, to a RecordingContext.
   */
  private static synchronized void installRecordingContext()
    throws NamingException {
    if (!NamingManager.hasInitialContextFactoryBuilder()) {
      NamingManager.setInitialContextFactoryBuilder(
        new InitialContextFactoryBuilder() {
          public InitialContextFactory createInitialContextFactory(
            final Hashtable environment) {
            return new InitialContextFactory() {
              public Context getInitialContext(final Hashtable env)
                throws NamingException {
                return new RecordingContext();
              }
            };
          }
        });
    }
  }

  public JMSSinkTest(final String name) {
    super(name);
  }

  protected void setUp() throws Exception {
    installRecordingContext();
    lookups.removeAllElements();
    listeners.removeAllElements();
    appender = new VectorAppender();
    Logger.getLogger(JMSSink.class).addAppender(appender);
  }

  protected void tearDown() {
    Logger.getLogger(JMSSink.class).removeAppender(appender);
  }

  private void assertLookupRejected(final String name) {
    assertFalse("JNDI lookup of [" + name + "] must not reach the context",
                lookups.contains(name));
    assertEquals("JMSSink must not subscribe", 0, listeners.size());

    Vector events = appender.getVector();
    for (int i = 0; i < events.size(); i++) {
      ThrowableInformation ti =
        ((LoggingEvent) events.elementAt(i)).getThrowableInformation();
      if (ti != null && ti.getThrowable() instanceof NamingException) {
        assertEquals(JNDIUtil.RESTRICTION_MSG + name,
                     ti.getThrowable().getMessage());
        return;
      }
    }
    fail("rejection of [" + name + "] must be logged");
  }

  public void testRejectsLdapTopicConnectionFactoryBindingName() {
    String name = "ldap://127.0.0.1:1/Exploit";
    new JMSSink(name, TOPIC_BINDING_NAME, "user", "password");
    assertEquals(0, lookups.size());
    assertLookupRejected(name);
  }

  public void testRejectsRmiTopicConnectionFactoryBindingName() {
    String name = "rmi://127.0.0.1:1/Exploit";
    new JMSSink(name, TOPIC_BINDING_NAME, "user", "password");
    assertEquals(0, lookups.size());
    assertLookupRejected(name);
  }

  public void testRejectsLdapTopicBindingName() {
    String name = "ldap://127.0.0.1:1/Exploit";
    new JMSSink(TCF_BINDING_NAME, name, "user", "password");
    assertEquals(1, lookups.size());
    assertEquals(TCF_BINDING_NAME, lookups.elementAt(0));
    assertLookupRejected(name);
  }

  public void testRejectsRmiTopicBindingName() {
    String name = "rmi://127.0.0.1:1/Exploit";
    new JMSSink(TCF_BINDING_NAME, name, "user", "password");
    assertEquals(1, lookups.size());
    assertEquals(TCF_BINDING_NAME, lookups.elementAt(0));
    assertLookupRejected(name);
  }

  public void testRejectsDnsTopicBindingName() {
    String name = "dns://127.0.0.1:1/Exploit";
    new JMSSink(TCF_BINDING_NAME, name, "user", "password");
    assertEquals(1, lookups.size());
    assertLookupRejected(name);
  }

  public void testSubscribesWithJavaNamespaceBindingNames() {
    JMSSink sink = new JMSSink(TCF_BINDING_NAME, TOPIC_BINDING_NAME,
                               "user", "password");
    assertEquals(2, lookups.size());
    assertEquals(TCF_BINDING_NAME, lookups.elementAt(0));
    assertEquals(TOPIC_BINDING_NAME, lookups.elementAt(1));
    assertEquals(1, listeners.size());
    assertSame(sink, listeners.elementAt(0));
    assertEquals(0, appender.getVector().size());
  }
}

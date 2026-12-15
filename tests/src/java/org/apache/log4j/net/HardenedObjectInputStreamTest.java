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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.AbstractMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Map;
import java.util.Set;
import java.util.Vector;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    /**
     * Upper bound for deserializing one payload. An unmitigated payload
     * never finishes, so the exploit tests below fail instead of hanging.
     */
    private static final long TIMEOUT_MILLIS = 30000;

    /**
     * Number of collections carried by each event built by
     * {@link #createEventWithCollections()}: the MDC Hashtable plus its values.
     */
    private static final int COLLECTIONS_PER_EVENT = 21;

    private static final String REMOTE_LOGGER_NAME =
        HardenedObjectInputStreamTest.class.getName() + ".remote";

    private Logger remoteLogger;
    private VectorAppender vectorAppender;

    protected void setUp() {
        remoteLogger = Logger.getLogger(REMOTE_LOGGER_NAME);
        remoteLogger.setLevel(Level.DEBUG);
        remoteLogger.setAdditivity(false);
        vectorAppender = new VectorAppender();
        remoteLogger.addAppender(vectorAppender);
    }

    protected void tearDown() {
        remoteLogger.removeAppender(vectorAppender);
        remoteLogger.setLevel(null);
        remoteLogger.setAdditivity(true);
    }

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * Builds the CVE-2023-26464 attack payload: deeply nested HashSets
     * that form a DAG causing O(2^N) hashCode() computation.
     */
    private static Set createNestedHashSet(int depth) {
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < depth; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        return root;
    }

    /**
     * Builds a HashSet holding a chain of map entries in which the key and
     * the value of every entry both refer to the next entry. Map.Entry
     * hashCode() combines the hash codes of key and value, so the HashSet
     * has to do O(2^depth) work to hash the chain when it is deserialized,
     * although the graph holds a single collection. The values are only
     * linked after the head was added, so building the payload stays cheap.
     */
    private static Set createNestedMapEntrySet(int depth) {
        AbstractMap.SimpleEntry[] chain = new AbstractMap.SimpleEntry[depth + 1];
        chain[depth] = new AbstractMap.SimpleEntry("foo", "bar");
        for (int i = depth - 1; i >= 0; i--) {
            chain[i] = new AbstractMap.SimpleEntry(chain[i + 1], null);
        }
        Set root = new HashSet();
        root.add(chain[0]);
        for (int i = 0; i < depth; i++) {
            chain[i].setValue(chain[i + 1]);
        }
        return root;
    }

    private LoggingEvent createEvent(Map mdc) {
        return new LoggingEvent(Logger.class.getName(), remoteLogger,
                System.currentTimeMillis(), Level.INFO, "remote message",
                "remote-thread", null, null, null, mdc);
    }

    /**
     * A well formed event whose MDC carries {@link #COLLECTIONS_PER_EVENT}
     * collections.
     */
    private LoggingEvent createEventWithCollections() {
        Hashtable mdc = new Hashtable();
        for (int i = 0; i < COLLECTIONS_PER_EVENT - 1; i++) {
            Vector value = new Vector();
            value.addElement("value" + i);
            mdc.put("key" + i, value);
        }
        return createEvent(mdc);
    }

    /**
     * Deserializes the next object on a daemon thread, so an unmitigated
     * payload fails the test instead of hanging the build.
     *
     * @return the throwable raised by the read, or null when it succeeded.
     */
    private Throwable readWithTimeout(final HardenedObjectInputStream hois,
                                      final boolean adapted) throws InterruptedException {
        final Throwable[] failure = new Throwable[1];
        Thread reader = new Thread(new Runnable() {
            public void run() {
                try {
                    if (adapted) {
                        hois.readAdaptedObject();
                    } else {
                        hois.readObject();
                    }
                } catch (Throwable t) {
                    failure[0] = t;
                }
            }
        });
        reader.setDaemon(true);
        reader.start();
        reader.join(TIMEOUT_MILLIS);
        assertFalse("Deserialization did not complete within " + TIMEOUT_MILLIS + " ms",
                reader.isAlive());
        return failure[0];
    }

    /**
     * Sends the events to a {@link SocketNode} over a loopback connection,
     * the way SocketServer and SimpleSocketServer receive them, and waits
     * for the node to finish processing the connection.
     */
    private void sendToSocketNode(LoggingEvent[] events) throws Exception {
        ServerSocket serverSocket = new ServerSocket(0);
        Socket client = null;
        Socket accepted = null;
        try {
            client = new Socket(InetAddress.getByName("127.0.0.1"), serverSocket.getLocalPort());
            accepted = serverSocket.accept();
            final Socket nodeSocket = accepted;
            Thread node = new Thread(new Runnable() {
                public void run() {
                    new SocketNode(nodeSocket, LogManager.getLoggerRepository()).run();
                }
            });
            node.setDaemon(true);
            node.start();

            ObjectOutputStream oos = new ObjectOutputStream(client.getOutputStream());
            for (int i = 0; i < events.length; i++) {
                oos.writeObject(events[i]);
            }
            oos.flush();
            client.shutdownOutput();

            node.join(TIMEOUT_MILLIS);
            assertFalse("SocketNode did not finish reading the connection within "
                    + TIMEOUT_MILLIS + " ms", node.isAlive());
        } finally {
            if (client != null) {
                client.close();
            }
            if (accepted != null) {
                accepted.close();
            }
            serverSocket.close();
        }
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * A graph holding exactly the maximum number of collections is accepted,
     * one more collection is rejected.
     */
    public void testCollectionLimitBoundary() throws Exception {
        Vector atLimit = new Vector();
        for (int i = 0; i < HardenedObjectInputStream.MAX_COLLECTION_COUNT - 1; i++) {
            atLimit.addElement(new Vector());
        }
        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialize(atLimit)), new String[0]);
        Object result = hois.readObject();
        assertEquals(atLimit.size(), ((Vector) result).size());
        hois.close();

        Vector overLimit = new Vector(atLimit);
        overLimit.addElement(new Vector());
        hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialize(overLimit)), new String[0]);
        try {
            hois.readObject();
            fail("A graph with more than " + HardenedObjectInputStream.MAX_COLLECTION_COUNT
                    + " collections should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * CVE-2023-26464 variant: map entries nested inside a single HashSet
     * have the same exponential hashCode() cost as nested collections, so
     * they count against the same limit.
     */
    public void testDeeplyNestedMapEntriesRejected() throws Exception {
        byte[] serialized = serialize(createNestedMapEntrySet(100));
        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]);
        try {
            Throwable failure = readWithTimeout(hois, false);
            assertTrue("Nested map entries should be rejected, got " + failure,
                    failure instanceof InvalidObjectException);
            assertTrue("Should mention collection limit",
                    failure.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * CVE-2023-26464 through the stream SocketNode and Chainsaw use: a
     * LoggingEvent whose MDC carries the nested HashSet payload is rejected.
     */
    public void testLoggingEventWithNestedCollectionsRejected() throws Exception {
        Hashtable mdc = new Hashtable();
        mdc.put("payload", createNestedHashSet(100));
        byte[] serialized = serialize(createEvent(mdc));

        HardenedLoggingEventInputStream hleis =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(serialized));
        try {
            Throwable failure = readWithTimeout(hleis, true);
            assertTrue("Nested MDC payload should be rejected, got " + failure,
                    failure instanceof InvalidObjectException);
        } finally {
            hleis.close();
        }
    }

    /**
     * readAdaptedObject gives every event its own collection budget, so a
     * connection may carry any number of well formed events.
     */
    public void testReadAdaptedObjectResetsCollectionBudget() throws Exception {
        int eventCount = 3;
        assertTrue(eventCount * COLLECTIONS_PER_EVENT
                > HardenedObjectInputStream.MAX_COLLECTION_COUNT);

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < eventCount; i++) {
            oos.writeObject(createEventWithCollections());
        }
        oos.close();

        HardenedLoggingEventInputStream hleis =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(bos.toByteArray()));
        try {
            for (int i = 0; i < eventCount; i++) {
                LoggingEvent event = (LoggingEvent) hleis.readAdaptedObject();
                assertEquals(REMOTE_LOGGER_NAME, event.getLoggerName());
                Vector value = (Vector) event.getMDC("key0");
                assertEquals("value0", value.elementAt(0));
            }
        } finally {
            hleis.close();
        }
    }

    /**
     * CVE-2023-26464 end to end: SocketNode stops processing a connection
     * that delivers the nested HashSet payload instead of hanging, and the
     * event is never logged.
     */
    public void testSocketNodeRejectsNestedCollectionPayload() throws Exception {
        Hashtable mdc = new Hashtable();
        mdc.put("payload", createNestedHashSet(100));

        sendToSocketNode(new LoggingEvent[] { createEvent(mdc) });

        assertEquals(0, vectorAppender.getVector().size());
    }

    /**
     * SocketNode still logs every well formed event of a connection, even
     * when together they hold more collections than one event may carry.
     */
    public void testSocketNodeLogsSuccessiveEvents() throws Exception {
        LoggingEvent[] events = new LoggingEvent[3];
        for (int i = 0; i < events.length; i++) {
            events[i] = createEventWithCollections();
        }
        assertTrue(events.length * COLLECTIONS_PER_EVENT
                > HardenedObjectInputStream.MAX_COLLECTION_COUNT);

        sendToSocketNode(events);

        assertEquals(events.length, vectorAppender.getVector().size());
        LoggingEvent received = (LoggingEvent) vectorAppender.getVector().elementAt(0);
        assertEquals("remote message", received.getRenderedMessage());
    }
}

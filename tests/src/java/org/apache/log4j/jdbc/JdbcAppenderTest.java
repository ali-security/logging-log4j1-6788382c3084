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
package org.apache.log4j.jdbc;
import junit.framework.TestCase;

import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.NDC;
import org.apache.log4j.PropertyConfigurator;
import org.apache.log4j.VectorErrorHandler;
import org.apache.log4j.xml.XLevel;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class JdbcAppenderTest extends TestCase {
    // Closing the last connection to "in-memory h2" removes the database
    // So we keep the connection during the test
    // The logger opens its own connection
    Connection con;

    Logger logger = Logger.getLogger(JdbcAppenderTest.class);

    public void setUp() throws SQLException {
        try {
            // Explicitly load the H2 driver
            Class.forName("org.h2.Driver");
        } catch (ClassNotFoundException e) {
            throw new RuntimeException("H2 Driver not found in classpath", e);
        }

        con = DriverManager.getConnection("jdbc:h2:mem:test_db");
        Statement st = con.createStatement();
        try {
            st.execute(
                    "create table logs(level varchar(100),location varchar(100),message varchar(100),message2 varchar(100))");
        } finally {
            st.close();
        }
    }

    public void tearDown() throws SQLException {
        LogManager.shutdown();
        MDC.remove("user");
        NDC.remove();
        con.close();
    }

    public void testVerifyJdbcBufferSize1() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

        String oldThreadName = Thread.currentThread().getName();
        try {
            Thread.currentThread().setName("main");
            logger.debug("message with ' quote");
            assertEquals("batchSize=1, so messages should be added immediately",
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
                    joinSorted(getMessagesFromDababase()));

            logger.fatal("message with \" quote");

            assertEquals("batchSize=1, so two messages should be in DB after two logging calls",
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n"
                            + "FATAL; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest FATAL message with \" quote\n",
                    joinSorted(getMessagesFromDababase()));
        } finally {
            Thread.currentThread().setName(oldThreadName);
        }
    }

    public void testVerifyJdbcBufferSize2() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize2.properties");

        String oldThreadName = Thread.currentThread().getName();
        try {
            Thread.currentThread().setName("main");
            logger.log(XLevel.TRACE, "xtrace message");
            logger.debug("message with ' quote");
            logger.info("message with \" quote");
            logger.warn("?");
            // bufferSize=2, so this messsage won't yet be stored to the db
            logger.error("m4");

            assertEquals(
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n"
                            + "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest INFO message with \" quote\n"
                            + "TRACE; org.apache.log4j.jdbc.JdbcAppenderTest; xtrace message;  org.apache.log4j.jdbc.JdbcAppenderTest TRACE xtrace message\n"
                            + "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; ?;  org.apache.log4j.jdbc.JdbcAppenderTest WARN ?\n",
                    joinSorted(getMessagesFromDababase()));

            logger.fatal("m5");

            assertEquals("Logging m5 message should trigger buffer flush for both m4 and m5",
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n"
                            + "ERROR; org.apache.log4j.jdbc.JdbcAppenderTest; m4;  org.apache.log4j.jdbc.JdbcAppenderTest ERROR m4\n"
                            + "FATAL; org.apache.log4j.jdbc.JdbcAppenderTest; m5;  org.apache.log4j.jdbc.JdbcAppenderTest FATAL m5\n"
                            + "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest INFO message with \" quote\n"
                            + "TRACE; org.apache.log4j.jdbc.JdbcAppenderTest; xtrace message;  org.apache.log4j.jdbc.JdbcAppenderTest TRACE xtrace message\n"
                            + "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; ?;  org.apache.log4j.jdbc.JdbcAppenderTest WARN ?\n",
                    joinSorted(getMessagesFromDababase()));
        } finally {
            Thread.currentThread().setName(oldThreadName);
        }
    }

    /**
     * CVE-2022-23305: a logged message must not be able to close the SQL
     * string literal and append rows of its own to the INSERT statement.
     */
    public void testSqlInjectionThroughMessageIsNotExecuted() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

        String payload = "x','y'),('INJECTED','I','I','I')--";
        logger.warn(payload);

        assertEquals("the message must be stored verbatim and must not add rows",
                "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; " + payload
                        + ";  org.apache.log4j.jdbc.JdbcAppenderTest WARN " + payload + "\n",
                joinSorted(getMessagesFromDababase()));
    }

    /**
     * CVE-2022-23305: an MDC value (e.g. a request header copied into the MDC)
     * must not be able to run a second SQL statement.
     */
    public void testSqlInjectionThroughMdcIsNotExecuted() throws SQLException {
        JDBCAppender appender = createAppender(
                "insert into logs(level,location,message,message2) values('%p','%c','%X{user}', '%m')", 1);
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        appender.setErrorHandler(errorHandler);
        appender.activateOptions();
        Logger.getRootLogger().addAppender(appender);

        String payload = "x','y'); DROP TABLE logs; --";
        MDC.put("user", payload);
        logger.warn("login");

        assertEquals("no error expected, got " + describeErrors(errorHandler), 0, errorHandler.size());
        assertEquals("the MDC value must be stored verbatim and the table must not be dropped",
                "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; " + payload + "; login\n",
                joinSorted(getMessagesFromDababase()));
    }

    /**
     * CVE-2022-23305: an NDC value must not be able to inject rows when the
     * events are written as a batch (bufferSize &gt; 1).
     */
    public void testSqlInjectionThroughNdcIsNotExecutedInBatch() throws SQLException {
        JDBCAppender appender = createAppender(
                "insert into logs(level,location,message,message2) values('%p','%c','%m', '%x')", 2);
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        appender.setErrorHandler(errorHandler);
        appender.activateOptions();
        Logger.getRootLogger().addAppender(appender);

        String payload = "n'),('INJECTED','I','I','I')--";
        NDC.push(payload);
        logger.info("m1");
        logger.info("m2");

        assertEquals("no error expected, got " + describeErrors(errorHandler), 0, errorHandler.size());
        assertEquals("the NDC value must be stored verbatim and must not add rows",
                "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; m1; " + payload + "\n"
                        + "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; m2; " + payload + "\n",
                joinSorted(getMessagesFromDababase()));
    }

    /**
     * An appender configured programmatically, without calling
     * activateOptions(), keeps logging through the parameterized statement.
     */
    public void testAppendWithoutActivateOptions() throws SQLException {
        JDBCAppender appender = createAppender(
                "insert into logs(level,location,message,message2) values('%p','%c','%m', ' %c %p %m')", 1);
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        appender.setErrorHandler(errorHandler);
        Logger.getRootLogger().addAppender(appender);

        logger.error("message with ' quote");

        assertEquals("no error expected, got " + describeErrors(errorHandler), 0, errorHandler.size());
        assertEquals(
                "ERROR; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest ERROR message with ' quote\n",
                joinSorted(getMessagesFromDababase()));
    }

    private static JDBCAppender createAppender(String sql, int bufferSize) {
        JDBCAppender appender = new JDBCAppender();
        appender.setName("JDBC");
        appender.setDriver("org.h2.Driver");
        appender.setURL("jdbc:h2:mem:test_db");
        appender.setUser("");
        appender.setPassword("");
        appender.setBufferSize(bufferSize);
        appender.setSql(sql);
        return appender;
    }

    private static String describeErrors(VectorErrorHandler errorHandler) {
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i < errorHandler.size(); i++) {
            sb.append(errorHandler.getMessage(i)).append(": ").append(errorHandler.getException(i)).append('\n');
        }
        return sb.toString();
    }

    private static String joinSorted(List list) {
        Collections.sort(list);
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i < list.size(); i++) {
            String s = (String) list.get(i);
            sb.append(s).append('\n');
        }
        return sb.toString();
    }

    private List getMessagesFromDababase() throws SQLException {
        List res = new ArrayList();
        PreparedStatement ps = con.prepareStatement("select level,location,message,message2 from logs");
        ResultSet rs = ps.executeQuery();
        try {
            while (rs.next()) {
                res.add(rs.getString(1) + "; " + rs.getString(2) + "; " + rs.getString(3) + "; " + rs.getString(4));
            }
        } finally {
            rs.close();
            ps.close();
        }
        return res;
    }
}

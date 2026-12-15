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

package org.apache.log4j.nt;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;


/**
 * DLL preloading (sonatype-2010-0053) regression test for NTEventLogAppender.
 *
 * <p>Plants a rogue NTEventLogAppender library in a directory on
 * <code>java.library.path</code>, the way an attacker plants a DLL in a
 * directory searched by {@link System#loadLibrary(String)}, and checks that
 * NTEventLogAppender loads its library from the absolute path given by the
 * <code>log4j.nteventlog.dll.path</code> system property instead.
 *
 * <p>A native library shipped with the running JRE stands in for
 * NTEventLogAppender.dll, so the test runs on any platform.  It must run
 * in a fresh JVM (the static initializer of NTEventLogAppender runs once)
 * with <code>java.library.path</code> set to {@link #PLANTED_DIR}, see the
 * NTEventLogAppenderDllPath target of tests/build.xml.
 */
public class NTEventLogAppenderDllPathTest extends TestCase {

  /**
   * Directory on java.library.path where the rogue library is planted.
   */
  static final String PLANTED_DIR = "output/ntdll-planted";

  private File[] planted;

  public NTEventLogAppenderDllPathTest(final String name) {
    super(name);
  }

  public void setUp() throws IOException {
    File dir = new File(PLANTED_DIR);
    assertTrue(dir.getCanonicalPath() + " must be on java.library.path",
        isOnLibraryPath(dir));
    planted = new File[] {
        plant(dir, "NTEventLogAppender." + System.getProperty("os.arch")),
        plant(dir, "NTEventLogAppender")
    };
  }

  public void tearDown() {
    System.clearProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
    for (int i = 0; i < planted.length; i++) {
      planted[i].delete();
    }
  }

  /**
   * The library path search picks up the planted library: this is the
   * attack the configured absolute path protects against.
   */
  public void testLibraryPathSearchLoadsPlantedLibrary() throws IOException {
    try {
      System.loadLibrary("NTEventLogAppender");
      fail("planted library should not be loadable");
    } catch (UnsatisfiedLinkError e) {
      String message = String.valueOf(e.getMessage());
      assertTrue(message, message.indexOf(planted[1].getCanonicalPath()) >= 0);
    }
  }

  /**
   * With log4j.nteventlog.dll.path set to an absolute path, the static
   * initializer loads that file and never searches the library path,
   * so the planted library is not loaded.
   */
  public void testConfiguredAbsolutePathIsLoadedInsteadOfPlantedLibrary()
      throws ClassNotFoundException {
    File library = findStandInLibrary();
    assertNotNull("no native library found in the JRE at "
        + System.getProperty("java.home"), library);
    System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY,
        library.getAbsolutePath());

    // Runs the static initializer, which throws UnsatisfiedLinkError
    // if it tries to load the planted library.
    Class.forName("org.apache.log4j.nt.NTEventLogAppender");
  }

  public static Test suite() {
    TestSuite suite = new TestSuite();
    suite.addTest(new NTEventLogAppenderDllPathTest(
        "testLibraryPathSearchLoadsPlantedLibrary"));
    // must initialize NTEventLogAppender before any other test uses it
    suite.addTest(new NTEventLogAppenderDllPathTest(
        "testConfiguredAbsolutePathIsLoadedInsteadOfPlantedLibrary"));
    suite.addTestSuite(NTEventLogAppenderTest.class);
    return suite;
  }

  private static boolean isOnLibraryPath(final File dir) throws IOException {
    String canonical = dir.getCanonicalPath();
    String libraryPath = System.getProperty("java.library.path", "");
    int start = 0;
    while (start <= libraryPath.length()) {
      int end = libraryPath.indexOf(File.pathSeparatorChar, start);
      if (end < 0) {
        end = libraryPath.length();
      }
      String entry = libraryPath.substring(start, end);
      if (entry.length() > 0
          && canonical.equals(new File(entry).getCanonicalPath())) {
        return true;
      }
      start = end + 1;
    }
    return false;
  }

  /**
   * Writes a file that is not a valid native library under the platform
   * specific file name System.loadLibrary(libraryName) searches for.
   */
  private static File plant(final File dir, final String libraryName)
      throws IOException {
    File file = new File(dir, System.mapLibraryName(libraryName));
    OutputStream os = new FileOutputStream(file);
    try {
      os.write("rogue NTEventLogAppender library".getBytes("US-ASCII"));
    } finally {
      os.close();
    }
    return file;
  }

  /**
   * Finds a native library of the running JRE that the JVM does not load
   * at startup.
   */
  private static File findStandInLibrary() {
    String javaHome = System.getProperty("java.home");
    String[] dirs = new String[] {
        "lib" + File.separator + System.getProperty("os.arch"), "lib", "bin" };
    String[] names = new String[] {
        "jaas_unix", "jaas_nt", "jaas", "j2pkcs11", "management" };
    for (int i = 0; i < names.length; i++) {
      for (int j = 0; j < dirs.length; j++) {
        File file = new File(new File(javaHome, dirs[j]),
            System.mapLibraryName(names[i]));
        if (file.isFile()) {
          return file;
        }
      }
    }
    return null;
  }
}

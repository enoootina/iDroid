// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;

/** UTF-8 fixture writer for both desktop javac and the Android plugin's unit test classpath. */
final class TestFiles {
    private TestFiles() {}

    static void write(Path path, String text, OpenOption... options) throws IOException {
        Files.write(path, text.getBytes(StandardCharsets.UTF_8), options);
    }
}

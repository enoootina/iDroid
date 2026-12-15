// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Observable host facts only. A non-black frame does not mean SpringBoard started.
 * Driver requirements from ASoftware HostedGate at c6d9f02. Display signals
 * from the asoft-hosted 1fdda34 session interface and engine startup messages. */
final class XnuDisplayState {
    private static final Pattern KERNEL = Pattern.compile("^([0-9]{1,4})[.]([0-9]{1,4})(?:[.\\-].*)?$");

    static String graphicsWarning(boolean kgsl, String release) {
        if (!kgsl) return "Драйвер Adreno (KGSL) не обнаружен. XNU может остаться на заставке.";
        Matcher version = KERNEL.matcher(release == null ? "" : release.trim());
        if (!version.matches()) return "Не удалось проверить версию ядра Linux для графики.";
        int major = Integer.parseInt(version.group(1)), minor = Integer.parseInt(version.group(2));
        if (major < 5 || (major == 5 && minor < 10))
            return "Для графики XNU нужен драйвер Adreno с ядром Linux 5.10 или новее.";
        return "";
    }

    static boolean sleeping(File power) {
        if (!power.isFile() || power.length()>4) return false;
        try (InputStream input = new FileInputStream(power)) {
            int value = input.read();
            int next = input.read();
            return value == '0' && (next < 0 || next == '\n' || next == '\r');
        } catch (IOException ignored) { return false; }
    }

    // Only the engine's own startup prefix is inspected, once per boot.
    // Never display the contents of the guest log.
    static boolean twoDimensional(File log) {
        try (FileInputStream in = new FileInputStream(log)) {
            byte[] buf = new byte[128 * 1024];
            int n=0, size;
            while (n < buf.length && (size=in.read(buf,n,buf.length-n))>0) n+=size;
            return new String(buf,0,n,StandardCharsets.ISO_8859_1).contains("xnuhost I gpu: 2D only:");
        } catch (IOException ignored) { return false; }
    }
}

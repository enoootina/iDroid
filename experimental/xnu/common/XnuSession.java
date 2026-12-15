// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.security.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** The executable is a verified package library, never the contents of user storage. */
final class XnuSession {
    static final String HASH = "24372a1f5dea3794e97d3d5cd7ee42a9f9ecccab3dcef9e42e25ef999ab7ccf6";
    final File engine, root, image, session, data;
    XnuSession(File lib, File base) {
        engine = new File(lib, "libxnuhost.so");
        root = new File(base, "hosted27");
        image = new File(root, "image");
        session = new File(root, "run/session");
        data = new File(root, "run/data");
    }

    void check() throws IOException, InterruptedException {
        if (!root.mkdirs() && !root.isDirectory()) throw new IOException("XNU storage unavailable");
        if (!engine.canExecute() || engine.length() != 13384640L) throw new IOException("Missing ARM64 engine");
        try (InputStream input = new BufferedInputStream(new FileInputStream(engine))) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            for (int n; (n = input.read(buf)) >= 0;) digest.update(buf, 0, n);
            StringBuilder id = new StringBuilder();
            for (byte b : digest.digest()) id.append(String.format(Locale.ROOT, "%02x", b & 255));
            if (!HASH.equals(id.toString())) throw new IOException("XNU engine integrity");
        } catch (NoSuchAlgorithmException ex) { throw new IOException(ex); }
        File report = new File(root,"capabilities.txt");
        ProcessBuilder b = new ProcessBuilder(engine.getPath(),"--selftest").directory(root)
                .redirectErrorStream(true).redirectOutput(report);
        b.environment().clear();
        Process p = b.start();
        try {
            if (!p.waitFor(45, TimeUnit.SECONDS)) throw new IOException("XNU capability test timeout");
            HostedSelftest.Result result = HostedSelftest.parse(new String(Files.readAllBytes(report.toPath()),
                    StandardCharsets.UTF_8), p.exitValue() << 8, false);
            if (!result.ok()) throw new IOException("XNU capabilities: " + result.problem());
        } finally { if (p.isAlive()) p.destroyForcibly(); }
    }

    // A normal exit can leave the PID marker behind. Never kill a process based on
    // this file. Only recycle the previous session once its process has gone.
    void checkPrevious() throws IOException {
        File marker = new File(session, "xnuhost.pid");
        if (!marker.exists()) return;
        if (!marker.isFile() || marker.length()>16) throw new IOException("Invalid previous session marker");
        String pid = new String(Files.readAllBytes(marker.toPath()), StandardCharsets.US_ASCII).trim();
        if (!pid.matches("[1-9][0-9]{0,8}")) throw new IOException("Invalid previous session PID");
        if (!Files.notExists(new File("/proc", pid).toPath()))
            throw new IOException("Предыдущий процесс XNU ещё работает. Повторите запуск после его остановки.");
    }

    void prepareSession() throws IOException {
        if (!XnuSetup.complete(root)) throw new IOException("Image verification failed");
        checkPrevious();
        HostedSetupCore.deleteTree(session);
        if (!session.mkdirs()) throw new IOException("Cannot create XNU session");
        if (!data.mkdirs() && !data.isDirectory()) throw new IOException("Cannot create XNU data directory");
        File disk = new File(data, "data.img");
        if (!disk.exists()) {
            File tmp = new File(data, "data.img.part");
            try (RandomAccessFile f = new RandomAccessFile(tmp, "rw")) {
                f.setLength(0);
                f.setLength(32L << 30);
                f.getFD().sync();
            }
            Files.move(tmp.toPath(),disk.toPath());
        }
        if (disk.length() != 32L << 30) throw new IOException("Unexpected XNU data size");
    }

    List<String> command(int ramMiB) {
        if (ramMiB < 3072 || ramMiB > 6144) throw new IllegalArgumentException("Invalid guest RAM");
        // Session ABI from ASoftware HostedRun.command, commit c6d9f02.
        return new ArrayList<>(Arrays.asList(engine.getAbsolutePath(), "--session-abi", "1",
                "--mode", "overlay", "--image", image.getAbsolutePath(), "--data", data.getAbsolutePath(),
                "--session", session.getAbsolutePath(), "--ram", ramMiB + "M", "--display", "shm",
                "--no-input", "--set", "input-socket=1", "--set", "wifi=user",
                "--set", "boot-args-add=oneios-actuator=0"));
    }
}

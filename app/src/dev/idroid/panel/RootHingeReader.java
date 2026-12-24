// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/** One authorized diagnostics session. Input only triggers a fixed, read-only snapshot. */
final class RootHingeReader implements Closeable {
    interface Listener {
        void snapshot(HingeDump dump);
        void ended(boolean hadAccess);
    }

    static final String COMMAND =
            "[ \"$(/system/bin/id -u)\" = 0 ] || exit 1\n" +
            "echo ORBIT_READY\n" +
            "while IFS= read -r tick; do\n" +
            "  [ \"$tick\" = sample ] || exit 0\n" +
            "  /system/bin/dumpsys -t 2 sensorservice 2>/dev/null | /system/bin/sed -n '" +
            "/^[[:space:]]*Folding Angle[[:space:]][[:space:]]*Non-wakeup: last [0-9][0-9]* events*[[:space:]]*$/ {\n" +
            "p\n:records\nn\n/^[[:space:]]*[0-9][0-9]*[[:space:]][[:space:]]*(ts=/ {\np\nb records\n}\n}\n'\n" +
            "  echo ORBIT_END\n" +
            "done";
    private final Listener listener;
    private final Thread worker;
    private volatile boolean closed;
    private Process process;

    RootHingeReader(Listener listener) {
        this.listener = listener;
        worker = new Thread(this::read, "Orbit hinge diagnostics");
    }
    void start() { worker.start(); }

    @Override public synchronized void close() {
        closed = true;
        worker.interrupt();
        final Process child = process;
        if (child != null) new Thread(() -> {
            // EOF at read ends the privileged loop even if the su client and
            // the shell run in different processes. Do not block the UI here.
            try { child.getOutputStream().close(); } catch (IOException ignored) { }
            child.destroy();
        }, "Close hinge diagnostics").start();
    }

    private void read() {
        boolean ready = false;
        Process child = null;
        try {
            child = new ProcessBuilder("su", "-c", COMMAND).redirectErrorStream(true).start();
            synchronized (this) {
                if (closed) return;
                process = child;
            }
            try (BufferedReader input = new BufferedReader(new InputStreamReader(
                    child.getInputStream(), StandardCharsets.UTF_8));
                 OutputStream trigger = child.getOutputStream()) {
                String line;
                while ((line = input.readLine()) != null && !closed) {
                    if ("ORBIT_READY".equals(line)) { ready = true; break; }
                }
                while (ready && !closed) {
                    trigger.write("sample\n".getBytes(StandardCharsets.US_ASCII));
                    trigger.flush();
                    HingeDump dump = new HingeDump();
                    while ((line = input.readLine()) != null && !closed && !"ORBIT_END".equals(line))
                        dump.accept(line);
                    if (line == null || closed) break;
                    listener.snapshot(dump);
                    Thread.sleep(dump.complete() ? 200 : 1000);
                }
            }
        } catch (IOException | NumberFormatException unavailable) {
            // Access was declined, root expired, or the diagnostic format changed.
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        } finally {
            if (child != null) child.destroy();
            synchronized (this) { process = null; }
            if (!closed) listener.ended(ready);
        }
    }
}

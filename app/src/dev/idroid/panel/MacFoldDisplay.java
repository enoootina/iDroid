// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.view.Display;

import java.io.IOException;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

/** Follow a change of physical panel, independently of window rotation and IME resizing. */
final class MacFoldDisplay {
    private static final Executor worker = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Context app;
    private long observed, applied;
    private volatile int generation;
    private int attempts;
    private boolean pending;

    MacFoldDisplay(Context context) { app = context.getApplicationContext(); }

    void pause() {
        if (pending) applied = 0;
        generation++;
        ui.removeCallbacks(send);
        pending = false;
    }

    void observe(Display display) {
        if (display == null || display.getDisplayId() != Display.DEFAULT_DISPLAY) {
            pause();
            return;
        }
        Display.Mode mode = display.getMode();
        int w = Math.max(mode.getPhysicalWidth(), mode.getPhysicalHeight());
        int h = Math.min(mode.getPhysicalWidth(), mode.getPhysicalHeight());
        if (w == 0 || h == 0) return;
        long shape = ((long) w << 32) | h;
        if (observed == 0) applied = shape;  // start with the user's current Mac mode
        if (observed != shape) {
            // A request already handed to Aqua may still finish. Reapply the latest shape.
            pause();
            attempts = 0;
            observed = shape;
        }
        if (applied != observed && !pending) {
            pending = true;
            attempts = 0;
            ui.postDelayed(send, 250);
        }
    }

    private final Runnable send = this::sendMode;
    private void sendMode() {
        final long shape = observed;
        final int request = generation;
        worker.execute(() -> {
            if (request != generation) return;
            int[] dm = Device.macLocalDisplayMetrics(app);
            int[] g = MacDesktop.resolveLocalGeometry(Device.MacResolutionCap.current(app).maxWidth,
                    (int)(shape >>> 32), (int)shape, dm[2]);
            boolean ok = false;
            if (MacDesktopPrefs.load(app).enabled ||
                    !MacDesktop.panelSpec(g).equals(Kernel.effectiveMacPanelSpec(app))) {
                ok = true; // Explicit desktop or command-line geometry owns this session.
            } else if (request == generation) {
                int scale = g[2] >= 190 ? 2 : 1;
                int w = g[0] / scale, h = g[1] / scale;
                try (HostSocket socket = MacInputSource.connect(Device.MAC.home(app))) {
                    socket.setSoTimeout(1500);
                    if (request == generation) {
                        socket.getOutputStream().write(new byte[]{'D', (byte)(w >> 8), (byte)w,
                                (byte)(h >> 8), (byte)h});
                        ok = socket.getInputStream().read() == 'D';
                    }
                } catch (IOException unavailable) { /* Aqua may still be starting. */ }
            }
            final boolean done = ok;
            ui.post(() -> {
                if (request != generation) return;
                if (done) applied = shape;
                if (!done && ++attempts < 5) ui.postDelayed(send, 1500);
                else pending = false;
            });
        });
    }
}

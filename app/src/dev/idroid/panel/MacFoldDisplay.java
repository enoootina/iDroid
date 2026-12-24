// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import java.io.IOException;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

/** Negotiate a real local display mode. Only a frame at the window aspect is a live success. */
final class MacFoldDisplay {
    private static final Executor worker = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Activity host;
    private final Context app;
    private final PanelView panel;
    private int width, height, attempts;
    private volatile int generation;
    private boolean settled, pending;
    private Dialogs.Modal prompt;

    MacFoldDisplay(Activity host, PanelView panel) {
        this.host = host;
        this.panel = panel;
        app = host.getApplicationContext();
    }

    void pause() {
        generation++;
        ui.removeCallbacks(check);
        pending = false;
        if (prompt != null) { prompt.dismiss(); prompt = null; }
    }

    void observe(int w, int h) {
        if (width != w || height != h) {
            pause();
            width = w;
            height = h;
            attempts = 0;
            settled = false;
        }
        if (!pending && !settled) {
            pending = true;
            ui.postDelayed(check, 550);
        }
    }

    private final Runnable check = this::checkMode;
    private void checkMode() {
        final int request = generation, w = width, h = height;
        if (panel.macFrameFits(w,h)) {
            settled = true;
            pending = false;
            return;
        }
        final int attempt = ++attempts;
        worker.execute(() -> {
            if (request != generation) return;
            int[] g = MacDesktop.resolveWindowGeometry(Device.MacResolutionCap.current(app).maxWidth,
                    w, h, Device.macLocalDisplayMetrics(app)[2]);
            String target = MacDesktop.panelSpec(g);
            String running = Kernel.probeRunningMacPanelSpec(app);
            boolean explicit = !target.equals(Kernel.effectiveMacPanelSpec(app));
            if (!explicit && running != null && request == generation && attempt <= 3) {
                int scale = g[2] >= 190 ? 2 : 1;
                try (HostSocket socket = MacInputSource.connect(Device.MAC.home(app))) {
                    socket.setSoTimeout(1500);
                    int x = g[0] / scale, y = g[1] / scale;
                    socket.getOutputStream().write(new byte[]{'F',(byte)(x>>8),(byte)x,(byte)(y>>8),(byte)y});
                    socket.getInputStream().read(); // A later frame confirms the switch.
                } catch (IOException ignored) { /* loginwindow may run without an Aqua agent */ }
            }
            ui.post(() -> {
                if (generation != request) return;
                if (explicit || panel.macFrameFits(w,h)) {
                    pending = false;
                    settled = true;
                } else if (running == null || attempt < 4 || running.equals(target)) {
                    // Initial boot or already at the correct native timing. Wait for a real frame.
                    ui.postDelayed(check, attempt < 4 ? 1100 : 3500);
                } else {
                    pending = false;
                    settled = true;
                    offerRestart(request, target, running);
                }
            });
        });
    }

    private void offerRestart(int request, String target, String running) {
        if (host.isFinishing() || host.isDestroyed()) return;
        String size = target.split("@", 2)[0].replace('x','×');
        prompt = Dialogs.danger(Dialogs.builder(host)
                .setTitle(host.getString(R.string.orbit_fold_title, size))
                .setMessage(R.string.orbit_fold_restart)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.mac_desktop_restart_now, (dialog, button) -> {
                    if (generation != request) return;
                    worker.execute(() -> {
                        if (generation != request || !Kernel.restartMacForDisplay(app, target, running)) return;
                        ui.post(() -> {
                            if (!host.isDestroyed() && !host.isFinishing())
                                host.startActivity(new Intent(host, MainActivity.class)
                                        .setAction(MainActivity.ACTION_MAC_RESTARTED)
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
                        });
                    });
                }).show());
    }
}

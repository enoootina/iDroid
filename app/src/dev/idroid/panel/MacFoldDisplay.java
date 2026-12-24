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
    private boolean settled, pending, verified;
    private Dialogs.Modal prompt;

    MacFoldDisplay(Activity host, PanelView panel) {
        this.host = host;
        this.panel = panel;
        app = host.getApplicationContext();
    }

    static boolean enabled(Context context) {
        return android.os.Build.MODEL.startsWith("SM-F966") && ExternalDisplay.pickBootDisplay(context) == null;
    }

    private String lastReport = "";
    private void report(String detail) {
        if (detail.equals(lastReport)) return;
        lastReport = detail;
        android.util.Log.i("OrbitFold", detail);
        java.io.File file = new java.io.File(Device.MAC.home(app), "mac-fold-display.log");
        try (java.io.FileWriter out = new java.io.FileWriter(file, file.length() < 32768)) {
            out.write(new java.util.Date() + " " + detail + "\n");
        } catch (IOException ignored) { }
    }

    private int switchFoldMode(int[] g) {
        int scale = g[2] >= 190 ? 2 : 1;
        int x = g[0] / scale, y = g[1] / scale;
        byte[] request = {'D', (byte)(x >> 8), (byte)x, (byte)(y >> 8), (byte)y,
                (byte)(g[0] >> 8), (byte)g[0], (byte)(g[1] >> 8), (byte)g[1]};
        java.io.File root = new java.io.File(Device.MAC.home(app), "root");
        for (String endpoint : new String[]{"Users/darwin/Library/.idroid-input", "private/var/run/idroid-display"}) {
            try (HostSocket socket = HostSocket.connect(new java.io.File(root, endpoint))) {
                socket.setSoTimeout(2000);
                socket.getOutputStream().write(request);
                java.io.DataInputStream in = new java.io.DataInputStream(socket.getInputStream());
                int result = in.readUnsignedByte();
                int actualW = in.readUnsignedShort(), actualH = in.readUnsignedShort();
                int count = in.readUnsignedShort();
                long frame = DisplayLink.frameSize();
                report("target=" + g[0] + "x" + g[1] + " guest=" + actualW + "x" + actualH +
                        " frame=" + (frame >>> 32) + "x" + (int)frame + " presented=" + DisplayLink.onScreen(panel) +
                        " modes=" + count + " status=" + (char)result + " socket=" + endpoint);
                return result;
            } catch (IOException ignored) { /* Session transitions may replace the listener. */ }
        }
        report("target=" + g[0] + "x" + g[1] + " display agent unavailable");
        return 0;
    }

    void pause() {
        generation++;
        ui.removeCallbacks(check);
        pending = false;
        settled = false;
        verified = false;
        attempts = 0;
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
        if (verified && panel.macFrameFits(w, h)) {
            ui.postDelayed(check, 2500); // Keep observing across login and unlock.
            return;
        }
        if (panel.macFrameFits(w,h) && !android.os.Build.MODEL.startsWith("SM-F966")) {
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
            if (enabled(app) && !MacDesktopPrefs.load(app).enabled) {
                final int result = !explicit && running != null && request == generation ? switchFoldMode(g) : 0;
                if (attempt <= 3 || (attempt % 10 == 0))
                    android.util.Log.i("OrbitFold", "target=" + target + " attempt=" + attempt +
                            " guest=" + (result == 0 ? "unavailable" : Character.toString((char)result)));
                ui.post(() -> {
                    if (generation != request) return;
                    verified = result == 'D';
                    if (explicit || (result == 'N' && attempt >= 5)) {
                        pending = false;
                        settled = true;
                    } else {
                        ui.postDelayed(check, verified ? 750 : attempt < 4 ? 850 : 5000);
                    }
                });
                return;
            }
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

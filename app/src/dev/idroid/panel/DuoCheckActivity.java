// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;
import android.app.Activity;
import android.os.Bundle;
import android.content.res.Configuration;
import android.hardware.display.DisplayManager;
import android.view.Display;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.*;
import java.util.concurrent.TimeUnit;

public class DuoCheckActivity extends Activity {
    private DuoFirmware firmware;

    private String register(int n) {
        File file = new File(getApplicationInfo().nativeLibraryDir, "libisar"+n+".so");
        try {
            Process p = new ProcessBuilder(file.getPath()).start();
            if (!p.waitFor(3, TimeUnit.SECONDS)) { p.destroyForcibly(); return null; }
            if (p.exitValue()!=0) return null;
            try (BufferedReader r=new BufferedReader(new InputStreamReader(p.getInputStream(),"US-ASCII"))) {
                String s=r.readLine();
                return s!=null && s.matches("[0-9a-f]{16}") ? s : null;
            }
        } catch (IOException e) { return null; }
          catch (InterruptedException e) { Thread.currentThread().interrupt(); return null; }
    }
    static int field(String s,int shift){return s==null ? -1 : Character.digit(s.charAt(15-shift/4),16);}
    static String result(int a,int b,int c) {
        if (a==6||b==6||c==6) return "Android сообщает о поддержке PAuth_LR.";
        if (a<0||b<0||c<0||a>6||b>6||c>6) return "Недостаточно данных для вывода о PAuth_LR.";
        return "В регистрах, доступных приложению, PAuth_LR не заявлена.";
    }

    private DuoHinge hinge;
    private DisplayManager displays;
    private TextView panel, details, raw, estimate;
    private android.widget.Button calibrate;
    private final android.os.Handler ui = new android.os.Handler(android.os.Looper.getMainLooper());
    private boolean refreshPending;
    private final Runnable render = () -> { refreshPending = false; refresh(); };

    private void scheduleRefresh() {
        if (!refreshPending) {
            refreshPending = true;
            ui.postDelayed(render, 40);
        }
    }
    private int lastPanel = -1, changes;
    private android.widget.Button rootButton;
    private TextView rootValue;
    private RootHingeReader rootReader;
    private boolean rootWanted;
    private int rootGeneration, rootMessage = R.string.duo_root_idle;
    private HingeDump rootSample;
    private final Runnable rootTimeout = () -> {
        stopRoot();
        rootWanted = false;
        rootMessage = R.string.duo_root_timeout;
        refresh();
    };

    private void startRoot() {
        if (rootReader != null) return;
        final int request = ++rootGeneration;
        rootMessage = R.string.duo_root_wait;
        rootReader = new RootHingeReader(new RootHingeReader.Listener() {
            public void snapshot(HingeDump dump) {
                ui.post(() -> {
                    if (request != rootGeneration) return;
                    ui.removeCallbacks(rootTimeout);
                    ui.postDelayed(rootTimeout, 10000);
                    rootSample = dump.complete() ? dump : null;
                    rootMessage = R.string.duo_root_no_events;
                    refresh();
                });
            }
            public void ended(boolean hadAccess) {
                ui.post(() -> {
                    if (request != rootGeneration) return;
                    stopRoot();
                    rootWanted = false;
                    rootMessage = hadAccess ? R.string.duo_root_lost : R.string.duo_root_denied;
                    refresh();
                });
            }
        });
        rootReader.start();
        ui.postDelayed(rootTimeout, 60000);
    }

    private void stopRoot() {
        rootGeneration++;
        ui.removeCallbacks(rootTimeout);
        if (rootReader != null) rootReader.close();
        rootReader = null;
        rootSample = null;
    }

    @Override protected void onStart() {
        super.onStart();
        if (rootWanted) startRoot();
    }
    @Override protected void onStop() {
        stopRoot();
        super.onStop();
    }
    private final DisplayManager.DisplayListener listener = new DisplayManager.DisplayListener() {
        public void onDisplayAdded(int id) { refresh(); }
        public void onDisplayRemoved(int id) { refresh(); }
        public void onDisplayChanged(int id) { refresh(); }
    };

    private TextView line(LinearLayout layout, int sp) {
        TextView view = new TextView(this);
        view.setTextSize(sp);
        view.setPadding(0, 0, 0, Math.round(12 * getResources().getDisplayMetrics().density));
        layout.addView(view);
        return view;
    }

    private DuoVolumeTest volumeTest;
    @Override protected void onActivityResult(int request, int result, android.content.Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || data == null || volumeTest == null) return;
        if (request == DuoVolumeTest.PICK_FIRMWARE) volumeTest.firmwareSelected(data.getData());
        else if (request == DuoVolumeTest.PICK) volumeTest.run(data.getData());
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.orbit_duo_check);
        if (state != null) {
            rootWanted = state.getBoolean("rootHinge");
            lastPanel = state.getInt("panel", -1);
            changes = state.getInt("changes", 0);
        }
        displays = getSystemService(DisplayManager.class);
        hinge = new DuoHinge(this, this::scheduleRefresh);
        if (state != null) {
            hinge.restoreReference(state.getFloatArray("reference"));
            hinge.standard.restore(state.getIntArray("standardAngles"));
            hinge.vendor.restore(state.getIntArray("samsungAngles"));
        }
        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);
        scroll.addView(layout);
        setContentView(scroll);
        line(layout, 22).setText("iPhone Duo · iPhone19,4");
        line(layout, 16).setText(R.string.duo_help);
        firmware = new DuoFirmware(this, layout);
        volumeTest = new DuoVolumeTest(this, layout);
        panel = line(layout, 24);
        rootValue = line(layout, 21);
        rootButton = new android.widget.Button(this);
        layout.addView(rootButton);
        rootButton.setOnClickListener(v -> {
            rootWanted = !rootWanted;
            if (rootWanted) startRoot();
            else { stopRoot(); rootMessage = R.string.duo_root_idle; }
            refresh();
        });
        details = line(layout, 17);
        raw = line(layout, 16);
        line(layout, 16).setText(R.string.duo_table_help);
        calibrate = new android.widget.Button(this);
        layout.addView(calibrate);
        calibrate.setOnClickListener(v -> {
            if (hinge.calibrated()) hinge.clearReference();
            else hinge.calibrate();
            refresh();
        });
        estimate = line(layout, 18);
        TextView cpu = line(layout, 15);
        cpu.setTextIsSelectable(true);
        new Thread(() -> {
            String s = register(1), t = register(2);
            String msg = android.os.Build.MODEL + "\n" + result(field(s,4), field(s,8), field(t,12))
                    + "\nISAR1: " + (s == null ? "—" : s) + "\nISAR2: " + (t == null ? "—" : t);
            runOnUiThread(() -> { if (!isDestroyed()) cpu.setText(msg); });
        }, "Duo CPU probe").start();
    }

    private void refresh() {
        Display d = displays == null ? null : displays.getDisplay(Display.DEFAULT_DISPLAY);
        if (panel == null || d == null) return;
        Display.Mode mode = d.getMode();
        boolean inner = DuoDisplay.onUnfoldedScreen(this);
        int next = inner ? 1 : 0;
        if (lastPanel >= 0 && lastPanel != next) changes++;
        lastPanel = next;
        int[] size = inner ? DuoDisplay.INNER : DuoDisplay.OUTER;
        panel.setText(inner ? R.string.duo_inner : R.string.duo_outer);
        rootButton.setText(rootWanted ? R.string.duo_root_off : R.string.duo_root_on);
        if (rootSample == null) {
            rootValue.setText(rootMessage);
        } else {
            long age = Math.max(0, android.os.SystemClock.elapsedRealtime() - rootSample.eventMillis());
            rootValue.setText(getString(R.string.duo_root_reading, rootSample.degrees(), age / 1000.0));
        }
        details.setText(getString(R.string.duo_status, mode.getPhysicalWidth(), mode.getPhysicalHeight(),
                size[0], size[1], Math.round(hinge.told(inner, rootSample == null ? -1 : rootSample.degrees())),
                getString(rootSample != null ? R.string.duo_root_source : hinge.hasReading() ? (hinge.usingVendor() ? R.string.duo_samsung : R.string.duo_sensor)
                        : R.string.duo_fallback), changes));
        raw.setText(getString(R.string.duo_raw, hinge.standard.history(), hinge.vendor.history(),
                getString(hinge.standard.hasIntermediate() || hinge.vendor.hasIntermediate()
                        ? R.string.duo_yes : R.string.duo_not_seen)));
        calibrate.setText(hinge.calibrated() ? R.string.duo_reset : R.string.duo_flat);
        calibrate.setEnabled(hinge.calibrated() || hinge.canCalibrate());
        double angle = hinge.tableAngle();
        estimate.setText(Double.isNaN(angle) ? "" : getString(R.string.duo_estimate, Math.round(angle)));
    }

    @Override protected void onResume() {
        super.onResume();
        firmware.resume();
        if (displays != null) displays.registerDisplayListener(listener, null);
        hinge.start();
        refresh();
    }
    @Override protected void onPause() {
        firmware.pause();
        ui.removeCallbacks(render);
        refreshPending = false;
        hinge.stop();
        if (displays != null) displays.unregisterDisplayListener(listener);
        super.onPause();
    }
    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        refresh();
    }
    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putBoolean("rootHinge", rootWanted);
        state.putFloatArray("reference", hinge.savedReference());
        state.putIntArray("standardAngles", hinge.standard.snapshot());
        state.putIntArray("samsungAngles", hinge.vendor.snapshot());
        state.putInt("panel", lastPanel);
        state.putInt("changes", changes);
    }
}

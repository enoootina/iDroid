// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Build;

/**
 * The foldable's own hinge, for an iPhone Duo's (Sensor.TYPE_HINGE_ANGLE, Android 11 and later:
 * degrees, 0 shut and 180 flat). SpringBoard plays the Duo's fold transition by the angle
 * (SBFDevicePosePTSettings' defaults): opening begins past 5 degrees and closing below 175,
 * and the picture moves from one panel to the other at 85, the panel it leaves dimming to
 * black on the way. The Android foldable shows one screen at a time and moves to the other at
 * angles of its own (a Xiaomi 18 Fold: the unfolded screen from about 85 degrees opening, the
 * folded one below about 20 closing). So the angle iOS is told is the foldable's, stretched so
 * that iOS reaches its swap where Android moves to the other screen: with the folded screen in
 * use, 0 to 84 up to where Android left it last; with the unfolded one, 86 to 180 from where
 * Android left it last. Each transition then plays on the screen that shows it, and iOS ends
 * it on the panel of the screen in use (PanelLink.hinge). A foldable without the sensor is told
 * the screen in use alone, flat or shut.
 */
final class DuoHinge implements SensorEventListener {
    /** SpringBoard's swap (swapDegreesForContinuousLiveStyle), and the angles told either side of it. */
    private static final float SWAP = 85f, OUTER_TO = SWAP - 1, INNER_FROM = SWAP + 1;

    private final Context context;
    private final SensorManager manager;
    private final Sensor sensor;
    private final Runnable changed;
    // On the main thread (the listener's and the activity's).
    private float degrees = -1;  // the sensor's latest since start, whole degrees; -1: none yet
    private boolean listening;
    private Sensor vendorSensor, gravitySensor;
    private boolean vendorListening, gravityListening;
    final HingeSamples standard = new HingeSamples(), vendor = new HingeSamples();
    private long vendorTime;
    private float[] gravity, reference;
    private boolean rawVendor;
    // Where Android last moved to the unfolded screen opening, and to the folded one closing.
    private float opensAt = 85f, closesAt = 20f;
    private int lastScreen = -1;  // the screen last seen in use: 1 the unfolded one, 0 the folded one

    /** Runs `changed` on the main thread as the angle moves. */
    DuoHinge(Context c, Runnable changed) {
        this.context = c;
        this.changed = changed;
        manager = c.getSystemService(SensorManager.class);
        sensor = manager != null && Build.VERSION.SDK_INT >= 30 ? manager.getDefaultSensor(Sensor.TYPE_HINGE_ANGLE) : null;
    }

    boolean hasReading() { return degrees >= 0; }
    boolean usingVendor() { return rawVendor; }
    boolean canCalibrate() { return gravityListening && gravity != null; }
    boolean calibrated() { return reference != null; }
    void calibrate() { if (canCalibrate()) reference = gravity.clone(); }
    void clearReference() { reference = null; }
    double tableAngle() { return HingeSamples.tableAngle(reference, gravity); }
    float[] savedReference() { return reference == null ? null : reference.clone(); }
    void restoreReference(float[] value) { if (value != null && value.length == 3) reference = value.clone(); }

    private boolean subscribe(Sensor candidate) {
        if (candidate == null) return false;
        try {
            return manager.registerListener(this, candidate, SensorManager.SENSOR_DELAY_GAME, 0);
        } catch (SecurityException unavailable) {
            return false;
        }
    }

    void start() {
        if (manager == null || listening || vendorListening || gravityListening) return;
        listening = subscribe(sensor);
        for (Sensor candidate : manager.getSensorList(Sensor.TYPE_ALL)) {
            if ("com.samsung.sensor.folding_angle".equals(candidate.getStringType())) {
                if (subscribe(candidate)) {
                    vendorSensor = candidate;
                    vendorListening = true;
                    break;
                }
            }
        }
        gravitySensor = manager.getDefaultSensor(Sensor.TYPE_GRAVITY);
        gravityListening = subscribe(gravitySensor);
    }

    void stop() {
        if (manager != null) manager.unregisterListener(this);
        listening = vendorListening = gravityListening = false;
        gravity = null;
        vendorTime = 0;
        degrees = -1;
        lastScreen = -1;
    }

    /**
     * The angle to tell iOS with the inner panel to show (`inner`: the unfolded screen in use)
     * or the outer one. Where Android moves to the other screen, the angle it does so at is kept.
     */
    float told(boolean inner, float rootAngle) {
        float d = HingeSamples.valid(rootAngle) ? rootAngle : degrees;
        if (d < 0) return inner ? 180f : 0f;
        int screen = DuoDisplay.onUnfoldedScreen(context) ? 1 : 0;
        if (lastScreen >= 0 && screen != lastScreen) {
            if (screen == 1) opensAt = Math.max(10f, Math.min(170f, d));
            else closesAt = Math.max(1f, Math.min(170f, d));
        }
        lastScreen = screen;
        if (inner) {
            if (d <= closesAt) return INNER_FROM;
            return Math.min(180f, Math.round(INNER_FROM + (d - closesAt) * (180f - INNER_FROM) / (180f - closesAt)));
        }
        if (d >= opensAt) return OUTER_TO;
        return Math.round(d * OUTER_TO / opensAt);
    }

    @Override
    public void onSensorChanged(SensorEvent e) {
        if (e.sensor == gravitySensor) {
            if (!gravityListening || e.values.length < 3) return;
            boolean first = gravity == null;
            if (first) gravity = new float[3];
            System.arraycopy(e.values, 0, gravity, 0, 3);
            if (first || calibrated()) changed.run();
            return;
        }
        if (e.values.length == 0 || !HingeSamples.valid(e.values[0])) return;
        float d = e.values[0];
        if (vendorListening && e.sensor == vendorSensor) {
            vendor.add(d);
            vendorTime = e.timestamp;
            rawVendor = true;
        } else if (listening && e.sensor == sensor) {
            standard.add(d);
            if (vendorTime != 0 && e.timestamp - vendorTime < 500_000_000L) {
                changed.run();
                return;
            }
            rawVendor = false;
        } else return;
        degrees = d;
        changed.run();
    }

    @Override
    public void onAccuracyChanged(Sensor s, int accuracy) {}
}

// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class HingeSamplesTest {
    private static void angle(float[] sample, int expected) {
        double got = HingeSamples.tableAngle(new float[]{0, 0, 9.81f}, sample);
        if (!Double.isFinite(got) || Math.abs(got - expected) > 0.1)
            throw new AssertionError(got + " vs " + expected);
    }
    public static void main(String[] args) {
        java.util.Locale.setDefault(java.util.Locale.US);
        HingeSamples history = new HingeSamples();
        for (float x : new float[]{0, 0, 90, 180, Float.NaN, 400}) history.add(x);
        if (!"0° → 90° → 180°".equals(history.history()) || history.hasIntermediate())
            throw new AssertionError(history.history());
        history.add(42.4f);
        for (int i = 0; i < 10; i++) history.add(i % 2 == 0 ? 180 : 0);
        if (!history.hasIntermediate() || history.history().split(" → ").length != 8)
            throw new AssertionError(history.history());
        HingeSamples restored = new HingeSamples();
        restored.restore(history.snapshot());
        if (!restored.hasIntermediate() || !restored.history().equals(history.history()))
            throw new AssertionError("history lost on screen change");
        angle(new float[]{0, 0, 9.8f}, 180);
        angle(new float[]{0, 4.9f, 8.487f}, 150);
        angle(new float[]{9.8f, 0, 0}, 90);
        angle(new float[]{0, -4.9f, -8.487f}, 30);
        angle(new float[]{0, 0, -9.8f}, 0);
        if (!Double.isNaN(HingeSamples.tableAngle(null, null)) ||
                !Double.isNaN(HingeSamples.tableAngle(new float[3],new float[3])))
            throw new AssertionError("invalid calibration");
    }
}

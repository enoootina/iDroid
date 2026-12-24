// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.text.NumberFormat;
import java.util.ArrayDeque;

/** Last distinct angles received during this test, in tenths of a degree. */
final class HingeSamples {
    private final ArrayDeque<Integer> recent = new ArrayDeque<>();
    private boolean betweenStops;

    static boolean valid(float degrees) {
        return degrees >= 0f && degrees <= 180f;
    }

    void add(float degrees) {
        if (!valid(degrees)) return;
        int tenths = Math.round(degrees * 10);
        if (!recent.isEmpty() && recent.peekLast() == tenths) return;
        if (recent.size() == 8) recent.removeFirst();
        recent.addLast(tenths);
        betweenStops |= tenths != 0 && tenths != 900 && tenths != 1800;
    }

    String history() {
        NumberFormat fmt = NumberFormat.getNumberInstance();
        fmt.setMaximumFractionDigits(1);
        StringBuilder text = new StringBuilder();
        for (int n : recent) {
            if (text.length() > 0) text.append(" → ");
            text.append(fmt.format(n / 10.0)).append("°");
        }
        return text.length() == 0 ? "—" : text.toString();
    }

    int[] snapshot() {
        int[] values = new int[recent.size() + 1];
        values[0] = betweenStops ? 1 : 0;
        int i = 1;
        for (int n : recent) values[i++] = n;
        return values;
    }

    void restore(int[] values) {
        if (values == null || values.length == 0) return;
        betweenStops = values[0] != 0;
        for (int i = 1; i < values.length; i++) add(values[i] / 10f);
    }

    boolean hasIntermediate() { return betweenStops; }

    // One half is held flat. Gravity measures the inclination of the moving half
    // relative to the reference taken with the phone open at 180 degrees.
    static double tableAngle(float[] reference, float[] sample) {
        if (reference == null || sample == null) return Double.NaN;
        double normA = 0, normB = 0, dot = 0;
        for (int i = 0; i < 3; i++) {
            double x = reference[i], y = sample[i];
            normA += x*x;
            normB += y*y;
            dot += x*y;
        }
        if (!(normA > 1 && normB > 1)) return Double.NaN;
        double cosine = dot / Math.sqrt(normA * normB);
        return 180 - Math.toDegrees(Math.acos(Math.max(-1, Math.min(1, cosine))));
    }
}

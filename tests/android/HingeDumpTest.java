// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class HingeDumpTest {
    private static String row(int i, double ts, int angle) {
        return "  " + i + " (ts=" + ts + ", wall=12-24 22:49:50.754) " + angle + ".00, 0.00,";
    }

    public static void main(String[] args) {
        HingeDump sample = new HingeDump();
        sample.accept("hinge_angle Wakeup: last 2 events");
        sample.accept(row(1, 636400, 180));
        if (sample.complete()) throw new AssertionError("wrong sensor");
        sample.accept("Folding Angle  Non-wakeup: last 50 events");
        for (int i = 1; i < 50; i++) sample.accept(row(i, 636400 + i * 0.04, 65 - i));
        if (sample.complete()) throw new AssertionError("partial history");
        sample.accept("  50 (ts=636446.278406818, wall=12-24 22:49:50.754) 1.00, 0.00,");
        sample.accept("hinge_angle Wakeup: last 38 events");
        sample.accept(row(1, 636480, 90));
        if (!sample.complete() || sample.degrees() != 1f || sample.eventMillis() != 636446278)
            throw new AssertionError("last Samsung event lost");
        for (String invalid : new String[]{row(1, 636500, 300), row(2, 636500, 85), "not an event"}) {
            HingeDump incomplete = new HingeDump();
            incomplete.accept("Folding Angle Non-wakeup: last 1 events");
            incomplete.accept(invalid);
            if (incomplete.complete()) throw new AssertionError(invalid);
        }
    }
}

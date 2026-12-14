// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

// Pure policy for the upstream #1315 post-fling pacing; testable without Android.
final class FlingPolicy {
    private FlingPolicy() {}
    static boolean shouldPace(long lastMove, long lift, double speed, double distance,
                              double minimumSpeed, double slop) {
        return lastMove >= 0 && lift >= lastMove && lift-lastMove <= 40 &&
                speed >= minimumSpeed && distance > slop;
    }
    static long waitNanos(float rate) {
        if (!Float.isFinite(rate) || rate <= 0) return 0;
        return Math.round(500_000_000.0 / Math.max(60.0, rate));
    }
}

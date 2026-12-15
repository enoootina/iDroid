// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class LinkQualityTest {
    private static void expect(boolean wifi, int dbm, int word) {
        if (LinkQuality.routeWord(wifi, dbm) != word) throw new AssertionError(dbm);
    }

    public static void main(String[] args) {
        for (int unknown : new int[]{Integer.MIN_VALUE, -128, -127, 0, 1, Integer.MAX_VALUE})
            expect(true, unknown, 1);
        for (int dbm = -126; dbm < 0; dbm++) {
            expect(false, dbm, 1);
            expect(true, dbm, dbm < -82 ? 0x4c510014 : dbm < -75 ? 0x4c510032 : 0x4c510064);
        }
        System.out.println("PASS: Wi-Fi thresholds and fallback");
    }
}

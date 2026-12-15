// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** Network-v4 keeps its 16 byte records. Only a *present* default route can
 * carry a quality class, so older readers still see a correct boolean. */
final class LinkQuality {
    private LinkQuality() {}

    // Same RSSI bands as OnePlus Pad 2 Pro macOS (9b89bd75, 5fb5c66f).
    // Do not store an SSID, BSSID, network handle, or the signal reading.
    static int routeWord(boolean wifi, int dbm) {
        if (!wifi || dbm <= -127 || dbm >= 0) return 1;
        int quality = dbm >= -75 ? 100 : dbm >= -82 ? 50 : 20;
        return 0x4c510000 | quality;
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later OR MIT
// Within oneios_wifi. Values from XNU 12377.121.6 bsd/net/if_private.h.
// RSSI bands from yzddmr6/onepluspad-2pro-macos 50d5355, WifiApple80211.h.
// Here -127 means that no OW_STATE measurement has arrived for this join.
static int linkMetric(bool associated, int rssi) {
    if (!associated) return -2;
    if (rssi <= -127 || rssi >= 0) return -1;
    if (rssi < -82) return 20;
    return rssi < -75 ? 50 : 100;
}

static bool metricEnabled, publishing, pendingRefresh;

// Caller holds no station lock. Re-entrant callbacks schedule another sample,
// never wait for an ifnet callback or send an older value after a newer one.
static void refreshMetric() {
    IOLockLock(gLock);
    if (publishing) {
        pendingRefresh = true;
        IOLockUnlock(gLock);
        return;
    }
    publishing = true;
    do {
        pendingRefresh = false;
        const int next = linkMetric(metricEnabled && gPower && gRadio && gState == kStaUp, gRssi);
        ifnet_t device = gIf;
        if (device && ifnet_reference(device) == 0) {
            IOLockUnlock(gLock);
            // The stack can reset the metric independently. Read it back on
            // each OW_STATE, so a failed update is retried on the next sample.
            if (ifnet_link_quality(device) != next) {
                const int result = ifnet_set_link_quality(device, next);
                if (!result) log("en0 link quality %d", next);
            }
            ifnet_release(device);
            IOLockLock(gLock);
        }
    } while (pendingRefresh);
    publishing = false;
    IOLockUnlock(gLock);
}

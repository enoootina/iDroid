// SPDX-License-Identifier: GPL-3.0-or-later
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <mutex>
#include <thread>
#include "reference.inc"

static bool gPower, gRadio;
static int gState, gRssi;
constexpr int kStaUp = 5;
using ifnet_t = int*;
static int ifnet, metric = -2, attempts, refs;
static ifnet_t gIf;
static bool reject, loseRadio, detached;
static std::mutex gLock;
static void IOLockLock(std::mutex& m) { m.lock(); }
static void IOLockUnlock(std::mutex& m) { m.unlock(); }
static void log(const char*, int) {}
static int ifnet_reference(ifnet_t) { if (detached) return 1; refs++; return 0; }
static int ifnet_release(ifnet_t) { refs--; return 0; }
static int ifnet_link_quality(ifnet_t) { return metric; }
static int ifnet_set_link_quality(ifnet_t, int);
#include "Quality.inc"

static int ifnet_set_link_quality(ifnet_t dev, int value) {
    assert(dev == gIf && refs == 1);
    ++attempts;
    if (reject) return 6;
    if (loseRadio) {
        loseRadio = false;
        gRadio = false;
        refreshMetric();
    }
    metric = value;
    return 0;
}

int main() {
    for (int r = -126; r < 0; ++r)
        for (bool on : {false,true})
            assert(linkMetric(on,r) == linkQuality(on,r));
    for (int r : {-200,-127,0,1,100}) assert(linkMetric(true,r) == -1);
    gState = kStaUp; gRssi = -40; gRadio = gPower = metricEnabled = true;
    refreshMetric();
    gIf = &ifnet; detached = true; refreshMetric();
    assert(attempts == 0);
    detached = false; reject = true; refreshMetric();
    assert(attempts == 1 && metric == -2);
    reject = false; refreshMetric(); refreshMetric();
    assert(attempts == 2 && metric == 100);
    metric = -2; refreshMetric(); assert(attempts == 3 && metric == 100);
    gRssi = -76; refreshMetric(); assert(metric == 50);
    loseRadio = true; gRssi = -85; refreshMetric(); assert(metric == -2);
    gRadio = true; refreshMetric(); assert(metric == 20);
    gPower = false; refreshMetric(); assert(metric == -2);
    gPower = true; gState = 0; refreshMetric(); assert(metric == -2);
    gState = kStaUp; gRssi = -127; refreshMetric(); assert(metric == -1);
    gRssi = -40; refreshMetric(); assert(metric == 100);
    metricEnabled = false; refreshMetric(); assert(metric == -2);
    metricEnabled = true;
    auto run = [] { for (int i=0; i<5000; ++i) refreshMetric(); };
    std::thread a(run), b(run); a.join(); b.join();
    assert(metric == 100 && !refs && !publishing && !pendingRefresh);
    puts("PASS 252 reference inputs, 5 unknown signals, lifecycle, reentry, 10000 concurrent refreshes");
}

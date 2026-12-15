// SPDX-License-Identifier: GPL-3.0-or-later
// Run the staged station's event handlers in a host harness. Neither the
// stand-in transport below nor the mock KPI is used by a system build.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cassert>
#include <cstdio>

using ifnet_t = int*;
static int device;
static int metric = -2, references, writes;
static bool locked;
static void IOLockLock(int) { assert(!locked); locked = true; }
static void IOLockUnlock(int) { assert(locked); locked = false; }
static int ifnet_reference(ifnet_t d) { assert(d == &device); ++references; return 0; }
static int ifnet_release(ifnet_t) { --references; return 0; }
static int ifnet_link_quality(ifnet_t) { assert(!locked); return metric; }
static int ifnet_set_link_quality(ifnet_t, int q) {
    assert(!locked && references == 1); ++writes; metric = q; return 0;
}
namespace oneios_wifi {
enum { kStaOff, kStaIdle, kStaAuth, kStaUp, kAssocRunning, kAssocFailed, kAssocOk,
       kAssocBadKey, kAssocTimeout, kEvSsidChanged, kEvBssidChanged, kSeenEnabled,
       OW_STATE, OW_RADIO_OK, OW_LINK_UP, OW_JOIN_RESULT, OW_JOIN_OK, OW_JOIN_AUTH, OW_JOIN_TIMEOUT };
struct Bss { unsigned ssid_length; char ssid[32]; };
struct Net { Bss bss; };
struct ow_state {
    int link, radio, rssi_dbm, noise_dbm, tx_rate_mbps;
    unsigned reason;
    unsigned char country[2], mac[6];
    Bss bss;
};
struct ow_join_result { unsigned status, code; };
static Net gCurrent;
static int gLock, gState = kStaIdle, gAssocResult, gNoise, gRate, gJoinTimeout, gRssi = -127;
static bool gPower = true, gRadio;
static char gCountry[3];
static ifnet_t gIf;
static void (*gLink)(bool);
static void log(const char*, ...) {}
static void first_time(int, const char*) {}
static void thread_call_cancel(int) {}
static void post_event(int, void*, int) {}
static void copy_bss(Net& n, Bss b, const uint8_t*, size_t) { n.bss = b; }
static void link_event_post(bool, bool, uint32_t) {}
static void post_assoc_done() {}
#include "station.inc"
}
using IOReturn = int;
constexpr int kIOReturnSuccess = 0, kIONetworkLinkValid = 1;
struct IONetworkInterface { ifnet_t getIfnet() { return &device; } };
struct Base {
    virtual IOReturn enable(IONetworkInterface*) = 0;
    virtual IOReturn disable(IONetworkInterface*) = 0;
};
struct Controller final: Base {
    IONetworkInterface* interface = nullptr;
    bool enabled = false;
    int medium = 0;
    void setLinkStatus(int, int, int) {}
    static void link(bool) {}
#include "controller.inc"
};

int main() {
    using namespace oneios_wifi;
    IONetworkInterface iface;
    Controller controller;
    controller.interface = &iface;
    gLink = Controller::link;
    controller.enable(&iface);
    ow_state state{};
    state.radio = OW_RADIO_OK;
    state.rssi_dbm = -40;
    const auto sample = [&] { host_message(OW_STATE, reinterpret_cast<uint8_t*>(&state), sizeof state); };
    const auto reply = [](unsigned status) {
        ow_join_result result{status, 0};
        host_message(OW_JOIN_RESULT, reinterpret_cast<uint8_t*>(&result), sizeof result);
    };
    sample();
    assert(metric == -2 && !writes);
    gState = kStaAuth; gAssocResult = kAssocRunning;
    reply(OW_JOIN_TIMEOUT);
    assert(metric == -2 && !writes);
    gState = kStaAuth; gAssocResult = kAssocRunning;
    reply(OW_JOIN_OK);
    assert(metric == -1);
    state.link = OW_LINK_UP; sample(); sample();
    assert(metric == 100 && writes == 2);
    state.rssi_dbm = -82; sample(); assert(metric == 50);
    state.rssi_dbm = -83; sample(); assert(metric == 20);
    controller.disable(&iface); sample(); assert(metric == -2);
    controller.enable(&iface); assert(metric == 20);
    state.link = 0; sample(); assert(metric == -2);
    gState = kStaAuth; gAssocResult = kAssocRunning;
    state.link = OW_LINK_UP; state.rssi_dbm = -40; sample();
    assert(metric == 100);
    state.radio = 0; sample(); assert(metric == -2);
    assert(!references && !locked);
    puts("PASS staged controller, failed join, explicit join, state-only join, RSSI, disable, leave, radio loss");
}

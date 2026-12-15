# SPDX-License-Identifier: GPL-3.0-or-later
"""One open AP on a fresh wifi=user guest. No real network names or passwords."""
from pathlib import Path
import re
from time import sleep

LABELS = set("asoftware software a networks other ask join internet connect ok password unsecured".split())
BOOT = Path("build/test-guest/hosted27/boot.txt")


def stats(data):
    start = data.rfind(b'wifi: user: the guest joined "ASoftware"')
    joined = start >= 0 and start > data.rfind(b"wifi: user: the guest left the network")
    active = data[start:] if joined else b""
    # Match the ACK sent to this guest only. A DISCOVER or another
    # station's packet is insufficient. Addresses never enter the report.
    ack = active.rfind(b"wifi: user: DHCP: ACK of ")
    invalid = max(active.rfind(b"wifi: user: DHCP: NAK of "),
                  active.rfind(b"wifi: user: DHCP: iOS sends RELEASE"))
    lease = int(ack > invalid)
    dns = re.findall(rb', DNS: (\d{1,15}) queries, (\d{1,15}) answers', active)
    queries, replies = map(int, dns[-1]) if dns else (0, 0)
    quality = re.findall(rb'ONEIOS WIFI: en0 link quality (-2|-1|20|50|100)\b', active)
    lqm = int(quality[-1]) if quality else None
    return int(joined), active.count(b"wifi: user: DHCP:"), lease, queries, replies, lqm


def status():
    joined, dhcp, lease, queries, replies, lqm = stats(BOOT.read_bytes())
    print("XNU_WIFI joined=%d dhcp_messages=%d lease=%d dns_queries=%d dns_answers=%d quality=%s" %
          (joined, dhcp, lease, queries, replies, lqm if lqm is not None else "unreported"))
    return joined, lease


def view(items, w, h):
    labels = {word for word, _ in items}
    if labels & {"password", "cancel", "failed", "error", "unable", "continue", "ok"}:
        return "dialog", None
    wifi = [(x,y) for word,(x,y,_) in items if word == "wifi" and x < .55*w and .15*h < y < .78*h]
    root = {"settings","bluetooth"} <= labels and bool(labels & {"airplane","battery","general"})
    if root and len(wifi) == 1:
        return "settings", wifi[0]
    if root or "wifi" not in labels:
        return "unknown", None
    ap = [(x,y) for word,(x,y,high) in items if .15*h < y < .85*h and .06*w < x < .68*w
          and (word == "asoftware" or (word == "software" and
               any(t == "a" and 0 < x-a < .23*w and abs(b-y) < high*.6 for t,(a,b,_) in items)))]
    if len(ap) == 1:
        return "network", ap[0]
    return "wifi", None


def locate(frame, recognize):
    best = ("unknown", None)
    for mode in (0, 2, 3, 1, 4):
        result = view(list(recognize(frame, mode)), *frame.size)
        if result[0] in {"settings", "network", "dialog"}:
            return result
        if result[0] == "wifi":
            best = result
    return best


def connect(read, recognize, tap, back, probe=status):
    expected = "settings"
    # A fresh scan can insert the SSID while the rows are still moving.
    # Wait for two stable observations. Permit a retry only for this exact
    # open test AP if the bridge has still not reported an association.
    previous = None
    taps = 0
    retry_at = 0
    for attempt in range(36):
        joined, lease = probe()
        frame = read()
        stage, target = locate(frame, recognize)
        print("XNU_WIFI expected=%s visible=%s ap_taps=%d" % (expected, stage, taps))
        if stage == "dialog":
            raise RuntimeError("unexpected network dialog")
        if expected in {"settings","return"} and stage == "settings" and joined and lease:
            return
        active = target if stage == "network" else None
        stable = active and previous and abs(active[1]-previous[1]) <= 6
        previous = active
        if expected == "settings" and stage == "settings" and not joined:
            tap(target)
            expected = "network"
        elif expected in {"network","lease"} and joined and lease and stage in {"network","wifi"}:
            back()
            expected = "return"
        elif (expected in {"network","lease"} and stable and not joined and
              taps < 3 and attempt >= retry_at):
            # Re-check the bridge after OCR. If it joined while reading the
            # display we must not open the detail screen of a connected AP.
            if probe()[0]:
                sleep(1)
                continue
            tap((active[0] if taps == 0 else frame.size[0]*42//100, active[1]))
            taps += 1
            retry_at = attempt + 5
            previous = None
            expected = "lease"
        else:
            sleep(2)
            continue
        sleep(5)
    raise RuntimeError("network check could not confirm "+expected)

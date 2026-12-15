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
    dns = re.findall(rb', DNS: (\d{1,15}) queries, (\d{1,15}) answers', active)
    queries, replies = map(int, dns[-1]) if dns else (0, 0)
    return int(joined), active.count(b"wifi: user: DHCP:"), queries, replies


def status():
    joined, dhcp, queries, replies = stats(BOOT.read_bytes())
    print("XNU_WIFI joined=%d dhcp_messages=%d dns_queries=%d dns_answers=%d" %
          (joined, dhcp, queries, replies))
    return joined, dhcp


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
    for attempt in range(24):
        joined, dhcp = probe()
        frame = read()
        stage, target = locate(frame, recognize)
        print("XNU_WIFI expected=%s visible=%s" % (expected, stage))
        if stage == "dialog":
            raise RuntimeError("unexpected network dialog")
        if expected in {"settings","return"} and stage == "settings" and joined and dhcp:
            return
        if expected == "settings" and stage == "settings" and not joined:
            tap(target)
            expected = "network"
        elif expected == "network" and stage == "network" and not joined:
            tap(target)
            expected = "lease"
        elif expected in {"network","lease"} and joined and dhcp and stage in {"network","wifi"}:
            back()
            expected = "return"
        else:
            sleep(2)
            continue
        sleep(5)
    raise RuntimeError("network check could not confirm "+expected)

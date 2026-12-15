# SPDX-License-Identifier: GPL-3.0-or-later
"""Recognize only known Settings states on the pinned fresh phone guest.

The control has no command to type text, submit the form or approve a prompt.
OCR input is disposable and neither image data nor free-form OCR text is logged.
"""

import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time


def classify(tsv):
    words = []
    for line in tsv.splitlines():
        fields = line.split("\t")
        if len(fields) != 12 or fields[0] != "5":
            continue
        try:
            x, y, w, h = map(int, fields[6:10])
        except ValueError:
            continue
        if w <= 0 or h <= 0 or not (0 <= x < x+w <= 1170 and 0 <= y < y+h <= 2532):
            continue
        word = re.sub("[^a-z]", "", fields[11].lower())
        words.append((word, x+w//2, y+h//2))

    def find(word, low, high):
        return [(x, y) for key, x, y in words if key == word and low < y < high]

    if find("continue", 1650, 2370) and find("email", 1070, 1490) and find("phone", 1070, 1490):
        return "manual_form", None
    target = find("manually", 1460, 2250)
    if len(target) == 1 and find("sign", target[0][1] - 60, target[0][1] + 60) and find("device", 960, 1940):
        return "account_options", target[0]
    target = find("account", 350, 830)
    if len(target) == 1 and find("apple", target[0][1]-60, target[0][1]+60) and find("settings", 150, 500) and (
            find("airplane", 600, 1350) or find("bluetooth", 930, 1900)):
        return "settings", target[0]
    if find("wifi", 200, 1250) and find("networks", 400, 1450) and not find("account", 250, 1400):
        return "wifi", (109, 208)
    return "unknown", None


def recognize(path, mode=11):
    out = subprocess.run(["tesseract", str(path), "stdout", "-l", "eng", "--psm", str(mode), "tsv"],
                         env={"PATH": os.defpath, "LANG": "C.UTF-8", "OMP_THREAD_LIMIT": "1"},
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, check=True, timeout=12)
    return classify(out.stdout.decode("utf-8", errors="replace"))


def settings_panel(boot, port):
    class SettingsPanel(boot.Panel):
        current = None

        def receive(self, sock, size, idle=False):
            self.current = sock
            return super().receive(sock, size, idle)

        def tap(self, xy, connection):
            # Same normalized touch protocol as tools/panel.py, on the one
            # connection used for recognition. Never replay a tap on reconnect.
            with self.lock:
                if not self.connected or self.connections != connection or not self.on:
                    return False
                sock = self.current
            x, y = xy
            for phase in (0, 2):
                sock.sendall(struct.pack("<3I2f", 0x43544449, 0, phase, x / 1170, y / 2532))
                if phase == 0:
                    time.sleep(.08)
            return True

    return SettingsPanel(port)


def transition(expected, screen):
    """The quick action can arrive at either the Settings root or Wi-Fi."""
    if expected == "entry" and screen == "wifi":
        return "settings"
    if expected in ("entry", "settings") and screen == "settings":
        return "account_options"
    if expected == screen == "account_options":
        return "manual_form"
    if expected == screen == "manual_form":
        return "done"
    return None


def reach_form(boot, panel, kernel, work, *, open_settings=None):
    # Other probes keep the Wi-Fi shortcut. The public beta display
    # comparison can launch the Settings app at its normal entry point.
    direct = open_settings is not None
    if not direct:
        open_settings = boot.open_wifi_settings
    end = time.monotonic() + 28
    while time.monotonic() < end:
        sent_after = time.monotonic()
        state = open_settings(work / "quick-actions.fifo")
        if state == "REQUEST_SENT":
            break
        if state != "WAITING_FOR_READER":
            print("NETFIX_SETTINGS open=failed")
            return False
        time.sleep(1)
    else:
        print("NETFIX_SETTINGS open=unavailable")
        return False

    expected = "entry"
    started = time.monotonic()
    first_settings = None
    wifi_handled = False
    last = -1
    screen, inspected, preferences = "none", 0, False
    with tempfile.TemporaryDirectory(dir=work) as private:
        shot = Path(private) / "screen.png"
        while time.monotonic() - started < 115:
            time.sleep(2)
            frame, on, connected, count, connections, error = panel.snapshot()
            if error or not on or not connected or not frame or last == count:
                continue
            if frame[4] < sent_after:
                continue
            preferences = "Preferences" in boot.kernel_processes(kernel).values()
            if not preferences:
                continue
            w, h, _, rgba, _, _ = frame
            if (w, h) != (1170, 2532):
                print("NETFIX_SETTINGS geometry=unexpected")
                return False
            last = count
            boot.write_png(shot, w, h, rgba)
            screen, target = recognize(shot)
            if direct and screen == "unknown":
                screen, target = recognize(shot, mode=6)
            shot.unlink()
            inspected += 1
            # The W quick action can render Settings briefly before pushing
            # Wi-Fi. Wait and re-recognize the current frame before acting on
            # a direct Settings entry, even if no new frame has arrived.
            if not direct and expected == "entry" and screen == "settings":
                if first_settings is None:
                    first_settings = time.monotonic()
                if time.monotonic() - first_settings < 4:
                    last = -1
                    continue
            elif expected == "entry":
                first_settings = None
            # A late W transition can still beat the first Account tap.
            # Allow one Back only from positively identified Wi-Fi. Never
            # replay the tap from Settings on a different screen.
            if expected == "account_options" and screen == "wifi" and not wifi_handled:
                print("NETFIX_SETTINGS delayed_wifi=1")
                expected = "entry"
            following = transition(expected, screen)
            if following is None:
                continue
            print(f"NETFIX_SETTINGS screen={screen}")
            if following == "done":
                return True
            if not panel.tap(target, connections):
                print("NETFIX_SETTINGS panel_changed=1")
                if direct:
                    # No input was sent. Recognize a new frame before retrying.
                    continue
                return False
            wifi_handled |= screen == "wifi"
            expected = following
            time.sleep(2)
    _, on, connected, count, _, error = panel.snapshot()
    preferences = "Preferences" in boot.kernel_processes(kernel).values()
    print(f"NETFIX_SETTINGS waiting_for={expected} timeout=1 last={screen} "
          f"inspected={inspected} frames={count} connected={int(connected)} on={int(bool(on))} "
          f"preferences={int(preferences)} panel_error={int(bool(error))}")
    return False

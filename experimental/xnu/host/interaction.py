# SPDX-License-Identifier: GPL-3.0-or-later
"""Only a disposable CI guest. Check the real display after XHI1 gestures.
Wire format and gesture geometry from ASoftware HostedInputLink / HostedGesture at c6d9f02.
No frames or raw OCR are kept, sent to Actions logs or uploaded.
"""
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time
from PIL import Image, ImageChops, ImageOps
from settings_form import LABELS, verify_form
import wifi_setup

W, H = (844, 1976) if os.getenv("XNU_PROFILE")=="cover" else (1312, 1456)
ICONS = set("calendar photos camera mail clock maps weather reminders notes stocks news books podcasts "
            "store appstore health wallet settings files shortcuts tips contacts music facetime "
            "findmy calculator games passwords preview messages home translate freeform journal".split())
PREFS = set("airplane wifi bluetooth cellular battery general accessibility notifications "
            "personal hotspot wallpaper sounds focus privacy security display refresh".split())


class Finger:
    def __init__(self, channel):
        self.socket = channel
        self.tracking = 0

    def frame(self, *events):
        packet = struct.pack("<4sII", b"XHI1", len(events)+1, 0)
        packet += b"".join(struct.pack("<HHi", *e) for e in (*events, (0, 0, 0)))
        if self.socket.send(packet) != len(packet):
            raise OSError("incomplete input")

    def gesture(self, points):
        self.tracking += 1
        x, y = points[0]
        self.frame((3,47,0), (3,57,self.tracking), (3,53,x), (3,54,y), (1,330,1))
        if len(points) == 1:
            time.sleep(.095)
        for x, y in points[1:]:
            time.sleep(.005)
            self.frame((3,47,0), (3,53,x), (3,54,y))
        self.frame((3,47,0), (3,57,-1), (1,330,0))

    def home(self):
        y = H - max(8, H//130)
        self.gesture([(W//2, y - (y-H*45//100)*i//57) for i in range(58)])


def read_frame(client):
    client.stdin.write(b"F")
    client.stdin.flush()
    raw = client.stdout.read(W*H)
    if len(raw) != W*H:
        raise RuntimeError("no complete frame")
    return Image.frombytes("L", (W, H), raw)


def recognize(frame, mode):
    offset = scale_shift = 0
    if mode == 1:
        frame = frame.point(lambda n: 0 if n >= 204 else 255)
    elif mode == 2:
        frame = ImageOps.invert(frame)
    elif mode == 4:
        # Contrast for an iOS sheet above a dimmed background.
        offset, scale_shift = 96, 1
        frame = ImageOps.autocontrast(frame.crop((offset,offset,W-offset,H-offset)), cutoff=1)
        frame = frame.resize((2*frame.width,2*frame.height))
    data = b"P5\n%d %d\n255\n" % frame.size + frame.tobytes()
    out = subprocess.run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm",
                          "6" if mode == 3 else "11", "tsv"], input=data,
                         env=dict(os.environ, OMP_THREAD_LIMIT="1"), timeout=12,
                         capture_output=True, check=True).stdout
    for line in out.decode(errors="replace").splitlines()[1:]:
        fields = line.split("\t")
        if len(fields) != 12 or fields[0] != "5":
            continue
        x, y, w, h = map(int, fields[6:10])
        word = re.sub("[^a-z]", "", fields[-1].lower())
        if word in ICONS | PREFS | LABELS | wifi_setup.LABELS | {"search", "swipe", "open", "unlock", "press"}:
            yield word, (offset+((x+w//2)>>scale_shift), offset+((y+h//2)>>scale_shift), h>>scale_shift)


def classify(words):
    icons = set(words) & ICONS
    prefs = set(words) & PREFS
    loc = words.get("settings")
    if len(prefs) >= 3 or (len(prefs) >= 2 and loc and loc[1] < H//3):
        return "settings"
    if len(icons) >= 3 and len(prefs) < 2:
        return "desktop"
    return "other"


def check(client, finger):
    before = None
    wanted = "desktop"
    last = None
    visits = 0
    for attempt in range(43):
        frame = read_frame(client)
        # A first frame can be just the boot logo. Count visibly different
        # pixels since the last sample, including *before* Settings opens.
        hist = frame.histogram()
        dominant = 100*max(hist)//(W*H)
        diff = 0 if last is None else sum(ImageChops.difference(frame,last).histogram()[20:])
        last = frame
        words = {}
        for mode in (0, 1, 2, 3):
            words.update(recognize(frame, mode))
            state = classify(words)
            if state == "settings" or (state == "desktop" and "settings" in words):
                break
        changed = 0
        if before is not None:
            hist = ImageChops.difference(frame, before).histogram()
            changed = 100*sum(hist[26:])//(W*H)
        print("XNU_UI state=%s icons=%d preferences=%d icon_found=%d change_pct=%d dominant_pct=%d delta_pixels=%d" %
              (state, len(ICONS & words.keys()), len(PREFS & words.keys()), "settings" in words,
               changed, dominant, diff))
        if wanted == "desktop" and state == "desktop" and "settings" in words:
            x, y, h = words["settings"]
            # The icon lies immediately above the detected caption.
            target = y - max(54, min(84, 3*h))
            if not (32 <= x < W-32 and 40 <= target < H-40):
                raise ValueError("unexpected icon location")
            before = frame
            finger.gesture([(x, target)])
            wanted = "settings"
            print("XNU_UI action=tap_settings")
            time.sleep(6)
        elif wanted == "settings" and state == "settings" and changed >= 5:
            print("XNU_UI settings_opened=1")
            visits += 1
            time.sleep(8)
            try:
                if visits == 1:
                    wifi_setup.connect(lambda:read_frame(client), recognize,
                                       lambda target:finger.gesture([target]),
                                       lambda:finger.gesture([(2+W*i//72,H//2) for i in range(58)]))
                result = verify_form(lambda:read_frame(client), recognize, lambda target:finger.gesture([target]))
            except RuntimeError:
                # The form is an independent milestone. Always measure Home
                # even if a foreground sheet could not be recognized.
                finger.home()
                for _ in range(3):
                    time.sleep(4)
                    candidate = read_frame(client)
                    found = dict(recognize(candidate,0))
                    found.update(recognize(candidate,1))
                    if classify(found)=="desktop":
                        print("XNU_UI desktop_returned=1 form_unconfirmed=1")
                        break
                raise
            if result == "unchanged":
                if visits >= 2:
                    raise RuntimeError("two separate visits to Settings left the account row unchanged")
                wanted = "reopen"
                print("XNU_FORM unchanged=1 action=home")
            else:
                wanted = "returned"
            before = read_frame(client)
            finger.home()
            time.sleep(4)
        elif wanted == "reopen" and state == "desktop" and changed >= 5:
            print("XNU_UI desktop_returned=1 action=recheck_settings")
            wanted = "desktop"
            time.sleep(3)
        elif wanted == "returned" and state == "desktop" and changed >= 5:
            print("XNU_UI desktop_returned=1 settings_roundtrip=PASS")
            return
        elif wanted == "desktop" and state == "other":
            if attempt in (2, 7, 15, 23):
                finger.frame((1,172,1))
                time.sleep(.1)
                finger.frame((1,172,0))
                time.sleep(1)
            if attempt < 4 or dominant < 90 or attempt % 4 == 0:
                finger.home()
            time.sleep(6)
        elif wanted in {"returned","reopen"} and state != "desktop":
            finger.home()
            time.sleep(4)
        else:
            time.sleep(3)
    raise RuntimeError("missing visual confirmation of " + wanted)


if __name__ == "__main__":
    session = Path(sys.argv[1])
    if session != Path("build/test-guest/hosted27/run/session").resolve():
        raise ValueError("unexpected guest")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
        channel.settimeout(8)
        channel.connect(str(session / "input.sock"))
        with subprocess.Popen(["build/probe-frame", session / "display.sock"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
            try:
                if client.stdout.readline(32) != b"%d %d\n" % (W,H):
                    raise RuntimeError("unexpected guest display profile")
                check(client, Finger(channel))
            finally:
                client.stdin.close()
                if client.wait(timeout=10) != 0:
                    raise RuntimeError("frame reader failed")

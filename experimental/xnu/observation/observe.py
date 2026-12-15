# SPDX-License-Identifier: GPL-3.0-or-later
"""Private, empty CI guest only. Do not retain frames, identifiers or raw logs."""
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path("build/test-guest/hosted27")
BOOT = ROOT / "boot.txt"
NAMES = ("launchd SpringBoard Preferences configd networkd mDNSResponder trustd securityd secd "
         "accountsd akd adid apsd followupd appleidsetupd authkituiservice identityservicesd cloudd bird amsaccountsd "
         "appstored fairplayd mobileactivationd lockdownd containermanagerd").split()
ISSUES = {
    "crash": rb"\b(?:crashed|crash|corpse|segfault|sigabrt|sigsegv|exc_bad_access|exc_crash)\b",
    "exit": rb"\b(?:exited|terminated|killed|jetsam|exit status)\b",
    "denied": rb"\b(?:deny|denied|not permitted|permission denied|not allowed)\b",
    "container": rb"(?:no system container path|failed to (?:get|create).*?container|no usable temporary)",
    "absent": rb"(?:no such file|not found|service unavailable|failed to (?:register|launch|load))",
    "other": rb"\b(?:failed|error|timeout|timed out|failure|unreachable)\b",
}
LABELS = set("about settings general model serial name number coverage storage software version "
             "transfer update airdrop bluetooth wifi airplane battery accessibility".split())


def summary(data):
    lines = [line for line in data.splitlines() if b"oneios-jobs:" not in line and b"oneios-enable-jobs=" not in line]
    result = {}
    for name in NAMES:
        pattern = re.compile(rb"(?<![a-zA-Z0-9_])" + name.encode() + rb"(?![a-zA-Z0-9_])", re.I)
        hits = [line for line in lines if pattern.search(line)]
        if hits:
            result[name] = dict(lines=len(hits))
            for key, rx in ISSUES.items():
                total = sum(bool(re.search(rx, line, re.I)) for line in hits)
                if total:
                    result[name][key] = total
    return result


def page(words, w, h):
    # Only recognized navigation labels from one frame can authorize either tap.
    def single(tag, ymax):
        points = {(x, y) for name, (x, y, _) in words
                  if name == tag and .10*w < x < .55*w and .08*h < y < ymax*h}
        return next(iter(points)) if len(points) == 1 else None
    tags = {tag for tag, _ in words}
    if {"settings", "general", "wifi", "bluetooth"} <= tags:
        return "root", single("general", .88)
    if {"about", "serial", "number", "model"} <= tags:
        for tag, (x, y, size) in words:
            if tag == "serial" and x < .45*w and .13*h < y < .78*h and any(
                    s == "number" and x < x2 < .57*w and abs(y2-y) < 0.7*size
                    for s, (x2, y2, _) in words):
                return "about", (y, size)
    if {"about", "general"} <= tags and tags & {"software","update","airdrop","storage"}:
        return "general", single("about", .55)
    return "unknown", None


def unavailable(text):
    return re.sub(r"\s+", "", text.lower()) in {"n/a", "notavailable", "unavailable"}


def row_status(frame, point):
    # Only the explicit N/A placeholder counts. No inferred ID from blank or noisy OCR.
    from PIL import ImageOps
    y, size = point
    band = frame.crop((int(.57*frame.width), y-size, int(.95*frame.width), y+size))
    band = ImageOps.autocontrast(band)
    votes = 0
    for sample in (band, ImageOps.invert(band), band.resize((2*band.width, 2*band.height))):
        data = b"P5\n%d %d\n255\n" % sample.size + sample.tobytes()
        votes += unavailable(subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
            input=data, capture_output=True, timeout=10, check=True,
            env=dict(os.environ, OMP_THREAD_LIMIT="1")).stdout.decode(errors="ignore"))
    return votes


def about(read, recognize, tap, back):
    import settings_form
    settings_form.LABELS.update(LABELS)
    depth = 0
    try:
        for want in ("root", "general", "about"):
            point = None
            for _ in range(3):
                frame = read()
                for mode in (0, 1, 2, 3):
                    seen, target = page(list(recognize(frame, mode)), *frame.size)
                    if seen == want and target:
                        point = target
                        break
                if point:
                    break
                time.sleep(2)
            if not point:
                print("OBS about_unconfirmed_" + want)
                return
            if want == "about":
                print("OBS serial_label_seen")
                print("OBS placeholder_votes_%d" % row_status(frame, point))
                return
            tap(point)
            depth += 1
            time.sleep(5)
    finally:
        for _ in range(depth):
            back()
            time.sleep(5)


def mark(stage):
    Path("build/offset-" + stage).write_text(str(BOOT.stat().st_size))


def prepare():
    # Adapt only the external test driver. Do not change any code in the APK or in iOS.
    p = Path("experimental/xnu/host/interaction.py")
    changes = [
        ("import wifi_setup", "import wifi_setup\nimport observe"),
        ("                    wifi_setup.connect(", """                    observe.mark('settings')
                    observe.about(lambda:read_frame(client), recognize,
                                  lambda target:finger.gesture([target]),
                                  lambda:finger.gesture([(2+W*i//72,H//2) for i in range(58)]))
                    wifi_setup.connect("""),
        ("                result = verify_form(", """                observe.mark('wifi')
                result = verify_form("""),
        ('                wanted = "returned"', """                observe.mark('form')
                time.sleep(35)
                observe.mark('idle')
                return"""),
    ]
    text = p.read_text()
    for before, after in changes:
        if text.count(before) != 1:
            raise ValueError("unexpected test driver")
        text = text.replace(before, after)
    compile(text, str(p), "exec")
    p.write_text(text)


def report():
    import wifi_setup
    output = Path("build/boot.out").read_text(errors="replace").splitlines()
    for line in output:
        if re.fullmatch(r"OBS (?:serial_label_seen|about_unconfirmed_(?:root|general|about)|placeholder_votes_[0-3])",line):
            print(line)
    for label in ("XNU_IMAGE verified=1", "XNU_UI settings_opened=1", "XNU_FORM empty_form_seen=1 typed=0 submitted=0"):
        print("OBS", label, "seen", int(label in output))
    for name in ("identity.adt","kernel.kc.adt","xnuhost.conf"):
        print("OBS", name, "present", int((ROOT/"image"/name).exists()))
    if not BOOT.exists():
        raise SystemExit("missing boot observation")
    data = BOOT.read_bytes()
    start = 0
    for stage in ("settings", "wifi", "form", "idle", "end"):
        path = Path("build/offset-"+stage)
        if stage != "end" and not path.exists():
            continue
        end = len(data) if stage == "end" else int(path.read_text())
        if not start <= end <= len(data):
            raise SystemExit("unexpected console rotation")
        print("OBS interval_until", stage)
        for name, hits in summary(data[start:end]).items():
            print("OBS", name, *(k+"="+str(v) for k,v in hits.items()))
        start = end
    wifi_setup.status()
    if "XNU_FORM empty_form_seen=1 typed=0 submitted=0" not in output:
        raise SystemExit("empty form unconfirmed")


if __name__ == "__main__":
    {"prepare":prepare, "report":report}[sys.argv[1]]()

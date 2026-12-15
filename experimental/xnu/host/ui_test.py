# SPDX-License-Identifier: GPL-3.0-or-later
"""Black-box navigation checks on a freshly created Android emulator only."""
import re
import subprocess
import time
from pathlib import Path
from xml.etree import ElementTree as ET

PKG = "dev.enoootina.netfix.xnu"
UNSUPPORTED = "Для XNU нужен процессор ARM64 с нативным исполнением. Загрузка не началась."


def adb(*args, binary=False):
    out = subprocess.check_output(["adb", "-s", "emulator-5554", *args], timeout=70)
    return out if binary else out.decode()


def focus():
    lines = adb("shell", "dumpsys", "activity", "activities").splitlines()
    return next((line for line in lines if "mResumedActivity:" in line or "topResumedActivity=" in line), "")


def snapshot():
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    return ET.fromstring(adb("exec-out", "cat", "/sdcard/ui.xml"))


def find(label):
    for attempt in range(10):
        view = snapshot()
        if any("Pixel Launcher isn't responding" in n.get("text", "") for n in view.iter("node")):
            for n in view.iter("node"):
                if n.get("text") == "Wait":
                    a,b,c,d=map(int,re.findall(r'\d+',n.get("bounds")))
                    adb("shell","input","tap",str((a+c)//2),str((b+d)//2))
                    break
            time.sleep(2)
            continue
        for node in view.iter('node'):
            if node.get("text", "").casefold().split() == label.casefold().split():
                return node
        time.sleep(0.7)
    capture("unexpected")
    print("focus", focus())
    print("labels", [e.get("text","")[:70] for e in view.iter("node") if e.get("text")])
    raise AssertionError(label)


def tap(label):
    node = find(label)
    x1, y1, x2, y2 = map(int, re.findall(r'\d+', node.get("bounds")))
    assert node.get("enabled") == "true" and x2>x1 and y2>y1
    adb("shell", "input", "tap", str((x1+x2)//2), str((y1+y2)//2))
    time.sleep(1)


def capture(name):
    Path("screens", name+".png").write_bytes(adb("exec-out", "screencap","-p",binary=True))


def launch():
    adb("shell","am","start","-W","-n",PKG+"/.DualActivity")
    find("Открыть iKernel")


def assert_unsupported():
    find(UNSUPPORTED)
    assert "DualActivity" in focus(), focus()
    assert find("Подготовить XNU").get("enabled") == "true"
    assert find("Проверить без загрузки").get("enabled") == "true"
    crash = adb("logcat", "-d", "-b", "crash")
    assert "libxnuhost" not in crash and PKG not in crash


if __name__ == '__main__':
    assert adb("shell", "getprop", "ro.kernel.qemu").strip()=="1"
    abis = adb("shell","getprop","ro.product.cpu.abilist").strip()
    print("ABI",abis)
    assert abis.split(",")[0] == "x86_64"
    adb("install","-r","NetFix-XNU.apk")
    Path("screens").mkdir(exist_ok=True)
    launch()
    find("Подготовить XNU")
    find("Проверить без загрузки")
    capture("menu")
    tap("Подготовить XNU")
    find("Продолжить")
    capture("consent")
    tap("Отмена")
    find("Подготовить XNU")
    print("PASS menu, separate XNU setup confirmation and cancel")
    tap("Открыть iKernel")
    assert "SetupActivity" in focus(), focus()
    capture("ikernel")
    print("PASS iKernel setup on an empty install")
    adb("shell","am","force-stop",PKG)
    launch()
    tap("Проверить без загрузки")
    assert_unsupported()
    capture("offline")
    print("PASS offline diagnostics report unsupported CPU before native execution")
    adb("shell","am","force-stop",PKG)
    launch()
    tap("Подготовить XNU")
    tap("Продолжить")
    assert_unsupported()
    capture("selftest")
    print("PASS confirmed setup stopped on x86 without an engine crash")
    try:
        for size in ("1968x2184", "1080x2520"):
            adb("shell","wm","size",size)
            time.sleep(3)
            assert_unsupported()
            capture("menu-"+size)
            print("PASS selector and result after resize to",size)
    finally:
        adb("shell","wm","size","reset")
    adb("shell","am","force-stop",PKG)

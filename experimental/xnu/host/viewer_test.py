# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the actual Viewer UI and XHD copy path with generated input. No iOS in this test."""
from io import BytesIO
import re
import time
from PIL import Image, ImageChops
from ui_test import adb, tap, find, capture

PKG = "dev.enoootina.netfix.viewerfixture"


def grid():
    for _ in range(10):
        time.sleep(1)
        screen = Image.open(BytesIO(adb("exec-out", "screencap","-p",binary=True))).convert("RGB")
        r,g,b = screen.split()
        green = ImageChops.subtract(g,ImageChops.lighter(r,b)).point(lambda n: 255 if n>140 else 0)
        blue = ImageChops.subtract(b,ImageChops.lighter(g,r)).point(lambda n: 255 if n>123 else 0)
        spot, outer = green.getbbox(), blue.getbbox()
        if not (spot and outer):
            continue
        x1,y1,x2,y2 = outer
        w,h = x2-x1,y2-y1
        if w<500 or h<500 or abs(w/h-1312/1456)>.005:
            continue
        x,y = (spot[0]+spot[2])//2,(spot[1]+spot[3])//2
        if abs(x-x1-w*.25)<3 and abs(y-y1-h*.75)<3:
            return x,y,outer
    capture("unexpected-viewer")
    raise AssertionError("incorrect frame fit or marker position")


def points():
    return [(int(x),int(y)) for x,y in re.findall(r"point (\d+) (\d+)",adb("logcat","-d","-s","NetFixFixture"))]


def touch(x,y):
    adb("shell","input","tap",str(x),str(y))
    time.sleep(.5)


def verify_fit(size):
    adb("shell","wm","size",size)
    time.sleep(2)
    x,y,bounds = grid()
    before = len(points())
    touch(x,y)
    sent = points()
    assert len(sent)==before+1, sent[-2:]
    px,py = sent[-1]
    assert abs(px-328)<=3 and abs(py-1092)<=3, (px,py)
    x1,y1,x2,y2 = bounds
    if x1>60:
        touch(x1//2,y)
    else:
        assert y1>220
        touch(x,y1-65)
    assert points()==sent, "touch in letterbox reached the guest"
    print("PASS synthetic XHD",size,"bounds",bounds,"guest tap",px,py,"bars ignored")


if __name__=="__main__":
    assert adb("shell","getprop","ro.kernel.qemu").strip()=="1"
    adb("install","-r","build/viewer/fixture.apk")
    adb("shell","am","start","-W","-n",PKG+"/com.asoft.ios.XnuViewer")
    try:
        verify_fit("1080x2520")
        verify_fit("1968x2184")
        verify_fit("1080x2520")
        before = len(points())
        tap("Домой")
        swipe = points()[before:]
        assert len(swipe)==58 and swipe[0]==(656,1445) and swipe[-1]==(656,655), (len(swipe),swipe[:1],swipe[-1:])
        assert all(a[1]>b[1] for a,b in zip(swipe,swipe[1:]))
        print("PASS synthetic XHI Home gesture, 58 positions")
        tap("Экран")
        find("Экран iOS выключен\nКоснитесь, чтобы включить")
        tap("Домой")
        grid()
        logs = adb("logcat","-d","-s","NetFixFixture")
        assert "key 116" in logs and "key 172" in logs
        print("PASS synthetic screen sleep and wake")
    finally:
        adb("shell","am","force-stop",PKG)
        adb("shell","wm","size","reset")

# SPDX-License-Identifier: GPL-3.0-or-later
"""Adapt the pinned Android test fixture in the disposable checkout only."""
from pathlib import Path

HOST = Path('experimental/xnu/host')


def edit(name, anchor, replacement):
    p = HOST / name
    source = p.read_text()
    assert source.count(anchor) == 1, anchor
    p.write_text(source.replace(anchor, replacement))


edit('ui_test.py', 'PKG = "dev.enoootina.netfix.xnu"', 'PKG = "dev.enoootina.netfix.xnu.fold"')
edit('ui_test.py', '    capture("menu")', '''    capture("menu")
    def resolution():
        return next(n for n in snapshot().iter("node") if n.get("text","").startswith("Снизить разрешение iOS"))
    first = resolution()
    value = first.get("checked")
    assert value in ("true","false") and "×" in first.get("text")
    tap(first.get("text"))
    assert resolution().get("checked") != value
    adb("shell","am","force-stop",PKG)
    launch()
    saved = resolution()
    assert saved.get("checked") != value
    tap(saved.get("text"))
    assert resolution().get("checked") == value
    print("PASS display setting survives a full Android restart and restores")''')
edit('viewer_fixture/build.sh', '"$J"/Hosted{Gesture,Screen,ScreenView,Touch,InputLink}.java',
     '"$J"/Hosted{Gesture,Screen,Touch,InputLink}.java build/dual/src/HostedScreenView.java')
edit('viewer_fixture/XnuRuntime.java', '    static boolean only2D()', '''    static String networkState() { return "ASoftware · DHCP OK · 100 · Службы iOS · проверено 4 из 4"; }
    static void frameSample(long now, long total, boolean moving) {
        if (moving && total>0) android.util.Log.i("NetFixFixture","frame counter read");
    }
    static boolean only2D()''')
edit('viewer_test.py', '        before = len(points())', '''        adb("shell","input","swipe","500","1300","500","1050","650")
        time.sleep(1.1)
        assert "frame counter read" in adb("logcat","-d","-s","NetFixFixture")
        print("PASS native display counter visible during synthetic swipe")
        tap("Сеть")
        find("Сеть iOS")
        find("ASoftware · DHCP OK · 100 · Службы iOS · проверено 4 из 4")
        tap("Закрыть")
        print("PASS network dialog and close")
        before = len(points())''')

# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the Android MotionEvent handoff without a display or radio."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCES = {
    "android/graphics/RectF.java": """
package android.graphics;
public class RectF {
    public float left, top;
    public void set(RectF r) {}
    public float width() { return 100; }
    public float height() { return 100; }
    public boolean contains(float x, float y) { return x>=0 && y>=0 && x<100 && y<100; }
}""",
    "android/view/MotionEvent.java": """
package android.view;
public class MotionEvent {
    public static final int ACTION_DOWN=0, ACTION_UP=1, ACTION_MOVE=2, ACTION_CANCEL=3,
        ACTION_POINTER_DOWN=5, ACTION_POINTER_UP=6, FLAG_CANCELED=32;
    final int action;
    float x;
    public MotionEvent(int action, float x) { this.action=action; this.x=x; }
    public static MotionEvent obtain(MotionEvent e) { return new MotionEvent(e.action,e.x); }
    public int getActionMasked() { return action; }
    public int getPointerId(int i) { return i; }
    public int getPointerCount() { return action==ACTION_POINTER_DOWN ? 2 : 1; }
    public int getActionIndex() { return action==ACTION_POINTER_DOWN ? 1 : 0; }
    public int findPointerIndex(int id) { return id==0 ? 0 : -1; }
    public float getX(int i) { return x; }
    public float getY(int i) { return 20; }
    public float getX() { return getX(0); }
    public float getY() { return getY(0); }
    public int getFlags() { return 0; }
    public int getHistorySize() { return 0; }
    public float getHistoricalX(int i, int h) { throw new AssertionError(); }
    public float getHistoricalY(int i, int h) { throw new AssertionError(); }
    public void setLocation(float x, float y) { this.x=x; }
    public void recycle() {}
}""",
    "dev/idroid/panel/HandoffTest.java": """
package dev.idroid.panel;
import android.view.MotionEvent;
import android.graphics.RectF;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
class PanelView {
    static long timeOf(MotionEvent e) { return 1; }
    static long timeOf(MotionEvent e, int h) { return 1; }
}
class PanelLink {
    static final int POINTER_ABSOLUTE=1;
    final List<String> events=new ArrayList<>();
    void pointer(long t,int buttons,int mode,float x,float y) { events.add("mouse"+buttons); }
}
class HandoffTest {
    public static void main(String[] args) {
        PanelLink link=new PanelLink();
        MacTouchMouse mouse=new MacTouchMouse(4, e -> link.events.add("pad"+e.getActionMasked()));
        mouse.start(new MotionEvent(0,20),new RectF(),link);
        mouse.follow(new MotionEvent(2,32));
        mouse.follow(new MotionEvent(5,32));
        mouse.follow(new MotionEvent(2,40));
        mouse.follow(new MotionEvent(1,40));
        List<String> want=Arrays.asList("mouse0","mouse1","mouse1","mouse0","pad0","pad5","pad2","pad1");
        if (!link.events.equals(want) || mouse.active()) throw new AssertionError(link.events);
        link.events.clear();
        mouse.start(new MotionEvent(0,15),new RectF(),link);
        mouse.follow(new MotionEvent(1,15));
        if (!link.events.equals(Arrays.asList("mouse0","mouse1","mouse0"))) throw new AssertionError(link.events);
    }
}""",
}


class MacTouchMouseTest(unittest.TestCase):
    def test_drag_to_scroll_and_subsequent_click(self):
        with tempfile.TemporaryDirectory() as work:
            folder = pathlib.Path(work)
            sources = []
            for name, content in SOURCES.items():
                target = folder / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
                sources.append(str(target))
            sources.append(str(ROOT / "app/src/dev/idroid/panel/MacTouchMouse.java"))
            subprocess.run(["javac", "-d", work, *sources], check=True)
            subprocess.run(["java", "-cp", work, "dev.idroid.panel.HandoffTest"], check=True)

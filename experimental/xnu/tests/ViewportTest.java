// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

public final class ViewportTest {
    private static void require(boolean v) {
        if (!v) throw new AssertionError("incorrect guest viewport");
    }
    public static void main(String[] args) {
        // The last two cases are a resized window and a very short split screen.
        int[][] windows = {{1968,2184},{1080,2520},{1968,1961},{1080,2294},
                           {2184,1740},{702,990},{834,242}};
        int[][] frames = {{1312,1456},{720,1680},{844,1976},{1048,1164},{1440,3120},{1748,1940}};
        int cases = 0;
        for (int[] frame:frames) for (int[] window:windows) {
            int fw=frame[0], fh=frame[1], w=window[0], h=window[1];
            XnuViewport v = new XnuViewport(fw,fh,w,h);
            require(v.width<=w && v.height<=h && (v.width==w || v.height==h));
            require(Math.abs(v.width*fh - v.height*fw) <= Math.max(fw,fh)/2);
            // After centering, the real adapter maps a local tap into the guest.
            int left = (w-v.width)/2, top = (h-v.height)/2;
            for (int i=0;i<100;i++) {
                float u = (i+0.5f)/100f;
                float px=left+v.width*u, py=top+v.height*u;
                require(Math.abs(HostedTouch.map(px-left,fw,v.width)-fw*u) <= 1.01f);
                require(Math.abs(HostedTouch.map(py-top,fh,v.height)-fh*u) <= 1.01f);
            }
            cases++;
        }
        System.out.println("PASS "+cases+" screen and window combinations, " + (cases*100) + " touch positions");
    }
}

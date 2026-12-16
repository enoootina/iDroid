// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

public final class FoldTest {
    static void check(boolean ok) { if (!ok) throw new AssertionError("invalid panel profile"); }
    static void verify(int w,int h,int nw,int nh,int sw,int sh) {
        int[] panel = {w,h};
        HostedDisplay.Plan normal=FoldDisplay.choose(panel,false), small=FoldDisplay.choose(panel,true);
        check(normal.frameW()==nw && normal.frameH()==nh);
        check(small.frameW()==sw && small.frameH()==sh);
        check(small.sets().contains("render=fast") && small.sets().contains("width="+sw*3/2)
                && small.sets().contains("height="+sh*3/2));
        System.out.println("PASS panel "+w+"x"+h+" original "+nw+"x"+nh+" reduced "+sw+"x"+sh);
    }
    public static void main(String[] args) {
        verify(1080,2520,844,1976,720,1680);
        verify(1968,2184,1312,1456,1048,1164);
        verify(2520,1080,844,1976,720,1680);
        verify(2184,1968,1312,1456,1048,1164);
        for(int w=960;w<=2220;w+=11) for(int h=1440;h<=3200;h+=97) {
            int[] p={w,h};
            HostedDisplay.Plan a=FoldDisplay.choose(p,true), b=FoldDisplay.choose(p,false);
            check(a.frameW()<=b.frameW() && a.frameH()<=b.frameH());
            check(a.scale==2 && a.pointsW>=320 && a.pointsH>=480);
        }
        check(FoldDisplay.choose(null,true).sets().equals(FoldDisplay.choose(null,false).sets()));
    }
}

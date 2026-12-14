// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class FlingPolicyTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("post-fling policy");
    }
    public static void main(String[] args) {
        check(FlingPolicy.shouldPace(100,100,1000,30,50,8));
        check(FlingPolicy.shouldPace(100,140,1000,30,50,8));
        check(!FlingPolicy.shouldPace(100,141,1000,30,50,8));
        check(!FlingPolicy.shouldPace(100,250,1000,30,50,8));
        check(!FlingPolicy.shouldPace(-1,100,1000,30,50,8));
        check(!FlingPolicy.shouldPace(100,101,49,30,50,8));
        check(!FlingPolicy.shouldPace(100,101,1000,8,50,8));
        check(FlingPolicy.waitNanos(120)==4166667L);
        check(FlingPolicy.waitNanos(60)==8333333L);
        check(FlingPolicy.waitNanos(30)==8333333L);
        check(FlingPolicy.waitNanos(Float.NaN)==0);
        System.out.println("NETFIX_FLING_POLICY PASS");
    }
}

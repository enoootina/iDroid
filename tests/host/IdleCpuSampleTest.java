// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class IdleCpuSampleTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("IdleCpuSample");
    }
    private static String stat(String name, long u, long s, long start) {
        // Fields 3..22: state, ten fields, utime, stime, six fields, starttime.
        return "123 (" + name + ") S 0 0 0 0 0 0 0 0 0 0 "
                + u + " " + s + " 0 0 0 0 0 0 " + start + " 0";
    }
    public static void main(String[] args) {
        IdleCpuSample a = IdleCpuSample.parse(stat("name (x)", 8, 3, 42));
        IdleCpuSample b = IdleCpuSample.parse(stat("name (x)", 15, 5, 42));
        check(a != null && a.name.equals("name (x)") && a.ticks == 11 && a.start == 42);
        check(IdleCpuSample.delta(a, b) == 9);
        check(IdleCpuSample.delta(a, IdleCpuSample.parse(stat("other", 15, 5, 43))) == -1);
        check(IdleCpuSample.delta(b, a) == -1);
        check(IdleCpuSample.parse("broken") == null);
        check(IdleCpuSample.parse(stat("bad", -1, 0, 42)) == null);
        check(IdleCpuSample.guestRole("PosterBoard").equals("PosterBoard"));
        check(IdleCpuSample.guestRole("mediaplaybackd").equals("mediaplaybackd"));
        check(IdleCpuSample.guestRole("launchd").equals("launchd"));
        check(IdleCpuSample.guestRole("lockdownd").equals("lockdownd"));
        check(IdleCpuSample.guestRole("logd").equals("logd"));
        check(IdleCpuSample.frameRate(10, 70, 1000) == 60.0);
        check(IdleCpuSample.frameRate(10, 10, 1000) == 0.0);
        check(IdleCpuSample.frameRate(10, 9, 1000) == -1.0);
        check(IdleCpuSample.frameRate(10, 70, 0) == -1.0);
        check(IdleCpuSample.guestRole("CalculatorWidge").equals("control-widgets"));
        check(IdleCpuSample.guestRole("unknown app").equals("guest-other"));
        check(IdleCpuSample.safeComm("a b(c)\n").equals("a_b_c__"));
        check(IdleCpuSample.safeComm("1234567890123456").equals("123456789012345"));
        check(IdleCpuSample.safeComm("").equals("unknown"));
        System.out.println("IdleCpuSampleTest PASS");
    }
}

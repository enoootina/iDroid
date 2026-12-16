// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;
import java.nio.file.*;

public final class ReportTest {
    static void check(boolean ok) { if (!ok) throw new AssertionError("invalid performance report"); }
    public static void main(String[] args) throws Exception {
        XnuReport r = new XnuReport(720,1680);
        r.sample(10,100,false);
        r.sample(20,101,true);
        r.sample(370,122,true);
        check(!r.summary().contains("кадр/с"));
        r.sample(720,143,true);
        check(r.summary().contains("60 кадр/с"));
        r.sample(800,150,false);
        r.sample(4000,201,true);
        r.sample(4350,0,true);
        r.sample(6550,100,true);
        check(r.summary().contains("60 кадр/с"));
        r.system(3,true); r.system(2,false);
        check(r.summary().contains("сильные") && r.summary().contains("нехватке"));
        r.line("private gpu: drm2kgsl on random");
        check(r.summary().contains("неизвестен"));
        Path log = Files.createTempFile("display-stats",".log");
        try {
            XnuNetwork n = new XnuNetwork(r);
            Files.writeString(log,"[  0.1] xnuhost I gpu: drm2kgsl on /private\n"+
                "Process[15] crashed: unknown-private\nProcess[9] crashed: akdSomething\n"+
                "Process[1] crashed: ak");
            n.poll(log.toFile());
            check(r.summary().contains("Adreno") && !r.summary().contains("akd"));
            Files.writeString(log,"d user=private\nProcess[2] crashed: akd\n",StandardOpenOption.APPEND);
            n.poll(log.toFile());
            n.poll(log.toFile());
            check(r.summary().contains("akd × 2") && !r.summary().contains("private"));
            r.line("xnuhost I gpu: 2D only: private");
            check(r.summary().contains("только 2D") && !r.summary().contains("private"));
        } finally { Files.deleteIfExists(log); }
        XnuReport fresh = new XnuReport(1048,1164);
        for (int t=0;t<=1000;t+=250) fresh.sample(t,101,true);
        check(fresh.summary().contains("0 кадр/с") && !fresh.summary().contains("akd"));
        System.out.println("PASS posted-frame activity windows, stalls, reset, thermal peak and aggregate-only reports");
    }
}

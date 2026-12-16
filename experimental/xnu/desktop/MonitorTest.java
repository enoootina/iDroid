// SPDX-License-Identifier: GPL-3.0-or-later
import java.nio.file.Path;

public final class MonitorTest {
    public static void main(String[] args) throws Exception {
        NetFixMonitor.Counters c=new NetFixMonitor.Counters();
        c.accept("unrelated line with private details");
        c.accept("screen: ring: 300 frames shown in 5.0 s, 299 buffers given back");
        c.accept("screen: 60 frames posted in 5.0 s; lock wait mean 9 us max 100 us; private");
        c.accept("input: 45 frames sent, 8 dropped in 5 s");
        c.accept("input: 55 frames sent, 1 dropped in 5 s");
        String s=c.report();
        if(s.contains("private")|| !s.contains("60.0   12.0") || !s.contains("100   Пропущено — 9"))
            throw new AssertionError();
        for(int i=0;i<13;i++) c.accept("screen: ring: 5 frames shown in 5.0 s, 5 buffers given back");
        if(c.report().contains("60.0") || c.report().contains("12.0")) throw new AssertionError();
        if(args.length==1) {
            NetFixMonitor t=new NetFixMonitor(Path.of(args[0]),true);
            String r=t.forPackage(NetFixMonitor.FIXTURE,"emulator");
            if(!r.contains("24.0") || !r.contains("Пропущено — 3") || r.contains("private"))
                throw new AssertionError("emulator USB counter filter did not recognize the synthetic fixture");
        }
        System.out.println("PASS: fixed frame/input formats, bounded aggregate and privacy filter");
    }
}

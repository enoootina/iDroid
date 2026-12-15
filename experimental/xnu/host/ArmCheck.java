// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.util.*;
import java.nio.file.Files;
import java.util.concurrent.TimeUnit;

public final class ArmCheck {
    public static void main(String[] args) throws Exception {
        File out = new File(args[0]).getCanonicalFile();
        File base = new File(args[1]).getCanonicalFile();
        XnuSession x = new XnuSession(new File(out,"lib/arm64-v8a"),base);
        x.check();
        System.out.println("XNU_NATIVE selftest=pass");
        VmTools vm = new VmTools(x.root,"/usr/bin/qemu-system-aarch64",Map.of("PATH","/usr/bin:/bin"),
                path -> new FileInputStream(new File(out,"assets/" + path)));
        XnuSetup.prepare(vm, new XnuSetup.Progress() {
            String last = "";
            int pct = -1;
            public void step(String stage,int v,String ignored) {
                if (!stage.equals(last) || v-pct>=20) {
                    System.out.println("XNU_SETUP " + stage + " " + v);
                    last = stage; pct = v;
                }
            }
            public void fetch(List<IpswFetch.Item> items, IpswFetch fetch) {
                long n = 0, total = 0;
                for (IpswFetch.Item item:items) { n += item.done.get(); total += item.total; }
                if (total>0) step("fetch", (int)(n*100/total), "");
            }
            public void log(String ignored) {}
        }, () -> false);
        x.prepareSession();
        System.out.println("XNU_IMAGE verified=1");
        File dst = new File(x.root, "boot.txt");
        ProcessBuilder b = new ProcessBuilder(x.command(4096)).directory(x.root).redirectErrorStream(true).redirectOutput(dst);
        b.environment().clear();
        Process p = b.start();
        try {
            int first = -1;
            for (int i=0; i<270; i++) {
                if (p.waitFor(1,TimeUnit.SECONDS)) throw new IOException("Engine exited "+p.exitValue());
                if (first < 0 && new File(x.session, "ready").isFile()) {
                    first = i;
                    System.out.println("XNU_BOOT first_frame_marker=" + i);
                }
                if (first >= 0 && i-first >= 45 && new File(x.session, "display.sock").exists()) {
                    System.out.println("XNU_BOOT alive_after_frame=45 display_socket=1");
                    return;
                }
                if (i%15 == 0) System.out.println("XNU_BOOT elapsed=" + i);
            }
            throw new IOException("Missing guest frame or display socket");
        } finally {
            p.destroy();
            if (!p.waitFor(20,TimeUnit.SECONDS)) p.destroyForcibly();
        }
    }
}

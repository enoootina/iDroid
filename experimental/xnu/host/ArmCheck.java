// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.util.*;
import java.nio.file.Files;
import java.util.concurrent.TimeUnit;

public final class ArmCheck {
    // On Android HostedOverlay supplies these files before the engine starts.
    // Use fixed readings only inside the disposable CI session.
    private static void supplyPower(File session) throws IOException {
        Map<String,String> values = Map.of("battery/capacity","85", "battery/status","Charging",
                "battery/present","1", "battery/temp","280", "battery/voltage_now","4100000",
                "usb/online","1", "ac/online","0", "wireless/online","0");
        for (var entry : values.entrySet()) {
            var file = session.toPath().resolve("power_supply").resolve(entry.getKey());
            Files.createDirectories(file.getParent());
            Files.writeString(file,entry.getValue()+"\n");
        }
    }

    static final class NextPhase extends RuntimeException {}
    public static void main(String[] args) throws Exception {
        File out = new File(args[0]).getCanonicalFile();
        File base = new File(args[1]).getCanonicalFile();
        XnuSession x = new XnuSession(new File(out,"lib/arm64-v8a"),base);
        x.check();
        System.out.println("XNU_NATIVE selftest=pass");
        VmTools vm = new VmTools(x.root,"/usr/bin/qemu-system-aarch64",Map.of("PATH","/usr/bin:/bin"),
                path -> new FileInputStream(new File(out,"assets/" + path)));
        vm.checkHelper();
        String boundary = args[2];
        try {
        XnuSetup.prepare(vm, new XnuSetup.Progress() {
            String last = "";
            int pct = -1;
            public void step(String stage,int v,String ignored) {
                if (stage.equals("hosted27:" + boundary) && ignored.isEmpty() && v==0) throw new NextPhase();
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
        } catch (NextPhase stop) {
            System.out.println("XNU_COMPLETED before="+boundary);
            return;
        }
        if (!boundary.equals("boot")) throw new IOException("Unexpected setup phase");
        x.prepareSession();
        supplyPower(x.session);
        System.out.println("XNU_IMAGE verified=1");
        File dst = new File(x.root, "boot.txt");
        List<String> cmd = x.command(4096);
        // HostedDisplay fast mode: 1968x2184 inner at 100%, 1080x2520
        // cover at the automatic 85% UI size, rounded to even points.
        boolean cover = "cover".equals(System.getenv("XNU_PROFILE"));
        cmd.addAll(List.of("--set",cover?"width=1266":"width=1968",
                "--set",cover?"height=2964":"height=2184","--set","render=fast"));
        // Match HostedNet by using a real IPv4 resolver from this runner.
        outer: for (String config : List.of("/run/systemd/resolve/resolv.conf","/etc/resolv.conf")) {
            File f = new File(config);
            if (!f.canRead()) continue;
            for (String line : Files.readAllLines(f.toPath())) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 2 && parts[0].equals("nameserver") &&
                        parts[1].matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}") && !parts[1].startsWith("127.")) {
                    cmd.addAll(List.of("--set","wifi-dns="+parts[1]));
                    break outer;
                }
            }
        }
        ProcessBuilder b = new ProcessBuilder(cmd).directory(x.root).redirectErrorStream(true).redirectOutput(dst);
        b.environment().clear();
        b.environment().put("HOME",x.root.getPath());
        b.environment().put("TMPDIR",x.session.getPath());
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
                    Process display = new ProcessBuilder("/usr/bin/python3","-u","experimental/xnu/host/interaction.py",
                            x.session.getPath())
                            .inheritIO().start();
                    if (!display.waitFor(525,TimeUnit.SECONDS)) {
                        display.destroyForcibly();
                        throw new IOException("No display response");
                    }
                    if (display.exitValue()!=0 || !p.isAlive()) throw new IOException("Guest interaction failed");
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

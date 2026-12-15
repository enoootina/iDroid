// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** No Android dependencies. Device and ARM64 runner execute the same pinned preparation plan. */
final class XnuSetup {
    interface Progress {
        void step(String step, int pct, String text);
        void fetch(List<IpswFetch.Item> items, IpswFetch fetch);
        void log(String line);
    }

    static final List<String> STEPS = Arrays.asList("fetch","decrypt","hashes","verify","kit","seed","kernel","manifest");

    static String read(InputStream raw) throws IOException {
        try (InputStream in = raw) { return new String(Io.readAll(in), StandardCharsets.UTF_8); }
    }

    static boolean complete(File root) {
        return new File(root, "image/manifest.json").isFile() && HostedImage.check(new File(root, "image")).ok;
    }

    static void prepare(VmTools vm, Progress p, BooleanSupplier cancel) throws IOException {
        File root = vm.root;
        if (complete(root)) return;
        File flags = new File(root, "stages-24A446-v1");
        if (!flags.mkdirs() && !flags.isDirectory()) throw new IOException("Cannot create preparation folder");
        if (new File(root, "run/data/data.img").exists())
            throw new IOException("Existing XNU data needs its original system image");
        HostedSetupPlan plan = HostedSetupPlan.parse(read(vm.asset("setup/hosted27.json")));
        String[] distro = read(vm.asset("setup/distribution.txt")).trim().split("\n");
        if (distro.length != 2 || !distro[0].startsWith("https://") || !distro[1].matches("[0-9a-fA-F]{64}"))
            throw new IOException("Invalid distribution metadata");
        HostedSetupCore.Env e = new HostedSetupCore.Env(root, plan, p, cancel, new IpswFetch[1],
            Unpack.keySource(new File(root,"setup/keys"), distro[0], distro[1], p::log),
            Unpack::punchHole, first -> {
                int n = Math.max(0, STEPS.indexOf(first));
                for (String step : STEPS.subList(n, STEPS.size())) new File(flags,step).delete();
            }, plan.url);
        e.kernelJob = (env, kit, out) -> HostedKernelJob.run(vm,env,4,kit,out);
        for (String step : STEPS) {
            if (cancel.getAsBoolean()) throw new InterruptedIOException();
            File marker = new File(flags, step);
            if (marker.isFile() && !"manifest".equals(step)) continue;
            p.step("hosted27:" + step, 0, "");
            switch (step) {
                case "fetch":    HostedSetupCore.fetch(e); break;
                case "decrypt":  HostedSetupCore.decrypt(e); break;
                case "hashes":   HostedSetupCore.hashes(e); break;
                case "verify":   HostedSetupCore.verify(e); break;
                case "kit":      HostedKit.run(e); break;
                case "seed":     HostedSeedJob.run(vm,e,4); break;
                case "kernel":   HostedSetupCore.kernel(e); break;
                case "manifest": HostedSetupCore.manifest(e); break;
                default: throw new AssertionError(step);
            }
            Files.write(marker.toPath(), new byte[]{1});
        }
        if (!complete(root)) throw new IOException("XNU image incomplete");
    }
}

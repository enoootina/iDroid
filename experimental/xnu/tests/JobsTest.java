// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;
import java.nio.file.*;

public final class JobsTest {
    private static void require(boolean value) {
        if (!value) throw new AssertionError("incorrect service settings");
    }
    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempDirectory("xnu-stock-jobs");
        Path dir = tmp.resolve("overlay/userland");
        Path contract = dir.resolve("boot-contract.json");
        String[] names = {"adid", "appleidsetupd", "identityservicesd", "followupd"};
        String prefix = "kernel: oneios-jobs: com.apple.";
        String changed = ": enabled in disabled.plist (it was disabled)";
        String same = ": not disabled there";
        try {
            require(XnuJobs.option(tmp.toFile()).equals(XnuJobs.ORIGINAL));
            Files.createDirectories(dir);
            Files.writeString(contract,"x".repeat(14024));
            require(XnuJobs.option(tmp.toFile()).equals(XnuJobs.ORIGINAL));
            require(XnuJobs.REQUEST.equals("boot-args-add=oneios-actuator=0 oneios-enable-jobs=com.apple.analyticsd,"
                  +"com.apple.adid,com.apple.appleidsetupd,com.apple.identityservicesd,com.apple.followupd"));
            byte[] audited = java.util.HexFormat.of().parseHex(
                    "2466d1c08713398ba6337b2f535eb5178c0c66c77836fb02a2cc297656cc0c90");
            require(XnuJobs.forDigest(audited).equals(XnuJobs.REQUEST));
            audited[31] ^= 1;
            require(XnuJobs.forDigest(audited).equals(XnuJobs.ORIGINAL));
            XnuJobs observations = new XnuJobs();
            observations.accept(prefix+"adid2"+same);
            observations.accept(prefix+"adid"+changed+" extra");
            require(observations.status().contains("нет отчёта"));
            for (String id:names) {
                observations.accept(prefix+id+changed);
                observations.accept(prefix+id+changed);
            }
            require(observations.status().contains("4 из 4") && observations.status().contains("запретов — 4"));
            observations.accept("oneios-jobs: /private/test/disabled.plist not written (5)");
            require(observations.status().contains("Не удалось") && !observations.status().contains("private"));
            observations.clear();
            for (String id:names) observations.accept(prefix+id+same);
            require(observations.status().contains("без изменений — 4"));
            observations.accept(prefix+"adid"+changed);
            require(observations.status().contains("Не удалось"));
            XnuNetwork events = new XnuNetwork();
            Files.writeString(contract,prefix+"adid"+changed+"\n");
            require(events.poll(contract.toFile()).contains("1 из 4"));
            Files.writeString(contract,"\n");
            require(events.poll(contract.toFile()).contains("нет отчёта"));
        } finally {
            Files.deleteIfExists(contract);
            Files.deleteIfExists(dir);
            Files.deleteIfExists(dir.getParent());
            Files.deleteIfExists(tmp);
        }
        System.out.println("PASS guarded 24A446 settings, 4 standard services, write errors, repeat boot and rotation");
    }
}

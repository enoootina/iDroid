// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;
import java.nio.file.*;

public final class NetworkTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("incorrect network observation");
    }
    public static void main(String[] args) throws Exception {
        XnuNetwork network = new XnuNetwork();
        Path log = Files.createTempFile("test-wifi",".log");
        String prefix = "xnuhost I wifi: user: ";
        String join = prefix+"the guest joined \"ASoftware\" (open, no key given)\n";
        try {
            Files.writeString(log,prefix+"the guest jo");
            check(network.poll(log.toFile()).contains("Settings"));
            Files.writeString(log,"ined \"ASoftware\"\n",StandardOpenOption.APPEND);
            check(network.poll(log.toFile()).contains("Жду подтверждения"));
            Files.writeString(log,prefix+"DHCP: ACK of private-value\n"+
                    "kernel: ONEIOS WIFI: en0 link quality 100\n"+
                    prefix+"80 frames from the guest, DNS: 75 queries, 73 answers (2 negative)\n",
                    StandardOpenOption.APPEND);
            String connected = network.poll(log.toFile());
            check(connected.contains("100") && connected.contains("Адрес получен") && connected.contains("73"));
            check(connected.contains("Ответов с кодом ошибки — 2\n"));
            check(!connected.contains("private-value") && connected.equals(network.poll(log.toFile())));
            // Same request and success totals, two different underlying cases.
            String totals = prefix+"91 frames from the guest, DNS: 91 queries, 82 answers";
            Files.writeString(log,totals+" (9 neg",StandardOpenOption.APPEND);
            check(connected.equals(network.poll(log.toFile())));
            Files.writeString(log,"ative)\r\n",StandardOpenOption.APPEND);
            String reported = network.poll(log.toFile());
            check(reported.contains("Запросов — 91\n") && reported.contains("Ответов без ошибки — 82\n"));
            check(reported.contains("Ответов с кодом ошибки — 9\n"));
            Files.writeString(log,totals+" (unknown negative)\n",StandardOpenOption.APPEND);
            check(reported.equals(network.poll(log.toFile())));
            Files.writeString(log,totals+"\n",StandardOpenOption.APPEND);
            check(network.poll(log.toFile()).contains("Ответов с кодом ошибки — 0\n"));
            Files.writeString(log,"x".repeat(300000)+"\n"+prefix+"the guest left the network\n",StandardOpenOption.APPEND);
            check(network.poll(log.toFile()).startsWith("Обновляю"));
            check(network.poll(log.toFile()).contains("Settings"));
            Files.writeString(log,join);
            String newer = network.poll(log.toFile());
            check(!newer.contains("82") && !newer.contains("100") && !newer.contains("Адрес получен"));
            Files.writeString(log,prefix+"libslirp could not be started: hidden\n");
            check(network.poll(log.toFile()).contains("не запустился"));
        } finally { Files.deleteIfExists(log); }
        check(network.poll(log.toFile()).contains("Жду данные"));
        System.out.println("PASS incremental session status, DHCP result, en0, DNS, disconnect, rotation, privacy");
    }
}

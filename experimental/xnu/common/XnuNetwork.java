// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Only session-local link events and numeric counters from the ASoftware
 * bridge at 1fdda34 (user_net.c, frames.c) and the hosted en0 driver.
 * The service polls off the UI thread. No raw lines leave the reader. */
final class XnuNetwork {
    // dns_summary() reports replies with a nonzero RCODE separately, omitting
    // the suffix only when this count is zero. Never infer packet loss from
    // these totals: queries and replies are counted independently.
    private static final Pattern DNS = Pattern.compile(
            ", DNS: ([0-9]{1,15}) queries, ([0-9]{1,15}) answers(?: \\(([0-9]{1,15}) negative\\))?\\s*$");
    private static final Pattern QUALITY = Pattern.compile("ONEIOS WIFI: en0 link quality (-2|-1|20|50|100)\\b");
    private static final String USER = "wifi: user: ";
    private final byte[] block = new byte[16384];
    private final byte[] line = new byte[1024];
    private int used;
    private long offset;
    private boolean joined, lease, unavailable;
    private int metric = -1;
    private long queries, answers, negative;

    String poll(File file) {
        try (RandomAccessFile in = new RandomAccessFile(file,"r")) {
            if (in.length() < offset) {
                offset = used = 0;
                joined = lease = unavailable = false;
                metric = -1;
                queries = answers = negative = 0;
                Arrays.fill(line,(byte)0);
            }
            in.seek(offset);
            for (int i=0; i<16; i++) {
                int n = in.read(block);
                if (n <= 0) break;
                offset += n;
                for (int j=0; j<n; j++) {
                    byte b = block[j];
                    if (b == '\n') {
                        if (used < line.length) observe(new String(line,0,used,StandardCharsets.ISO_8859_1));
                        Arrays.fill(line,0,used,(byte)0);
                        used=0;
                    } else if (used < line.length) line[used++] = b;
                }
            }
            if (in.length() > offset) return "Обновляю данные сети…";
        } catch (IOException ignored) {
            return "Жду данные сетевого адаптера.";
        } finally {
            Arrays.fill(block,(byte)0);
        }
        if (unavailable) return "Виртуальный сетевой адаптер не запустился.";
        if (!joined) return "Подключение не подтверждено. В iOS откройте Settings → Wi-Fi и выберите ASoftware.";
        String q = metric == -1 ? "нет данных" : metric == -2 ? "отключён" : Integer.toString(metric);
        return "ASoftware подключена\n" + (lease ? "Адрес получен по DHCP" : "Жду подтверждения DHCP")
                + "\nКачество линии в iOS — " + q
                + "\n\nDNS за этот запуск\nЗапросов — " + queries
                + "\nОтветов без ошибки — " + answers
                + "\nОтветов с кодом ошибки — " + negative
                + "\n\nСчётчики обновляются при обмене данными примерно раз в 30 секунд. "
                + "По ним нельзя определить, с каким сервисом возникла проблема.";
    }

    private void observe(String s) {
        int start = s.indexOf(USER);
        if (start >= 0) {
            int p = start + USER.length();
            if (s.startsWith("the guest joined \"ASoftware\"",p)) {
                joined = true; lease = unavailable = false; metric = -1;
            } else if (s.startsWith("the guest left the network",p) || s.startsWith("closed:",p)) {
                joined = lease = false; metric = -1;
            } else if (s.startsWith("libslirp could not be started",p) || s.startsWith("not in this build",p)) {
                unavailable = true;
            } else if (joined && s.startsWith("DHCP: ACK of ",p)) {
                lease = true;
            } else if (s.startsWith("DHCP: NAK of ",p) || s.startsWith("DHCP: iOS sends RELEASE",p)) {
                lease = false;
            } else if (s.contains("frames from the guest")) {
                Matcher dns = DNS.matcher(s);
                if (dns.find()) {
                    queries = Long.parseLong(dns.group(1));
                    answers = Long.parseLong(dns.group(2));
                    negative = dns.group(3) == null ? 0 : Long.parseLong(dns.group(3));
                }
            }
        } else if (joined && s.contains("ONEIOS WIFI:")) {
            Matcher q = QUALITY.matcher(s);
            if (q.find()) metric = Integer.parseInt(q.group(1));
        }
    }
}

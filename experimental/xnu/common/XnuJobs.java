// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.security.*;

/**
 * Only the 24A446 seed verified in enoootina/iDroid run 49674038787.
 * Hosted XNU 0044 restores the stock scheduler's choice. It neither creates
 * jobs nor certifies that a process ran. Never take job names from storage.
 */
final class XnuJobs {
    static final String ORIGINAL = "boot-args-add=oneios-actuator=0";
    private static final String POLICY = "2466d1c08713398ba6337b2f535eb5178c0c66c77836fb02a2cc297656cc0c90";
    private static final String[] JOBS = {
        "com.apple.adid", "com.apple.appleidsetupd", "com.apple.identityservicesd", "com.apple.followupd"
    };
    // Keep the upstream default analyticsd migration. No account data or
    // device identifiers are passed to the host.
    static final String REQUEST = ORIGINAL + " oneios-enable-jobs=com.apple.analyticsd," + String.join(",", JOBS);

    static String option(File image) {
        File contract = new File(image,"overlay/userland/boot-contract.json");
        if (!contract.isFile() || contract.length() != 14024L) return ORIGINAL;
        try (InputStream in = new FileInputStream(contract)) {
            MessageDigest hash = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[4096];
            int total = 0;
            for (int n; (n=in.read(buf)) >= 0;) {
                if ((total+=n) > 14024) return ORIGINAL;
                hash.update(buf,0,n);
            }
            return forDigest(hash.digest());
        } catch (IOException | NoSuchAlgorithmException ignored) {
            return ORIGINAL;
        }
    }

    static String forDigest(byte[] bytes) {
        if (bytes.length != 32) return ORIGINAL;
        for (int i=0; i<bytes.length; i++) {
            if ((bytes[i]&255) != Integer.parseInt(POLICY.substring(2*i,2*i+2),16)) return ORIGINAL;
        }
        return REQUEST;
    }

    private int changed, unchanged;
    private boolean error;
    void clear() { changed = unchanged = 0; error = false; }

    void accept(String line) {
        int start = line.indexOf("oneios-jobs: ");
        if (start < 0) return;
        String s = line.substring(start+"oneios-jobs: ".length()).trim();
        if (s.contains("disabled.plist not written") || s.contains("disabled.plist not read")
                || s.contains("disabled.plist: nothing to enable")) {
            error = true;
            return;
        }
        for (int i=0; i<JOBS.length; i++) {
            if (s.equals(JOBS[i]+": enabled in disabled.plist (it was disabled)")) changed |= 1<<i;
            if (s.equals(JOBS[i]+": not disabled there")) unchanged |= 1<<i;
        }
    }

    String status() {
        if (error || (changed & unchanged)!=0) return "Не удалось подтвердить настройки служб iOS.";
        int a = Integer.bitCount(changed), b = Integer.bitCount(unchanged);
        if (a+b == 0) return "Службы iOS · нет отчёта ядра";
        return "Службы iOS · проверено " + (a+b) + " из " + JOBS.length
                + "\nСнято запретов — " + a + " · без изменений — " + b
                + "\nЭто проверка настроек запуска. Вход в аккаунт не проверялся.";
    }
}

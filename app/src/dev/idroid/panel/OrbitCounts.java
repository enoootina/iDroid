// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.RandomAccessFile;
import java.io.IOException;

// Finite diagnostic window. Never relay guest strings or identifiers.
final class OrbitCounts {
    private static final String[] FLAGS = {
        "stage=kt4-profile ", "stage=keychain-miss ", "stage=keychain-error ",
        "adi-43004=1 ", "linked-8004-43004=1 ", "rc=-7018 ", "rc=-8007 ",
        "stage=account-fields ", "stage=flow-end ", "stage=error-record "
    };
    static int classify(String line) {
        if (!line.contains("OrbitIOS t=")) return 0;
        int bits = 0;
        for (int i=0; i<FLAGS.length; ++i)
            if (line.contains(FLAGS[i])) bits |= 1 << i;
        if (line.contains(" stage=account-fields ") && line.matches(".* http=[1-5][0-9][0-9] http-conflict=0 .*"))
            bits |= 1 << FLAGS.length;
        return bits;
    }
    // Fixed vocabulary only. Never copy free text, guest data, or guest identifiers.
    private static final java.util.regex.Pattern EVENT = java.util.regex.Pattern.compile(
        "OrbitIOS t=([0-9]{1,12})[.]([0-9]{3}) role=(akd|adid|ctkd|securityd|AuthKitUIService|Preferences|nsurlsessiond|appleaccountd|accountsd|trustd) stage=" +
        "(account-fields|flow-begin|flow-end|account-send|account-send-once|kt4-profile|keychain-error|keychain-open|accounts-open|state-io|state-open|provision-stage|sys-error|error-record|start|rx|tx|keychain-miss|ref-create|ref-combined|reply-partial) ");
    private static final java.util.regex.Pattern FIELD = java.util.regex.Pattern.compile(
        " (?:peer=(?:[1-9]|1[0-9]|2[0-2])|ticket=[0-9]{1,7}|phase=(?:unknown|start|end|multiple)|" +
        "window=[0-9]{1,3}|aks-calls=[0-9]{1,4}|adid-sends=[0-9]{1,4}|rc=(?:-3|-43004|-800[147]|-7018|-25300|-536870201|[0-9]{1,3})|" +
        "method=[0-9]{1,3}|op=(?:add|update|delete|copy-matching)|(?:adi-43004|adi-domain-43004|linked-8004-43004|end-description)=[01])(?= )");
    static String timeline(String line) {
        if (!line.contains("OrbitIOS t=")) return null;
        java.util.regex.Matcher m = EVENT.matcher(line);
        if (!m.find()) return null;
        StringBuilder out = new StringBuilder(m.group(1)).append('.').append(m.group(2))
                .append(' ').append(m.group(3)).append(' ').append(m.group(4));
        java.util.regex.Matcher f = FIELD.matcher(line).region(m.end()-1,line.length());
        while (f.find() && out.length() < 200) out.append(f.group());
        return out.toString();
    }
    static void watch(Process child, File log) {
        new Thread(() -> {
            try (RandomAccessFile in = new RandomAccessFile(log, "r")) {
                byte[] buf = new byte[32768];
                StringBuilder line = new StringBuilder(512);
                int[] counts = new int[FLAGS.length+1];
                for (int i=0; i<120 && child.isAlive(); i++) {
                    Thread.sleep(5000);
                    if (!child.isAlive()) break;
                    boolean changed = false;
                    for (int block=0; block<64; block++) {
                        int n = in.read(buf);
                        if (n<0) break;
                        for (int j=0; j<n; j++) {
                            if (buf[j] != 10) {
                                if (line.length()<1024) line.append((char)buf[j]);
                                continue;
                            }
                            String sample = line.append(' ').toString();
                            int bits = classify(sample);
                            String event = timeline(sample);
                            if (event != null) android.util.Log.i("OrbitStages", event);
                            line.setLength(0);
                            for (int k=0; k<counts.length; k++)
                                if ((bits & (1<<k)) != 0) { counts[k]++; changed=true; }
                        }
                    }
                    if (changed) android.util.Log.i("OrbitCounts", java.util.Arrays.toString(counts));
                }
            } catch (IOException ignored) {
                // Optional diagnostics must never prevent boot.
            } catch (InterruptedException stopped) { Thread.currentThread().interrupt(); }
        }, "orbit-counts").start();
    }
}

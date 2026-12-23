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
                            int bits = classify(line.append(' ').toString());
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

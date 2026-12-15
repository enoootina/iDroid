// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.content.Context;

public final class ModeLock {
    private static volatile boolean exclusive;
    private ModeLock() {}
    public static boolean busy() { return exclusive; }
    public static boolean mayLimitChildren(Context c) {
        return Setup.phantom(c) == Setup.Phantom.ON;
    }
    public static boolean reserve(Context c) {
        synchronized (Kernel.class) {
            if (exclusive || DownloadService.running() || Kernel.liveForSwitch(c)) return false;
            exclusive = true;
            return true;
        }
    }
    public static void release() {
        synchronized (Kernel.class) { exclusive = false; }
    }
    static void stopIKernel(Context c) {
        synchronized (Kernel.class) {
            if (!exclusive && Kernel.liveForSwitch(c)) Kernel.shutdown();
        }
    }
}

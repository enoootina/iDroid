// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Bounded, read-only host telemetry for the first ten minutes of a boot.
 * Only own processes, bounded sanitized comm labels, numeric counters and host memory
 * totals are logged locally. No account data, arguments, or paths are collected here.
 * CPU is measured on surviving owned processes; short-lived processes can be missed.
 */
final class IdleDiagnostics {
    private static final String TAG = "iDroid";
    private static final int INTERVAL_MS = 15000;
    private static final int SAMPLES = 40;
    private static final int TOP = 12;
    private static final class Entry {
        final String role;
        final IdleCpuSample cpu;
        Entry(String role, IdleCpuSample cpu) { this.role = role; this.cpu = cpu; }
    }

    private static Map<Integer, Entry> readProcesses() {
        Map<Integer, Entry> out = new HashMap<>();
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return out;
        int self = android.os.Process.myPid(), uid = android.os.Process.myUid();
        for (File e : entries) {
            int pid;
            try { pid = Integer.parseInt(e.getName()); } catch (NumberFormatException x) { continue; }
            try {
                if (Os.stat(e.getPath()).st_uid != uid) continue;
                String role;
                if (pid == self) role = "panel";
                else {
                    String exe = Os.readlink(new File(e, "exe").getPath());
                    if (exe.endsWith("/libikernel.so")) role = "guest";
                    else if (exe.endsWith("/" + Gpu.HOST)) role = "gpu-host";
                    else if (exe.endsWith("/libreims_vgpu_compile.so")) role = "gpu-compiler";
                    else continue;
                }
                try (BufferedReader r = new BufferedReader(new FileReader(new File(e, "stat")))) {
                    IdleCpuSample cpu = IdleCpuSample.parse(r.readLine());
                    if (cpu == null) continue;
                    if (role.equals("guest")) role = IdleCpuSample.guestRole(cpu.name);
                    out.put(pid, new Entry(role, cpu));
                }
            } catch (ErrnoException | IOException | SecurityException x) {
                // A process exited or Android does not expose its counters.
            }
        }
        return out;
    }

    static void start(Context context, File home, Process child, int generation) {
        Context app = context.getApplicationContext();
        Thread thread = new Thread(() -> run(app, home, child, generation), "idle-diagnostics");
        thread.setDaemon(true);
        thread.start();
    }

    private static boolean current(Process child, int generation) {
        return child.isAlive() && Kernel.generation() == generation;
    }

    private static void run(Context c, File home, Process child, int generation) {
        try {
            android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND);
            if (!current(child, generation)) return;
            try (PrintWriter out = new PrintWriter(new FileOutputStream(new File(home, "idle-diagnostics.log")))) {
                long hz = Os.sysconf(OsConstants._SC_CLK_TCK);
                out.printf(Locale.ROOT, "NETFIX IDLE version=2 interval_ms=%d hz=%d cpu=survivors_percent_one_core battery=whole_device%n", INTERVAL_MS, hz);
                out.flush();
                Map<Integer, Entry> prev = readProcesses();
                long then = SystemClock.elapsedRealtime(), frames = DisplayLink.frames();
                for (int i = 0; i < SAMPLES; i++) {
                    Thread.sleep(INTERVAL_MS);
                    if (!current(child, generation)) break;
                    long scanStart = SystemClock.elapsedRealtime();
                    Map<Integer, Entry> next = readProcesses();
                    long now = SystemClock.elapsedRealtime(), newFrames = DisplayLink.frames();
                    long elapsed = now - then;
                    TreeMap<String, Long> totals = new TreeMap<>();
                    int matched = 0;
                    List<Map.Entry<Integer, Long>> ranked = new ArrayList<>();
                    for (Map.Entry<Integer, Entry> e : next.entrySet()) {
                        Entry old = prev.get(e.getKey()), v = e.getValue();
                        if (old == null || !old.role.equals(v.role)) continue;
                        long d = IdleCpuSample.delta(old.cpu, v.cpu);
                        if (d < 0) continue;
                        matched++;
                        if (d > 0) ranked.add(new java.util.AbstractMap.SimpleImmutableEntry<>(e.getKey(), d));
                        totals.put(v.role, totals.getOrDefault(v.role, 0L) + d);
                    }
                    int thermal = -1, temp = -1, voltage = -1, plugged = -1, current = Integer.MIN_VALUE;
                    try {
                        PowerManager pm = c.getSystemService(PowerManager.class);
                        if (pm != null && Build.VERSION.SDK_INT >= 29) thermal = pm.getCurrentThermalStatus();
                        Intent b = c.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
                        if (b != null) {
                            temp = b.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1);
                            voltage = b.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1);
                            plugged = b.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1);
                        }
                        BatteryManager bm = c.getSystemService(BatteryManager.class);
                        if (bm != null) current = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW);
                    } catch (RuntimeException x) {
                        // Unsupported readings stay unknown.
                    }
                    long available = -1, total = -1, threshold = -1;
                    int lowMemory = -1;
                    try {
                        ActivityManager am = c.getSystemService(ActivityManager.class);
                        if (am != null) {
                            ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
                            am.getMemoryInfo(info);
                            available = info.availMem / 1024;
                            total = info.totalMem / 1024;
                            threshold = info.threshold / 1024;
                            lowMemory = info.lowMemory ? 1 : 0;
                        }
                    } catch (RuntimeException x) {
                        // Unsupported readings stay unknown.
                    }
                    if (!current(child, generation)) break;
                    double fps = elapsed > 0 && DisplayLink.LOADED && newFrames >= frames
                            ? 1000.0 * (newFrames - frames) / elapsed : -1;
                    out.printf(Locale.ROOT,
                            "NETFIX IDLE sample=%d dt_ms=%d scan_ms=%d owned=%d matched=%d thermal=%d battery_temp_deci_c=%d current_ua=%d voltage_mv=%d plugged=%d display_fps=%.2f%n",
                            i + 1, elapsed, now - scanStart, next.size(), matched, thermal, temp, current, voltage, plugged, fps);
                    out.printf(Locale.ROOT, "NETFIX IDLE_MEM available_kib=%d total_kib=%d threshold_kib=%d low_memory=%d new_or_changed=%d lost_or_changed=%d%n",
                            available, total, threshold, lowMemory, next.size() - matched, prev.size() - matched);
                    if (hz > 0 && elapsed > 0) {
                        for (Map.Entry<String, Long> e : totals.entrySet()) {
                            double cpu = 100000.0 * e.getValue() / (hz * (double) elapsed);
                            out.printf(Locale.ROOT, "NETFIX IDLE_CPU role=%s pct=%.2f%n", e.getKey(), cpu);
                        }
                        ranked.sort((a, b) -> {
                            int order = Long.compare(b.getValue(), a.getValue());
                            return order == 0 ? Integer.compare(a.getKey(), b.getKey()) : order;
                        });
                        for (int j = 0; j < Math.min(TOP, ranked.size()); j++) {
                            Map.Entry<Integer, Long> e = ranked.get(j);
                            Entry v = next.get(e.getKey());
                            double cpu = 100000.0 * e.getValue() / (hz * (double) elapsed);
                            out.printf(Locale.ROOT, "NETFIX IDLE_TOP pid=%d role=%s comm=%s pct=%.2f%n",
                                    e.getKey(), v.role, IdleCpuSample.safeComm(v.cpu.name), cpu);
                        }
                    }
                    out.flush();
                    prev = next;
                    then = now;
                    frames = newFrames;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "Idle diagnostics unavailable: " + e.getClass().getSimpleName());
        }
    }
}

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
 * Bounded host telemetry for the first ten minutes of a boot, with at most
 * three existing ikernel debug-signal requests for a persistently hot media daemon.
 * Only own processes, bounded sanitized comm labels, numeric counters and host memory
 * totals are logged locally. No account data, arguments, or paths are collected here.
 * CPU is measured on surviving owned processes; short-lived processes can be missed.
 */
final class IdleDiagnostics {
    private static final String TAG = "iDroid";
    private static final int INTERVAL_MS = 15000;
    private static final int SAMPLES = 40;
    private static final int TOP = 12;
    // kernel/signals.h: kDumpSignal = 30 (SIGPWR), reserved by ikernel.
    private static final int DUMP_SIGNAL = 30;
    private static final int MEDIA_DUMPS = 3;

    private static Map<Integer, IdleCpuSample> mediaThreads(int pid) {
        Map<Integer, IdleCpuSample> result = new HashMap<>();
        File[] entries = new File("/proc/" + pid + "/task").listFiles();
        if (entries == null) return result;
        for (File e : entries) {
            try (BufferedReader r = new BufferedReader(new FileReader(new File(e, "stat")))) {
                int tid = Integer.parseInt(e.getName());
                IdleCpuSample sample = IdleCpuSample.parse(r.readLine());
                if (sample != null) result.put(tid, sample);
            } catch (IOException | RuntimeException x) {
                // Thread exited or counters are unavailable.
            }
        }
        return result;
    }

    private static boolean sampleMedia(int pid, IdleCpuSample expected) {
        File dir = new File("/proc/" + pid);
        try {
            if (Os.stat(dir.getPath()).st_uid != android.os.Process.myUid()
                    || !Os.readlink(new File(dir, "exe").getPath()).endsWith("/libikernel.so")) return false;
            try (BufferedReader r = new BufferedReader(new FileReader(new File(dir, "stat")))) {
                IdleCpuSample actual = IdleCpuSample.parse(r.readLine());
                if (actual == null || actual.start != expected.start
                        || !"mediaplaybackd".equals(actual.name)) return false;
            }
            Os.kill(pid, DUMP_SIGNAL);
            return true;
        } catch (ErrnoException | IOException | RuntimeException x) {
            return false;
        }
    }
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
                out.printf(Locale.ROOT, "NETFIX IDLE version=4 interval_ms=%d hz=%d cpu=survivors_percent_one_core battery=whole_device fps=delivered_not_presented%n", INTERVAL_MS, hz);
                out.flush();
                Map<Integer, Entry> prev = readProcesses();
                long then = SystemClock.elapsedRealtime(), frames = DisplayLink.frames();
                long panelFrames = DisplayLink.panelFrames();
                int mediaPid = -1, hotIntervals = 0, mediaDumps = 0;
                long mediaStart = -1;
                Map<Integer, IdleCpuSample> oldThreads = new HashMap<>();
                for (int i = 0; i < SAMPLES; i++) {
                    Thread.sleep(INTERVAL_MS);
                    if (!current(child, generation)) break;
                    long scanStart = SystemClock.elapsedRealtime();
                    Map<Integer, Entry> next = readProcesses();
                    long now = SystemClock.elapsedRealtime(), newFrames = DisplayLink.frames();
                    long newPanelFrames = DisplayLink.panelFrames();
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
                    double layerFps = DisplayLink.LOADED ? IdleCpuSample.frameRate(frames, newFrames, elapsed) : -1;
                    double panelFps = IdleCpuSample.frameRate(panelFrames, newPanelFrames, elapsed);
                    // Do not mistake a failed native relay for a frozen display.
                    // These count delivered frames, not SurfaceFlinger presents.
                    double fps = layerFps > 0 ? layerFps : panelFps;
                    String fpsSource = layerFps > 0 ? "layer" : panelFps > 0 ? "panel" : "none";
                    out.printf(Locale.ROOT,
                            "NETFIX IDLE sample=%d dt_ms=%d scan_ms=%d owned=%d matched=%d thermal=%d battery_temp_deci_c=%d current_ua=%d voltage_mv=%d plugged=%d display_fps=%.2f layer_fps=%.2f panel_fps=%.2f fps_source=%s%n",
                            i + 1, elapsed, now - scanStart, next.size(), matched, thermal, temp, current, voltage, plugged, fps, layerFps, panelFps, fpsSource);
                    out.printf(Locale.ROOT, "NETFIX IDLE_MEM available_kib=%d total_kib=%d threshold_kib=%d low_memory=%d new_or_changed=%d lost_or_changed=%d%n",
                            available, total, threshold, lowMemory, next.size() - matched, prev.size() - matched);
                    if (hz > 0 && elapsed > 0) {
                        // Only the exact media role from this app's ikernel processes.
                        // Correlate a bounded top-thread measurement with the kernel's PC samples.
                        int hotPid = -1;
                        Entry hotMedia = null;
                        long hotTicks = -1;
                        for (Map.Entry<Integer, Long> e : ranked) {
                            Entry v = next.get(e.getKey());
                            if ("mediaplaybackd".equals(v.role) && e.getValue() > hotTicks) {
                                hotPid = e.getKey();
                                hotMedia = v;
                                hotTicks = e.getValue();
                            }
                        }
                        double mediaCpu = 100000.0 * hotTicks / (hz * (double) elapsed);
                        if (hotMedia != null && mediaCpu >= 80.0 && mediaDumps < MEDIA_DUMPS) {
                            if (mediaPid != hotPid || mediaStart != hotMedia.cpu.start) {
                                hotIntervals = 0;
                                oldThreads.clear();
                                mediaPid = hotPid;
                                mediaStart = hotMedia.cpu.start;
                            }
                            Map<Integer, IdleCpuSample> threads = mediaThreads(hotPid);
                            int hotTid = -1;
                            long threadTicks = -1;
                            for (Map.Entry<Integer, IdleCpuSample> t : threads.entrySet()) {
                                long d = IdleCpuSample.delta(oldThreads.get(t.getKey()), t.getValue());
                                if (d >= 0 && d > threadTicks) {
                                    hotTid = t.getKey();
                                    threadTicks = d;
                                }
                            }
                            oldThreads = threads;
                            hotIntervals++;
                            if (hotIntervals >= 2 && current(child, generation)) {
                                // Count attempts as well as successes; never keep signaling a failed target.
                                mediaDumps++;
                                boolean sent = sampleMedia(hotPid, hotMedia.cpu);
                                out.printf(Locale.ROOT,
                                        "NETFIX MEDIA_PROFILE sample=%d pid=%d top_tid=%d thread_pct=%.2f sent=%d%n",
                                        i + 1, hotPid, hotTid,
                                        threadTicks < 0 ? -1 : 100000.0 * threadTicks / (hz * (double) elapsed),
                                        sent ? 1 : 0);
                            }
                        } else {
                            hotIntervals = 0;
                            mediaPid = -1;
                            mediaStart = -1;
                            oldThreads.clear();
                        }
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
                    panelFrames = newPanelFrames;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "Idle diagnostics unavailable: " + e.getClass().getSimpleName());
        }
    }
}

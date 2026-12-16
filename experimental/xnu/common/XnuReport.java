// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Only local counts. No frame pixels, touch coordinates, user text, IDs or console lines are saved here.
 * XHD posted-frame totals come from HostedScreen.stats in the pinned ASoftware adapter.
 * A posted frame says nothing about when Android displayed it on the physical panel.
 */
final class XnuReport {
    private static final Pattern CRASH = Pattern.compile("\\bProcess\\[[0-9]{1,10}\\] crashed: (akd|adid|accountsd|appleidsetupd|identityservicesd|apsd|securityd|trustd|Preferences|SpringBoard)\\b");
    private static final String[] SERVICES = {"akd","adid","accountsd","appleidsetupd","identityservicesd",
            "apsd","securityd","trustd","Preferences","SpringBoard"};
    private final int[] crashes = new int[SERVICES.length];
    private final int w, h;
    private int peak = -1;
    private boolean memoryLow;
    private boolean fallback, kgsl;
    private long frames, activeMs;
    private long previousMs = -1, previousCount;
    private int samples;

    XnuReport(int w, int h) { this.w=w; this.h=h; }

    synchronized void system(int thermal, boolean low) {
        if (thermal>=0 && thermal<=6) peak=Math.max(peak,thermal);
        memoryLow |= low;
    }

    // Only the three fixed message types can affect the report, never a payload.
    void line(String s) {
        if (s.contains("xnuhost I gpu: 2D only:")) {
            synchronized (this) { fallback = true; }
        } else if (s.contains("xnuhost I gpu: drm2kgsl on ")) {
            synchronized (this) { kgsl = true; }
        } else if (s.contains("] crashed: ")) {
            Matcher m = CRASH.matcher(s);
            if (!m.find()) return;
            for (int i=0;i<SERVICES.length;i++) if (SERVICES[i].equals(m.group(1))) {
                synchronized (this) { if (crashes[i]<9999) crashes[i]++; }
                return;
            }
        }
    }

    synchronized void sample(long now, long count, boolean moving) {
        // Never bridge two Surface connections, a pause, or a stale UI tick.
        if (!moving || count<0) { previousMs=-1; return; }
        long dt=now-previousMs, d=count-previousCount;
        if (previousMs>=0 && dt>=100 && dt<=1100 && d>=0 && d<=300) {
            activeMs+=dt;
            frames+=d;
            samples++;
        }
        previousMs=now;
        previousCount=count;
    }

    private String limit() {
        switch (peak) {
            case 0: return "нет";
            case 1: return "лёгкие";
            case 2: return "умеренные";
            case 3: return "сильные";
            case 4: case 5: case 6: return "критические";
            default: return "нет данных";
        }
    }

    synchronized String summary() {
        String mode = fallback ? "только 2D" : kgsl ? "канал Adreno открыт" : "режим GPU неизвестен";
        String rate = activeMs>=600 && samples>=2 ?
                Math.round(frames*1000.0/activeMs)+" кадр/с за "+Math.max(1,Math.round(activeMs/1000.0))+" с" :
                "недостаточно данных";
        StringBuilder out = new StringBuilder(w+" × "+h+" · "+mode+"\nПри прокрутке — "+rate+
                "\nОграничения из-за нагрева — "+limit());
        if (memoryLow) out.append("\nAndroid сообщил о нехватке памяти");
        boolean first = true;
        for (int i=0;i<SERVICES.length;i++) if (crashes[i]>0) {
            out.append(first ? "\nСбои в консоли — " : ", ").append(SERVICES[i]).append(" × ").append(crashes[i]);
            first=false;
        }
        return out.toString();
    }
}

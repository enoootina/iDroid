// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** Numeric /proc/PID/stat snapshot. The command can contain whitespace and parentheses. */
final class IdleCpuSample {
    final String name;
    final long ticks, start;
    IdleCpuSample(String name, long ticks, long start) {
        this.name = name;
        this.ticks = ticks;
        this.start = start;
    }
    static IdleCpuSample parse(String line) {
        if (line == null) return null;
        int first = line.indexOf('('), last = line.lastIndexOf(')');
        if (first < 1 || last <= first || last + 1 >= line.length()) return null;
        String[] f = line.substring(last + 1).trim().split("\\s+");
        if (f.length < 20) return null;
        try {
            long user = Long.parseLong(f[11]), system = Long.parseLong(f[12]), start = Long.parseLong(f[19]);
            if (user < 0 || system < 0 || start < 0 || user > Long.MAX_VALUE - system) return null;
            return new IdleCpuSample(line.substring(first + 1, last), user + system, start);
        } catch (NumberFormatException e) {
            return null;
        }
    }
    static long delta(IdleCpuSample before, IdleCpuSample after) {
        return before != null && after != null && before.start == after.start
                && after.ticks >= before.ticks ? after.ticks - before.ticks : -1;
    }
    static double frameRate(long before, long after, long elapsedMs) {
        return elapsedMs > 0 && before >= 0 && after >= before
                ? 1000.0 * (after - before) / elapsedMs : -1;
    }
    // Linux comm is at most 15 bytes; sanitize before including a top process
    // label in a local support log. Never read cmdline or environment.
    static String safeComm(String name) {
        if (name == null || name.isEmpty()) return "unknown";
        String clean = name.replaceAll("[^A-Za-z0-9._-]", "_");
        return clean.substring(0, Math.min(15, clean.length()));
    }
    static String guestRole(String name) {
        switch (name) {
            case "PosterBoard": case "SpringBoard": case "backboardd":
            case "chronod": case "dasd": case "assistantd": case "linkd": case "siriactionsd":
            case "runningboardd": case "Spotlight": case "akd": case "appstored":
            case "amsaccountsd": case "itunesstored": case "securityd": case "trustd":
            case "mediaplaybackd": case "videocodecd":
            case "launchd": case "lockdownd": case "logd": case "logd_helper": case "bluetoothd":
                return name;
            case "CalculatorWidge": case "WorldClockWidge": case "LauncherControl":
            case "BarcodeScannerW": return "control-widgets";
            default: return "guest-other";
        }
    }
}

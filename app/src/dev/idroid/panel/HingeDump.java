// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parse only the Samsung Folding Angle event history in a sensorservice snapshot. */
final class HingeDump {
    private static final Pattern HEADER = Pattern.compile("^\\s*Folding Angle\\s+Non-wakeup:\\s+last (\\d+) events?\\s*$");
    private static final Pattern EVENT = Pattern.compile("^\\s*(\\d+)\\s+\\(ts=([0-9]+(?:\\.[0-9]+)?),[^)]*\\)\\s*([-+]?[0-9]+(?:\\.[0-9]+)?),");
    private int count, index;
    private double time = -1;
    private float angle;

    void accept(String line) {
        if (line.contains("Folding Angle") && line.contains("last ")) {
            Matcher h = HEADER.matcher(line);
            if (h.matches()) {
                count = Integer.parseInt(h.group(1));
                index = 0;
                time = -1;
                return;
            }
        }
        if (index >= count) return;
        Matcher event = EVENT.matcher(line);
        if (!event.find() || Integer.parseInt(event.group(1)) != index + 1) {
            count = 0;
            return;
        }
        index++;
        double ts = Double.parseDouble(event.group(2));
        float value = Float.parseFloat(event.group(3));
        if (!Double.isFinite(ts) || ts < time || !HingeSamples.valid(value)) {
            count = 0;
            return;
        }
        angle = value;
        time = ts;
    }

    boolean complete() { return count != 0 && index == count && time >= 0; }
    float degrees() { return angle; }
    long eventMillis() { return Math.round(time * 1000); }
}

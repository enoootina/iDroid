// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

/** Fit the entire guest into the available area. The SurfaceView itself is
 * this size, so its touch coordinates exclude the surrounding black bars. */
final class XnuViewport {
    final int width, height;

    XnuViewport(int frameW, int frameH, int areaW, int areaH) {
        if (frameW <= 0 || frameH <= 0 || areaW <= 0 || areaH <= 0)
            throw new IllegalArgumentException("Invalid display size");
        double scale = Math.min((double)areaW/frameW, (double)areaH/frameH);
        width = Math.max(1, (int)Math.round(frameW * scale));
        height = Math.max(1, (int)Math.round(frameH * scale));
    }
}

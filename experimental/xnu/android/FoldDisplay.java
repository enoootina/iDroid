// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

/** Use Android's current panel and the adapter's own supported @2x scales.
 * Keep the old profile on small panels or if the smaller frame would be cropped.
 */
final class FoldDisplay {
    static HostedDisplay.Plan choose(int[] panel, boolean reduced) {
        HostedDisplay.Plan base = HostedDisplay.plan(HostedDisplay.AUTO, HostedDisplay.ZOOM_AUTO,true,panel);
        if (!reduced || panel == null || panel[0] <= 0 || panel[1] <= 0) return base;
        int target = Math.min(panel[0],panel[1])>=1440 ? 125 : 100;
        HostedDisplay.Plan small = HostedDisplay.plan(HostedDisplay.AUTO,target,true,panel);
        if (small.pointsW<360 || small.pointsH<540 || small.frameW()>=base.frameW()
                || small.frameH()>=base.frameH()) return base;
        return small;
    }
}

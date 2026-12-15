# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply a minimal source overlay to the pinned ASoftware network controller."""
import hashlib
from pathlib import Path
import sys

DRIVER = "19832712da752b4ec82e0a1136d263f432a911b997afd0f66f7ca68e2c710789"
LOCAL = Path(__file__).resolve().parent


def integrate(source):
    if hashlib.sha256(source).hexdigest() != DRIVER:
        raise ValueError("unrecognized OneiOSWifi.cpp, check ASoftware revision before updating")
    code = source.decode()

    def edit(anchor, replacement):
        nonlocal code
        if code.count(anchor) != 1:
            raise ValueError("missing or ambiguous driver hook")
        code = code.replace(anchor, replacement)

    # Internal KPI prototypes, bsd/net/kpi_interface.h in XNU 12377.121.6.
    anchor = '#include <net/kpi_interface.h>'
    edit(anchor, anchor + """
#ifndef KERNEL_PRIVATE
extern "C" int ifnet_link_quality(ifnet_t);
extern "C" int ifnet_set_link_quality(ifnet_t, int);
#endif""")
    anchor = 'static void post_assoc_done() {'
    edit(anchor, (LOCAL / "Quality.inc").read_text() + "\n" + anchor)
    for action in ('if (gLink) gLink(true);', 'if (gLink) gLink(up);'):
        edit(action, action + '\n    refreshMetric();')
    edit('const bool was_up = gState == kStaUp;', '''const bool was_up = gState == kStaUp;
    gRssi = -127;''')
    anchor = 'if (lost) log("the host has no radio any more");'
    edit(anchor, anchor + '\n        if (!notify && !completes) refreshMetric();')
    edit('if (!oneios_wifi::gIf) oneios_wifi::gIf = getIfnet();', '''ifnet_t wifiDevice = getIfnet();
        IOLockLock(oneios_wifi::gLock);
        if (!oneios_wifi::gIf) oneios_wifi::gIf = wifiDevice;
        IOLockUnlock(oneios_wifi::gLock);''')
    edit('''oneios_wifi::gIf = interface->getIfnet();
        IOLockLock(oneios_wifi::gLock);''', '''ifnet_t wifiDevice = interface->getIfnet();
        IOLockLock(oneios_wifi::gLock);
        oneios_wifi::gIf = wifiDevice;
        oneios_wifi::metricEnabled = true;''')
    edit('        link(up);', '        link(up);\n        oneios_wifi::refreshMetric();')
    anchor = 'enabled = false; setLinkStatus(kIONetworkLinkValid, medium, 0);'
    edit(anchor, '''enabled = false;
        IOLockLock(oneios_wifi::gLock);
        oneios_wifi::metricEnabled = false;
        IOLockUnlock(oneios_wifi::gLock);
        setLinkStatus(kIONetworkLinkValid, medium, 0);
        oneios_wifi::refreshMetric();
       ''')
    return code


if __name__ == "__main__":
    path = Path(sys.argv[1]) / "kernel/hosted-patches/net/OneiOSWifi.cpp"
    path.write_text(integrate(path.read_bytes()))

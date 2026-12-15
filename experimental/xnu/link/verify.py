# SPDX-License-Identifier: GPL-3.0-or-later
"""Use the OnePlus pure function only as an oracle in a temporary directory."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from integrate import LOCAL, integrate

ref = Path(sys.argv[1]).read_bytes()
if hashlib.sha256(ref).hexdigest() != "0475ecc8585676499359b5223045efe9c4c015bd8c8bbc6136e4b80a88b57e57":
    raise ValueError("unrecognized OnePlus reference")
snippet = ref[ref.index(b"enum : int32_t { kLqmOff"):ref.index(b"\n}", ref.index(b"inline int32_t linkQuality("))+2]
driver = Path(sys.argv[2]).read_bytes()
result = integrate(driver)
assert result.count("refreshMetric();") == 5
for invalid in (b"",driver+b" ",result.encode()):
    try:
        integrate(invalid)
    except ValueError:
        continue
    raise AssertionError("unexpected driver accepted")
with tempfile.TemporaryDirectory() as work:
    Path(work,"reference.inc").write_bytes(snippet)
    # Compile real callbacks from the patched upstream file, not a second
    # implementation of the connection state machine. Only the two relevant
    # message types are needed. All generated fragments die with the test.
    def span(first, after):
        a = result.index(first)
        return result[a:result.index(after,a)]

    station = (span("static int linkMetric(", "static void post_assoc_done()") +
               span("static void link_changed(", "static void scan_timeout(") +
               span("static void joined()", "static void copy_bss(") +
               span("static void host_message(", "    case OW_BSS:") +
               span("    case OW_JOIN_RESULT:", "    default: break;") +
               "    default: break;\n    }\n}\n")
    Path(work,"station.inc").write_text(station)
    Path(work,"controller.inc").write_text(span("    IOReturn enable(", "    UInt32 outputPacket("))
    for src in ("test_quality.cpp","test_station.cpp"):
        exe = Path(work,"test")
        subprocess.run(["g++","-Wall","-Wextra","-Werror","-std=c++17","-pthread","-I",work,
                        LOCAL / src,"-o",exe],check=True)
        subprocess.run([exe],check=True,timeout=12)

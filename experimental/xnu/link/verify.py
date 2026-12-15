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
    exe = Path(work,"test")
    subprocess.run(["g++","-Wall","-Wextra","-Werror","-std=c++17","-pthread","-I",work,
                    LOCAL / "test_quality.cpp","-o",exe],check=True)
    subprocess.run([exe],check=True,timeout=12)

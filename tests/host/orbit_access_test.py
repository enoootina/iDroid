# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the actual ATTR_CMN_USERACCESS branch with synthetic metadata."""
from pathlib import Path
import subprocess
import sys
import tempfile

test = Path(__file__).resolve().with_name("orbit_access_test.cpp")
source = (test.parents[2] / "kernel/bsd_fs.cpp").read_text(encoding="utf-8")
start = source.index("      case 0x200000: ", source.index("Sys do_getattrlist("))
end = source.index("      case 0x400000:", start)
with tempfile.TemporaryDirectory() as tmp:
    target = Path(tmp) / "access.exe"
    (Path(tmp) / "orbit_access.inc").write_text(source[start:end], encoding="utf-8")
    compiler = sys.argv[1:] or ["c++"]
    subprocess.run([*compiler, "-std=c++20", "-I", tmp, str(test), "-o", str(target)], check=True)
    failed = subprocess.run([str(target)]).returncode
    print(f"ATTR_CMN_USERACCESS: {failed} failures in 11 cases")
    sys.exit(failed)

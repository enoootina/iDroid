# SPDX-License-Identifier: GPL-3.0-or-later
"""Backport the OneiOS host tool's Mach-O symbol classification.

Reference: akshaynexus/OneiOS cb9ca52, build_oneios_{hid,gpu,display}.rs.
The Linux compiler emits a separate local pointer slot alongside the
imported method. Only the method needs a binding. Preserve the compiler
output, all pointer slots and the checks on actual methods and vtables.
"""
from pathlib import Path
import sys

sources = Path(sys.argv[1]) / "kernel/tool/crates/oneios-kernel/src"


def change(module, before, after):
    path = sources / f"build_oneios_{module}.rs"
    code = path.read_text()
    if code.count(before) != 1:
        raise ValueError(f"{module} generator has changed")
    path.write_text(code.replace(before,after))


select = '.filter(|symbol| !(symbol.starts_with("l_") && symbol.ends_with(".ptrauth")))'
for module in ("hid", "display"):
    change(module, "object.undefined().filter(|name| name.contains(CLASS)",
           "object.undefined()"+select+".filter(|name| name.contains(CLASS)")
change("gpu", '.filter_map(|line| line.split_whitespace().last().map(str::to_string)).collect();',
       '.filter_map(|line| line.split_whitespace().last())'+select+'.map(str::to_string).collect();')

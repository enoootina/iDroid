# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the two-modifier computation on an emulated ARM CPU with fixed test keys."""
import argparse
from pathlib import Path
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import (
    UC_CPU_ARM64_MAX, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_LR,
)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("clang", help="path to the NDK aarch64-linux-android26-clang driver")
args = parser.parse_args()
cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
cpu.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
base = 0x100000
end = base + 0xff0
cpu.mem_map(base, 4096)
with tempfile.TemporaryDirectory() as work:
    obj_path = Path(work) / "probe.o"
    subprocess.run([args.clang, "-c", Path(__file__).with_name("qarma-lr.S"), "-o", obj_path], check=True)
    with obj_path.open("rb") as obj:
        elf = ELFFile(obj)
        cpu.mem_write(base, elf.get_section_by_name(".text").data())
        symbols = {s.name: base + s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}


# Independent single-modifier reference, using PACIA X0,X1 and PACIB X0,X1.
for offset, key, opcode in ((0x100, "a", 0xdac10020), (0x108, "b", 0xdac10420)):
    cpu.mem_write(base + offset, opcode.to_bytes(4, "little") + bytes.fromhex("c0035fd6"))
    symbols["single_" + key] = base + offset

# Public test fixtures for this virtual CPU only.
for half, value in enumerate((0x1122334455667788, 0x1234567890abcdef,
                              0x246813579abcdef0, 0xccdd001122334455)):
    cpu.cpr_write(3, 0, 2, 1, half, value)
# The model starts with pointer authentication trapped to its higher ELs.
hcr = (1 << 41) | (1 << 40) | (1 << 31)
scr = (1 << 17) | (1 << 16) | (1 << 10) | 1
for level, bits in ((4, hcr), (6, scr)):
    cpu.cpr_write(3, level, 1, 1, 0, cpu.cpr_read(3, level, 1, 1, 0) | bits)
sctlr = cpu.cpr_read(3, 0, 1, 0, 0)
cpu.cpr_write(3, 0, 1, 0, 0, sctlr | (1 << 31) | (1 << 30))

def run(name, address, sp, pc):
    for reg, value in ((UC_ARM64_REG_X0, address), (UC_ARM64_REG_X1, sp),
                       (UC_ARM64_REG_X2, pc), (UC_ARM64_REG_LR, end)):
        cpu.reg_write(reg, value)
    cpu.emu_start(symbols[name], end, count=8)
    return cpu.reg_read(UC_ARM64_REG_X0)

for key in ("a", "b"):
    address, sp, pc = 0x1000a4, 0x7123456780, 0x123abcde40
    signed = run("duo_sign_" + key, address, sp, pc)
    # SP contributes 0x12345678, and PC contributes 0x91d5e6f2.
    reference_modifier = 0x91d5e6f212345678
    assert signed == run("single_" + key, address, reference_modifier, 0)
    assert signed != address
    assert run("duo_verify_" + key, signed, sp, pc) == address
    for other_sp, other_pc in ((sp + 16, pc), (sp, pc + 32)):
        assert run("duo_verify_" + key, signed, other_sp, other_pc) != address
print("Both round trips and four mismatched-context cases passed.")

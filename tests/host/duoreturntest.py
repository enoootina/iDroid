#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run with NDK r29 CXX=aarch64-linux-android33-clang++ and Python unicorn, pyelftools."""

import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_CPU_ARM64_MAX,
)


KERNEL = Path(__file__).resolve().parents[2] / "kernel"
FRAME = struct.Struct("<33QBB?525x")
DATA = 0x1000000
STOP = DATA + 0xffc
HOST_SP = DATA + 0x4000
TARGET = 0x1800101a8
GUEST_SP = 0x16bdec9a0
OTHER, UNSUPPORTED, AUTHENTICATION_FAULT, RETURNED, GUARD_FAULT = range(5)
GUARD_DISABLED, GUARD_UNKNOWN, GUARD_CHECKED = range(3)
SIGNED_LR = 2  # SignResult::signed_lr

WRAPPER = """
#include "duo_return.h"
#include <stddef.h>
using namespace idroid::duo;
extern "C" { uint8_t test_keys_enabled = 1; }
namespace idroid::duo {
// The Linux thread feature query is the only substituted platform function.
bool return_keys_available() { return test_keys_enabled != 0; }
}
static_assert(sizeof(ReturnFrame) == 792 && offsetof(ReturnFrame, x) == 0 &&
              offsetof(ReturnFrame, sp) == 248 && offsetof(ReturnFrame, pc) == 256 &&
              offsetof(ReturnFrame, guarded_stack) == 264 && offsetof(ReturnFrame, btype) == 265 &&
              offsetof(ReturnFrame, host_pac_context) == 266);
static_assert(static_cast<unsigned>(GuardMode::disabled) == 0 &&
              static_cast<unsigned>(GuardMode::unknown) == 1 &&
              static_cast<unsigned>(GuardMode::checked) == 2);
extern "C" uint32_t duo_test_step(uint32_t insn, ReturnFrame *frame) {
    return static_cast<uint32_t>(step_qarma_return(insn, *frame));
}
extern "C" uint32_t duo_test_sign(uint32_t insn, ReturnFrame *frame) {
    return static_cast<uint32_t>(step_qarma_sign(insn, *frame));
}
"""

# The signer takes the two guest modifiers separately. Arm's ComputePAC2QARMA
# defines the combined modifier as site[36:5] concatenated with sp[35:4].
# Source labels below let the assembler encode the immediate independently
# of the production decoder. The continuation fixture is one synthetic ADD.
ASSEMBLY = """
.text
.global sign_ia, sign_ib, sign_site, imm_a, imm_b, reg_a, reg_b, unknown
.global imm_zero, max_site, imm_max, ordinary_a, ordinary_b, continuation
.global pac_a, pac_b, plain_pac_a, plain_pac_b
sign_ia:
    ubfx x1, x1, #4, #32
    ubfx x2, x2, #5, #32
    orr x1, x1, x2, lsl #32
    pacia x0, x1
    ret
sign_ib:
    ubfx x1, x1, #4, #32
    ubfx x2, x2, #5, #32
    orr x1, x1, x2, lsl #32
    pacib x0, x1
    ret
.p2align 5
pac_a: paciasppc
.p2align 5
pac_b: pacibsppc
plain_pac_a: paciasp
plain_pac_b: pacibsp
.p2align 5
sign_site:
.Lsign_site:
    nop
    .space 0x1bc
imm_a:  retaasppc .Lsign_site
imm_b:  retabsppc .Lsign_site
reg_a:  retaasppcr x17
reg_b:  retabsppcr x15
unknown: nop
ordinary_a: retaa
ordinary_b: retab
continuation: add x0, x0, #7
imm_zero:
.Lzero: retaasppc .Lzero
max_site:
.Lmax:
    .space (0xffff * 4)
imm_max: retabsppc .Lmax
"""


def build_and_load(cpu, directory):
    wrapper = directory / "wrapper.cpp"
    fixture = directory / "fixture.S"
    binary = directory / "fixture.elf"
    wrapper.write_text(WRAPPER)
    fixture.write_text(ASSEMBLY)
    compiler = os.environ.get("CXX", "aarch64-linux-android33-clang++")
    # Keep the actual function restricted to instructions available on older
    # CPUs. The separate assembler input needs PAUTH-LR only for opcode data.
    asm = directory / "fixture.o"
    subprocess.run([compiler, "-march=armv8.3-a+pauth-lr", "-c", fixture, "-o", asm], check=True)
    subprocess.run([
        compiler, "-std=c++20", "-O2", "-march=armv8.3-a", "-fptrauth-intrinsics",
        "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-nostdlib", "-static",
        "-Wl,--build-id=none,-Ttext=0x100000,-e,duo_test_step",
        "-I", KERNEL, wrapper, KERNEL / "duo_return.cpp", asm, "-o", binary,
    ], check=True)
    with binary.open("rb") as stream:
        elf = ELFFile(stream)
        loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
        first = min(seg["p_vaddr"] for seg in loads) & ~0xfff
        last = max(seg["p_vaddr"] + seg["p_memsz"] for seg in loads)
        cpu.mem_map(first, ((last + 0xfff) & ~0xfff) - first)
        for segment in loads:
            cpu.mem_write(segment["p_vaddr"], segment.data())
        return {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}


def configure_pauth(cpu):
    # Public fixture values set on a new, synthetic CPU. No device is opened.
    isar1 = cpu.cpr_read(3, 0, 0, 6, 1)
    if ((isar1 >> 4) & 0xff) != 1:
        raise RuntimeError("expected the Unicorn 2.1.4 QARMA5 fixture (APA=1, API=0)")
    for key, halves in ((0, (0x1234fedc7890a567, 0x77553311aa994422)),
                        (2, (0x5badc0ffee991122, 0x7ca1c001a55a55a0))):
        for half, value in enumerate(halves):
            cpu.cpr_write(3, 0, 2, 1, key + half, value)
    # Permit address authentication at EL1/EL0. Unicorn's "max" CPU exposes
    # controls at both EL2 and EL3, including the architectural execution state.
    for opc1, bits in ((4, (1 << 41) | (1 << 40) | (1 << 31)),
                       (6, (1 << 17) | (1 << 16) | (1 << 10) | 1)):
        cpu.cpr_write(3, opc1, 1, 1, 0, cpu.cpr_read(3, opc1, 1, 1, 0) | bits)
    sctlr = cpu.cpr_read(3, 0, 1, 0, 0)
    cpu.cpr_write(3, 0, 1, 0, 0, sctlr | (1 << 31) | (1 << 30))


class DuoReturnTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        cls.cpu.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
        with tempfile.TemporaryDirectory() as work:
            cls.symbol = build_and_load(cls.cpu, Path(work))
        cls.cpu.mem_map(DATA, 0x5000)
        cls.cpu.mem_map(TARGET & ~0xfff, 0x1000)
        marker = cls.cpu.mem_read(cls.symbol["continuation"], 4)
        cls.cpu.mem_write(TARGET, bytes(marker))
        cls.cpu.mem_protect(TARGET & ~0xfff, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        configure_pauth(cls.cpu)

    def call(self, symbol, *args):
        for register, value in zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2), args):
            self.cpu.reg_write(register, value)
        self.cpu.reg_write(UC_ARM64_REG_LR, STOP)
        self.cpu.reg_write(UC_ARM64_REG_SP, HOST_SP)
        self.cpu.emu_start(self.symbol[symbol], STOP, count=1000)
        self.assertEqual(self.cpu.reg_read(UC_ARM64_REG_PC), STOP, symbol)
        return self.cpu.reg_read(UC_ARM64_REG_X0)

    def check_step(self, label, frame, expected, new_pc=None, *, new_lr=None, signer=False):
        instruction = int.from_bytes(self.cpu.mem_read(self.symbol[label], 4), "little")
        self.cpu.mem_write(DATA, FRAME.pack(*frame))
        function = "duo_test_sign" if signer else "duo_test_step"
        self.assertEqual(self.call(function, instruction, DATA), expected)
        after = list(frame)
        if new_pc is not None:
            after[32] = new_pc
        if new_lr is not None:
            after[30] = new_lr
        self.assertEqual(bytes(self.cpu.mem_read(DATA, FRAME.size)), FRAME.pack(*after))

    def test_signing_and_matching_return(self):
        for label, fixture_key, ret, source_reg, wrong_ret, wrong_reg in (
            ("pac_a", "sign_ia", "reg_a", 17, "reg_b", 15),
            ("pac_b", "sign_ib", "reg_b", 15, "reg_a", 17),
        ):
            with self.subTest(op=label):
                pc = self.symbol[label] + 0x1560000000
                frame = [0x1000 + 16 * i for i in range(31)] + [GUEST_SP, pc, False, 0, True]
                frame[30] = TARGET
                reference = self.call(fixture_key, TARGET, GUEST_SP, pc)
                self.assertNotEqual(reference, TARGET)
                self.check_step(label, frame, SIGNED_LR, pc + 4, new_lr=reference, signer=True)
                signed = list(FRAME.unpack(bytes(self.cpu.mem_read(DATA, FRAME.size))))
                signed[source_reg] = pc
                signed[wrong_reg] = pc
                self.check_step(ret, signed, RETURNED, TARGET)
                self.check_step(wrong_ret, signed, AUTHENTICATION_FAULT)
                for field, bit in ((source_reg, 0x200), (31, 0x400), (30, 0x4000)):
                    changed = signed.copy()
                    changed[field] ^= bit
                    self.check_step(ret, changed, AUTHENTICATION_FAULT)

    def test_signing_guards(self):
        for label in ("pac_a", "pac_b"):
            pc = self.symbol[label] + 0x1560000000
            frame = [0] * 31 + [GUEST_SP, pc, GUARD_DISABLED, 0, True]
            frame[30] = TARGET
            for field, value in (
                (30, 0xfffffffc), (30, 0x1800000000), (30, TARGET + 2),
                (30, TARGET | (1 << 60)), (32, pc + 1), (32, 0xfffffffc),
                (33, GUARD_UNKNOWN), (33, 0xff), (34, 1), (34, 2), (34, 3), (34, 0xff), (35, False),
            ):
                with self.subTest(op=label, field=field, value=value):
                    changed = frame.copy()
                    changed[field] = value
                    self.check_step(label, changed, UNSUPPORTED, signer=True)
            self.cpu.mem_write(self.symbol["test_keys_enabled"], b"\x00")
            try:
                self.check_step(label, frame, UNSUPPORTED, signer=True)
            finally:
                self.cpu.mem_write(self.symbol["test_keys_enabled"], b"\x01")
        self.check_step("plain_pac_b", frame, UNSUPPORTED, signer=True)  # PACM unknown.
        for label in ("plain_pac_a", "reg_a", "reg_b", "unknown"):
            with self.subTest(op=label):
                self.check_step(label, frame, OTHER, signer=True)

    def test_return_encodings(self):
        for label, key, site_reg in (
            ("imm_a", "sign_ia", None), ("imm_b", "sign_ib", None),
            ("reg_a", "sign_ia", 17), ("reg_b", "sign_ib", 15),
        ):
            # Use high guest address bits as well as a nontrivial immediate.
            relocation = 0x1560000000
            site = self.symbol["sign_site"] + relocation
            pc = self.symbol[label] + relocation
            frame = [0x1000 + 16 * i for i in range(31)] + [GUEST_SP, pc, False, 0, True]
            if site_reg is not None:
                frame[site_reg] = site
            frame[30] = self.call(key, TARGET, GUEST_SP, site)
            self.assertNotEqual(frame[30], TARGET, "fixture key must be active")
            with self.subTest(op=label, case="valid"):
                self.check_step(label, frame, RETURNED, TARGET)
            with self.subTest(op=label, case="key gate denied"):
                self.cpu.mem_write(self.symbol["test_keys_enabled"], b"\x00")
                try:
                    self.check_step(label, frame, UNSUPPORTED)
                finally:
                    self.cpu.mem_write(self.symbol["test_keys_enabled"], b"\x01")
            for case, target in (("below guest", 0xfffffffc), ("guest end", 0x1800000000),
                                 ("misaligned", TARGET + 2)):
                with self.subTest(op=label, case=case):
                    changed = frame.copy()
                    changed[30] = self.call(key, target, GUEST_SP, site)
                    self.check_step(label, changed, UNSUPPORTED)
            if site_reg is not None:
                # The signing site is in xM; the LR remains valid when the
                # instruction-fetch PC changes. Rejection must come from PC.
                for case, bad_pc in (("unaligned PC", pc + 1), ("PC below guest", 0xfffffffc)):
                    with self.subTest(op=label, case=case):
                        changed = frame.copy()
                        changed[32] = bad_pc
                        self.check_step(label, changed, UNSUPPORTED)
            wrong_key = "sign_ib" if key == "sign_ia" else "sign_ia"
            source_field = 32 if site_reg is None else site_reg
            for case, field, value, expected in (
                ("target", 30, frame[30] ^ 0x4000, AUTHENTICATION_FAULT),
                ("stack", 31, GUEST_SP ^ 0x400, AUTHENTICATION_FAULT),
                ("source", source_field, frame[source_field] + 0x200, AUTHENTICATION_FAULT),
                ("key", 30, self.call(wrong_key, TARGET, GUEST_SP, site), AUTHENTICATION_FAULT),
                ("unknown guard policy", 33, GUARD_UNKNOWN, UNSUPPORTED),
                ("required guard not supplied", 33, GUARD_CHECKED, UNSUPPORTED),
                ("invalid guard policy", 33, 0xff, UNSUPPORTED),
                ("BTYPE 1", 34, 1, UNSUPPORTED),
                ("BTYPE 2", 34, 2, UNSUPPORTED),
                ("BTYPE 3", 34, 3, UNSUPPORTED),
                ("different PAC context", 35, False, UNSUPPORTED),
            ):
                with self.subTest(op=label, case=case):
                    changed = frame.copy()
                    changed[field] = value
                    self.check_step(label, changed, expected)

    def test_unrelated_and_ordinary_returns(self):
        for label, expected in (("unknown", OTHER), ("ordinary_a", UNSUPPORTED),
                                ("ordinary_b", UNSUPPORTED)):
            with self.subTest(op=label):
                self.check_step(label, [0] * 31 + [GUEST_SP, 0x180000000, False, 0, True], expected)

    def test_immediate_limits(self):
        for label, signing_label, key, imm in (
            ("imm_zero", "imm_zero", "sign_ia", 0), ("imm_max", "max_site", "sign_ib", 0xffff),
        ):
            with self.subTest(op=label):
                site = self.symbol[signing_label] + 0x123000000
                pc = self.symbol[label] + 0x123000000
                self.assertEqual(pc - site, imm * 4)
                frame = [0] * 31 + [GUEST_SP, pc, False, 0, True]
                frame[30] = self.call(key, TARGET, GUEST_SP, site)
                self.check_step(label, frame, RETURNED, TARGET)

    def test_fetch_after_accepted_return(self):
        site = self.symbol["sign_site"] + 0x123000000
        frame = [0] * 31 + [GUEST_SP, self.symbol["reg_a"] + 0x123000000, False, 0, True]
        frame[17], frame[30], frame[0] = site, self.call("sign_ia", TARGET, GUEST_SP, site), 35
        self.check_step("reg_a", frame, RETURNED, TARGET)
        saved = FRAME.unpack(bytes(self.cpu.mem_read(DATA, FRAME.size)))
        self.cpu.reg_write(UC_ARM64_REG_X0, saved[0])
        self.cpu.emu_start(saved[32], saved[32] + 4, count=1)
        self.assertEqual(self.cpu.reg_read(UC_ARM64_REG_X0), 42)
        self.assertEqual(self.cpu.reg_read(UC_ARM64_REG_PC), saved[32] + 4)


if __name__ == "__main__":
    unittest.main()

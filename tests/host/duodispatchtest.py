#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic ARM64 instruction-fetch tests. Uses the same NDK/Python setup as duoreturntest."""

import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0

import duoreturntest as fixture


BASE = 0x101003000
WRAPPER = """
#include "duo_dispatch.h"
#include <cstring>
#include <new>
using namespace idroid::duo;
extern "C" {
  ReturnFrame test_frame;
  uint32_t guest_words[96];
  uint32_t fetch_count, word_count, cancel_after;
  uint32_t access_mode, access_count, retired_count;
  uint64_t retired_pc[64];
  unsigned char initial_stack[64];
  char diagnostic[256];
}
namespace idroid::duo {
bool return_keys_available() { return true; }
}
// No Linux services run inside Unicorn. The real libc++ string uses this
// bounded scratch allocator, reset only between independent test calls.
alignas(16) static unsigned char heap[32768];
static size_t used;
void* operator new(size_t size) {
    size = (size + 15) & ~size_t{15};
    if (size > sizeof(heap) - used) __builtin_trap();
    void* out = heap + used;
    used += size;
    return out;
}
void operator delete(void*) noexcept {}
void operator delete(void*, size_t) noexcept {}
// Android's optimized memcpy selects a CPU implementation during Bionic
// startup. No Android process is started in this isolated test.
extern "C" __attribute__((optnone)) size_t __wrap_strlen(const char* src) {
    size_t n = 0;
    while (src[n]) ++n;
    return n;
}
extern "C" __attribute__((optnone)) void* __wrap_memcpy(void* dst, const void* src, size_t n) {
    auto* out = static_cast<unsigned char*>(dst);
    auto* in = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) out[i] = in[i];
    return dst;
}
extern "C" __attribute__((optnone)) void* __wrap_memmove(void* dst, const void* src, size_t n) {
    auto* out = static_cast<unsigned char*>(dst);
    auto* in = static_cast<const unsigned char*>(src);
    if (out < in) return __wrap_memcpy(dst, src, n);
    while (n) { --n; out[n] = in[n]; }
    return dst;
}

static bool fetch(void*, uint64_t pc, uint32_t& word, std::string& error) {
    ++fetch_count;
    if (cancel_after && fetch_count > cancel_after) {
        error = "cancelled";
        return false;
    }
    constexpr uint64_t base = 0x101003000ull;
    if (pc < base || (pc - base) / 4 >= word_count) {
        error = "not executable";
        return false;
    }
    word = guest_words[(pc - base) / 4];
    return true;
}
static bool memory(void*, uint64_t address, void* bytes, size_t count, bool write, std::string& error) {
    ++access_count;
    constexpr uint64_t lo = 0x16bdec9a0;
    if (address < lo || address - lo > sizeof(initial_stack) ||
        count > sizeof(initial_stack) - (address - lo)) {
        error = "outside stack";
        return false;
    }
    if (write && access_mode == 2) {
        error = "read only";
        return false;
    }
    auto* slot = initial_stack + (address - lo);
    if (write) memcpy(slot, bytes, count);
    else memcpy(bytes, slot, count);
    return true;
}
static void retired(void*, uint64_t pc) {
    if (retired_count < 64) retired_pc[retired_count++] = pc;
}
extern "C" uint32_t dispatch_test() {
    used = fetch_count = access_count = retired_count = 0;
    std::string error;
    bool ok = run_bootstrap(test_frame, nullptr, fetch, error, access_mode ? memory : nullptr, retired);
    auto n = error.copy(diagnostic, sizeof(diagnostic) - 1);
    diagnostic[n] = 0;
    return ok;
}
int main() { __builtin_trap(); }  // Unicorn enters dispatch_test directly.
"""

PROGRAM = """
.text
.global begin, signed_ret, denied_ret, bl_start, bl_target, marker, end
begin:
    mov x2, sp
    mov x3, x2
    add x4, x3, #12
    sub w5, w4, #1, lsl #12
    mov sp, x4
    mov w6, w3
    mov x7, xzr
    adr x8, begin
    adrp x9, .+4096
    b forward
back:
    b complete
forward:
    b back
complete:
    nop
    brk #0
signed_ret: retaasppcr x17
denied_ret: retabsppcr x15
bl_start: bl bl_target
    brk #0
bl_target: add x0, x0, #7
marker: brk #0
end:
.global stop_hint, stop_flags, guarded_nop, loop, ordinary_ret
stop_hint: paciasp
stop_flags: adds x1, x1, #2
guarded_nop: nop
loop: b loop
ordinary_ret: retaa
.global kernelargs, after_stack, stack_load, stack_store, program_end
kernelargs:
    ldr x0, [sp]
    ldr w1, [sp, #8]
    str x0, [sp, #16]
    str w1, [sp, #24]
    str xzr, [sp, #32]
    ldr xzr, [sp, #40]
after_stack: brk #0
stack_load: ldr x11, [x10, #8]
    brk #0
stack_store: str x11, [x10, #8]
    brk #0
.global pair_frame, pair_frame_end, pair_words, pair_words_end, pair_pop, pair_push
pair_frame:
    stp x29, x30, [sp, #-16]!
    mov x11, sp
    mov x29, xzr
    mov x30, xzr
    ldp x29, x30, [sp], #16
pair_frame_end: brk #0
pair_words:
    stp w17, wzr, [x10, #-4]
    ldp w20, w21, [x10, #-4]
    ldp wzr, w22, [x10], #-8
pair_words_end: brk #0
pair_pop: ldp x0, x1, [x10], #16
    brk #0
pair_push: stp x0, x1, [x10, #-16]!
    brk #0
.global pair_nontemporal, pair_simd, pair_signed
pair_nontemporal: stnp x0, x1, [sp]
pair_simd: ldp d0, d1, [sp]
pair_signed: ldpsw x0, x1, [sp]
.global call_signed_frame, after_signed_call, signed_frame, signed_frame_return
call_signed_frame:
    bl signed_frame
after_signed_call: brk #0
signed_frame:
.Lsign_frame:
    pacibsppc
    stp x29, x30, [sp, #-16]!
    mov x30, xzr
    ldp x29, x30, [sp], #16
signed_frame_return: retabsppc .Lsign_frame
program_end:
"""


def build(cpu, tmp):
    wrapper, guest, asm = tmp / "test.cpp", tmp / "program.S", tmp / "reference.o"
    wrapper.write_text(WRAPPER)
    guest.write_text(fixture.ASSEMBLY + PROGRAM)
    compiler = os.environ.get("CXX", "aarch64-linux-android33-clang++")
    subprocess.run([compiler, "-march=armv8.3-a+pauth-lr", "-c", guest, "-o", asm], check=True)
    output = tmp / "test.elf"
    subprocess.run([
        compiler, "-std=c++20", "-O2", "-fno-exceptions", "-fno-rtti", "-fno-stack-protector",
        "-march=armv8.3-a", "-fptrauth-intrinsics", "-static", "-ffunction-sections",
        "-Wl,--gc-sections,-u,begin,-Ttext=0x100000,-e,dispatch_test", "-I", fixture.KERNEL, wrapper, asm,
        "-Wl,--wrap=memcpy,--wrap=memmove,--wrap=strlen",
        fixture.KERNEL / "duo_dispatch.cpp", fixture.KERNEL / "duo_return.cpp", "-o", output,
    ], check=True)
    with output.open("rb") as stream:
        elf = ELFFile(stream)
        loads = [seg for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
        first = min(seg["p_vaddr"] for seg in loads) & ~0xfff
        last = max(seg["p_vaddr"] + seg["p_memsz"] for seg in loads)
        cpu.mem_map(first, ((last + 0xfff) & ~0xfff) - first)
        for seg in loads:
            cpu.mem_write(seg["p_vaddr"], seg.data())
        return {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}


class DispatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        cls.cpu.ctl_set_cpu_model(fixture.UC_CPU_ARM64_MAX)
        with tempfile.TemporaryDirectory() as work:
            cls.symbol = build(cls.cpu, Path(work))
        cls.cpu.mem_map(fixture.DATA, 0x5000)
        fixture.configure_pauth(cls.cpu)
        start = cls.symbol["begin"]
        cls.program = bytes(cls.cpu.mem_read(start, cls.symbol["program_end"] - start))
        assert len(cls.program) <= 96 * 4
        cls.cpu.mem_write(cls.symbol["guest_words"], cls.program)

    def call(self, name, *args):
        for reg, value in zip((UC_ARM64_REG_X0, fixture.UC_ARM64_REG_X1, fixture.UC_ARM64_REG_X2), args):
            self.cpu.reg_write(reg, value)
        self.cpu.reg_write(UC_ARM64_REG_LR, fixture.STOP)
        self.cpu.reg_write(UC_ARM64_REG_SP, fixture.HOST_SP)
        self.cpu.emu_start(self.symbol[name], fixture.STOP, count=200000)
        self.assertEqual(self.cpu.reg_read(UC_ARM64_REG_PC), fixture.STOP, name)
        return self.cpu.reg_read(UC_ARM64_REG_X0)

    def addr(self, label):
        return BASE + self.symbol[label] - self.symbol["begin"]

    def frame(self, label):
        return [0x100 + i for i in range(31)] + [fixture.GUEST_SP, self.addr(label), False, 0, True]

    def run_guest(self, frame, length=None, cancel=0, access=0):
        self.cpu.mem_write(self.symbol["test_frame"], fixture.FRAME.pack(*frame))
        count = len(self.program) // 4 if length is None else length
        self.cpu.mem_write(self.symbol["word_count"], struct.pack("<I", count))
        self.cpu.mem_write(self.symbol["cancel_after"], struct.pack("<I", cancel))
        self.cpu.mem_write(self.symbol["access_mode"], struct.pack("<I", access))
        self.assertEqual(self.call("dispatch_test"), 0)
        saved = list(fixture.FRAME.unpack(self.cpu.mem_read(self.symbol["test_frame"], fixture.FRAME.size)))
        error = bytes(self.cpu.mem_read(self.symbol["diagnostic"], 256)).split(b"\0")[0].decode()
        return saved, error

    def retirements(self):
        n = struct.unpack("<I", self.cpu.mem_read(self.symbol["retired_count"], 4))[0]
        if not n:
            return []
        return list(struct.unpack(f"<{n}Q", self.cpu.mem_read(self.symbol["retired_pc"], 8 * n)))

    def test_arithmetic_and_branches(self):
        frame = self.frame("begin")
        saved, error = self.run_guest(frame)
        self.assertEqual(saved[2:10], [
            frame[31], frame[31], frame[31] + 12, (frame[31] + 12 - 4096) & 0xffffffff,
            frame[31] & 0xffffffff, 0, BASE, (BASE & ~0xfff) + 4096,
        ])
        self.assertEqual(saved[31], frame[31] + 12)
        self.assertIn("unsupported instruction", error)
        self.assertEqual(saved[32], self.addr("signed_ret") - 4)

    def test_link(self):
        frame = self.frame("bl_start")
        saved, error = self.run_guest(frame)
        self.assertEqual(saved[0], frame[0] + 7)
        self.assertEqual(saved[30], frame[32] + 4)
        self.assertEqual(saved[32], self.addr("marker"))
        self.assertIn(hex(saved[32]), error)
        self.assertIn("0xd4200000", error)
        for case in ("GCS", "nonexec"):
            with self.subTest(case=case):
                initial = frame.copy()
                initial[33] = case == "GCS"
                limit = (self.addr("bl_target") - BASE) // 4 if case == "nonexec" else None
                saved, error = self.run_guest(initial, limit)
                self.assertEqual(saved, initial)
                self.assertIn("guarded" if case == "GCS" else "not executable", error)

    def test_authenticated_returns(self):
        for label, signer, reg in (("signed_ret", "sign_ia", 17), ("denied_ret", "sign_ib", 15)):
            for case in ("accepted", "bad signature", "nonexec", "context"):
                with self.subTest(label=label, case=case):
                    frame = self.frame(label)
                    frame[reg] = BASE
                    frame[30] = self.call(signer, self.addr("bl_target"), frame[31], frame[reg])
                    frame[35] = case != "context"
                    if case == "bad signature":
                        frame[30] ^= 0x200
                    limit = (self.addr("bl_target") - BASE) // 4 if case == "nonexec" else None
                    saved, error = self.run_guest(frame, limit)
                    expected = frame.copy()
                    if case == "accepted":
                        expected[0] += 7
                        expected[32] = self.addr("marker")
                    self.assertEqual(self.retirements(), [frame[32], self.addr("bl_target")]
                                     if case == "accepted" else [])
                    self.assertEqual(saved, expected)
                    self.assertIn({"accepted": "unsupported instruction", "bad signature": "fault",
                                   "context": "unsupported authenticated", "nonexec": "not executable"}[case], error)

    def test_signed_call_frame(self):
        frame = self.frame("call_signed_frame")
        frame[31] = fixture.GUEST_SP + 32
        after = self.addr("after_signed_call")
        signer = self.addr("signed_frame")
        saved, error = self.run_guest(frame, access=1)
        expected = frame.copy()
        expected[30] = self.call("sign_ib", after, frame[31], signer)
        expected[32] = after
        self.assertEqual(saved, expected)
        self.assertIn("0xd4200000", error)
        self.assertEqual(self.retirements(),
                         [frame[32], *range(signer, self.addr("signed_frame_return") + 4, 4)])
        spilled = self.cpu.mem_read(self.symbol["initial_stack"] + 16, 16)
        self.assertEqual(struct.unpack("<QQ", spilled), (frame[29], expected[30]))

        # A signing instruction at an otherwise valid executable address must
        # still stop before touching LR when the guest PAC context is unknown.
        frame[32], frame[30], frame[35] = signer, after, False
        saved, error = self.run_guest(frame, access=1)
        self.assertEqual(saved, frame)
        self.assertEqual(self.retirements(), [])
        self.assertIn("signing context", error)

    def test_fail_closed(self):
        for label, btype, why in (("stop_hint", 0, "unsupported instruction"),
                                  ("ordinary_ret", 0, "unsupported authenticated"),
                                  ("stop_flags", 0, "unsupported instruction"),
                                  ("guarded_nop", 2, "branch-target"), ("loop", 0, "cancelled")):
            with self.subTest(label=label):
                frame = self.frame(label)
                frame[34] = btype
                saved, error = self.run_guest(frame, cancel=4)
                self.assertEqual(frame, saved)
                self.assertIn(why, error)

    def test_instruction_fetch_errors(self):
        for pc in (BASE, BASE + 2, 0xfffffffc):
            with self.subTest(pc=pc):
                frame = self.frame("begin")
                frame[32] = pc
                saved, error = self.run_guest(frame, length=0)
                self.assertEqual(saved, frame)
                self.assertEqual(self.retirements(), [])
                self.assertIn(hex(pc), error)
                self.assertIn("opcode unavailable", error)
        frame = self.frame("begin")
        saved, error = self.run_guest(frame, length=1)
        expected = frame.copy()
        expected[2], expected[32] = frame[31], BASE + 4
        self.assertEqual(saved, expected)
        self.assertEqual(self.retirements(), [BASE])
        self.assertIn(hex(BASE + 4), error)
        self.assertIn("after PC " + hex(BASE), error)

    def test_stack_kernel_args(self):
        # Two synthetic KernelArgs words. Padding stays nonzero to catch
        # oversized stores and incorrect extension of 32-bit loads.
        original = bytearray(range(64))
        struct.pack_into("<QI", original, 0, 0x100000008, 0xaffeff01)
        self.cpu.mem_write(self.symbol["initial_stack"], bytes(original))
        frame = self.frame("kernelargs")
        saved, error = self.run_guest(frame, access=1)
        expected = frame.copy()
        expected[0], expected[1], expected[32] = 0x100000008, 0xaffeff01, self.addr("after_stack")
        self.assertEqual(saved, expected)
        self.assertIn("unsupported instruction", error)
        struct.pack_into("<QI", original, 16, expected[0], expected[1])
        struct.pack_into("<Q", original, 32, 0)
        self.assertEqual(bytes(self.cpu.mem_read(self.symbol["initial_stack"], 64)), original)
        self.assertEqual(self.retirements(), list(range(frame[32], expected[32], 4)))
        self.assertEqual(bytes(self.cpu.mem_read(self.symbol["access_count"], 4)), struct.pack("<I", 6))

    def test_stack_faults(self):
        sp = fixture.GUEST_SP
        for label, base, mode, reason, calls in (
            ("kernelargs", sp + 8, 1, "misaligned stack", 0),
            ("stack_load", sp + 1, 1, "unaligned", 0),
            ("stack_store", (1 << 64) - 8, 1, "overflow", 0),
            ("stack_load", 0xffffffc0, 1, "invalid data address", 0),
            ("stack_store", sp + 56, 1, "outside stack", 1),
            ("stack_store", sp, 2, "read only", 1),
            ("stack_load", sp, 0, "no guest data mapping", 0),
        ):
            with self.subTest(case=reason):
                original = bytes(range(64))
                self.cpu.mem_write(self.symbol["initial_stack"], original)
                frame = self.frame(label)
                frame[31 if label == "kernelargs" else 10] = base
                saved, error = self.run_guest(frame, access=mode)
                self.assertEqual(saved, frame)
                self.assertIn(reason, error)
                self.assertEqual(self.retirements(), [])
                self.assertEqual(bytes(self.cpu.mem_read(self.symbol["initial_stack"], 64)), original)
                self.assertEqual(bytes(self.cpu.mem_read(self.symbol["access_count"], 4)),
                                 struct.pack("<I", calls))

    def test_pair_frame_save_restore(self):
        frame = self.frame("pair_frame")
        frame[31] += 48
        frame[29], frame[30] = 0xffeeddcc44332211, 0x87654321a5a55a5a
        original = bytearray(range(64))
        stack = self.symbol["initial_stack"]
        self.cpu.mem_write(stack, bytes(original))
        saved, error = self.run_guest(frame, access=1)
        expected = frame.copy()
        expected[11], expected[32] = frame[31] - 16, self.addr("pair_frame_end")
        self.assertEqual(saved, expected)
        self.assertIn("0xd4200000", error)
        struct.pack_into("<QQ", original, 32, frame[29], frame[30])
        self.assertEqual(self.cpu.mem_read(stack, 64), original)
        self.assertEqual(self.retirements(), list(range(frame[32], expected[32], 4)))
        self.assertEqual(self.cpu.mem_read(self.symbol["access_count"], 4), struct.pack("<I", 2))

    def test_pair_words_and_zero_register(self):
        frame = self.frame("pair_words")
        frame[10], frame[17] = fixture.GUEST_SP + 8, 0x11122233abcdef01
        frame[20:23] = [0xffffffffffffffff] * 3
        original = bytearray(range(64))
        stack = self.symbol["initial_stack"]
        self.cpu.mem_write(stack, bytes(original))
        saved, error = self.run_guest(frame, access=1)
        struct.pack_into("<II", original, 4, frame[17] & 0xffffffff, 0)
        expected = frame.copy()
        expected[10], expected[32] = fixture.GUEST_SP, self.addr("pair_words_end")
        expected[20:23] = [0xabcdef01, 0, struct.unpack_from("<I", original, 12)[0]]
        self.assertEqual(saved, expected)
        self.assertIn("0xd4200000", error)
        self.assertEqual(self.cpu.mem_read(stack, 64), original)
        self.assertEqual(self.cpu.mem_read(self.symbol["access_count"], 4), struct.pack("<I", 3))

    def test_pair_faults_are_transactional(self):
        sp = fixture.GUEST_SP
        for label, base, mode, reason, calls in (
            ("pair_frame", sp + 24, 1, "misaligned stack", 0),
            ("pair_push", 8, 1, "overflow", 0),
            ("pair_pop", (1 << 64) - 8, 1, "overflow", 0),
            ("pair_pop", sp + 4, 1, "unaligned", 0),
            ("pair_pop", sp + 56, 1, "outside stack", 1),
            ("pair_push", sp + 72, 1, "outside stack", 1),
            ("pair_push", sp + 16, 2, "read only", 1),
            ("pair_pop", sp, 0, "no guest data mapping", 0),
        ):
            with self.subTest(label=label, base=base, mode=mode):
                original = bytes(range(64))
                stack = self.symbol["initial_stack"]
                self.cpu.mem_write(stack, original)
                frame = self.frame(label)
                frame[31 if label == "pair_frame" else 10] = base
                saved, error = self.run_guest(frame, access=mode)
                self.assertEqual(saved, frame)
                self.assertIn(reason, error)
                self.assertEqual(self.retirements(), [])
                self.assertEqual(self.cpu.mem_read(stack, 64), original)
                self.assertEqual(self.cpu.mem_read(self.symbol["access_count"], 4), struct.pack("<I", calls))

    def test_pair_encoding_boundaries(self):
        for label in ("pair_nontemporal", "pair_simd", "pair_signed"):
            with self.subTest(label=label):
                frame = self.frame(label)
                saved, error = self.run_guest(frame, access=1)
                self.assertEqual(saved, frame)
                self.assertIn("unsupported instruction", error)
                self.assertEqual(self.retirements(), [])
                self.assertEqual(self.cpu.mem_read(self.symbol["access_count"], 4), bytes(4))
        # Assemblers reject constrained-unpredictable operands. Change a single
        # register field in an otherwise assembler-produced instruction.
        for label, shift, reg in (("pair_pop", 5, 0), ("pair_push", 5, 1), ("pair_pop", 10, 0)):
            with self.subTest(label=label, shift=shift):
                offset = self.addr(label) - BASE
                slot = self.symbol["guest_words"] + offset
                original = self.program[offset:offset + 4]
                word = (int.from_bytes(original, "little") & ~(31 << shift)) | (reg << shift)
                self.cpu.mem_write(slot, struct.pack("<I", word))
                try:
                    frame = self.frame(label)
                    saved, error = self.run_guest(frame, access=1)
                    self.assertEqual(saved, frame)
                    self.assertIn("overlapping pair registers", error)
                    self.assertEqual(self.retirements(), [])
                    self.assertEqual(self.cpu.mem_read(self.symbol["access_count"], 4), bytes(4))
                finally:
                    self.cpu.mem_write(slot, original)


if __name__ == "__main__":
    unittest.main()

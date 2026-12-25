#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Differential A64 SIMD instruction test. Requires a C++20 compiler and Unicorn 2."""
import ctypes as c
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as arm

KERNEL = Path(__file__).resolve().parents[2] / "kernel"
BASE = 0x104000000
CODE = 0x10000
WRAPPER = """
#include "duo_simd.h"
#include <cstring>
using namespace idroid::duo;
extern "C" {
ReturnFrame frame;
uint8_t ram[4096];
int step(uint32_t w) {
    std::string err;
    return int(step_simd(w, frame, nullptr,
        [](void*, uint64_t address, void* data, size_t count, bool write, std::string&) {
            uint64_t off = address - 0x104000000ull;
            if (off > sizeof(ram) || count > sizeof(ram) - off) return false;
            if (write) std::memcpy(ram + off, data, count);
            else std::memcpy(data, ram + off, count);
            return true;
        }, err));
}
void set_gp(unsigned n,uint64_t value) { (n == 31 ? frame.sp : frame.x[n]) = value; }
uint64_t get_gp(unsigned n) { return n == 31 ? frame.sp : frame.x[n]; }
uint8_t* vec(unsigned n) { return frame.v[n].data(); }
}
"""


class SimdTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as work:
            cpp = Path(work) / "simd.cpp"
            cpp.write_text(WRAPPER)
            lib = Path(work) / "simd.so"
            subprocess.run(["c++", "-shared", "-fPIC", "-std=c++20", "-O2", "-I", str(KERNEL),
                            str(cpp), str(KERNEL / "duo_simd.cpp"), "-o", str(lib)], check=True)
            cls.lib = c.CDLL(str(lib))
        cls.lib.step.argtypes = [c.c_uint32]
        cls.lib.set_gp.argtypes = [c.c_uint, c.c_uint64]
        cls.lib.get_gp.restype = c.c_uint64
        cls.lib.vec.restype = c.c_void_p
        cls.mem = (c.c_uint8 * 4096).in_dll(cls.lib, "ram")
        cls.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        cls.cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
        cls.cpu.mem_map(BASE, 4096)
        cls.cpu.mem_map(CODE, 4096)
        cls.initial = bytes(range(256)) * 16
        cls.regs = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)] + [arm.UC_ARM64_REG_SP]

    def compare(self, w):
        cpu = self.cpu
        c.memmove(self.mem, self.initial, 4096)
        cpu.mem_write(BASE, self.initial)
        for n in range(32):
            val = {5: 3, 6: 0xfffffffffffffffd, 9: BASE + 17, 31: BASE + 128}.get(n, n + 34)
            self.lib.set_gp(n, val)
            cpu.reg_write(self.regs[n], val)
            data = self.initial[n * 7:n * 7 + 16]
            c.memmove(self.lib.vec(n), data, 16)
            cpu.reg_write(arm.UC_ARM64_REG_Q0 + n, int.from_bytes(data, "little"))
        cpu.mem_write(CODE, struct.pack("<I", w))
        cpu.ctl_remove_cache(CODE, CODE + 4)
        cpu.emu_start(CODE, CODE + 4, count=1)
        self.assertEqual(self.lib.step(w), 1, hex(w))
        for n in range(32):
            self.assertEqual(self.lib.get_gp(n), cpu.reg_read(self.regs[n]), (hex(w), n))
            self.assertEqual(int.from_bytes(c.string_at(self.lib.vec(n), 16), "little"),
                             cpu.reg_read(arm.UC_ARM64_REG_Q0 + n), (hex(w), n))
        self.assertEqual(bytes(self.mem), bytes(cpu.mem_read(BASE, 4096)), hex(w))

    def test_load_store(self):
        for size in range(5):
            for load in (0, 1):
                op = ((size & 3) << 30) | ((size >> 2) << 23) | (load << 22) | 31
                self.compare(op | 0x3d000000 | (3 << 10) | (9 << 5))
                for mode in (0, 1, 3):
                    self.compare(op | 0x3c000000 | (509 << 12) | (mode << 10) | (9 << 5))
                for ext in (2, 3, 6, 7):
                    for shift in (0, 1):
                        rm = 5 if ext == 2 else 6
                        self.compare(op | 0x3c200800 | (rm << 16) | (ext << 13) | (shift << 12) | (31 << 5))
        self.compare(0xfd44b520)

    def test_pair(self):
        for size in range(3):
            for mode in (1, 2, 3):
                for load in (0, 1):
                    # GPR and SIMD register numbers can overlap across files.
                    self.compare(0x2c000000 | (size << 30) | (mode << 23) | (load << 22) |
                                 (2 << 15) | (31 << 10) | (9 << 5) | 9)

    def test_moves(self):
        for w in (0x4f002642, 0x4f01a683, 0x0f00d642, 0x6f05e541, 0x2f05e541,
                  0x4f00e5e2, 0x4e040ca1, 0x4e180462, 0x5e180461, 0x4ea61ca4,
                  0x4f013424, 0x1ee04041, 0x1e204041, 0x1e604041, 0x1e3f1001,
                  0x1ee21001, 0x1e641001, 0x6f03f603, 0x4f03f603, 0x4f03fe03,
                  0x1e260041, 0x1e270041, 0x9e660041, 0x9e670041, 0x9eae0041,
                  0x9eaf0041, 0x1ee70041, 0x1ee60041, 0x9ee70041, 0x9ee60041):
            self.compare(w)

    def test_fault_before_writeback(self):
        for w in (0xadff0be1, 0xadbf0be1):  # pre-index load/store of two Q registers
            for sp in (BASE + 16, BASE + 49):
                self.lib.set_gp(31, sp)
                regs = [c.string_at(self.lib.vec(n), 16) for n in (1, 2)]
                memory = bytes(self.mem)
                self.assertEqual(self.lib.step(w), 2)
                self.assertEqual(self.lib.get_gp(31), sp)
                self.assertEqual(regs, [c.string_at(self.lib.vec(n), 16) for n in (1, 2)])
                self.assertEqual(memory, bytes(self.mem))


if __name__ == "__main__":
    unittest.main()

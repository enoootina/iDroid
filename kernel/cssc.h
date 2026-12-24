// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <bit>
#include <cstdint>
#include <type_traits>

// A64 scalar CSSC instructions, using the Arm A64 ISA register and immediate
// encodings. Each instruction preserves NZCV. Register 31 denotes ZR.
namespace idroid::cssc {

template <typename UInt> inline UInt minmax(unsigned op, UInt a, UInt b) {
  using Signed = std::make_signed_t<UInt>;
  const bool less = (op & 1) ? a < b : std::bit_cast<Signed>(a) < std::bit_cast<Signed>(b);
  const bool minimum = (op & 2) != 0;
  return (minimum == less) ? a : b;
}

template <typename UInt, typename Regs>
inline bool execute_width(uint32_t insn, Regs& regs) {
  auto read = [&](unsigned r) -> UInt { return r == 31 ? 0 : static_cast<UInt>(regs[r]); };
  const UInt a = read((insn >> 5) & 31);
  UInt value;
  switch (insn & 0x7ffffc00u) {
    case 0x5ac01800: value = std::countr_zero(a); break;
    case 0x5ac01c00: value = std::popcount(a); break;
    case 0x5ac02000:
      value = (a >> (sizeof(UInt) * 8 - 1)) ? UInt(0) - a : a;
      break;
    default:
      if ((insn & 0x7fe0f000u) == 0x1ac06000u) {
        value = minmax((insn >> 10) & 3, a, read((insn >> 16) & 31));
      } else if ((insn & 0x7ff00000u) == 0x11c00000u) {
        const unsigned op = (insn >> 18) & 3;
        const uint8_t imm = (insn >> 10) & 255;
        const UInt b = (op & 1) ? UInt(imm) : static_cast<UInt>(std::bit_cast<int8_t>(imm));
        value = minmax(op, a, b);
      } else {
        return false;
      }
  }
  const unsigned rd = insn & 31;
  if (rd != 31) regs[rd] = value;
  return true;
}

template <typename Regs> inline bool execute(uint32_t insn, Regs& regs) {
  return (insn >> 31) ? execute_width<uint64_t>(insn, regs) : execute_width<uint32_t>(insn, regs);
}

}  // namespace idroid::cssc

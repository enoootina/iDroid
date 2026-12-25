// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_dispatch.h"
#include "duo_simd.h"
#include "duo_pointer.h"
#include "vm.h"

#include <charconv>
#include <bit>

namespace idroid::duo {
namespace {

std::string hex(uint64_t value) {
  char digits[16];
  auto end = std::to_chars(digits, digits + sizeof digits, value, 16).ptr;
  return "0x" + std::string(digits, end);
}

bool read_instruction(FetchInstruction fetch, void* context, uint64_t pc, uint32_t& word,
                      std::string& error) {
  error.clear();
  if ((pc & 3) || !vm::range_in_guest(pc, sizeof word)) {
    error = "unaligned or outside guest memory";
    return false;
  }
  if (!fetch) {
    error = "missing executable mapping reader";
    return false;
  }
  return fetch(context, pc, word, error);
}

// Return the two's complement representation so PC-relative additions,
// including negative page deltas, use well-defined unsigned arithmetic.
uint64_t sign_extend(uint32_t value, unsigned width) {
  const uint64_t sign = uint64_t{1} << (width - 1);
  return (value ^ sign) - sign;
}

// A64 DecodeBitMasks for a logical immediate. S == levels is reserved.
bool logical_immediate(uint32_t word, ReturnFrame& frame) {
  const unsigned width = (word >> 31) ? 64 : 32;
  const unsigned n = (word >> 22) & 1;
  const unsigned imms = (word >> 10) & 63;
  const unsigned length_code = (n << 6) | (~imms & 63);
  if ((width == 32 && n) || length_code < 2) return false;
  const unsigned element_bits = std::bit_floor(length_code);
  const unsigned levels = element_bits - 1;
  const unsigned s = imms & levels;
  if (s == levels) return false;
  const unsigned r = (word >> 16) & levels;
  const uint64_t ones = (uint64_t{1} << (s + 1)) - 1;
  const uint64_t element_mask = UINT64_MAX >> (64 - element_bits);
  uint64_t mask = ones >> r;
  if (r) mask |= (ones << (element_bits - r)) & element_mask;
  for (unsigned bits = element_bits; bits < width; bits *= 2) mask |= mask << bits;

  const unsigned rn = (word >> 5) & 31, rd = word & 31, op = (word >> 29) & 3;
  const uint64_t source = rn == 31 ? 0 : frame.x[rn];
  uint64_t value = op == 1 ? source | mask : op == 2 ? source ^ mask : source & mask;
  if (width == 32) value = uint32_t(value);
  if (op == 3) frame.nzcv = ((value >> (width - 1)) << 3) | ((value == 0) << 2);
  if (rd != 31) frame.x[rd] = value;
  else if (op != 3) frame.sp = value;
  return true;
}

bool move_wide(uint32_t word, ReturnFrame& frame) {
  const unsigned width = (word >> 31) ? 64 : 32;
  const unsigned shift = ((word >> 21) & 3) * 16;
  const unsigned rd = word & 31, op = (word >> 29) & 3;
  if (shift >= width || op == 1) return false;
  const uint64_t immediate = uint64_t((word >> 5) & 0xffff) << shift;
  if (rd != 31) {
    uint64_t value = immediate;
    if (op == 0) value = ~immediate;
    if (op == 3) value |= frame.x[rd] & ~(uint64_t{0xffff} << shift);
    frame.x[rd] = width == 32 ? uint32_t(value) : value;
  }
  return true;
}

// Subtraction flags for CMP, after truncation to the architectural width.
void compare(ReturnFrame& frame, uint64_t a, uint64_t b, bool wide) {
  const uint64_t mask = wide ? UINT64_MAX : UINT32_MAX;
  const uint64_t sign = uint64_t{1} << (wide ? 63 : 31);
  a &= mask;
  b &= mask;
  const uint64_t result = (a - b) & mask;
  frame.nzcv = ((result & sign) ? 8 : 0) | (result == 0 ? 4 : 0) |
               (a >= b ? 2 : 0) | (((a ^ b) & (a ^ result) & sign) ? 1 : 0);
}

bool condition(unsigned cond, unsigned flags) {
  bool n = flags & 8, z = flags & 4, c = flags & 2, v = flags & 1;
  const bool values[] = {z, c, n, v, c && !z, n == v, n == v && !z, true};
  return values[cond >> 1] ^ ((cond & 1) && cond != 15);
}

// A64 ADD/SUB (immediate, no flags), MOV (register alias of ORR), ADR and
// ADRP. Unimplemented hints can change security state; accept only exact NOP.
bool sequential(uint32_t word, ReturnFrame& frame) {
  const unsigned rd = word & 31;
  const unsigned rn = (word >> 5) & 31, rm = (word >> 16) & 31;
  const uint64_t a = rn == 31 ? 0 : frame.x[rn], b = rm == 31 ? 0 : frame.x[rm];
  const bool wide = word >> 31;
  if ((word & 0x7f800000u) == 0x71000000u) {  // SUBS immediate, including CMP
    uint64_t base = rn == 31 ? frame.sp : a;
    uint64_t imm = ((word >> 10) & 4095) << ((word & (1u << 22)) ? 12 : 0);
    compare(frame, base, imm, wide);
    if (rd != 31) frame.x[rd] = wide ? base - imm : uint32_t(base - imm);
  } else if ((word & 0x7fe00410u) == 0x7a400000u) {  // CCMP immediate or register
    if (condition((word >> 12) & 15, frame.nzcv))
      compare(frame, a, (word & (1u << 11)) ? rm : b, wide);
    else frame.nzcv = word & 15;
  } else if ((word & 0x7fe0fc1fu) == 0x6b00001fu) {
    compare(frame, a, b, wide);
  } else if ((word & 0x7fe00c00u) == 0x1a800000u) {  // CSEL
    const uint64_t value = condition((word >> 12) & 15, frame.nzcv) ? a : b;
    if (rd != 31) frame.x[rd] = wide ? value : uint32_t(value);
  } else if ((word & 0x7fa00000u) == 0x13800000u && ((word >> 22) & 1) == wide) { // EXTR
    const unsigned shift = (word >> 10) & 63, width = wide ? 64 : 32;
    if (shift >= width) return false;
    uint64_t value = (wide ? b : uint32_t(b)) >> shift;
    if (shift) value |= a << (width - shift);
    if (rd != 31) frame.x[rd] = wide ? value : uint32_t(value);
  } else if ((word & 0x7fe08000u) == 0x1b000000u) {  // MADD, including MUL
    const unsigned acc = (word >> 10) & 31;
    const uint64_t value = a * b + (acc == 31 ? 0 : frame.x[acc]);
    if (rd != 31) frame.x[rd] = wide ? value : uint32_t(value);
  } else if ((word & 0xffe08000u) == 0x9ba00000u) {  // UMADDL, including UMULL
    const unsigned acc = (word >> 10) & 31;
    if (rd != 31) frame.x[rd] = uint64_t(uint32_t(a)) * uint32_t(b) + (acc == 31 ? 0 : frame.x[acc]);
  } else if ((word & 0xffe0e000u) == 0x9a002000u) {  // ADDPT
    const uint64_t base = rn == 31 ? frame.sp : a;
    const uint64_t result = base + (b << ((word >> 10) & 7));
    // Stop before retirement when the checked arithmetic requires poisoning.
    if ((base ^ result) >> 56) return false;
    (rd == 31 ? frame.sp : frame.x[rd]) = result;
  } else if ((word & 0x7fe0fc00u) == 0x0b000000u) {
    if (rd != 31) frame.x[rd] = wide ? a + b : uint32_t(a + b);
  } else if ((word & 0x7f800000u) == 0x53000000u && ((word >> 22) & 1) == wide &&
             ((word >> 10) & 63) == (wide ? 63u : 31u) && ((word >> 16) & 63) < (wide ? 64u : 32u)) {
    if (rd != 31) frame.x[rd] = (wide ? a : uint32_t(a)) >> ((word >> 16) & 63);
  } else if ((word & 0x7e000000u) == 0x34000000u) {
    uint64_t value = rd == 31 ? 0 : frame.x[rd];
    if (!wide) value = uint32_t(value);
    frame.pc += ((value != 0) == bool(word & (1u << 24))) ?
                   sign_extend((word >> 5) & 0x7ffff, 19) << 2 : 4;
    return true;
  } else if ((word & 0x7e000000u) == 0x36000000u) {
    const unsigned bit = (wide ? 32 : 0) + ((word >> 19) & 31);
    const bool set = rd != 31 && ((frame.x[rd] >> bit) & 1);
    frame.pc += set == bool(word & (1u << 24)) ? sign_extend((word >> 5) & 0x3fff, 14) << 2 : 4;
    return true;
  } else if ((word & 0xff000010u) == 0x54000000u) {
    frame.pc += condition(word & 15, frame.nzcv) ? sign_extend((word >> 5) & 0x7ffff, 19) << 2 : 4;
    return true;
  } else if ((word & 0x1f800000u) == 0x12000000u) {
    if (!logical_immediate(word, frame)) return false;
  } else if ((word & 0x1f800000u) == 0x12800000u) {
    if (!move_wide(word, frame)) return false;
  } else if ((word & 0x3f800000u) == 0x11000000u) {
    const unsigned rn = (word >> 5) & 31;
    const uint64_t src = rn == 31 ? frame.sp : frame.x[rn];
    const unsigned shift = (word & (1u << 22)) ? 12 : 0;
    const uint64_t imm = ((word >> 10) & 0xfffu) << shift;
    const uint64_t value = (word & (1u << 30)) ? src - imm : src + imm;
    (rd == 31 ? frame.sp : frame.x[rd]) = (word >> 31) ? value : uint32_t(value);
  } else if ((word & 0x7fe0ffe0u) == 0x2a0003e0u) {
    const unsigned rm = (word >> 16) & 31;
    const uint64_t value = rm == 31 ? 0 : frame.x[rm];
    if (rd != 31) frame.x[rd] = (word >> 31) ? value : uint32_t(value);
  } else if ((word & 0x1f000000u) == 0x10000000u) {
    const unsigned imm21 = (((word >> 5) & 0x7ffffu) << 2) | ((word >> 29) & 3);
    const uint64_t delta = sign_extend(imm21, 21);
    const uint64_t value = (word >> 31) ? (frame.pc & ~uint64_t{0xfff}) + (delta << 12)
                                        : frame.pc + delta;
    if (rd != 31) frame.x[rd] = value;
  } else if (word != 0xd503201fu) {
    return false;
  }
  frame.pc += 4;
  return true;
}

bool transfer_data(void* context, AccessMemory memory, uint64_t address, size_t alignment,
                   void* data, size_t count, bool write, std::string& error) {
  static_assert(std::endian::native == std::endian::little);
  if ((address & (alignment - 1)) || !vm::range_in_guest(address, count)) {
    error = "unaligned or invalid data address " + hex(address);
    return false;
  }
  if (!memory) {
    error = "no guest data mapping for " + hex(address);
    return false;
  }
  if (!memory(context, address, data, count, write, error)) {
    error = std::string(write ? "write at " : "read at ") + hex(address) + ": " + error;
    return false;
  }
  return true;
}

// Plain integer LDR/STR unsigned immediate.
bool transfer_word(uint32_t word, ReturnFrame& frame, void* context, AccessMemory memory,
                   std::string& error) {
  const unsigned rn = (word >> 5) & 31;
  const unsigned rt = word & 31;
  const uint64_t base = rn == 31 ? frame.sp : frame.x[rn];
  const size_t width = size_t{1} << (word >> 30);
  const uint64_t offset = ((word >> 10) & 0xfffu) * width;
  if ((rn == 31 && (base & 15)) || base > UINT64_MAX - offset) {
    error = "misaligned stack pointer or address overflow";
    return false;
  }
  const bool write = !(word & (1u << 22));
  uint64_t value = write && rt != 31 ? frame.x[rt] : 0;
  if (!transfer_data(context, memory, base + offset, width, &value, width, write, error))
    return false;
  if (!write && rt != 31) frame.x[rt] = value;
  frame.pc += 4;
  return true;
}

// Integer STP/LDP with signed offset, pre-index or post-index. Transfer both
// elements in a single callback so the mapping can validate the entire span.
template <typename Element>
bool transfer_pair(uint32_t word, ReturnFrame& frame, void* context, AccessMemory memory,
                   std::string& error) {
  const unsigned rt = word & 31, rn = (word >> 5) & 31, rt2 = (word >> 10) & 31;
  const unsigned mode = (word >> 23) & 3;  // 1 post-index, 2 offset, 3 pre-index.
  const bool writeback = mode != 2, load = word & (1u << 22);
  if ((load && rt == rt2) || (writeback && rn != 31 && (rn == rt || rn == rt2))) {
    error = "unsupported overlapping pair registers";
    return false;
  }
  uint64_t& base = rn == 31 ? frame.sp : frame.x[rn];
  const int imm7 = (word >> 15) & 0x7f;
  const int offset = ((imm7 ^ 64) - 64) * int(sizeof(Element));
  uint64_t indexed;
  if ((rn == 31 && (base & 15)) || __builtin_add_overflow(base, offset, &indexed)) {
    error = "misaligned stack pointer or address overflow";
    return false;
  }
  Element values[2]{};
  if (!load) {
    if (rt != 31) values[0] = static_cast<Element>(frame.x[rt]);
    if (rt2 != 31) values[1] = static_cast<Element>(frame.x[rt2]);
  }
  const uint64_t address = mode == 1 ? base : indexed;
  if (!transfer_data(context, memory, address, sizeof(Element), values, sizeof values, !load, error))
    return false;
  if (load) {
    if (rt != 31) frame.x[rt] = values[0];
    if (rt2 != 31) frame.x[rt2] = values[1];
  }
  if (writeback) base = indexed;
  frame.pc += 4;
  return true;
}

}  // namespace

bool run_bootstrap(ReturnFrame& frame, void* context, FetchInstruction fetch, std::string& error,
                   AccessMemory memory, InstructionRetired retired, CheckedCallStack* stack,
                   InstructionRetired protected_return, MachTimeTrap time_trap) {
  uint32_t word = 0;
  if (!read_instruction(fetch, context, frame.pc, word, error)) {
    error = "instruction fetch at PC " + hex(frame.pc) + " (opcode unavailable): " + error;
    return false;
  }
  uint64_t previous_pc = 0;
  uint32_t previous_word = 0;
  for (;;) {
    auto stop = [&](const std::string& why) {
      error = "PC " + hex(frame.pc) + " instruction " + hex(word) + ": " + why;
      return false;
    };
    // Unknown or nonzero BTYPE needs landing-pad enforcement.
    if (frame.btype && (!frame.guest_pac || !valid_indirect_landing(frame.btype, word))) return stop(
        "unsupported branch-target protection state BTYPE=" + hex(frame.btype) +
        " source_pc=" + hex(previous_pc) + " source_instruction=" + hex(previous_word) +
        " target_page=" + hex(frame.pc & ~(vm::kPage - 1)) + " guest_GP=unresolved");
    const uint64_t source_pc = frame.pc;
    bool advanced = false;
    if (time_trap && word == 0xd4001001u && uint32_t(frame.x[16]) == uint32_t(-3)) {
      frame.x[0] = time_trap(context, frame.pc, frame.x[16]);
      frame.pc += 4;
      advanced = true;
    } else if (word == 0xd5033fdfu) {  // ISB SY: every guest word is fetched afresh.
      asm volatile("isb" ::: "memory");
      frame.pc += 4;
      advanced = true;
    } else if ((word & 0xffe0001fu) == 0xd4000001u) {
      return stop("DUO_STOP_REASON=UNSUPPORTED_SVC immediate=" + hex((word >> 5) & 0xffffu) +
                  " x16=" + hex(frame.x[16]));
    }
    if (!advanced && (word & 0x3fa00c00u) == 0x38200800u && (word & (1u << 14))) {
      // Register offset: UXTW, LSL, SXTW or SXTX, optionally scaled.
      const unsigned rn = (word >> 5) & 31, rt = word & 31, rm = (word >> 16) & 31;
      const uint64_t base = rn == 31 ? frame.sp : frame.x[rn];
      if (rn == 31 && (base & 15)) return stop("misaligned stack pointer");
      uint64_t offset = rm == 31 ? 0 : frame.x[rm];
      if (!(word & (1u << 13))) offset = (word & (1u << 15)) ? uint64_t(int64_t(int32_t(offset))) : uint32_t(offset);
      const unsigned size = word >> 30;
      if (word & (1u << 12)) offset <<= size;
      const bool load = word & (1u << 22);
      uint64_t value = !load && rt != 31 ? frame.x[rt] : 0;
      std::string reason;
      if (!transfer_data(context, memory, base + offset, 1, &value, size_t{1} << size, !load, reason))
        return stop(reason);
      if (load && rt != 31) frame.x[rt] = value;
      frame.pc += 4;
      advanced = true;
    }
    if (!advanced && (word & 0x3fa00000u) == 0x38000000u && ((word >> 10) & 3) != 2) {
      // Integer unscaled, pre-index and post-index accesses.
      unsigned rn = (word >> 5) & 31, rt = word & 31, mode = (word >> 10) & 3;
      uint64_t& base = rn == 31 ? frame.sp : frame.x[rn];
      int offset = int(((word >> 12) & 511) ^ 256) - 256;
      uint64_t indexed, value = rt == 31 ? 0 : frame.x[rt];
      if (mode && rn == rt && rn != 31) return stop("overlapping writeback registers");
      if ((rn == 31 && (base & 15)) || __builtin_add_overflow(base, offset, &indexed))
        return stop("misaligned stack pointer or address overflow");
      const bool load = word & (1u << 22);
      if (load) value = 0;
      std::string reason;
      if (!transfer_data(context, memory, mode == 1 ? base : indexed, 1, &value,
                         size_t{1} << (word >> 30), !load, reason)) return stop(reason);
      if (load && rt != 31) frame.x[rt] = value;
      if (mode) base = indexed;
      frame.pc += 4;
      advanced = true;
    }
    if (!advanced && ((word & 0xffc00000u) == 0x39400000u ||
                      (word & 0xffe00c00u) == 0x38400000u)) {
      const unsigned rn = (word >> 5) & 31, rt = word & 31;
      const uint64_t base = rn == 31 ? frame.sp : frame.x[rn];
      const uint64_t offset = (word & (1u << 24)) ? (word >> 10) & 0xfff :
                              sign_extend((word >> 12) & 511, 9);
      if (rn == 31 && (base & 15)) return stop("misaligned stack pointer");
      uint8_t value;
      std::string reason;
      if (!transfer_data(context, memory, base + offset, 1, &value, 1, false, reason)) return stop(reason);
      if (rt != 31) frame.x[rt] = value;
      frame.pc += 4;
      advanced = true;
    }
    if (!advanced) {
      std::string reason;
      switch (step_simd(word, frame, context, memory, reason)) {
        case SimdResult::fault: return stop(reason);
        case SimdResult::retired: frame.pc += 4; advanced = true; break;
        case SimdResult::other: break;
      }
    }
    if (!advanced) {
      std::string reason;
      auto result = step_pointer(word, frame, stack, reason);
      if (result == PointerStep::fault) return stop(reason);
      advanced = result != PointerStep::other;
      // The PAuth_LR counter is emitted only by the explicit LR-return path.
    }
    if (!advanced) advanced = sequential(word, frame);
    if (!advanced && (word & 0x3f800000u) == 0x39000000u) {
      std::string reason;
      if (!transfer_word(word, frame, context, memory, reason)) return stop(reason);
      advanced = true;
    }
    if (!advanced && (word & 0x7e000000u) == 0x28000000u && ((word >> 23) & 3) != 0) {
      std::string reason;
      auto transfer = (word >> 31) ? transfer_pair<uint64_t> : transfer_pair<uint32_t>;
      if (!transfer(word, frame, context, memory, reason)) return stop(reason);
      advanced = true;
    }
    if (!advanced) {
      switch (step_qarma_sign(word, frame)) {
        case SignResult::other: break;
        case SignResult::unsupported:
          if (!frame.host_pac_context && !frame.guest_pac) return stop("guest PAC signing context unverified");
          return stop("unsupported return-address signing context or address");
        case SignResult::authentication_fault: return stop("return address authentication fault");
        case SignResult::authenticated_lr:
        case SignResult::signed_lr: advanced = true; break;
      }
    }
    if (!advanced && (word & 0x7c000000u) == 0x14000000u) {  // B or BL (immediate).
      if (word >> 31) {
        if (!guard_configured(frame.guarded_stack, stack))
          return stop("guarded call record unavailable");
        const uint64_t return_pc = frame.pc + 4;
        if (stack && !stack->push(return_pc)) return stop("guarded call stack full");
        frame.x[30] = return_pc;
      }
      frame.pc += sign_extend(word & 0x03ffffffu, 26) << 2;
      advanced = true;
    }
    if (!advanced && (word & 0xfffffc1fu) == 0xd65f0000u) {  // Plain RET Xn.
      if (!guard_configured(frame.guarded_stack, stack))
        return stop("guarded return record unavailable");
      const unsigned rn = (word >> 5) & 31;
      const uint64_t target = rn == 31 ? 0 : frame.x[rn];
      if (stack) {
        // Compare the unmodified register to the recorded PC before any
        // BranchAddr processing. BL records plain lower guest addresses.
        if (!stack->check_and_pop(target)) return stop("guarded return record mismatch or underflow");
      } else if (target >> 55) {
        return stop("unsupported return address format");
      }
      frame.pc = target;
      advanced = true;
    }
    if (!advanced) {
      switch (step_qarma_return(word, frame, stack)) {
        case ReturnResult::other: return stop("unsupported instruction");
        case ReturnResult::unsupported:
          if (!frame.host_pac_context && !frame.guest_pac)
            return stop("unsupported authenticated return (guest PAC context unverified)");
          if (!guard_configured(frame.guarded_stack, stack))
            return stop("unsupported authenticated return (guarded stack unavailable)");
          return stop("unsupported authenticated return");
        case ReturnResult::authentication_fault: return stop("return address authentication fault");
        case ReturnResult::guard_fault: return stop("guarded return record mismatch or underflow");
        case ReturnResult::returned:
          if (protected_return) protected_return(context, source_pc);
          break;
      }
    }

    // PAC or record faults above leave the source instruction current. Once it
    // retires, fetching the next instruction can fault independently of it.
    if (retired) retired(context, source_pc);
    uint32_t next_word = 0;
    if (!read_instruction(fetch, context, frame.pc, next_word, error)) {
      error = "instruction fetch at PC " + hex(frame.pc) + " after PC " + hex(source_pc) +
              " instruction " + hex(word) + ": " + error;
      return false;
    }
    previous_pc = source_pc;
    previous_word = word;
    word = next_word;
  }
}

}  // namespace idroid::duo

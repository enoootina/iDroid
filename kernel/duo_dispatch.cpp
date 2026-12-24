// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_dispatch.h"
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

// A64 ADD/SUB (immediate, no flags), MOV (register alias of ORR), ADR and
// ADRP. Unimplemented hints can change security state; accept only exact NOP.
bool sequential(uint32_t word, ReturnFrame& frame) {
  const unsigned rd = word & 31;
  if ((word & 0x3f800000u) == 0x11000000u) {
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

// Plain integer LDR/STR unsigned immediate. No register writeback or implicit
// address translation. A failed transfer must leave the entire frame intact.
bool transfer_word(uint32_t word, ReturnFrame& frame, void* context, AccessMemory memory,
                   std::string& error) {
  const unsigned rn = (word >> 5) & 31;
  const unsigned rt = word & 31;
  const uint64_t base = rn == 31 ? frame.sp : frame.x[rn];
  const size_t width = (word & (1u << 30)) ? 8 : 4;
  const uint64_t offset = ((word >> 10) & 0xfffu) * width;
  if ((rn == 31 && (base & 15)) || base > UINT64_MAX - offset) {
    error = "misaligned stack pointer or address overflow";
    return false;
  }
  const uint64_t address = base + offset;
  if ((address & (width - 1)) || !vm::range_in_guest(address, width)) {
    error = "unaligned or invalid data address " + hex(address);
    return false;
  }
  if (!memory) {
    error = "no guest data mapping for " + hex(address);
    return false;
  }
  const bool write = !(word & (1u << 22));
  static_assert(std::endian::native == std::endian::little);
  uint64_t value = write && rt != 31 ? frame.x[rt] : 0;
  if (!memory(context, address, &value, width, write, error)) {
    error = std::string(write ? "write at " : "read at ") + hex(address) + ": " + error;
    return false;
  }
  if (!write && rt != 31) frame.x[rt] = value;
  frame.pc += 4;
  return true;
}

}  // namespace

bool run_bootstrap(ReturnFrame& frame, void* context, FetchInstruction fetch, std::string& error,
                   AccessMemory memory, InstructionRetired retired) {
  uint32_t word = 0;
  if (!read_instruction(fetch, context, frame.pc, word, error)) {
    error = "instruction fetch at PC " + hex(frame.pc) + " (opcode unavailable): " + error;
    return false;
  }
  for (;;) {
    auto stop = [&](const std::string& why) {
      error = "PC " + hex(frame.pc) + " instruction " + hex(word) + ": " + why;
      return false;
    };
    // Unknown or nonzero BTYPE needs landing-pad enforcement.
    if (frame.btype != 0) return stop("unsupported branch-target protection state");
    const uint64_t source_pc = frame.pc;
    bool advanced = sequential(word, frame);
    if (!advanced && (word & 0xbf800000u) == 0xb9000000u) {
      std::string reason;
      if (!transfer_word(word, frame, context, memory, reason)) return stop(reason);
      advanced = true;
    }
    if (advanced) {
      if (retired) retired(context, source_pc);
      uint32_t next_word = 0;
      if (!read_instruction(fetch, context, frame.pc, next_word, error)) {
        error = "instruction fetch at PC " + hex(frame.pc) + " after PC " + hex(source_pc) +
                " instruction " + hex(word) + ": " + error;
        return false;
      }
      word = next_word;
      continue;
    }

    uint64_t target;
    bool link = false;
    if ((word & 0x7c000000u) == 0x14000000u) {  // B or BL (immediate).
      link = (word >> 31) != 0;
      if (link && frame.guarded_stack) return stop("guarded call record unavailable");
      target = frame.pc + (sign_extend(word & 0x03ffffffu, 26) << 2);
    } else {
      ReturnFrame candidate = frame;
      switch (step_qarma_return(word, candidate)) {
        case ReturnResult::other: return stop("unsupported instruction");
        case ReturnResult::unsupported:
          if (!frame.host_pac_context)
            return stop("unsupported authenticated return (guest PAC context unverified)");
          if (frame.guarded_stack)
            return stop("unsupported authenticated return (guarded stack unavailable)");
          return stop("unsupported authenticated return");
        case ReturnResult::authentication_fault: return stop("return address authentication fault");
        case ReturnResult::returned: target = candidate.pc; break;
      }
    }

    // Only commit the branch (and BL's link register) after its destination
    // has passed executable fetch. Dispatch that exact word on the next step.
    uint32_t next_word = 0;
    if (!read_instruction(fetch, context, target, next_word, error))
      return stop("target " + hex(target) + ": " + error);
    if (link) frame.x[30] = frame.pc + 4;
    frame.pc = target;
    if (retired) retired(context, source_pc);
    word = next_word;
  }
}

}  // namespace idroid::duo

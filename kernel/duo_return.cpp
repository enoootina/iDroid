// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_return.h"
#include "vm.h"
#include "duo_guest_pac.h"

#include <ptrauth.h>

namespace idroid::duo {
bool return_keys_available();

namespace {
bool guest_instruction_address(uint64_t address) {
  return !(address & 3) && vm::range_in_guest(address, 4);
}

bool supported_context(const ReturnFrame& frame, bool implicit_landing = false) {
  return (frame.guest_pac ? frame.guest_pac->ready() : frame.host_pac_context && return_keys_available()) &&
         (frame.guarded_stack == GuardMode::disabled || frame.guarded_stack == GuardMode::checked) &&
         (frame.btype == 0 || implicit_landing) &&
         guest_instruction_address(frame.pc);
}

// Arm ComputePAC2QARMA uses site[36:5] concatenated with SP[35:4].
uint64_t qarma_modifier(uint64_t sp, uint64_t site) {
  return (uint64_t(static_cast<uint32_t>(site >> 5)) << 32) | static_cast<uint32_t>(sp >> 4);
}

// Return the address only from an actual AUT operation. The preliminary MAC
// comparison lets a faulting-PAC host report the error at the guest instruction
// without taking a synchronous FPAC exception inside ikernel. The candidate
// and recomputed PAC are private and are never written to the guest frame.
template <ptrauth_key Key>
bool authenticate(uint64_t lr, uint64_t modifier, uint64_t& target) {
  void* signed_lr = reinterpret_cast<void*>(lr);
  void* candidate = ptrauth_strip(signed_lr, Key);
  void* expected = ptrauth_sign_unauthenticated(candidate, Key, modifier);
  asm volatile("" : "+r"(expected));
  if (expected != signed_lr) return false;
  // Prevent folding the AUT into the matching PAC, or using the stripped input
  // as the result. Both operations are needed on the calling thread's keys.
  asm volatile("" : "+r"(signed_lr));
  void* verified = __builtin_ptrauth_auth(signed_lr, Key, modifier);
  // Keep the equality test opaque so the compiler cannot substitute the
  // stripped candidate for the authenticated register on the success edge.
  uint32_t matches;
  asm volatile("cmp %1, %2\n\tcset %w0, eq"
               : "=r"(matches) : "r"(verified), "r"(candidate) : "cc");
  if (!matches) return false;
  target = reinterpret_cast<uintptr_t>(verified);
  return true;
}
}  // namespace

ReturnResult step_qarma_return(uint32_t instruction, ReturnFrame& frame, CheckedCallStack* stack) {
  bool key_b;
  uint64_t second;
  // Arm A64 RETAASPPC / RETABSPPC, immediate and register encodings.
  if ((instruction & 0xffc0001fu) == 0x5500001fu) {
    key_b = instruction & (1u << 21);
    uint32_t imm16 = (instruction >> 5) & 0xffff;
    second = frame.pc - (imm16 << 2);
  } else if ((instruction & 0xfffffbe0u) == 0xd65f0be0u) {
    // Rm=31 encodes RETAA/RETAB. The second modifier for those depends on
    // guest PACM state, which this explicit-instruction frame cannot supply.
    if ((instruction & 31) == 31) return ReturnResult::unsupported;
    key_b = instruction & (1u << 10);
    second = frame.x[instruction & 31];
  } else {
    return ReturnResult::other;
  }
  if (!supported_context(frame) || !guard_configured(frame.guarded_stack, stack))
    return ReturnResult::unsupported;

  uint64_t modifier = qarma_modifier(frame.sp, second);
  uint64_t target;
  bool ok = frame.guest_pac ? frame.guest_pac->auth_code(frame.x[30], modifier, key_b, target)
             : key_b ? authenticate<ptrauth_key_asib>(frame.x[30], modifier, target)
                  : authenticate<ptrauth_key_asia>(frame.x[30], modifier, target);
  if (!ok) return ReturnResult::authentication_fault;
  if (stack) {
    // Recorded PCs in the bootstrap come from BL and are plain, low addresses.
    // PAC failure above has priority over the record check. Once the check
    // succeeds, target fetch is a distinct instruction, including its faults.
    if (!stack->check_and_pop(target)) return ReturnResult::guard_fault;
  } else if (!guest_instruction_address(target)) {
    return ReturnResult::unsupported;
  }
  frame.pc = target;
  return ReturnResult::returned;
}

SignResult step_qarma_sign(uint32_t instruction, ReturnFrame& frame) {
  constexpr uint32_t paciasppc = 0xdac1a3fe, pacibsppc = 0xdac1a7fe;
  constexpr uint32_t pacibsp = 0xd503237f, autibsp = 0xd50323ff;
  const bool implicit = instruction == pacibsp || instruction == autibsp;
  const bool aut_imm = (instruction & 0xffc0001fu) == 0xf380001fu;
  const bool aut_reg = (instruction & 0xfffff81fu) == 0xdac1901eu;
  if (!aut_reg && !aut_imm && !implicit && instruction != paciasppc && instruction != pacibsppc) return SignResult::other;
  if (implicit && frame.pac_mode == PacMode::unknown) return SignResult::unsupported;
  const bool implicit_landing = frame.guest_pac && (instruction == paciasppc || instruction == pacibsppc) &&
                                (frame.btype == 1 || frame.btype == 2);
  if (!supported_context(frame, implicit_landing))
    return SignResult::unsupported;

  void* lr = reinterpret_cast<void*>(frame.x[30]);
  uint64_t site = instruction == autibsp ? frame.x[16] : frame.pc;
  if (aut_imm) site -= ((instruction >> 5) & 0xffffu) * 4;
  if (aut_reg) {
    unsigned rn = (instruction >> 5) & 31;
    site = rn == 31 ? 0 : frame.x[rn];
  }
  const uint64_t modifier = implicit && frame.pac_mode == PacMode::single
      ? frame.sp : qarma_modifier(frame.sp, site);
  if (instruction == autibsp || aut_imm || aut_reg) {
    uint64_t target;
    const bool key_b = instruction == autibsp || (aut_imm ? (instruction & (1u << 21)) : (instruction & (1u << 10)));
    const bool ok = frame.guest_pac ? frame.guest_pac->auth_code(frame.x[30], modifier, key_b, target)
                    : key_b ? authenticate<ptrauth_key_asib>(frame.x[30], modifier, target)
                            : authenticate<ptrauth_key_asia>(frame.x[30], modifier, target);
    if (!ok)
      return SignResult::authentication_fault;
    frame.x[30] = target;
    frame.pc += 4;
    return SignResult::authenticated_lr;
  }
  // An entry frame may sign a zero LR. Signing does not branch to LR.
  if (frame.x[30] && !guest_instruction_address(frame.x[30])) return SignResult::unsupported;
  if (frame.guest_pac) {
    frame.btype = 0;
    frame.x[30] = frame.guest_pac->sign_code(frame.x[30], modifier, instruction != paciasppc);
    frame.pc += 4;
    return SignResult::signed_lr;
  }
  void* signed_lr = instruction == paciasppc
      ? ptrauth_sign_unauthenticated(lr, ptrauth_key_asia, modifier)
      : ptrauth_sign_unauthenticated(lr, ptrauth_key_asib, modifier);
  frame.x[30] = reinterpret_cast<uintptr_t>(signed_lr);
  frame.pc += 4;
  return SignResult::signed_lr;
}
}  // namespace idroid::duo

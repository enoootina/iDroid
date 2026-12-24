// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace idroid::duo {

// State for one instruction in the guest interpreter. An unknown protection
// state is deliberately unsupported until the executor has filled it in.
struct ReturnFrame {
  uint64_t x[31]{}, sp{}, pc{};
  bool guarded_stack = true;
  uint8_t btype = 0xff;
  // Set only when guest instruction keys and effective VA/PAC/TBI rules are
  // those of the native thread on which this step is being executed.
  bool host_pac_context = false;
};

enum class ReturnResult : uint32_t { other, unsupported, authentication_fault, returned };

// The caller must have execute-fetched this word at frame.pc from guest memory.
// Only 'returned' commits a new guest PC. The executor must fetch its next
// instruction using guest execute permissions, including for a return to a
// different page. This API never branches into host memory or edits a sigframe.
ReturnResult step_qarma_return(uint32_t instruction, ReturnFrame& frame);

enum class SignResult : uint32_t { other, unsupported, signed_lr };

// The caller must have execute-fetched this word at frame.pc from guest memory.
// Only 'signed_lr' updates X30 and advances PC to the following instruction.
SignResult step_qarma_sign(uint32_t instruction, ReturnFrame& frame);

}  // namespace idroid::duo

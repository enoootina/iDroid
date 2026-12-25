// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace idroid::duo {

// Checked models procedure call recording with return-value checking enabled.
// Other GCS controls, exception records and switching stacks are outside
// this bootstrap subset. Unknown is distinct from an explicitly disabled GCS.
enum class GuardMode : uint8_t { disabled = 0, unknown = 1, checked = 2 };

// Host-private storage for a single interpreted thread, unreachable through
// guest load/store instructions. GCS records contain unmodified return PCs
// and grow downwards by one eight-byte slot. No prior records are fabricated.
class CheckedCallStack {
 public:
  static constexpr size_t capacity = 256;
  CheckedCallStack() = default;
  CheckedCallStack(const CheckedCallStack&) = delete;
  CheckedCallStack& operator=(const CheckedCallStack&) = delete;
  bool push(uint64_t return_pc) {
    if (top_ == 0) return false;
    records_[top_ - 1] = return_pc;
    --top_;
    return true;
  }
  bool check_and_pop(uint64_t target) {
    if (top_ == capacity || records_[top_] != target) return false;
    ++top_;
    return true;
  }
  size_t depth() const { return capacity - top_; }
 private:
  std::array<uint64_t, capacity> records_;
  size_t top_ = capacity;
};

inline bool guard_configured(GuardMode mode, const CheckedCallStack* stack) {
  return mode == GuardMode::disabled || (mode == GuardMode::checked && stack);
}

// State for one instruction in the guest interpreter. An unknown protection
// state is deliberately unsupported until the executor has filled it in.
enum class PacMode : uint8_t { unknown, single, dual };

class GuestPac;
struct ReturnFrame {
  uint64_t x[31]{}, sp{}, pc{};
  GuardMode guarded_stack = GuardMode::unknown;
  uint8_t btype = 0xff;
  // Set only when guest instruction keys and effective VA/PAC/TBI rules are
  // those of the native thread on which this step is being executed.
  bool host_pac_context = false;
  PacMode pac_mode = PacMode::unknown;
  uint8_t nzcv = 0;  // N, Z, C, V in bits 3..0.
  const GuestPac* guest_pac = nullptr;
  std::array<std::array<uint8_t, 16>, 32> v{};
};

enum class ReturnResult : uint32_t { other, unsupported, authentication_fault, returned, guard_fault };

// The caller must have execute-fetched this word at frame.pc from guest memory.
// Only 'returned' commits a new guest PC. The executor must fetch its next
// instruction using guest execute permissions, including for a return to a
// different page. This API never branches into host memory or edits a sigframe.
ReturnResult step_qarma_return(uint32_t instruction, ReturnFrame& frame,
                               CheckedCallStack* stack = nullptr);

enum class SignResult : uint32_t { other, unsupported, signed_lr, authenticated_lr, authentication_fault };

// The caller must have execute-fetched this word at frame.pc from guest memory.
// Only 'signed_lr' updates X30 and advances PC to the following instruction.
SignResult step_qarma_sign(uint32_t instruction, ReturnFrame& frame);

}  // namespace idroid::duo

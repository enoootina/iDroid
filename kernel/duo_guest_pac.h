// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "duo_qarma.h"
#include <array>
#include <cerrno>
#include <sys/random.h>

namespace idroid::duo {
// One isolated first-process key domain. Guest code can only access the keys
// via emulated instructions. All keys are renewed together at process exec.
class GuestPac {
 public:
  enum Key { IA, IB, DA, DB, GA };
  GuestPac() = default;
  GuestPac(const GuestPac&) = delete;
  GuestPac& operator=(const GuestPac&) = delete;
  ~GuestPac() {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(keys_.data());
    for (size_t i = 0; i < sizeof(keys_); ++i) p[i] = 0;
  }
  bool initialize() {
    if (ready_) return false;
    // A public PACGA fixture, cross-checked with an ARM64 reference executor.
    constexpr qarma::ARMPACKey fixture{0x5badc0ffee991122, 0x7ca1c001a55a55a0};
    if ((qarma::pauth_computepac_architected(0x1047b9abc, 0xba98765401234567,
                                             fixture, false) >> 32) != 0x751f791c) return false;
    auto* out = reinterpret_cast<uint8_t*>(keys_.data());
    size_t done = 0;
    while (done < sizeof(keys_)) {
      ssize_t n = getrandom(out + done, sizeof(keys_) - done, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return false;
      done += n;
    }
    constexpr uint64_t address = 0x100008008, modifier = 0x257013579bda;
    for (bool key_b : {false, true}) {
      uint64_t target = 0;
      const uint64_t signed_lr = sign_code(address, modifier, key_b);
      if (!auth_code(signed_lr, modifier, key_b, target) || target != address ||
          auth_code(signed_lr ^ (uint64_t{1} << 40), modifier, key_b, target)) return false;
    }
    ready_ = true;
    return true;
  }
  bool ready() const { return ready_; }
  // Virtual EL0 instruction address regime: TTBR0, 39 VA bits, TBI off.
  // PAuth2 retains the range selector at bit 55. All executable guest VMAs
  // are in the lower range. DA, DB and GA are reserved for their own opcodes.
  static constexpr uint64_t va_mask = (uint64_t{1} << 39) - 1;
  static constexpr uint64_t pac_mask = ~(va_mask | (uint64_t{1} << 55));
  uint64_t sign_code(uint64_t address, uint64_t modifier, bool key_b) const {
    auto pac = qarma::pauth_computepac_architected(address, modifier, keys_[key_b ? IB : IA], false);
    return address ^ (pac & pac_mask);
  }
  bool auth_code(uint64_t signed_value, uint64_t modifier, bool key_b, uint64_t& target) const {
    const uint64_t candidate = signed_value & va_mask;
    if (sign_code(candidate, modifier, key_b) != signed_value) return false;
    target = candidate;
    return true;
  }
 private:
  std::array<qarma::ARMPACKey, 5> keys_{};
  bool ready_ = false;
};
}  // namespace idroid::duo

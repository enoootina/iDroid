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
  // are in the lower range. Data and generic instructions select their own keys.
  static constexpr uint64_t va_mask = (uint64_t{1} << 39) - 1;
  static constexpr uint64_t pac_mask = ~(va_mask | (uint64_t{1} << 55));
  // The interpreted bootstrap uses the same untagged VA regime for code and data.
  static uint64_t strip(uint64_t value) {
    return (value & (uint64_t{1} << 55)) ? value | pac_mask : value & ~pac_mask;
  }
  uint64_t sign(uint64_t value, uint64_t modifier, Key key) const {
    // AddPAC with FEAT_PAuth2 and TBI off. Bit 63 selects the input range;
    // bit 55 carries it in the signed representation.
    const bool upper = value >> 63;
    const uint64_t extended = upper ? value | ~va_mask : value & va_mask;
    uint64_t pac = qarma::pauth_computepac_architected(extended, modifier, keys_[key], false);
    return (value & va_mask) | ((pac ^ value) & pac_mask) | (uint64_t(upper) << 55);
  }
  bool auth(uint64_t value, uint64_t modifier, Key key, uint64_t& target) const {
    const uint64_t original = strip(value);
    if (sign(original, modifier, key) != value) return false;
    target = original;
    return true;
  }
  uint64_t generic(uint64_t value, uint64_t modifier) const {
    return qarma::pauth_computepac_architected(value, modifier, keys_[GA], false) & 0xffffffff00000000ull;
  }
  uint64_t sign_code(uint64_t address, uint64_t modifier, bool key_b) const {
    return sign(address, modifier, key_b ? IB : IA);
  }
  bool auth_code(uint64_t value, uint64_t modifier, bool key_b, uint64_t& target) const {
    return auth(value, modifier, key_b ? IB : IA, target);
  }
 private:
  std::array<qarma::ARMPACKey, 5> keys_{};
  bool ready_ = false;
};
}  // namespace idroid::duo

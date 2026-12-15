// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// A lab-only IOKit service with read-only object handles. No credential,
// protected method, decryption, device identity, or key-storage implementation.
// Public lifecycle: IOServiceOpen, IOConnectGetService, IOServiceClose.
// The family name is the one observed by iDroid's existing matching counters.
// This module is not compiled into ordinary builds.
#ifdef IDROID_IOKIT_LAB
#include <atomic>
#include <cstdint>
#include <new>
#include <string_view>

#include "shm.h"

namespace idroid::fp_lab {

enum class Mode { Off, Registry, ReadOnly };
inline Mode mode = Mode::Off;
inline constexpr char kClass[] = "iDroidAccountIODiagnostic";
inline constexpr char kClient[] = "iDroidAccountReadOnlyClient";
inline constexpr char kFamily[] = "com_apple_driver_FairPlayIOKit";

// Only the host CLI selects a mode, before launchd. No guest settings, disk
// changes, environment lookups or data from a previous installation.
inline bool select(std::string_view value) {
  if (mode != Mode::Off) return false;
  if (value == "registry") mode = Mode::Registry;
  else if (value == "read-only") mode = Mode::ReadOnly;
  else return false;
  return true;
}

// Distinct from ordinary connection indices and from GPU / ACM routing.
// A connection carries only an opaque generation and slot. The table is
// inherited across fork and holds no method inputs, guest pointers or outputs.
inline constexpr uint64_t kTag = uint64_t{1} << 61;
inline constexpr bool routed(uint64_t value) { return (value >> 61) == 1; }
inline constexpr unsigned kCapacity = 128;
inline constexpr uint64_t kIndexMask = kCapacity - 1;
static_assert(std::atomic<uint64_t>::is_always_lock_free);

struct Handles {
  std::atomic<uint64_t> next{1};
  std::atomic<uint64_t> live[kCapacity]{};

  uint64_t acquire() {
    uint64_t generation = next.load(std::memory_order_relaxed);
    do {
      if (generation >= kTag / kCapacity) return 0;
    } while (!next.compare_exchange_weak(generation, generation + 1, std::memory_order_relaxed));
    for (unsigned i = 0; i < kCapacity; ++i) {
      const auto slot = (generation + i) & kIndexMask;
      const uint64_t value = kTag | (generation * kCapacity) | slot;
      uint64_t expected = 0;
      if (live[slot].compare_exchange_strong(expected, value, std::memory_order_acq_rel)) return value;
    }
    return 0;
  }
  bool contains(uint64_t value) const {
    return routed(value) && live[value & kIndexMask].load(std::memory_order_acquire) == value;
  }
  bool release(uint64_t value) {
    if (!routed(value)) return false;
    auto& slot = live[value & kIndexMask];
    return slot.compare_exchange_strong(value, 0, std::memory_order_acq_rel);
  }
};

inline Handles* handles = nullptr;
inline void init() {
  if (mode == Mode::ReadOnly && !handles)
    handles = new (shm::alloc(sizeof(Handles))) Handles();
}
inline void last_right(uint64_t data) {
  if (handles && routed(data)) handles->release(data);
}
}  // namespace idroid::fp_lab
#endif

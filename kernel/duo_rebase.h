// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <cstring>
#include <limits>
#include <span>

namespace idroid::duo {

// dyld_cache_slide_info5 and dyld_chained_ptr_arm64e_shared_cache_* wire ABI.
// The first location is a byte offset. Subsequent links are in eight-byte units.
// The caller supplies a private copy of a verified input page. Discard on error.
template <class TargetAllowed, class Sign>
bool rebase_v5_page(std::span<uint8_t> page, uint16_t first, uint64_t base,
                    uint64_t slot_page, TargetAllowed allowed, Sign sign) {
  if (first == 0xffff) return true;
  if ((first & 7) || (slot_page & 7) || page.size() < 8 ||
      slot_page > std::numeric_limits<uint64_t>::max() - page.size()) return false;
  size_t offset = first;
  for (;;) {
    if (offset > page.size() - 8) return false;
    uint64_t word;
    memcpy(&word, page.data() + offset, sizeof(word));
    const uint64_t relative = word & ((uint64_t{1} << 34) - 1);
    if (relative > std::numeric_limits<uint64_t>::max() - base) return false;
    const uint64_t target = base + relative;
    const bool auth = word >> 63;
    const bool data_key = (word >> 51) & 1;
    if (!allowed(target, auth && !data_key)) return false;
    uint64_t value;
    if (auth) {
      const auto diversity = static_cast<uint16_t>(word >> 34);
      const bool use_slot = (word >> 50) & 1;
      if (!sign(target, slot_page + offset, diversity, use_slot, data_key, value)) return false;
    } else {
      if ((word >> 42) & 0x3ff) return false;
      value = target | (((word >> 34) & 255) << 56);
    }
    memcpy(page.data() + offset, &value, sizeof(value));
    const unsigned next = (word >> 52) & 0x7ff;
    if (!next) return true;
    offset += next * 8;
  }
}
}  // namespace idroid::duo

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "duo_pages.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace idroid::duo {
inline constexpr char cache_name[] = "dyld_shared_cache_arm64e_x1";

struct CachePart {
  int fd = -1;
  std::string name;
  std::array<uint8_t, 16> uuid{};
  uint64_t signature_offset = 0;
  uint64_t signature_size = 0;
  CodePages pages;
};

// Retain the exact read-only descriptors inspected, for later signature validation.
struct CacheSet {
  std::vector<CachePart> parts;
  CacheSet() = default;
  CacheSet(const CacheSet&) = delete;
  CacheSet& operator=(const CacheSet&) = delete;
  ~CacheSet();
};

bool open_cache_set(int directory, CacheSet& result, std::string& error);
bool open_verified_cache_set(int directory, const SystemTrustCache& trust, CacheSet& result,
                             std::string& error);
}  // namespace idroid::duo

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "duo_cache.h"

namespace idroid::duo {

struct Segment {
  uint64_t address, size, file_offset, slide_offset, slide_size, flags;
  uint32_t max_prot, init_prot;
  size_t part_index;
};

// The caller owns the guest VM ranges on success. All are read-only and
// non-executable. Input must have passed open_verified_cache_set().
bool stage_segments(const CacheSet& cache, std::vector<Segment>& staged, std::string& error);

// Rebase v5 data pages before granting execute permission to any segment.
// The caller releases all staged mappings on failure.
bool rebase_segments(const CacheSet& cache, const std::vector<Segment>& staged, std::string& error);

// The sorted, nonoverlapping ranges returned by stage_segments().
const Segment* segment_containing(const std::vector<Segment>& staged, uint64_t address, size_t count);
// Read the sealed in-memory copy, which includes any verified fixups.
bool read_staged_data(const std::vector<Segment>& staged, uint64_t address,
                      std::span<uint8_t> out, std::string& error);

}  // namespace idroid::duo

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace idroid::duo {
struct CachePart;
using CdHash = std::array<uint8_t, 20>;

// All slot hashes are copied from a single CodeDirectory snapshot. Keep the
// descriptor with its part, and check this table on every read into host memory.
class CodePages {
 public:
  bool load(const CachePart& part, CdHash& id, std::string& error);
  // All signed offsets are relative to the selected Mach-O slice; cache files
  // use the same format at base zero.
  bool load_slice(int fd, uint64_t base, uint64_t signature_offset, uint64_t signature_size,
                  CdHash& id, std::string& error);
  bool read(int fd, uint64_t offset, std::span<uint8_t> out, std::string& error) const;
  const std::array<uint8_t, 32>& parent_constraint_hash() const { return parent_hash_; }
  bool check_all(int fd, std::string& error) const;
 private:
  std::array<uint8_t, 32> parent_hash_{};
  uint64_t base_ = 0, limit_ = 0;
  size_t page_size_ = 0;
  std::vector<std::array<uint8_t, 32>> hashes_;
};

// Integrity against the primary SHA-256 CodeDirectory; trust its identity separately.
bool check_cache_pages(const CachePart& part, CdHash& directory_id, std::string& error);
// Exact vendor trust-cache member of the iPhone19,4 24B91034 restore archive.
inline constexpr char system_trust_path[] = "/duo-cache.original/141-28400-104.dmg.aea.trustcache";
enum class TrustDomain { cryptex, system_volume };
inline constexpr char static_trust_path[] = "/duo-cache.original/141-28898-100.dmg.aea.trustcache";
class SystemTrustCache {
 public:
  bool load(int fd, TrustDomain domain = TrustDomain::cryptex);
  int constraint_category(const CdHash& hash) const;
  bool contains_unrestricted(const CdHash& hash) const;
 private:
  std::vector<CdHash> entries_;
  std::vector<std::pair<CdHash, uint8_t>> constrained_;
};
}  // namespace idroid::duo

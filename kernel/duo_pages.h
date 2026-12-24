// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>

#include "duo_cache.h"

namespace idroid::duo {
// Passing this check establishes content integrity against the primary SHA-256
// CodeDirectory. Its identity must separately match trusted release metadata.
using CdHash = std::array<uint8_t, 20>;
bool check_cache_pages(const CachePart& part, CdHash& directory_id, std::string& error);
// Exact vendor trust-cache member of the iPhone19,4 24B91034 restore archive.
inline constexpr char system_trust_path[] = "/duo-cache.original/141-28400-104.dmg.aea.trustcache";
class SystemTrustCache {
 public:
  bool load(int fd);
  bool contains_unrestricted(const CdHash& hash) const;
 private:
  std::vector<CdHash> entries_;
};
}  // namespace idroid::duo

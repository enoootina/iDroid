// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "aks.h"

namespace idroid::aks {

// Host-side preflight for all non-scratch iOS/iPadOS launches. The probe is a wrapped public
// constant, never a copy of the installation key or a user Keychain item.
// A successful first enrollment cannot validate items from before enrollment.
inline const char* init_ios_store(const char* root) {
  crypto::secure_zero(g_master_key, sizeof g_master_key);
  g_master_key_ready = false;
  char resolved[PATH_MAX];
  if (!root || !realpath(root, resolved)) return "root unavailable";
  const auto dir = key_store::parent_dir_of(resolved);
  if (dir.empty() || dir == "/") return "invalid home";
  const auto probe = dir + "/.ios-aks-v1";
  struct Guard {
    int fd;
    ~Guard() { key_store::release_lock(fd); }
  } guard{key_store::acquire_lock(dir + "/.ios-aks-v1.lock")};
  if (guard.fd < 0) return "storage lock unavailable";

  using key_store::LoadResult;
  uint8_t record[kMasterKeySize]{};
  const auto state = key_store::read_key_file(probe, record);
  if (state != LoadResult::kOk && state != LoadResult::kNotFound)
    return "probe unreadable; preserved";
  bool fresh = state == LoadResult::kNotFound;
  bool allow_create = fresh;
  // Do not generate a replacement for a pre-upgrade Data volume. Check file
  // metadata only. SQLite may still have the latest writes in the WAL or an interrupted rollback journal.
  for (const char* name : {"keychain-2.db", "keychain-2.db-wal", "keychain-2.db-journal"}) {
    struct stat st{};
    const auto path = std::string(resolved) + "/private/var/Keychains/" + name;
    if (key_store::retry_io([&] { return lstat(path.c_str(), &st); }) == 0) {
      if (!S_ISREG(st.st_mode) || st.st_size > 0) allow_create = false;
    } else if (errno != ENOENT) {
      allow_create = false;
    }
  }
  struct Candidate {
    uint8_t bytes[kMasterKeySize]{};
    ~Candidate() { crypto::secure_zero(bytes, sizeof bytes); }
  } candidate;
  bool created = false;
  if (!key_store::ensure_key_in_dir(dir, candidate.bytes, default_random, &created,
                                    key_store::fsync_dir, allow_create))
    return "installation key unavailable; no replacement";
  static constexpr uint8_t sample[24] = "Orbit-iOS-continuity-v1";
  static_assert(sizeof sample + 8 == kMasterKeySize);
  std::vector<uint8_t> expected, decoded;
  if (wrap_key(0, 10, sample, sizeof sample, expected, candidate.bytes) != kReturnSuccess ||
      expected.size() != sizeof record) return "wrap check failed";
  if (fresh && !key_store::write_key_atomic(probe, expected.data())) return "probe write failed";
  if (key_store::read_key_file(probe, record) != LoadResult::kOk ||
      memcmp(record, expected.data(), sizeof record) != 0 ||
      unwrap_key(0, 10, record, sizeof record, decoded, candidate.bytes) != kReturnSuccess ||
      decoded.size() != sizeof sample || memcmp(decoded.data(), sample, sizeof sample) != 0)
    return "continuity check failed; files preserved";
  memcpy(g_master_key, candidate.bytes, sizeof g_master_key);
  g_master_key_ready = true;
  return !fresh ? "verified" : created ? "created" : "enrolled existing key";
}

}  // namespace idroid::aks

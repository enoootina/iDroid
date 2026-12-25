// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_pages.h"
#include "duo_cache.h"
#include "codesign_parse.h"

#include <algorithm>
#include <cstring>
#include <span>
#include <utility>
#include <sys/stat.h>

namespace idroid::duo {
namespace {
using namespace trap::codesign_parse;
using Bytes = std::span<const uint8_t>;

// The index and CodeDirectory field layout follow mach-o code signing as
// specified by XNU's public osfmk/kern/cs_blobs.h. Integers are big endian.
Bytes primary_directory(Bytes blob) {
  if (blob.size() < 12 || be32(blob.data()) != 0xfade0cc0 ||
      be32(blob.data() + 4) != blob.size()) return {};
  const uint32_t count = be32(blob.data() + 8);
  if (count > (blob.size() - 12) / 8) return {};
  Bytes primary;
  for (uint32_t i = 0; i < count; ++i) {
    const auto* entry = blob.data() + 12 + i * 8;
    const uint32_t offset = be32(entry + 4);
    if (offset < 12 + count * 8 || offset > blob.size() - 8) return {};
    const uint32_t size = be32(blob.data() + offset + 4);
    if (size < 8 || size > blob.size() - offset) return {};
    if (be32(entry) == 0) {
      if (!primary.empty() || be32(blob.data() + offset) != 0xfade0c02) return {};
      primary = blob.subspan(offset, size);
    }
  }
  return primary;
}

bool slot_layout(Bytes cd, uint64_t signature_offset, Bytes& slots, uint32_t& page_size,
                 std::string& error) {
  if (cd.size() < 44) { error = "missing or truncated CodeDirectory"; return false; }
  const uint32_t version = be32(cd.data() + 8);
  const size_t header_size = version >= 0x20600 ? 108 : version >= 0x20500 ? 96 :
                             version >= 0x20400 ? 88 : version >= 0x20300 ? 64 :
                             version >= 0x20200 ? 52 : version >= 0x20100 ? 48 : 44;
  if (version < 0x20001 || version > 0x20600 || cd.size() < header_size ||
      cd[36] != 32 || cd[37] != 2 || (cd[39] != 12 && cd[39] != 14) ||
      (version >= 0x20100 && be32(cd.data() + 44)) ||
      (version >= 0x20500 && be32(cd.data() + 92))) {
    error = "unsupported CodeDirectory layout";
    return false;
  }
  page_size = 1u << cd[39];
  const uint32_t first = be32(cd.data() + 16), count = be32(cd.data() + 28);
  uint64_t limit = be32(cd.data() + 32);
  if (version >= 0x20300) {
    const uint64_t large = uint64_t(be32(cd.data() + 56)) << 32 | be32(cd.data() + 60);
    if (large) {
      if (limit && limit != UINT32_MAX) { error = "ambiguous CodeDirectory limit"; return false; }
      limit = large;
    }
  }
  const uint32_t special = be32(cd.data() + 24);
  if (limit == 0 || limit != signature_offset || count != 1 + (limit - 1) / page_size ||
      first < header_size || first > cd.size() || special > (first - header_size) / 32 ||
      count > (cd.size() - first) / 32) {
    error = "CodeDirectory does not cover the complete cache prefix";
    return false;
  }
  slots = cd.subspan(first, size_t(count) * 32);
  return true;
}
}  // namespace

bool CodePages::load(const CachePart& part, CdHash& directory_id, std::string& error) {
  return load_slice(part.fd, 0, part.signature_offset, part.signature_size, directory_id, error);
}

bool CodePages::load_slice(int fd, uint64_t base, uint64_t signature_offset,
                           uint64_t signature_size, CdHash& directory_id, std::string& error) {
  base_ = 0;
  limit_ = 0;
  page_size_ = 0;
  hashes_.clear();
  parent_hash_ = {};
  directory_id = {};
  uint8_t header[12];
  if (base > INT64_MAX || signature_offset > INT64_MAX - base ||
      signature_size > INT64_MAX - base - signature_offset || signature_size < sizeof header ||
      !pread_all(fd, header, sizeof header, base + signature_offset)) {
    error = "unreadable cache signature";
    return false;
  }
  const size_t n = be32(header + 4);
  if (n < sizeof header || n > kMaxSigBytes || n > signature_size) {
    error = "invalid cache signature length";
    return false;
  }
  std::vector<uint8_t> blob(n);
  if (!pread_all(fd, blob.data(), n, base + signature_offset)) {
    error = "truncated cache signature";
    return false;
  }
  const Bytes cd = primary_directory(blob);
  Bytes slots;
  uint32_t page_size;
  if (!slot_layout(cd, signature_offset, slots, page_size, error)) return false;
  // CodeDirectory special slot 9 is the parent launch constraint.
  // slot_layout has checked the complete negative slot range.
  if (be32(cd.data() + 24) >= 9)
    memcpy(parent_hash_.data(), cd.data() + be32(cd.data() + 16) - 9 * 32, 32);
  hashes_.resize(slots.size() / 32);
  memcpy(hashes_.data(), slots.data(), slots.size());
  base_ = base;
  limit_ = signature_offset;
  page_size_ = page_size;
  uint8_t digest[32];
  sha256(cd.data(), cd.size(), digest);
  memcpy(directory_id.data(), digest, directory_id.size());
  return true;
}

bool CodePages::read(int fd, uint64_t offset, std::span<uint8_t> out, std::string& error) const {
  auto reject = [&](std::string reason) {
    std::fill(out.begin(), out.end(), 0);
    error = std::move(reason);
    return false;
  };
  if (!page_size_ || offset > limit_ || out.size() > limit_ - offset)
    return reject("read outside signed cache prefix");
  std::array<uint8_t, 16384> page;
  size_t written = 0;
  while (written < out.size()) {
    const uint64_t pos = offset + written;
    const size_t within = pos % page_size_;
    const uint64_t start = pos - within;
    const size_t length = std::min<uint64_t>(page_size_, limit_ - start);
    if (!pread_all(fd, page.data(), length, base_ + start))
      return reject("short cache page at offset " + std::to_string(start));
    std::array<uint8_t, 32> hash;
    sha256(page.data(), length, hash.data());
    if (hash != hashes_[start / page_size_])
      return reject("CodeDirectory hash mismatch at file offset " + std::to_string(start));
    const size_t copy = std::min(out.size() - written, length - within);
    memcpy(out.data() + written, page.data() + within, copy);
    written += copy;
  }
  return true;
}

bool CodePages::check_all(int fd, std::string& error) const {
  if (!page_size_) { error = "no cache page hashes"; return false; }
  std::array<uint8_t, 16384> page;
  for (uint64_t off = 0; off < limit_; off += page_size_) {
    const size_t n = std::min<uint64_t>(limit_ - off, page_size_);
    if (!read(fd, off, std::span(page).first(n), error)) return false;
  }
  return true;
}

bool check_cache_pages(const CachePart& part, CdHash& directory_id, std::string& error) {
  CodePages pages;
  if (pages.load(part, directory_id, error) && pages.check_all(part.fd, error)) return true;
  directory_id = {};
  return false;
}

bool SystemTrustCache::load(int fd, TrustDomain domain) {
  entries_.clear();
  constrained_.clear();
  // Pin the complete IM4P, independently of any files supplied by the guest.
  // Source: Apple restore IPSW iPhone19,4 24B91034, BuildManifest component
  // Cryptex1,SystemTrustCache, Firmware/141-28400-104.dmg.aea.trustcache.
  constexpr uint8_t expected[32] = {
      0x25, 0x73, 0xc7, 0x98, 0xaf, 0x91, 0xe1, 0x7b, 0xed, 0xf8, 0x2e, 0xcb, 0x5b, 0x35, 0xf9, 0xb1,
      0xd1, 0xb9, 0x3f, 0xce, 0x52, 0x7c, 0x76, 0x27, 0x52, 0x60, 0x64, 0xd2, 0xc5, 0x2a, 0xb3, 0x3a};
  constexpr uint8_t static_digest[32] = {0xd3, 0x57, 0x1e, 0x43, 0x14, 0x71, 0xcd, 0xff, 0x0e, 0xd9, 0x06, 0xa2, 0x9a, 0x0f, 0x31, 0x2d, 0xb0, 0x0e, 0x16, 0xfa, 0x4b, 0x93, 0x1f, 0x10, 0x13, 0x95, 0xb8, 0xc9, 0x9e, 0x2f, 0xb8, 0xb8};
  const bool system = domain == TrustDomain::system_volume;
  std::vector<uint8_t> im4p(system ? 94129 : 3191);
  struct stat st{};
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size != static_cast<off_t>(im4p.size()) ||
      !pread_all(fd, im4p.data(), im4p.size(), 0)) return false;
  uint8_t digest[32];
  sha256(im4p.data(), im4p.size(), digest);
  if (memcmp(system ? static_digest : expected, digest, sizeof digest)) return false;

  // This pinned IM4P wraps a v2 trust cache in a DER OCTET STRING at offset 23.
  // The format is a version, UUID and count followed by 24-byte entries.
  const Bytes payload = Bytes(im4p).subspan(system ? 25 : 23);
  const uint32_t count = le32(payload.data() + 20);
  if (le32(payload.data()) != 2 || count != (payload.size() - 24) / 24 ||
      (payload.size() - 24) % 24) return false;
  for (uint32_t i = 0; i < count; ++i) {
    auto entry = payload.subspan(24 + i * 24, 24);
    // SHA-256, with no flags, constraint category or reserved bits set.
    if (entry[20] != 2 || entry[21] || entry[23]) continue;
    CdHash hash;
    memcpy(hash.data(), entry.data(), hash.size());
    if (entry[22]) constrained_.emplace_back(hash, entry[22]);
    else entries_.push_back(hash);
  }
  return !entries_.empty() || !constrained_.empty();
}

int SystemTrustCache::constraint_category(const CdHash& hash) const {
  for (const auto& entry : constrained_) if (entry.first == hash) return entry.second;
  return 0;
}

bool SystemTrustCache::contains_unrestricted(const CdHash& hash) const {
  return std::find(entries_.begin(), entries_.end(), hash) != entries_.end();
}
}  // namespace idroid::duo

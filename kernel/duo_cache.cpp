// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_cache.h"
#include "codesign_parse.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace idroid::duo {
namespace {
// Field offsets in dyld_cache_header and dyld_subcache_entry from the public
// mach-o/dyld_cache_format.h ABI. Android and the cache are little-endian.
using Header = std::array<uint8_t, 460>;
struct Entry {
  std::array<uint8_t, 16> uuid;
  uint64_t vm_offset;
  char suffix[32];
};
static_assert(sizeof(Entry) == 56);

template <typename T> T field(const Header& header, size_t offset) {
  T value;
  memcpy(&value, header.data() + offset, sizeof value);
  return value;
}

using trap::codesign_parse::pread_all;

bool open_part(int dir, const std::string& name, CacheSet& files, Header& header,
               std::string& error) {
  CachePart& part = files.parts.emplace_back();
  part.name = name;
  part.fd = openat(dir, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (part.fd < 0) { error = name + ": " + strerror(errno); return false; }
  struct stat st{};
  if (fstat(part.fd, &st) || !S_ISREG(st.st_mode) || !pread_all(part.fd, header.data(), header.size(), 0)
      || memcmp(header.data(), "dyld_v1", 7) || field<uint32_t>(header, 16) < header.size()) {
    error = name + ": invalid modern cache header";
    return false;
  }
  memcpy(part.uuid.data(), header.data() + 88, part.uuid.size());
  part.signature_offset = field<uint64_t>(header, 40);
  part.signature_size = field<uint64_t>(header, 48);
  const uint64_t eof = st.st_size;
  if (part.signature_offset < field<uint32_t>(header, 16) || part.signature_offset >= eof ||
      part.signature_size > eof - part.signature_offset) {
    error = name + ": invalid signature range";
    return false;
  }
  if (!part.signature_size) part.signature_size = eof - part.signature_offset;
  return true;
}
}  // namespace

CacheSet::~CacheSet() {
  for (const auto& part : parts) if (part.fd >= 0) close(part.fd);
}

bool open_cache_set(int dir, CacheSet& result, std::string& error) {
  Header header{};
  CacheSet files;
  if (!open_part(dir, cache_name, files, header, error)) return false;
  const uint64_t table = field<uint32_t>(header, 392);
  const uint32_t count = field<uint32_t>(header, 396);
  const auto main = files.parts.front();
  // Bound descriptor use and keep all metadata reads before the signature.
  if (!count || count > 256 || table < header.size() || table > main.signature_offset ||
      count > (main.signature_offset - table) / sizeof(Entry)) {
    error = "invalid Duo subcache table";
    return false;
  }
  for (unsigned i = 0; i < count; ++i) {
    Entry entry{};
    if (!pread_all(main.fd, &entry, sizeof entry, table + i * sizeof entry)) {
      error = "truncated Duo subcache table";
      return false;
    }
    const size_t n = strnlen(entry.suffix, sizeof entry.suffix);
    if (n < 2 || n == sizeof entry.suffix || entry.suffix[0] != '.' ||
        memchr(entry.suffix, '/', n)) {
      error = "invalid Duo subcache suffix";
      return false;
    }
    for (const auto& part : files.parts) {
      if (part.uuid == entry.uuid) { error = "duplicate Duo subcache UUID"; return false; }
    }
    std::string name = std::string(cache_name) + entry.suffix;
    if (!open_part(dir, name, files, header, error)) return false;
    if (files.parts.back().uuid != entry.uuid) { error = name + ": UUID mismatch"; return false; }
  }
  files.parts.swap(result.parts);
  return true;
}
}  // namespace idroid::duo

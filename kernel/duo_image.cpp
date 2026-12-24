// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_image.h"
#include "codesign_parse.h"
#include "macho.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace idroid::duo {
namespace {
using trap::codesign_parse::be32;
using trap::codesign_parse::le32;
using trap::codesign_parse::pread_all;

bool reject(std::string& error, const char* message) {
  error = message;
  return false;
}

bool within(uint64_t start, uint64_t size, uint64_t limit) {
  return start <= limit && size <= limit - start;
}

uint64_t le64(const uint8_t* p) {
  return uint64_t{le32(p + 4)} << 32 | le32(p);
}

uint64_t be64(const uint8_t* p) {
  return uint64_t{be32(p)} << 32 | be32(p + 4);
}

// mach/machine.h: CPU_SUBTYPE_ARM64E = 2, CPU_SUBTYPE_ARM64E_X1 = 12.
// Only userland ptrauth formats without ABI bits or with ABI version zero
// are understood for this iOS profile.
bool supported_subtype(uint32_t subtype, bool x1_only) {
  const uint32_t abi = subtype & 0xff000000u;
  const uint32_t cpu = subtype & 0x00ffffffu;
  return (abi == 0 || abi == 0x80000000u) && (cpu == 12 || (!x1_only && cpu == 2));
}

struct Slice {
  uint64_t offset, size;
  uint32_t subtype;
  bool fat;
};

bool select_slice(int fd, uint64_t length, Slice& result, std::string& error) {
  uint8_t header[8];
  if (length < sizeof header || !pread_all(fd, header, sizeof header, 0))
    return reject(error, "unreadable Duo Mach-O header");
  if (le32(header) == macho::kMagic64) {
    result = {0, length, 0, false};
    return true;
  }
  // fat_header and fat_arch[_64] follow mach-o/fat.h. Accept both byte orders.
  const uint32_t big = be32(header), little = le32(header);
  const bool is_big = big == 0xcafebabe || big == 0xcafebabf;
  if (!is_big && little != 0xcafebabe && little != 0xcafebabf)
    return reject(error, "unknown Duo executable format");
  const auto u32 = is_big ? be32 : le32;
  const auto u64 = is_big ? be64 : le64;
  const bool wide = u32(header) == 0xcafebabf;
  const uint32_t record_size = wide ? 32 : 20;
  const uint32_t count = u32(header + 4);
  if (!count || count > 1024 || !within(8, uint64_t(count) * record_size, length))
    return reject(error, "invalid Duo FAT architecture table");
  std::vector<uint8_t> table(size_t(count) * record_size);
  if (!pread_all(fd, table.data(), table.size(), 8)) return reject(error, "short Duo FAT table");
  bool found = false;
  std::vector<std::pair<uint64_t, uint64_t>> extents;
  for (uint32_t i = 0; i < count; ++i) {
    const uint8_t* record = table.data() + size_t(i) * record_size;
    const uint64_t start = wide ? u64(record + 8) : u32(record + 8);
    const uint64_t size = wide ? u64(record + 16) : u32(record + 12);
    const uint32_t align = u32(record + (wide ? 24 : 16));
    if ((wide && u32(record + 28)) || align >= 63 || (start & ((uint64_t{1} << align) - 1)) ||
        start < 8 + table.size() || !size || !within(start, size, length))
      return reject(error, "invalid Duo FAT slice extent");
    extents.emplace_back(start, start + size);
    if (u32(record) == macho::kCpuTypeArm64 && supported_subtype(u32(record + 4), true)) {
      if (found) return reject(error, "ambiguous Duo FAT arm64e.x1 slice");
      found = true;
      result = {start, size, u32(record + 4), true};
    }
  }
  std::sort(extents.begin(), extents.end());
  for (size_t i = 1; i < extents.size(); ++i)
    if (extents[i].first < extents[i-1].second) return reject(error, "overlapping Duo FAT slices");
  return found || reject(error, "no arm64e.x1 slice in Duo FAT executable");
}

constexpr uint32_t kExecute = 2, kDylinker = 7;
constexpr uint32_t kSegment64 = 0x19, kCodeSignature = 0x1d, kUnixThread = 5, kMain = 0x80000028u;
constexpr uint32_t kRead = 1, kWrite = 2, kExec = 4;
}  // namespace

BootImage::~BootImage() {
  if (fd_ >= 0) close(fd_);
}

void BootImage::clear() {
  if (fd_ >= 0) close(fd_);
  fd_ = -1;
  header_ = entry_ = minimum_ = end_ = 0;
  cdhash_ = {};
  pie_ = false;
  has_entry_ = false;
  initial_btype_ = 0xff;
  pages_ = {};
  mappings_.clear();
}

bool BootImage::load(int owned_fd, uint32_t filetype, const SystemTrustCache& trust, std::string& error) {
  clear();
  fd_ = owned_fd;
  error.clear();
  if (parse(filetype, trust, error)) return true;
  clear();
  return false;
}

bool BootImage::parse(uint32_t filetype, const SystemTrustCache& trust, std::string& error) {
  struct stat st{};
  if ((filetype != kExecute && filetype != kDylinker) || fd_ < 0 || fstat(fd_, &st) ||
      !S_ISREG(st.st_mode) || st.st_size <= 0) return reject(error, "invalid Duo executable file");
  Slice slice{};
  if (!select_slice(fd_, st.st_size, slice, error)) return false;
  std::array<uint8_t, macho::kHeaderSize> raw{};
  if (slice.size < raw.size() || !pread_all(fd_, raw.data(), raw.size(), slice.offset))
    return reject(error, "truncated Duo Mach-O header");
  const auto h = macho::parse_header(raw.data());
  if (h.magic != macho::kMagic64 || h.cputype != macho::kCpuTypeArm64 || h.filetype != filetype ||
      !supported_subtype(h.cpusubtype, slice.fat) || (slice.fat && h.cpusubtype != slice.subtype))
    return reject(error, "Duo executable slice or file type mismatch");
  if (!h.ncmds || h.ncmds > 16384 || h.sizeofcmds > (8u << 20) ||
      h.ncmds > h.sizeofcmds / 8 || !macho::commands_in_file(h.sizeofcmds, slice.size))
    return reject(error, "invalid Duo load command bounds");
  std::vector<uint8_t> cmds(h.sizeofcmds);
  if (!pread_all(fd_, cmds.data(), cmds.size(), slice.offset + raw.size()))
    return reject(error, "truncated Duo load commands");

  // Untrusted bootstrap reads are used only to locate the signature. Validate
  // both snapshots against its authenticated pages before taking any action on
  // entry points, mappings, or executable bytes.
  uint32_t cursor = 0, sig_off = 0, sig_size = 0;
  for (uint32_t i = 0; i < h.ncmds; ++i) {
    uint32_t cmd;
    const uint32_t size = macho::command_at(cmds.data(), h.sizeofcmds, cursor, &cmd);
    if (!size || (size & 7)) return reject(error, "malformed Duo load command");
    if (cmd == kCodeSignature) {
      if (sig_size || size != 16) return reject(error, "ambiguous Duo code signature");
      sig_off = le32(cmds.data() + cursor + 8);
      sig_size = le32(cmds.data() + cursor + 12);
      if (!sig_size || sig_off < raw.size() + cmds.size() || !within(sig_off, sig_size, slice.size))
        return reject(error, "Duo code signature outside slice");
    }
    cursor += size;
  }
  if (cursor != cmds.size() || !sig_size) return reject(error, "missing or invalid Duo code signature");
  if (!pages_.load_slice(fd_, slice.offset, sig_off, sig_size, cdhash_, error)) return false;
  if (!trust.contains_unrestricted(cdhash_)) return reject(error, "Duo executable absent from release trust cache");
  std::array<uint8_t, macho::kHeaderSize> signed_header{};
  if (!pages_.read(fd_, 0, signed_header, error)) return false;
  if (raw != signed_header) return reject(error, "Duo executable header changed while verifying");
  pie_ = filetype == kExecute && (h.flags & 0x200000u);  // MH_PIE
  std::vector<uint8_t> signed_cmds(cmds.size());
  if (!pages_.read(fd_, raw.size(), signed_cmds, error)) return false;
  if (cmds != signed_cmds) return reject(error, "Duo load commands changed while verifying");

  uint64_t main_offset = 0, guard_end = 0;
  bool have_main = false, have_thread = false, have_header = false;
  cursor = 0;
  for (uint32_t i = 0; i < h.ncmds; ++i) {
    const uint8_t* c = signed_cmds.data() + cursor;
    const uint32_t cmd = le32(c), size = le32(c + 4);
    cursor += size;
    if (cmd == kUnixThread) {
      // Only arm_thread_state64_t, as defined by mach/arm/thread_status.h.
      if (have_thread || have_main || size != 16 + 68 * 4 || le32(c + 8) != 6 || le32(c + 12) != 68)
        return reject(error, "invalid Duo initial thread state");
      entry_ = le64(c + 16 + 32 * 8);
      if (filetype == kDylinker)
        initial_btype_ = static_cast<uint8_t>((le32(c + 16 + 33 * 8) >> 10) & 3u);
      have_thread = true;
    } else if (cmd == kMain) {
      if (have_main || have_thread || filetype != kExecute || size != 24)
        return reject(error, "invalid Duo LC_MAIN entry point");
      main_offset = le64(c + 8);
      have_main = true;
    } else if (cmd == kSegment64) {
      if (size < 72 || uint64_t(le32(c + 64)) * 80 + 72 != size)
        return reject(error, "invalid Duo segment command");
      const auto address = le64(c + 24), vmsize = le64(c + 32);
      const auto offset = le64(c + 40), filesize = le64(c + 48);
      const auto maximum = le32(c + 56), initial = le32(c + 60);
      if (!within(address, vmsize, UINT64_MAX) || !within(offset, filesize, slice.size) ||
          filesize > vmsize || (initial & ~maximum) || (maximum & ~7u) ||
          (le32(c + 68) & 1u) ||  // SG_HIGHVM puts the file at the top of the segment.
          ((initial & (kWrite | kExec)) == (kWrite | kExec)))
        return reject(error, "invalid Duo executable segment bounds or protection");
      if (!strncmp(reinterpret_cast<const char*>(c + 8), "__PAGEZERO", 16)) {
        if (guard_end || address || offset || filesize || initial || maximum || !vmsize)
          return reject(error, "invalid Duo page-zero guard");
        guard_end = vmsize;
        continue;
      }
      if (!vmsize) continue;
      const bool executable = (initial & (kRead | kExec)) == (kRead | kExec);
      if ((initial & kExec) && (!executable || !within(offset, filesize, sig_off)))
        return reject(error, "unsigned or unreadable Duo code segment");
      if (!offset && filesize) {
        if (have_header || filesize < raw.size() + cmds.size() || !(initial & kRead))
          return reject(error, "ambiguous or incomplete Duo header mapping");
        have_header = true;
        header_ = address;
      }
      const bool immutable_readable = (initial & kRead) && !(maximum & kWrite);
      mappings_.push_back({address, vmsize, offset, filesize, executable, immutable_readable});
    }
  }
  if (!have_header || mappings_.empty() || (filetype == kDylinker && !have_thread))
    return reject(error, "Duo image lacks a header mapping or dyld thread entry");
  std::sort(mappings_.begin(), mappings_.end(), [](const Mapping& lhs, const Mapping& rhs) {
    return lhs.address < rhs.address;
  });
  minimum_ = mappings_.front().address;
  end_ = guard_end;
  for (const Mapping& m : mappings_) {
    if (m.address < end_) return reject(error, "overlapping Duo virtual segments");
    end_ = m.address + m.size;
  }
  if (have_main) {
    // LC_MAIN specifies a file offset from __TEXT. A separate __TEXT_EXEC
    // segment may contain the code even if the Mach header is read-only.
    if (!within(header_, main_offset, UINT64_MAX))
      return reject(error, "Duo LC_MAIN virtual address overflow");
    entry_ = header_ + main_offset;
    const auto backing = std::find_if(mappings_.begin(), mappings_.end(), [&](const Mapping& m) {
      return m.executable && main_offset >= m.offset &&
             within(main_offset - m.offset, 4, m.file_size) &&
             entry_ == m.address + (main_offset - m.offset);
    });
    if (backing == mappings_.end()) return reject(error, "Duo LC_MAIN outside executable text");
  }
  if (have_main || have_thread) {
    uint32_t first;
    if (!fetch(entry_, first, error)) return false;
    has_entry_ = true;
  }
  return true;
}

const BootImage::Mapping* BootImage::mapping_at(uint64_t address) const {
  auto it = std::upper_bound(mappings_.begin(), mappings_.end(), address,
      [](uint64_t value, const Mapping& m) { return value < m.address; });
  if (it == mappings_.begin()) return nullptr;
  const Mapping& m = *--it;
  return address - m.address < m.size ? &m : nullptr;
}

bool BootImage::fetch(uint64_t pc, uint32_t& word, std::string& error) const {
  word = 0;
  if (fd_ < 0 || (pc & 3)) return reject(error, "invalid or unaligned Duo instruction fetch");
  const Mapping* m = mapping_at(pc);
  if (!m) return reject(error, "Duo instruction outside executable image");
  const uint64_t offset = pc - m->address;
  if (!m->executable || !within(offset, 4, m->file_size))
    return reject(error, "Duo instruction outside file-backed executable bytes");
  std::array<uint8_t, 4> bytes{};
  if (!pages_.read(fd_, m->offset + offset, bytes, error)) return false;
  word = le32(bytes.data());
  return true;
}

bool BootImage::read_data(uint64_t address, std::span<uint8_t> out, std::string& error) const {
  const Mapping* m = mapping_at(address);
  if (!m || out.empty() || !within(address - m->address, out.size(), m->size))
    return reject(error, "Duo data read outside a mapped image segment");
  if (!m->immutable_readable)
    return reject(error, "Duo data read requires an immutable readable segment");

  const uint64_t offset = address - m->address;
  const size_t from_file = offset < m->file_size
      ? std::min<uint64_t>(out.size(), m->file_size - offset) : 0;
  if (from_file) {
    std::vector<uint8_t> bytes(from_file);
    if (!pages_.read(fd_, m->offset + offset, bytes, error)) return false;
    memcpy(out.data(), bytes.data(), bytes.size());
  }
  std::fill(out.begin() + from_file, out.end(), 0);
  return true;
}
}  // namespace idroid::duo

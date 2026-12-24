// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_segments.h"
#include "vm.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <span>
#include <sys/mman.h>

namespace idroid::duo {
namespace {
// dyld_cache_header, dyld_cache_mapping_info and dyld_cache_mapping_and_slide_info,
// as documented by the public mach-o/dyld_cache_format.h ABI.
template<class T> T field(const uint8_t* bytes, size_t offset) {
  T value;
  memcpy(&value, bytes + offset, sizeof value);
  return value;
}

bool within(uint64_t offset, uint64_t size, uint64_t limit) {
  return offset <= limit && size <= limit - offset;
}

bool layout(const CacheSet& cache, std::vector<Segment>& plan, std::string& error) {
  if (cache.parts.empty()) { error = "empty cache"; return false; }
  uint64_t base = 0, region = 0;
  for (size_t p = 0; p < cache.parts.size(); ++p) {
    const auto& part = cache.parts[p];
    std::array<uint8_t, 0x140> header;
    if (!part.pages.read(part.fd, 0, header, error)) return false;
    if (p == 0) {
      base = field<uint64_t>(header.data(), 0xe0);
      region = field<uint64_t>(header.data(), 0xe8);
      if (base < vm::kSharedRegionBase || !region || !within(base, region, vm::kNestingStart) ||
          !vm::range_in_guest(base, region)) { error = "invalid guest shared region"; return false; }
    }
    const auto table = field<uint32_t>(header.data(), 0x10);
    const auto count = field<uint32_t>(header.data(), 0x14);
    const auto with_slide = field<uint32_t>(header.data(), 0x138);
    const auto slide_count = field<uint32_t>(header.data(), 0x13c);
    // Each entry occupies a nonempty 16 KiB guest range. Also bound transient
    // allocations on files that have not yet demonstrated that property.
    if (!count || count > 4096 || count != slide_count || table < header.size() ||
        with_slide < header.size() || !within(table, uint64_t(count)*32, part.signature_offset) ||
        !within(with_slide, uint64_t(count)*56, part.signature_offset)) {
      error = part.name + ": invalid mapping tables";
      return false;
    }
    std::vector<uint8_t> basic(size_t(count)*32), extended(size_t(count)*56);
    if (!part.pages.read(part.fd, table, basic, error) ||
        !part.pages.read(part.fd, with_slide, extended, error)) return false;
    for (size_t i = 0; i < count; ++i) {
      const auto* b = basic.data() + i*32;
      const auto* e = extended.data() + i*56;
      Segment s{field<uint64_t>(e, 0), field<uint64_t>(e, 8), field<uint64_t>(e, 16),
                field<uint64_t>(e, 24), field<uint64_t>(e, 32), field<uint64_t>(e, 40),
                field<uint32_t>(e, 48), field<uint32_t>(e, 52), p};
      if (memcmp(b, e, 24) || memcmp(b + 24, e + 48, 8) ||
          !s.size || ((s.address | s.size | s.file_offset) & (vm::kPage - 1)) ||
          s.address < base || !within(s.address - base, s.size, region) ||
          !within(s.file_offset, s.size, part.signature_offset) ||
          !within(s.slide_offset, s.slide_size, part.signature_offset) ||
          (s.max_prot & ~7u) || (s.init_prot & ~s.max_prot) || (s.init_prot & 6u) == 6u) {
        error = part.name + ": invalid mapping " + std::to_string(i);
        return false;
      }
      plan.push_back(s);
    }
  }
  std::sort(plan.begin(), plan.end(), [](const Segment& a, const Segment& b) {
    return a.address < b.address;
  });
  for (size_t i = 1; i < plan.size(); ++i) {
    if (plan[i].address - plan[i-1].address < plan[i-1].size) {
      error = "overlapping Duo mappings";
      return false;
    }
  }
  return true;
}

struct Prepare {
  const CachePart& part;
  const Segment& segment;
  std::string& error;
};

int load_segment(void* ctx, void** staged) {
  auto& job = *static_cast<Prepare*>(ctx);
  const Segment& s = job.segment;
  void* tmp = mmap(nullptr, s.size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (tmp == MAP_FAILED) { job.error = "cannot allocate Duo segment"; return 3; }
  // The unpublished anonymous copy is never executable. Limit the length of
  // a verified read (and its failure wipe) even for a multi-gigabyte segment.
  for (uint64_t off = 0; off < s.size;) {
    const size_t n = std::min<uint64_t>(s.size - off, 1u << 20);
    std::span<uint8_t> block(static_cast<uint8_t*>(tmp) + off, n);
    if (!job.part.pages.read(job.part.fd, s.file_offset + off, block, job.error)) {
      munmap(tmp, s.size);
      return 1;
    }
    off += n;
  }
  if (mprotect(tmp, s.size, PROT_READ) != 0) {
    munmap(tmp, s.size);
    job.error = "cannot protect verified Duo segment";
    return 3;
  }
  *staged = tmp;
  return 0;
}
}  // namespace

const Segment* segment_containing(const std::vector<Segment>& staged, uint64_t address, size_t count) {
  auto it = std::upper_bound(staged.begin(), staged.end(), address,
      [](uint64_t at, const Segment& seg) { return at < seg.address; });
  if (!count || it == staged.begin()) return nullptr;
  const Segment& seg = *--it;
  return within(address - seg.address, count, seg.size) ? &seg : nullptr;
}

bool read_staged_data(const std::vector<Segment>& staged, uint64_t address,
                      std::span<uint8_t> out, std::string& error) {
  const Segment* seg = segment_containing(staged, address, out.size());
  if (!seg || !(seg->init_prot & PROT_READ) || (seg->max_prot & PROT_WRITE)) {
    error = "bootstrap data read outside an immutable readable cache segment";
    return false;
  }
  // stage_segments owns the entire host mapping and rebase_segments sealed
  // it before dispatch. The guest cannot change these mappings during boot.
  memcpy(out.data(), reinterpret_cast<const void*>(address), out.size());
  return true;
}

bool stage_segments(const CacheSet& cache, std::vector<Segment>& staged, std::string& error) {
  if (!staged.empty()) { error = "Duo segments already staged"; return false; }
  std::vector<Segment> plan;
  if (!layout(cache, plan, error)) return false;
  size_t placed = 0;
  for (const Segment& s : plan) {
    Prepare job{cache.parts[s.part_index], s, error};
    uint64_t dest = s.address;
    error.clear();
    // Fixed-address, without overwrite. vm reserves the exact range before
    // calling load_segment and moves the read-only copy into place atomically.
    if (vm::map_prepared(&dest, s.size, 0, 0, PROT_READ, load_segment, &job) != 0) {
      if (error.empty()) error = "guest VM cannot place Duo segment at " + std::to_string(dest);
      while (placed) {
        const auto& old = plan[--placed];
        vm::release(old.address, old.size);
      }
      return false;
    }
    ++placed;
  }
  staged.swap(plan);
  return true;
}
}  // namespace idroid::duo

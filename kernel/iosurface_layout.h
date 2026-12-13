// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Pure IOSurface geometry, used by the kernel and the regression test.
// Extended-border support adapted from tiann/iDroid #1310 (e3c0e36),
// kernel changes by Cris <114834266+crisazas@users.noreply.github.com>.
// Preserve the current branch's 64-byte alignment and compressed-format policy.
#include "iosurface.h"
#include "vm.h"

#include <algorithm>
#include <cstdint>

namespace idroid::iosurface {
namespace layout_detail {
inline constexpr uint64_t kMaxSize = 1ull << 31;
inline constexpr uint64_t kRowAlign = 64;
inline uint64_t align(uint64_t v) { return (v + kRowAlign - 1) / kRowAlign * kRowAlign; }

// The visible rows begin lead bytes into the declared backing interval.
// A caller can omit the last row's trailing padding; reserve that padding
// in the actual backing, but do not change the declared plane size.
inline bool rows(uint64_t width, uint64_t height, uint64_t ew, uint64_t eh,
                 uint64_t bytes, bool bytes_known, uint64_t lead,
                 uint64_t& stride, uint64_t& size, uint64_t& extent) {
  const uint64_t columns = width / ew + (width % ew != 0);
  const uint64_t count = height / eh + (height % eh != 0);
  uint64_t row_bytes;
  if (__builtin_mul_overflow(columns, bytes, &row_bytes)) return false;
  if (!stride) {
    if (row_bytes > UINT64_MAX - (kRowAlign - 1)) return false;
    stride = align(row_bytes);
  } else if (!bytes_known) {
    row_bytes = stride;
  } else if (count && stride < row_bytes) {
    return false;
  }
  if (__builtin_mul_overflow(count, stride, &extent)) return false;
  if (!size) {
    if (lead > UINT64_MAX - extent) return false;
    size = lead + extent;
  }
  // With row_bytes <= stride for non-empty rows, the multiplication and
  // addition below are bounded by the checked full-row extent.
  const uint64_t min_extent = count ? (count - 1) * stride + row_bytes : 0;
  return lead <= size && min_extent <= size - lead;
}
}  // namespace layout_detail

inline bool layout(Props& p) {
  using namespace layout_detail;
  if (!p.pixel_format && !p.bytes_per_element && !p.plane_count && !p.alloc_size)
    p.pixel_format = 0x42475241;  // BGRA
  if (!p.element_width) p.element_width = 1;
  if (!p.element_height) p.element_height = 1;
  const bool biplanar = p.pixel_format == 0x34323076 || p.pixel_format == 0x34323066 ||
                        p.pixel_format == 0x78343230 || p.pixel_format == 0x78663230;
  if (biplanar && !p.plane_count) {
    const bool ten = (p.pixel_format >> 24) == 'x';
    p.plane_count = 2;
    p.planes[0] = {p.width, p.height, 0, 0, 0, static_cast<uint16_t>(ten ? 2 : 1), 1, 1};
    p.planes[1] = {p.width / 2 + p.width % 2, p.height / 2 + p.height % 2,
                   0, 0, 0, static_cast<uint16_t>(ten ? 4 : 2), 1, 1};
  }
  if (p.plane_count > 4 || p.alloc_size > kMaxSize) return false;
  uint64_t backed = 0;
  if (p.plane_count) {
    p.offset = 0;
    uint64_t at = 0;
    uint64_t backing_end[4]{};
    for (uint32_t j = 0; j < p.plane_count; ++j) {
      Plane& pl = p.planes[j];
      if (!pl.element_width) pl.element_width = 1;
      if (!pl.element_height) pl.element_height = 1;
      const bool bytes_known = pl.bytes_per_element != 0;
      if (!pl.bytes_per_element) pl.bytes_per_element = 1;
      if (pl.has_base) {
        if (!pl.offset) pl.offset = pl.base;
        if (pl.base > pl.offset) return false;
      } else {
        if (!pl.offset && j) pl.offset = align(at);
        pl.base = pl.offset;
      }
      if (pl.base > kMaxSize || pl.offset > kMaxSize) return false;
      uint64_t extent;
      if (!rows(pl.width, pl.height, pl.element_width, pl.element_height,
                pl.bytes_per_element, bytes_known, pl.offset - pl.base,
                pl.bytes_per_row, pl.size, extent)) return false;
      if (pl.size > kMaxSize - pl.base || extent > kMaxSize - pl.offset) return false;
      const uint64_t end = pl.base + pl.size;
      backing_end[j] = std::max(end, pl.offset + extent);
      // The GPU may copy full stride rows. Neither declared backing nor
      // trailing stride padding may overlap another plane's allocation.
      for (uint32_t k = 0; k < j; ++k)
        if (pl.base < backing_end[k] && p.planes[k].base < backing_end[j] &&
            backing_end[j] > pl.base && backing_end[k] > p.planes[k].base) return false;
      at = std::max(at, end);
      backed = std::max(backed, backing_end[j]);
    }
    if (!p.alloc_size) p.alloc_size = at;
    if (p.alloc_size < at) return false;
    if (!p.bytes_per_row) p.bytes_per_row = p.planes[0].bytes_per_row;
    if (!p.bytes_per_element) p.bytes_per_element = p.planes[0].bytes_per_element;
  } else {
    bool bytes_known = p.bytes_per_element != 0;
    if (!p.bytes_per_element) {
      bytes_known = true;
      switch (p.pixel_format) {
        case 0x4c303038: case 0x41303038: p.bytes_per_element = 1; break;  // L008 A008
        case 0x4c303068: case 0x4c303136: case 0x32433038: p.bytes_per_element = 2; break;
        case 0x32433066: case 0x52476841: p.bytes_per_element = 8; break;
        case 0x52476641: p.bytes_per_element = 16; break;
        case 0x42475241: case 0x52474241: p.bytes_per_element = 4; break;  // BGRA RGBA
        default: p.bytes_per_element = 4; bytes_known = false;
      }
    }
    if (p.offset > kMaxSize) return false;
    if (!rows(p.width, p.height, p.element_width, p.element_height,
              p.bytes_per_element, bytes_known, p.offset, p.bytes_per_row,
              p.alloc_size, backed)) return false;
    if (backed > kMaxSize - p.offset) return false;
    backed += p.offset;
  }
  p.alloc_size = std::max(p.alloc_size, backed);
  if (!p.alloc_size) p.alloc_size = vm::kPage;
  if (p.alloc_size > kMaxSize) return false;
  p.alloc_size = vm::round_up(p.alloc_size);
  return true;
}
}  // namespace idroid::iosurface

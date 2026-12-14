// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/iosurface_layout.h"
#include <cstdio>

using idroid::iosurface::Props;
using idroid::iosurface::layout;
static int failures;
static void check(bool ok, const char* name) {
  std::printf("NETFIX_SURFACE_LAYOUT %s %s\n", name, ok ? "PASS" : "FAIL");
  if (!ok) ++failures;
}
// Observed phone dimensions/format/allocation size; plane geometry is
// synthetic, because the old refusal log did not print individual planes.
static Props extended420f() {
  Props p{};
  p.width = 344; p.height = 512; p.pixel_format = 0x34323066;
  p.alloc_size = 0x7b880; p.plane_count = 2;
  p.planes[0] = {344, 512, 0x2040, 512, 0x50000, 1, 1, 1, 0, true};
  p.planes[1] = {172, 256, 0x51040, 512, 0x2b880, 2, 1, 1, 0x50000, true};
  return p;
}
int main() {
  auto p = extended420f();
  check(layout(p) && p.planes[0].base == 0 && p.planes[0].offset == 0x2040 &&
        p.planes[1].base == 0x50000 && p.planes[1].offset == 0x51040 &&
        p.alloc_size == idroid::vm::round_up(0x7b880), "420f-extended-344x512");
  p = extended420f();
  p.planes[0].base = p.planes[0].offset + 1;
  check(!layout(p), "base-after-offset");
  p = extended420f();
  p.planes[1].size = (p.planes[1].offset-p.planes[1].base) + 255*512 + 343;
  check(!layout(p), "short-chroma");
  p = extended420f();
  p.planes[1].base = 0; p.planes[1].offset = 0;
  check(!layout(p), "explicit-zero-base-overlap");
  p = extended420f();
  p.alloc_size--;
  check(!layout(p), "allocation-short");
  p = extended420f();
  p.planes[0].offset = UINT64_MAX;
  check(!layout(p), "overflow-offset");
  p = {};
  p.width = 344; p.height = 512; p.pixel_format = 0x34323066;
  check(layout(p) && p.plane_count == 2 && p.planes[1].offset >= p.planes[0].size &&
        p.planes[1].base == p.planes[1].offset, "normal-420f");
  p = {};
  p.width = 360; p.height = 1; p.pixel_format = 0x41303038; p.alloc_size = 360;
  check(layout(p) && p.bytes_per_row == 384 && p.alloc_size >= 384, "short-last-row-A008");
  p = {};
  p.width = 640; p.height = 360; p.pixel_format = 0x42475241;
  p.offset = 0x30100; p.bytes_per_row = 3072; p.alloc_size = 0x16e040;
  check(layout(p) && p.offset == 0x30100, "extended-BGRA");
  p = {};
  p.width = 640; p.height = 360; p.pixel_format = 0x42475241;
  p.offset = 0x30100; p.bytes_per_row = 3072;
  p.alloc_size = p.offset + 359 * 3072 + 640 * 4 - 1;
  check(!layout(p), "short-extended-BGRA");
  p = {};
  p.width = 64; p.height = 64; p.pixel_format = 0x42475241; p.bytes_per_row = 4;
  check(!layout(p), "stride-short");
  p = {};
  p.alloc_size = 4096;
  check(layout(p) && p.alloc_size == idroid::vm::kPage, "alloc-only");
  p = {};
  p.width = 3840; p.height = 2160; p.pixel_format = 0x78343230;
  p.alloc_size = 0x19fae00; p.plane_count = 2;
  p.planes[0] = {3840, 2160, 0x7c280, 7936, 0x1151000, 2, 1, 1, 0x200, true};
  p.planes[1] = {1920, 1080, 0x118f280, 7936, 0x8a8800, 4, 1, 1, 0x1151200, true};
  check(layout(p), "upstream-4k-x420");
  // Supported compressed aliases must be allocated as linear surfaces.
  p = {};
  p.width = 1536; p.height = 1536; p.pixel_format = 0x26773372;
  p.bytes_per_row = 98304; p.alloc_size = 98304 * 96;
  p.element_width = p.element_height = 16;
  check(layout(p) && p.pixel_format == 0x77333072 && p.plane_count == 0 &&
        p.bytes_per_row == 6144 && p.alloc_size == idroid::vm::round_up(6144ull * 1536),
        "lossless-w3r-linear");
  p = {};
  p.width = 576; p.height = 2048; p.pixel_format = 0x26526841;
  check(layout(p) && p.pixel_format == 0x52476841 &&
        p.bytes_per_element == 8 && p.bytes_per_row == 4608, "lossless-rha-linear");
  p = {};
  p.width = 1088; p.height = 1984; p.pixel_format = 0x26424741;
  check(layout(p) && p.pixel_format == 0x42475241 &&
        p.bytes_per_element == 4 && p.bytes_per_row == 4352, "lossless-bga-linear");
  p = {};
  p.width = 1170; p.height = 2097; p.pixel_format = 0x26623338;
  check(layout(p) && p.pixel_format == 0x62336138 && p.plane_count == 2 &&
        p.planes[0].bytes_per_element == 4 && p.planes[1].bytes_per_element == 1 &&
        p.planes[1].offset >= p.planes[0].offset + p.planes[0].size,
        "lossless-b38-linear");
  p = {};
  p.width = 64; p.height = 64; p.pixel_format = 0x26787878;
  check(!layout(p), "unknown-compression-rejected");
  std::printf("NETFIX_SURFACE_LAYOUT_RESULT %s\n", failures ? "FAIL" : "PASS");
  return failures ? 1 : 0;
}

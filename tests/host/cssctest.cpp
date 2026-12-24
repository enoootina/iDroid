// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/cssc.h"
#include <array>
#include <cassert>
#include <limits>

// Encodings independently assembled with clang -march=armv8.9-a+cssc.
int main() {
  using idroid::cssc::execute;
  std::array<uint64_t, 31> r{};
  r[0] = 0xaaaaaaaaffffffff;
  assert(execute(0x5ac02000, r) && r[0] == 1);          // abs w0,w0
  r[0] = 0x8000000000000000;
  assert(execute(0xdac02000, r) && r[0] == (1ull << 63));
  r[0] = ~uint64_t{};
  assert(execute(0x5ac01c00, r) && r[0] == 32);        // cnt w0,w0
  assert(execute(0xdac01800, r) && r[0] == 5);         // ctz x0,x0
  assert(execute(0xdac01be0, r) && r[0] == 64);        // ctz x0,xzr
  assert(execute(0x5ac01be0, r) && r[0] == 32);
  r[1] = ~uint64_t{};
  r[2] = 1;
  assert(execute(0x9ac26020, r) && r[0] == 1);         // smax x0,x1,x2
  assert(execute(0x9ac26420, r) && r[0] == r[1]);      // umax
  assert(execute(0x9ac26820, r) && r[0] == r[1]);      // smin
  assert(execute(0x9ac26c20, r) && r[0] == 1);         // umin
  r[4] = uint64_t(-8);
  assert(execute(0x91c3e483, r) && r[3] == uint64_t(-7)); // smax x3,x4,#-7
  r[6] = 300;
  assert(execute(0x91cfe8c5, r) && r[5] == 250);       // umin x5,x6,#250
  auto saved = r;
  assert(execute(0x9adf6fff, r) && r == saved);         // umin xzr,xzr,xzr
  for (uint32_t other : {0xd65f0bffu, 0xd65f0fffu, 0xd503201fu, 0u, 0x11d00000u}) {
    assert(!execute(other, r) && r == saved);
  }
}

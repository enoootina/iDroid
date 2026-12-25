// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_guest_pac.h"
#include <cassert>
using namespace idroid::duo;

int main() {
  GuestPac keys;
  assert(!keys.ready() && keys.initialize() && keys.ready());
  assert(!keys.initialize());
  for (bool b : {false, true}) {
    for (uint64_t lr : {0ull, 0x1047b9abcull}) {
      uint64_t target = ~lr;
      const uint64_t signed_lr = keys.sign_code(lr, 0x100010100, b);
      assert(keys.auth_code(signed_lr, 0x100010100, b, target) && target == lr);
      for (unsigned bit = 39; bit < 64; ++bit) {
        target = ~lr;
        assert(!keys.auth_code(signed_lr ^ (uint64_t{1} << bit), 0x100010100, b, target));
        assert(target == ~lr);
      }
    }
  }
}

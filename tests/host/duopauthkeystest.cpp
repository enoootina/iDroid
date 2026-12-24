// SPDX-License-Identifier: GPL-3.0-or-later
// Build on Linux with -Wl,--wrap=prctl. Exercise the same query used by thread_prepare.
#include "../../kernel/duo_pauth.h"

#include <cassert>
#include <cstdlib>

static int mask, calls;

extern "C" int __wrap_prctl(int operation, ...) {
  if (operation != PR_PAC_GET_ENABLED_KEYS) std::abort();
  ++calls;
  return mask;
}

int main() {
  using idroid::duo::address_keys_enabled;
  assert(!address_keys_enabled(false) && calls == 0);
  for (mask = 0; mask < 16; ++mask) assert(address_keys_enabled(true) == (mask == 15));
  mask = -1;
  assert(!address_keys_enabled(true));
  mask = 31;
  assert(address_keys_enabled(true));
  assert(calls == 18);
}

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <sys/prctl.h>

namespace idroid::duo {

// Query the calling thread: forks and subsequent guest threads must not rely
// on a result cached at startup. No key material leaves the processor.
inline bool address_keys_enabled(bool has_address_pauth) {
  if (!has_address_pauth) return false;
  constexpr int required = PR_PAC_APIAKEY | PR_PAC_APIBKEY | PR_PAC_APDAKEY | PR_PAC_APDBKEY;
  const int keys = prctl(PR_PAC_GET_ENABLED_KEYS, 0UL, 0UL, 0UL, 0UL);
  return keys >= 0 && (keys & required) == required;
}

}  // namespace idroid::duo

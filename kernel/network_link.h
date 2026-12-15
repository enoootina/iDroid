// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// The Android panel atomically replaces network-v4, one record per source.
// The Darwin ABI values are from XNU bsd/net/{if_private,if_var_private}.h
// (IFNET_LQM_THRESH_* and if_interface_state). No radio state is inferred.
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>

#include "path.h"

namespace idroid::network_link {
struct Route {
  uint32_t source, mask, gateway, flags;  // network byte order
};
static_assert(sizeof(Route) == 16);

inline bool lookup(uint32_t source, Route& out) {
  if (!source) return false;
  char file[path::kMax + 32];
  int n = snprintf(file, sizeof file, "%s/../network-v4", path::root());
  if (n <= 0 || static_cast<size_t>(n) >= sizeof file) return false;
  const int fd = open(file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return false;
  Route row;
  bool found = false;
  for (int i = 0; i < 128 && read(fd, &row, sizeof row) == sizeof row; ++i) {
    if (row.source != source) continue;
    const uint32_t f = ntohl(row.flags);
    if (f <= 1 || f == (0x4c510000u | 20) || f == (0x4c510000u | 50) ||
        f == (0x4c510000u | 100)) {
      out = row;
      found = true;
    }
    break;
  }
  close(fd);
  return found;
}

// The actual route determines availability even with a stale panel snapshot,
// VPN, CLAT or standalone runner. Only the matching source can lower quality.
inline int32_t quality(uint32_t source) {
  if (!source) return -2;
  Route row;
  if (!lookup(source, row)) return 100;
  const auto flags = ntohl(row.flags);
  return flags > 1 ? static_cast<int32_t>(flags & 0xffu) : 100;
}

inline const char* category(int32_t value) {
  return value == -2 ? "off" : value == 20 ? "minimal" : value == 50 ? "poor" : "good";
}

struct State {
  uint8_t valid, rrc;
  int8_t lqm;
  uint8_t unavailable;
};
static_assert(sizeof(State) == 4);
inline State state(int32_t quality) {
  // Only link quality (0x02) and availability (0x04) are known.
  return {6, 0, static_cast<int8_t>(quality), static_cast<uint8_t>(quality == -2)};
}
}  // namespace idroid::network_link

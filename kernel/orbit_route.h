// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "network_route.h"
#include <cstddef>
#include <cstring>

namespace idroid::trap::orbit_route {
// Guest ABI: XNU bsd/net/necp.h (action 11, necp_stat_counts) and
// bsd/net/route.h (RTF_UP, RTF_GATEWAY). No per-route counters are
// exported by NetworkLink. Never substitute device-wide traffic totals.
struct Stats {
  uint64_t traffic[4]{};
  uint32_t metrics[8]{};
  uint32_t flags{};
  uint32_t padding{};
};
static_assert(sizeof(Stats) == 72 && offsetof(Stats, flags) == 64);
inline Stats stats(const NetworkRoute& route) {
  Stats out{};
  if (route.routed()) out.flags = route.gateway ? 3u : 1u;
  return out;
}

// Guest sockaddr layout from XNU bsd/netinet/in.h and bsd/netinet6/in6.h.
// The virtual en0 publishes IPv4 only. Never return the peer as the source.
enum class Selection { Ok, Invalid, NoRoute, Unsupported };
inline Selection select_address(const uint8_t* remote, size_t n, bool loop,
                                const NetworkRoute& route, uint8_t* out) {
  if (n < 16 || n > 128 || remote[0] != n) return Selection::Invalid;
  const auto family = remote[1];
  if (family != 2 && family != 30) return Selection::Unsupported;
  if (n != (family == 2 ? 16u : 28u)) return Selection::Invalid;
  uint8_t local[28]{};
  local[0] = remote[0];
  local[1] = family;
  if (family == 2) {
    if (loop != (remote[4] == 127)) return Selection::NoRoute;
    if (loop) {
      local[4] = 127;
      local[7] = 1;
    } else {
      if (!route.routed()) return Selection::NoRoute;
      memcpy(local + 4, &route.addr, 4);
    }
  } else {
    local[23] = 1;
    if (!loop || memcmp(remote + 8, local + 8, 16)) return Selection::NoRoute;
  }
  memcpy(out, local, n);
  return Selection::Ok;
}
}  // namespace idroid::trap::orbit_route

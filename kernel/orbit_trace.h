// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "log.h"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>

namespace idroid::orbit_trace {
// Enabled only on a real iOS boot. Never print guest strings, buffers,
// key data, file names, network peers, identifiers or request parameters.
inline bool enabled = false;
inline const char* role = nullptr;
enum Event : unsigned { Start, Connect4, Connect6, Completion, Keychain, Accounts, AKS, ACM, Count };
inline std::atomic<uint64_t> budgets[Count * 2]{};

inline void emit(Event event, int code, unsigned method = 0) {
  if (!role) return;
  const int saved = errno;
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    // Separate success/error budgets per process and category. Reset each 15s.
    auto& slot = budgets[event * 2 + (code != 0)];
    const uint64_t window = static_cast<uint64_t>(ts.tv_sec / 15) << 8;
    auto old = slot.load(std::memory_order_relaxed);
    while (old < window + 8) {
      auto next = old < window ? window + 1 : old + 1;
      if (!slot.compare_exchange_weak(old, next, std::memory_order_relaxed)) continue;
      constexpr const char* names[] = {"start","connect4","connect6","so_error","keychain-open","accounts-open","aks","acm"};
      logf("OrbitIOS t=%lld.%03ld role=%s stage=%s method=%u rc=%d",
           static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
           role, names[event], method, code);
      break;
    }
  }
  errno = saved;
}

inline void program(const char* base) {
  role = nullptr;
  if (!enabled || !base) return;
  constexpr const char* roles[] = {"Preferences","akd","accountsd","appleaccountd","adid",
      "apsd","amsaccountsd","securityd","trustd","cdpd","AuthKitUIService",
      "AuthenticationServicesAgent","mobileactivationd","nsurlsessiond","AppleAccountUIService"};
  for (auto r : roles) {
    if (strcmp(base, r)) continue;
    role = r;
    emit(Start, 0);
    return;
  }
}

struct Method {
  Event event;
  unsigned selector;
  const int32_t& result;
  ~Method() {
    if (event != Count) emit(event, result, selector);
  }
};
}  // namespace idroid::orbit_trace

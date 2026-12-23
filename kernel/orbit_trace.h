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
enum Event : unsigned { Start, Connect4, Connect6, Completion, Keychain, Accounts, AKS, ACM, Tx, Rx, End, TcpClose, Ipc, SysFailure, RefAsync, RefCreate, RefCombined, RefBlob, RefOther, UnlinkFailure, RefType, Count };
inline std::atomic<uint64_t> budgets[Count * 2 + 40]{};

inline void emit(Event event, int code, unsigned method = 0) {
  if (!role) return;
  const int saved = errno;
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    // Separate success/error budgets per process and category. Reset each 15s.
    auto& slot = budgets[event == Ipc && method && method <= 20 ? Count * 2 + (method - 1) * 2 + (code != 0) : event * 2 + (code != 0)];
    const uint64_t window = static_cast<uint64_t>(ts.tv_sec / 15) << 8;
    auto old = slot.load(std::memory_order_relaxed);
    // Record the first dropped IPC event once per bucket without its payload.
    while (old < window + (event == Ipc ? 9 : 8)) {
      auto next = old < window ? window + 1 : old + 1;
      if (!slot.compare_exchange_weak(old, next, std::memory_order_relaxed)) continue;
      if (next == window + 9) {
        logf("OrbitIOS t=%lld.%03ld role=%s stage=ipc-limit method=%u rc=%d",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, method, code);
        break;
      }
      constexpr const char* names[] = {"start","connect4","connect6","so_error","keychain-open","accounts-open","aks","acm","tx","rx","eof","tcp-close","ipc","sys-error","ref-async","ref-create","ref-combined","ref-blob","ref-other","unlink-failure","ref-type"};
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
      "AuthenticationServicesAgent","mobileactivationd","nsurlsessiond","AppleAccountUIService","appleidsetupd","identityservicesd","ctkd","transparencyd","devicecheckd","followupd"};
  for (auto r : roles) {
    if (strcmp(base, r)) continue;
    role = r;
    emit(Start, 0);
    return;
  }
}

// No socket addresses or file descriptors are emitted. A process-local
// ordinal relates initial non-blocking connect to subsequent data or errors.
inline std::atomic<unsigned> sockets[1024]{};
inline std::atomic<unsigned> sequence{0};
inline unsigned begin(int fd) {
  if (!role || static_cast<unsigned>(fd) >= 1024) return 0;
  auto id = sequence.fetch_add(1, std::memory_order_relaxed) % 65535 + 1;
  sockets[fd].store(id << 3, std::memory_order_relaxed);
  return id;
}
inline unsigned active(int fd) {
  return role && static_cast<unsigned>(fd) < 1024 ? sockets[fd].load(std::memory_order_relaxed) >> 3 : 0;
}
inline unsigned detach(int fd) {
  return role && static_cast<unsigned>(fd) < 1024 ? sockets[fd].exchange(0, std::memory_order_relaxed) : 0;
}
inline unsigned forget(int fd) { return detach(fd) >> 3; }
inline void transfer_event(int fd, bool read, int code, bool empty) {
  if (!active(fd) || code == 35 || code == 4) return; // Darwin EAGAIN/EINTR
  auto kind = read ? (!code && empty ? End : Rx) : Tx;
  const unsigned bit = kind == End ? 4 : read ? 2 : 1;
  auto state = sockets[fd].load(std::memory_order_relaxed);
  if (!(state >> 3)) return;
  if (!code && ((state & bit) || !sockets[fd].compare_exchange_strong(state, state | bit))) return;
  emit(kind, code, state >> 3);
}
inline unsigned peer(const char* comm) {
  constexpr const char* names[] = {"launchd","akd","adid","accountsd","appleaccountd",
      "securityd","trustd","apsd","cdpd","amsaccountsd","mobileactivation","identityservices",
      "ctkd","devicecheckd","transparencyd","appleidsetupd","Preferences","followupd"};
  unsigned i = 0;
  for (auto name : names) {
    ++i;
    if (!strncmp(comm, name, 17)) return i;
  }
  return 0;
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

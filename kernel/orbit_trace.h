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
enum Event : unsigned { Start, Connect4, Connect6, Completion, Keychain, Accounts, AKS, ACM, Tx, Rx, End, TcpClose, Ipc, SysFailure, RefAsync, RefCreate, RefCombined, RefBlob, RefOther, UnlinkFailure, RefType, ErrorDomainHint, MissingCode, HiddenCode, MixedCode, RefProfile, ReplyInline, ReplyExternal, ReplyPartial, Count };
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
    // Record the first dropped event once per bucket without its payload.
    const bool mark = event == Ipc || event == RefType || event == Rx || event == Tx;
    // Short bursts at sign-in exhaust the normal budget before the UI reply.
    const bool burst = (role && (!strcmp(role, "akd") || !strcmp(role, "ctkd"))) &&
        (event == Tx || event == Rx || event == RefType || event == RefCreate || event == AKS ||
         (event == Ipc && (method == 2 || method == 13 || method == 17)));
    const unsigned limit = burst || event >= ErrorDomainHint ? 32 : 8;
    while (old < window + limit + unsigned(mark)) {
      auto next = old < window ? window + 1 : old + 1;
      if (!slot.compare_exchange_weak(old, next, std::memory_order_relaxed)) continue;
      if (next == window + limit + 1) {
        const char* label = event == Ipc ? "ipc" : event == RefType ? "ref-type" : event == Rx ? "rx" : "tx";
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s-limit method=%u rc=%d",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, label, method, code);
        break;
      }
      constexpr const char* names[] = {"start","connect4","connect6","so_error","keychain-open","accounts-open","aks","acm","tx","rx","eof","tcp-close","ipc","sys-error","ref-async","ref-create","ref-combined","ref-blob","ref-other","unlink-failure","ref-type","error-domain-hint","error-code-missing","error-code-filtered","error-code-ambiguous","kt4-profile","reply-inline","reply-external","reply-partial"};
      static_assert(sizeof(names) / sizeof(*names) == Count);
      if (event >= ReplyInline) {
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s peer=%u",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, names[event], method);
        break;
      }
      if (event == MissingCode || event == HiddenCode || event == MixedCode) {
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s domains=%u",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, names[event], method);
        break;
      }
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
// Upper bit is private to the tracer. Keep detach's original ticket/flags layout.
constexpr unsigned last_rx = 1u << 31;
inline std::atomic<unsigned> sockets[1024]{};
inline std::atomic<unsigned> sequence{0};
inline unsigned begin(int fd) {
  if (!role || static_cast<unsigned>(fd) >= 1024) return 0;
  auto id = sequence.fetch_add(1, std::memory_order_relaxed) % 65535 + 1;
  sockets[fd].store(id << 3, std::memory_order_relaxed);
  return id;
}
inline unsigned active(int fd) {
  return role && static_cast<unsigned>(fd) < 1024 ? (sockets[fd].load(std::memory_order_relaxed) & ~last_rx) >> 3 : 0;
}
inline unsigned detach(int fd) {
  return role && static_cast<unsigned>(fd) < 1024 ? (sockets[fd].exchange(0, std::memory_order_relaxed) & ~last_rx) : 0;
}
inline unsigned forget(int fd) { return detach(fd) >> 3; }
inline void transfer_event(int fd, bool read, int code, bool empty) {
  if (!active(fd) || code == 35 || code == 4) return; // Darwin EAGAIN/EINTR
  auto kind = read ? (!code && empty ? End : Rx) : Tx;
  const unsigned bit = kind == End ? 4 : read ? 2 : 1;
  auto state = sockets[fd].load(std::memory_order_relaxed);
  const unsigned ticket = (state & ~last_rx) >> 3;
  if (!ticket) return;
  if (!code) {
    // Only akd needs direction changes on reused connections. A change
    // indicates traffic, never a request boundary or authentication result.
    const bool track = kind != End && !strcmp(role, "akd");
    if ((state & bit) && (!track || bool(state & last_rx) == read)) return;
    unsigned next = state | bit;
    if (track) next = read ? next | last_rx : next & ~last_rx;
    if (!sockets[fd].compare_exchange_strong(state, next, std::memory_order_relaxed)) return;
  }
  emit(kind, code, ticket);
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

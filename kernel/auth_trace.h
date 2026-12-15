// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Metadata-only tracing of the actual Apple Account call chain. Do not
// dump IPC payloads, credentials, account IDs, addresses, URL paths,
// keychain items, signatures, entitlements or arbitrary guest strings.
// Static roles and dependency categories only. No authentication changes.
#include <atomic>
#include <cstdint>
#include <string_view>
#include <time.h>
#include <unistd.h>

#include "log.h"

namespace idroid::auth_trace {
inline const char* role_for_path(std::string_view p) {
  if (p == "/usr/local/bin/netfix_smoke") return "probe";
  if (!(p.starts_with("/System/Library/") || p.starts_with("/System/Applications/") ||
        p.starts_with("/Applications/") || p.starts_with("/usr/libexec/") ||
        p.starts_with("/usr/sbin/"))) return nullptr;
  auto base = p.substr(p.find_last_of('/') + 1);
  struct Entry { std::string_view name; const char* role; };
  constexpr Entry names[] = {
    {"Preferences", "settings"}, {"Settings", "settings"},
    {"akd", "akd"}, {"appleaccountd", "appleaccountd"},
    {"appleidsetupd", "appleidsetupd"}, {"accountsd", "accountsd"},
    {"amsaccountsd", "amsaccountsd"}, {"AppStore", "appstore"},
    {"appstored", "appstored"}, {"itunesstored", "itunesstored"},
    {"securityd", "securityd"}, {"trustd", "trustd"},
    {"nsurlsessiond", "nsurlsessiond"}, {"cdpd", "cdpd"},
    {"apsd", "apsd"}, {"cloudd", "cloudd"}, {"adid", "adid"},
    {"fairplayd.H2", "media"}, {"fairplayd", "media"},
    {"ctkd", "ctkd"}, {"coreauthd", "coreauthd"},
    {"mobileactivationd", "mobileactivationd"},
    {"followupd", "followupd"}, {"devicecheckd", "devicecheckd"}, {"imagent", "imagent"},
    {"identityservicesd", "identityservicesd"},
    {"transparencyd", "transparencyd"}, {"familycircled", "familycircled"},
    {"networkserviceproxy", "networkserviceproxy"}, {"amsengagementd", "amsengagementd"},
    {"syncdefaultsd", "syncdefaultsd"}, {"kvsd", "syncdefaultsd"},
    {"bluetoothd", "bluetoothd"},
    {"com.apple.WebKit.Networking", "webkit-networking"},
    {"Networking", "webkit-networking"}, {"idroid-dns", "dns"}
  };
  for (const auto& e : names) if (base == e.name) return e.role;
  return nullptr;
}

// Called ONLY for a message addressed to the caller's bootstrap port.
// Detect fixed service-name families, not values or free-form strings.
// The caller never logs the examined bytes.
inline const char* dependency(const void* data, size_t size) {
  if (!data || !size) return nullptr;
  std::string_view v(static_cast<const char*>(data), size > 4096 ? 4096 : size);
  struct Family { std::string_view prefix; const char* label; };
  constexpr Family families[] = {
    {"com.apple.ak.", "authkit"}, {"com.apple.authkit", "authkit"},
    {"com.apple.aa.", "appleaccount"}, {"com.apple.appleaccount", "appleaccount"},
    {"com.apple.appleidsetup", "appleidsetup"},
    {"com.apple.xpc.amsaccountsd", "amsaccount"},
    {"com.apple.amsaccountsd", "amsaccount"},
    {"com.apple.accountsd", "accounts"}, {"com.apple.accounts.", "accounts"},
    {"com.apple.cdp", "cdp"}, {"com.apple.apsd", "push"}, {"com.apple.adid", "adid"},
    // Confirmed by the restored firmware job and the NetFix dependency lookup.
    // Do not infer bootstrap names from the coreauthd/mobileactivationd executables.
    {"com.apple.ctkd.token-client", "cryptotoken"},
    {"com.apple.hsa-authentication-server", "hsa"},
    {"com.apple.aps.", "push"}, {"com.apple.followup", "followup"},
    {"com.apple.devicecheck", "devicecheck"},
    {"com.apple.identityservices", "identityservices"},
    {"com.apple.cloudd", "cloud"}, {"com.apple.securityd", "security"},
    {"com.apple.trustd", "trust"}, {"com.apple.nsurlsessiond", "urlsession"},
    {"com.apple.transparencyd", "transparency"}, {"com.apple.familycircle", "family"},
    {"com.apple.networkserviceproxy", "networkproxy"}, {"com.apple.xpc.amsengagementd", "engagement"},
    {"com.apple.kvsd", "kv-sync"}, {"com.apple.syncdefaultsd", "kv-sync"}
  };
  for (const auto& f : families)
    if (v.find(f.prefix) != std::string_view::npos) return f.label;
  return nullptr;
}

enum class Stage : unsigned {
  Start, Exit, Bootstrap, Peer, IpcError, Connect, SocketError, Necp, SignatureError, IpcProbe, Storage, Origin, Count
};
inline constexpr const char* kStages[] = {
  "start", "exit", "bootstrap", "peer", "ipc-error", "connect",
  "socket-error", "necp", "signature-error", "ipc-probe", "storage", "origin"
};
static_assert(sizeof(kStages)/sizeof(*kStages) == static_cast<unsigned>(Stage::Count));
inline std::atomic<const char*> g_role{nullptr};
inline std::atomic<int32_t> g_pid{0};
inline std::atomic<unsigned> g_sem_ops{0};
inline constexpr uint32_t kLimit = 256;
inline constexpr uint64_t kWindowMs = 60000;

inline uint64_t monotonic_ms() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec)*1000 + ts.tv_nsec/1000000;
}

// Bound the write rate, not the process lifetime. The previous lifetime cap
// hid later phone sign-in attempts after startup traffic filled the trace.
// One atomic holds both the window and its count, so concurrent callers cannot
// reset each other's counters. No mutex can be inherited locked across fork.
class WindowBudget {
  std::atomic<uint64_t> state_{0};
public:
  void reset() { state_.store(0, std::memory_order_relaxed); }
  // Return the admitted record's ordinal, or zero when this window is full.
  uint32_t take(uint64_t ms, uint32_t limit) {
    const uint64_t window = ms / kWindowMs;
    uint64_t before = state_.load(std::memory_order_relaxed);
    for (;;) {
      uint64_t current = before >> 32;
      uint32_t count = static_cast<uint32_t>(before);
      // A caller can have sampled time before another thread advanced the
      // window. Charge it to the current window; never rewind and refill.
      if (window > current) { current = window; count = 0; }
      if (count >= limit) return 0;
      uint64_t next = (current << 32) | (count + 1);
      if (state_.compare_exchange_weak(before, next, std::memory_order_relaxed)) return count + 1;
    }
  }
};
static_assert(std::atomic<uint64_t>::is_always_lock_free);
inline WindowBudget g_budgets[static_cast<unsigned>(Stage::Count)];

inline const char* active() { return g_role.load(std::memory_order_relaxed); }
inline void event_at(uint64_t ms, Stage stage, uint32_t code, uint64_t status,
                     int32_t detail = 0, const char* target = "none") {
  const char* role = active();
  if (!role) return;
  auto index = static_cast<unsigned>(stage);
  if (index >= static_cast<unsigned>(Stage::Count)) return;
  uint32_t n = g_budgets[index].take(ms, kLimit);
  if (!n) return;
  logf("NETFIX AUTH_TRACE role=%s pid=%d host=%d ms=%llu stage=%s code=%u status=%llu detail=%d target=%s capped=%u",
       role, g_pid.load(std::memory_order_relaxed), static_cast<int>(getpid()), static_cast<unsigned long long>(ms),
       kStages[index], code, static_cast<unsigned long long>(status), detail,
       target, n == kLimit ? 1u : 0u);
}
inline void event(Stage stage, uint32_t code, uint64_t status, int32_t detail = 0,
                  const char* target = "none") {
  if (!active()) return;
  event_at(monotonic_ms(), stage, code, status, detail, target);
}
// One fixed record for each operation per process image, with no names or values.
inline void named_semaphore(bool post) {
  if (!log_on(Log::kAuthStorage)) return;
  const char* role = active();
  if (!role || (std::string_view(role) != "akd" && std::string_view(role) != "adid")) return;
  const unsigned bit = post ? 1u : 2u;
  if (g_sem_ops.fetch_or(bit, std::memory_order_relaxed) & bit) return;
  logf("NETFIX AUTH_SEM role=%s op=%s", role, post ? "post" : "wait");
}
inline void start(const char* path, int32_t guest_pid) {
  g_role.store(nullptr, std::memory_order_relaxed);
  for (auto& b : g_budgets) b.reset();
  g_sem_ops.store(0, std::memory_order_relaxed);
  g_pid.store(guest_pid, std::memory_order_relaxed);
  g_role.store(role_for_path(path), std::memory_order_relaxed);
  event(Stage::Start, 0, 0);
}
}  // namespace idroid::auth_trace

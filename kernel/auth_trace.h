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
    {"followupd", "followupd"}, {"devicecheckd", "devicecheckd"},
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
  Start, Exit, Bootstrap, Peer, IpcError, Connect, SocketError, Necp, SignatureError, Count
};
inline constexpr const char* kStages[] = {
  "start", "exit", "bootstrap", "peer", "ipc-error", "connect",
  "socket-error", "necp", "signature-error"
};
static_assert(sizeof(kStages)/sizeof(*kStages) == static_cast<unsigned>(Stage::Count));
inline std::atomic<const char*> g_role{nullptr};
inline std::atomic<int32_t> g_pid{0};
inline std::atomic<uint32_t> g_counts[static_cast<unsigned>(Stage::Count)]{};
inline constexpr uint32_t kLimit = 256;

inline const char* active() { return g_role.load(std::memory_order_relaxed); }
inline void event(Stage stage, uint32_t code, uint64_t status, int32_t detail = 0,
                  const char* target = "none") {
  const char* role = active();
  if (!role) return;
  auto index = static_cast<unsigned>(stage);
  if (index >= static_cast<unsigned>(Stage::Count)) return;
  auto& count = g_counts[index];
  uint32_t n = count.load(std::memory_order_relaxed);
  do {
    if (n >= kLimit) return;
  } while (!count.compare_exchange_weak(n, n+1, std::memory_order_relaxed));
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  const auto ms = static_cast<unsigned long long>(ts.tv_sec)*1000 + ts.tv_nsec/1000000;
  logf("NETFIX AUTH_TRACE role=%s pid=%d host=%d ms=%llu stage=%s code=%u status=%llu detail=%d target=%s capped=%u",
       role, g_pid.load(std::memory_order_relaxed), static_cast<int>(getpid()), ms,
       kStages[index], code, static_cast<unsigned long long>(status), detail,
       target, n+1 == kLimit ? 1u : 0u);
}
inline void start(const char* path, int32_t guest_pid) {
  g_role.store(nullptr, std::memory_order_relaxed);
  for (auto& n : g_counts) n.store(0, std::memory_order_relaxed);
  g_pid.store(guest_pid, std::memory_order_relaxed);
  g_role.store(role_for_path(path), std::memory_order_relaxed);
  event(Stage::Start, 0, 0);
}
}  // namespace idroid::auth_trace

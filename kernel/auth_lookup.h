// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Read-only launchd diagnostics. Service names must come from the firmware
// catalog, never from an arbitrary guest message. No raw payloads are logged.
#include "auth_trace.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace idroid::auth_lookup {
struct Service {
  std::string name;
  bool configured;
};
inline std::vector<Service> catalog;
inline auth_trace::WindowBudget lookup_count, fail_count;

inline bool name_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}
inline bool valid_name(std::string_view s) {
  if (!s.starts_with("com.apple.") || s.size() <= 10 || s.size() > 160) return false;
  for (char c : s)
    if (!name_char(c)) return false;
  return true;
}

// Called once before any guest threads or forks.
inline void init(const char* root) {
  catalog.clear();
  std::string filename = std::string(root) + "/../netfix-auth-services.tsv";
  FILE* f = fopen(filename.c_str(), "r");
  if (!f) {
    logf("NETFIX AUTH_CATALOG_RUNTIME count=0");
    return;
  }
  char line[256];
  while (fgets(line, sizeof line, f)) {
    std::string_view v(line);
    if (!v.ends_with('\n')) { catalog.clear(); break; }
    v.remove_suffix(1);
    auto tab = v.find('\t');
    if (tab == std::string_view::npos) continue;
    auto name = v.substr(0, tab), state = v.substr(tab + 1);
    if (!valid_name(name) || (state != "configured" && state != "pruned")) continue;
    catalog.push_back({std::string(name), state == "configured"});
    if (catalog.size() > 16384) { catalog.clear(); break; }
  }
  fclose(f);
  std::sort(catalog.begin(), catalog.end(),
            [](const Service& a, const Service& b) { return a.name < b.name; });
  logf("NETFIX AUTH_CATALOG_RUNTIME count=%zu", catalog.size());
}

inline const Service* find(std::string_view name) {
  auto it = std::lower_bound(catalog.begin(), catalog.end(), name,
      [](const Service& a, std::string_view b) { return a.name < b; });
  return it != catalog.end() && it->name == name ? &*it : nullptr;
}

inline uint32_t u32(const char* p) {
  uint32_t n;
  memcpy(&n, p, sizeof n);
  return n;
}
inline size_t bounded(size_t n) { return n < 8192 ? n : 8192; }

// Only recognize a bounded XPC scalar field with the expected type.
// Legacy XPC serialization: NUL/padded key, 32-bit type, scalar value.
// This is a conservative recognizer, not a general XPC decoder.
inline const char* field(const void* body, size_t len, std::string_view key,
                         uint32_t type, size_t& left) {
  left = 0;
  if (!body) return nullptr;
  len = bounded(len);
  auto p = static_cast<const char*>(body);
  bool magic = false;
  for (size_t i = 0; i + 4 <= len && i < 32; ++i)
    if (u32(p + i) == 0x42133742u) { magic = true; break; }
  if (!magic) return nullptr;
  size_t pad = (key.size() + 4) & ~size_t(3);
  for (size_t i = 0; i + pad + 4 <= len; ++i) {
    if (memcmp(p+i, key.data(), key.size()) || p[i+key.size()] != 0) continue;
    bool zero = true;
    for (size_t j=key.size(); j<pad; ++j) zero &= p[i+j] == 0;
    if (!zero || u32(p+i+pad) != type) continue;
    left = len-i-pad-4;
    return p+i+pad+4;
  }
  return nullptr;
}

inline const Service* match(const void* body, size_t len) {
  size_t left;
  const char* value = field(body, len, "name", 0x9000, left);
  if (!value || left < 4) return nullptr;
  size_t n = u32(value);
  if (n < 2 || n > 161 || n > left-4 || value[4+n-1] != 0) return nullptr;
  std::string_view s(value+4, n-1);
  return valid_name(s) ? find(s) : nullptr;
}

// XPC Mach message IDs observed in CI 131/132: bootstrap_look_up uses
// routine 207 (0x400000cf), XPC mach-service lookup uses routine 804
// (0x40000324). These are distinct from the old MIG bootstrap protocol.
inline constexpr bool lookup_id(uint32_t id) {
  return id == 0x400000cfu || id == 0x40000324u;
}

// Conservative fallback for launchd service lookups: a unique, complete
// NUL-terminated static service token. It is not a decoded dictionary field.
// Never scan ordinary XPC calls, emit message bytes or accept a prefix match.
// Multiple different catalog names make the attribution ambiguous.
inline const Service* catalog_token(const void* body, size_t len, bool& ambiguous) {
  if (!body || ambiguous) return nullptr;
  std::string_view v(static_cast<const char*>(body), bounded(len));
  const Service* found = nullptr;
  size_t from = 0;
  while (from < v.size()) {
    size_t i = v.find("com.apple.", from);
    if (i == std::string_view::npos) break;
    from = i + 10;
    if (i && name_char(v[i-1])) continue;
    size_t end = i + 10;
    while (end < v.size() && end-i <= 160 && name_char(v[end])) ++end;
    if (end == v.size() || v[end] != '\0' || end-i > 160) continue;
    const Service* candidate = find(v.substr(i, end-i));
    if (!candidate) continue;
    if (found && found != candidate) { ambiguous = true; return nullptr; }
    found = candidate;
  }
  return found;
}

inline bool error(const void* body, size_t len, int64_t& result) {
  size_t left;
  const char* p = field(body, len, "error", 0x3000, left);
  if (!p) p = field(body, len, "error", 0x4000, left);
  if (!p || left < 8) return false;
  memcpy(&result, p, sizeof result);
  return true;
}

struct Lookup {
  int32_t pid = 0;
  uint32_t reply = 0, request = 0;
  const Service* service = nullptr;
  bool token_only = false;
};
inline thread_local Lookup pending, previous;
inline const char* name(const Service* s) { return s ? s->name.c_str() : "unresolved"; }
inline const char* state(const Service* s) {
  return !s ? "unknown" : s->configured ? "configured" : "pruned";
}
inline bool budget(std::atomic<unsigned>& counter, unsigned max) {
  unsigned n = counter.load(std::memory_order_relaxed);
  while (n < max)
    if (counter.compare_exchange_weak(n, n+1, std::memory_order_relaxed)) return true;
  return false;
}
inline bool budget(auth_trace::WindowBudget& counter, unsigned max) {
  return counter.take(auth_trace::monotonic_ms(), max) != 0;
}
inline void request(uint32_t id, uint32_t reply, const Service* s, bool token_only = false) {
  auto role = auth_trace::active();
  if (!role) return;
  int32_t pid = auth_trace::g_pid.load(std::memory_order_relaxed);
  if (!s && !lookup_id(id)) return;
  pending = {pid, reply, id, s, token_only};
  // Keep both lookup routines even when the service cannot be recognized.
  if (budget(lookup_count, 1024))
    logf("NETFIX AUTH_LOOKUP role=%s pid=%d stage=request id=%u service=%s state=%s method=%s",
         role, pid, id, name(s), state(s), !s ? "unresolved" : token_only ? "catalog-token" : "typed-field");
}
inline void response(int32_t sender, uint32_t local, uint32_t id,
                     const void* body, size_t len, uint32_t descriptors) {
  auto role = auth_trace::active();
  int32_t pid = auth_trace::g_pid.load(std::memory_order_relaxed);
  if (!role || sender != 1 || !local || pending.pid != pid || pending.reply != local) return;
  Lookup l = pending;
  pending = {};
  previous = l;
  if ((!l.service && !lookup_id(l.request)) || !budget(lookup_count, 1024)) return;
  int64_t status = 0;
  bool known = error(body, len, status);
  logf("NETFIX AUTH_LOOKUP role=%s pid=%d stage=reply id=%u request=%u service=%s state=%s method=%s error_known=%d error=%lld descriptors=%u",
       role, pid, id, l.request, name(l.service), state(l.service),
       !l.service ? "unresolved" : l.token_only ? "catalog-token" : "typed-field", int(known),
       static_cast<long long>(status), descriptors);
}
inline void invalid_dest(uint32_t id, const char* reason) {
  auto role = auth_trace::active();
  if (!role || !budget(fail_count, 256)) return;
  int32_t pid = auth_trace::g_pid.load(std::memory_order_relaxed);
  const Service* prior = previous.pid == pid ? previous.service : nullptr;
  logf("NETFIX AUTH_PORT_FAIL role=%s pid=%d id=%u reason=%s previous_service=%s",
       role, pid, id, reason, name(prior));
}
}  // namespace idroid::auth_lookup

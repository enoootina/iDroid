// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// A writer is the process which issued the syscall. Forwarded text can
// describe a different process. No PID is inferred from message contents.
// Never export the observations themselves as CI artifacts.
#include <cerrno>
#include <cstring>

#include "auth_trace.h"

namespace idroid::auth_origin {
enum class Channel { Write, Writev, Fallback, Other, Match, Notify, Open, Iterator, Adapter };
enum class Event {
  Start, StartFail, EndFail, EndOk, EndOther, KeyContext, KeyDecode,
  Reference, Anisette, ServiceAbsent, AcmAbsent, ReadMissing, Incomplete, ReferencePrefix,
  IterEnd, IterItem, IterReset, IterValid,
  FpPublish, FpOpen, FpOpenDenied, FpClose, FpGetService, FpMethodDenied,
  FpTrapDenied, FpOtherDenied, FpStale, FpExhausted, FpRead
};

inline bool enabled() {
  if (!log_on(Log::kAuthOrigin)) return false;
  const char* role = auth_trace::active();
  if (!role) return false;
  std::string_view r(role);
  return r == "akd" || r == "adid" || r == "ctkd" || r == "mobileactivationd";
}

inline void record(Channel channel, Event event) {
  if (!enabled()) return;
  constexpr const char* channels[] = {"write", "writev", "fallback", "other", "match", "notify", "open", "iterator", "adapter"};
  constexpr const char* events[] = {
    "start", "start_fail", "end_fail", "end_ok", "end_other", "key_context",
    "key_decode", "reference", "anisette", "service_absent", "acm_absent", "read_missing", "incomplete", "ref_prefix",
    "iter_end", "iter_item", "iter_reset", "iter_valid",
    "fp_publish", "fp_open", "fp_open_denied", "fp_close", "fp_get_service", "fp_method_denied",
    "fp_trap_denied", "fp_other_denied", "fp_stale", "fp_exhausted", "fp_read"
  };
  const int saved = errno;
  const auto ms = auth_trace::monotonic_ms();
  auto& budget = auth_trace::g_budgets[static_cast<unsigned>(auth_trace::Stage::Origin)];
  const auto n = budget.take(ms, auth_trace::kLimit);
  if (n) {
    logf("NETFIX AUTH_ORIGIN role=%s pid=%d tid=%d ms=%llu channel=%s event=%s capped=%u",
         auth_trace::active(), auth_trace::g_pid.load(std::memory_order_relaxed),
         static_cast<int>(gettid()), static_cast<unsigned long long>(ms),
         channels[static_cast<unsigned>(channel)], events[static_cast<unsigned>(event)],
         n == auth_trace::kLimit ? 1u : 0u);
  }
  errno = saved;
}

inline bool word(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

inline bool exact(std::string_view line, std::string_view token) {
  for (size_t p = 0; (p = line.find(token, p)) != line.npos; ++p) {
    const auto end = p + token.size();
    if ((!p || (!word(line[p-1]) && line[p-1] != '-')) &&
        (end == line.size() || !word(line[end]))) return true;
  }
  return false;
}

// Only already-sampled console or trap previews. Never combine unrelated
// syscalls. A vector split across iovecs is one preview up to the cap.
inline void observe(std::string_view preview, Channel channel, bool truncated = false) {
  if (!enabled()) return;
  while (!preview.empty()) {
    const auto split = preview.find('\n');
    const auto line = preview.substr(0, split);
    // A cut error number may be a different value, even if the visible
    // digits match. Only complete lines can establish a strict outcome.
    if (truncated && split == preview.npos) {
      // A fully delimited descriptive phrase can be counted separately
      // when only its suffix was lost. Never infer a numeric result or a
      // successful operation from any truncated preview.
      const bool boundary = line.find("ADIProvisioning") != line.npos ||
                            line.find("SecKeyCreateRandomKey") != line.npos ||
                            line.find("AKAnisetteError") != line.npos;
      constexpr std::string_view reference = "Failed to create reference key";
      const auto pos = line.find(reference);
      if (boundary) {
        record(channel, Event::Incomplete);
      } else if (pos != line.npos) {
        const auto end = pos + reference.size();
        const bool phrase = (!pos || !word(line[pos - 1])) && end < line.size() && !word(line[end]);
        record(channel, phrase ? Event::ReferencePrefix : Event::Incomplete);
      }
      break;
    }
    if (exact(line, "ADIProvisioningStart succeeded"))
      record(channel, Event::Start);
    else if (exact(line, "ADIProvisioningStart failed"))
      record(channel, Event::StartFail);
    if (line.find("SecKeyCreateRandomKey") != line.npos) {
      if (exact(line, "-26276")) record(channel, Event::KeyContext);
      if (exact(line, "-26275")) record(channel, Event::KeyDecode);
    }
    if (line.find("Failed to create reference key") != line.npos) record(channel, Event::Reference);
    if (line.find("AKAnisetteError") != line.npos && exact(line, "-8004")) record(channel, Event::Anisette);
    if (exact(line, "ADIProvisioningEnd")) {
      if (exact(line, "-43004")) record(channel, Event::EndFail);
      else if (exact(line, "ADIProvisioningEnd succeeded")) record(channel, Event::EndOk);
      else record(channel, Event::EndOther);
    }
    if (split == preview.npos) break;
    preview.remove_prefix(split + 1);
  }
}

struct VectorPreview {
  char data[1024];
  size_t used = 0;
  bool full = false;
  void append(const char* src, size_t n, bool truncated) {
    if (full || !enabled()) return;
    if (n > sizeof data - used) {
      n = sizeof data - used;
      truncated = true;
    }
    memcpy(data + used, src, n);
    used += n;
    full = truncated;  // Do not join across an unsampled gap.
  }
  void finish(bool remaining = false) const {
    if (used) observe({data, used}, Channel::Writev, full || remaining);
  }
};

inline bool empty_match(std::string_view cls, Channel channel) {
  if (cls == "com_apple_driver_FairPlayIOKit") record(channel, Event::ServiceAbsent);
  else if (cls == "AppleCredentialManager") record(channel, Event::AcmAbsent);
  else return false;
  return true;
}
}  // namespace idroid::auth_origin

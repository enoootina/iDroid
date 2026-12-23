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
// Only literals from this table can be printed, never guest-provided text.
inline constexpr const char* domain_labels[] = {
    "unlisted",
    "AKAuthenticationErrorDomain",
    "AKErrorDomain",
    "NSOSStatusErrorDomain",
    "NSURLErrorDomain",
    "TKErrorDomain",
    "NSCocoaErrorDomain",
    "AAErrorDomain",
    "ACErrorDomain",
    "AKAppleIDAuthenticationErrorDomain",
    "CDPErrorDomain",
    "MobileActivationErrorDomain",
    "NSPOSIXErrorDomain",
    "AKAnisetteErrorDomain",
    "kCFErrorDomainCFNetwork",
    "NSMachErrorDomain",
    "ASAuthorizationError",
    "com.apple.AuthKit",
    "com.apple.AuthKit.Authentication",
    "com.apple.authkit",
    "com.apple.ak.auth.errors",
    "com.apple.ak.auth",
    "com.apple.ak.Authentication",
    "com.apple.AppleAccount",
    "com.apple.appleaccount",
    "com.apple.accounts",
    "com.apple.accounts.auth",
    "com.apple.CryptoTokenKit",
    "com.apple.CryptoTokenKit.error",
    "com.apple.ctk",
    "com.apple.ctkd",
    "com.apple.token",
    "com.apple.tokenkit",
    "com.apple.LocalAuthentication",
    "com.apple.security",
    "com.apple.securityd",
    "com.apple.security.keychain",
    "com.apple.MobileActivation",
    "com.apple.mobileactivation",
    "com.apple.mobileactivationd",
    "com.apple.DeviceCheck",
    "com.apple.coreauth",
    "com.apple.AOSKit",
    "com.apple.appleidauthentication",
    "com.apple.idms",
    "com.apple.AppleKeyStore",
    "com.apple.aks",
    "com.apple.security.AKS",
    "com.apple.icloud",
    "com.apple.cdp",
    "com.apple.ids",
    "com.apple.AuthenticationServices",
    "com.apple.appleaccount.authentication",
    "com.apple.AppleIDAuthSupport",
    "com.apple.accountsd",
    "com.apple.ams",
    "com.apple.AppleMediaServices",
    "com.apple.AppleID",
    "com.apple.GSA",
    "com.apple.gs",
    "com.apple.ak",
    "com.apple.akd",
    "com.apple.authkit.errors",
    "com.apple.AuthKit.Errors",
    "com.apple.CryptoTokenKit.ErrorDomain",
    "com.apple.cryptoTokenKit",
    "com.apple.CryptoTokenKit.TKErrorDomain",
    "com.apple.security.Keychain",
    "com.apple.security.SecKey",
    "com.apple.keystore",
    "com.apple.sos.error",
    "AKAuthenticationError",
    "AKAuthenticationErrorCode",
    "AKAppleIDAuthenticationError",
    "AKAppleIDAuthenticationControllerErrorDomain",
    "AKAuthenticationServerErrorDomain",
    "AKServerErrorDomain",
    "AKClientErrorDomain",
    "AKDeviceErrorDomain",
    "AKAttestationErrorDomain",
    "AKDeviceIdentityErrorDomain",
    "AKPasswordErrorDomain",
    "AKSRPErrorDomain",
    "AKURLSessionErrorDomain",
    "AKAuthenticationServicesErrorDomain",
    "AKAnisetteProvisioningErrorDomain",
    "AKInvalidTokenErrorDomain",
    "AKIDMSErrorDomain",
    "AKAppleIDErrorDomain",
    "AKGrandSlamErrorDomain",
    "AAError",
    "AAServerErrorDomain",
    "ACAccountStoreErrorDomain",
    "ACAccountErrorDomain",
    "AMSErrorDomain",
    "AMSServerErrorDomain",
    "ASDErrorDomain",
    "LAErrorDomain",
    "TKError",
    "TKTokenErrorDomain",
    "CryptoTokenKitErrorDomain",
    "NSOSStatusError",
    "NSXPCErrorDomain",
    "kCFErrorDomainOSStatus",
    "kCFErrorDomainCocoa",
    "NSUnderlyingErrorDomain",
    "SecErrorDomain",
    "AKSErrorDomain",
    "MobileActivationError",
    "DeviceIdentityErrorDomain",
    "AppleIDAuthSupportErrorDomain",
    "IDMSErrorDomain",
    "GSAErrorDomain",
    "DCErrorDomain",
    "IDSFoundationErrorDomain",
    "NSURLError",
    "NSCocoaError",
    "kAKErrorDomain",
    "kAKAuthenticationErrorDomain",
    "kTKErrorDomain",
    "kCFErrorDomainCFNetworkSocket",
    "AppleIDAuthenticationErrorDomain",
    "AppleAccountErrorDomain",
    "AppleKeyStoreErrorDomain",
    "CoreAuthErrorDomain",
    "NSLocalAuthenticationErrorDomain",
    "kCLErrorDomain",
    "NSXMLParserErrorDomain",
    "NSFileProviderErrorDomain",
    "AKAnisetteError",
    "AKAnisetteProvisioningError",
    "AKUnderlyingADIErrors",
    "AKADIError",
    "AKADIErrorDomain",
    "ADIError",
    "ADIErrorDomain",
    "CoreADIErrorDomain",
    "com.apple.CoreADI",
    "com.apple.adid",
    "com.apple.ADID",
    "com.apple.AuthKit.Anisette",
    "com.apple.MobileActivation.ErrorDomain",
    "com.apple.tk.error",
};
inline constexpr unsigned label_count = sizeof(domain_labels)/sizeof(domain_labels[0]);
inline std::atomic<unsigned> aks_calls{0};
inline bool enabled = false;
inline std::atomic<unsigned> kt4_failures{0};
inline std::atomic<unsigned> token_calls{0};
inline const char* role = nullptr;
enum Event : unsigned { Start, Connect4, Connect6, Completion, Keychain, Accounts, AKS, ACM, Tx, Rx, End, TcpClose, Ipc, SysFailure, RefAsync, RefCreate, RefCombined, RefBlob, RefOther, UnlinkFailure, RefType, ErrorDomainHint, MissingCode, HiddenCode, MixedCode, RefProfile, NetworkAction, ArchiveRoot, ArchiveCause, PlistStatus, ErrorDetail, FlowBegin, FlowEnd, AccountFieldsEvent, KeyRequest, KeyOutcome, ReplyInline, ReplyExternal, ReplyPartial, AccountRequest, AccountResponse, KeyMiss, KeyError, KeyUnknown, ProvisionStage, StateIO, StateOpen, Count };
inline std::atomic<uint64_t> budgets[Count * 2 + 128]{};

inline void emit(Event event, int code, unsigned method = 0, unsigned tag = 0, unsigned label_id = 0, unsigned ticket = 0) {
  if (!role) return;
  const int saved = errno;
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    // Separate success/error budgets per process and category. Reset each 15s.
    unsigned bucket = event;
    if (event == Ipc && method && method <= 24) bucket = Count + method - 1;
    // Keep frequent keychain misses and startup probes from hiding later failures.
    if (event == ErrorDomainHint && code == -25300) bucket = Count + 24;
    if (event == SysFailure && (method == 38 || method == 381 || method == 550))
      bucket = Count + 25 + (method == 38 ? 0 : method == 381 ? 1 : 2);
    if (event >= ReplyInline && event <= ReplyPartial && method && method <= 24)
      bucket = Count + 28 + method - 1;
    // Reserve separate capacity for add/update even during large lookup bursts.
    if (event == KeyRequest || event == KeyOutcome)
      bucket = Count + 52 + (event == KeyOutcome ? 5 : 0) + ((method & 7) <= 4 ? (method & 7) : 0);
    auto& slot = budgets[bucket * 2 + (code != 0)];
    const uint64_t window = static_cast<uint64_t>(ts.tv_sec / 15) << 8;
    auto old = slot.load(std::memory_order_relaxed);
    // Record the first dropped event once per bucket without its payload.
    const bool mark = event == SysFailure || event == ErrorDomainHint || event == Ipc || event == RefType || event == Rx || event == Tx;
    // Short bursts at sign-in exhaust the normal budget before the UI reply.
    const bool burst = (role && (!strcmp(role, "akd") || !strcmp(role, "ctkd"))) &&
        (event == Tx || event == Rx || event == RefType || event == RefCreate || event == AKS ||
         (event == Ipc && (method == 2 || method == 13 || method == 17)));
    const bool account_burst = (event == FlowBegin || event == FlowEnd || event == AccountRequest ||
        event == AccountResponse || event == AccountFieldsEvent || event == ErrorDetail || event == PlistStatus);
    const unsigned limit = (event == StateIO || event == StateOpen) ? 512 : account_burst ? 128 : event == KeyMiss || event == KeyUnknown || event == KeyRequest || event == KeyOutcome ? 192 : burst || event >= ErrorDomainHint ? 32 : 8;
    while (old < window + limit + unsigned(mark)) {
      auto next = old < window ? window + 1 : old + 1;
      if (!slot.compare_exchange_weak(old, next, std::memory_order_relaxed)) continue;
      if (next == window + limit + 1) {
        const char* label = event == SysFailure ? "sys-error" : event == ErrorDomainHint ? "error-domain-hint" : event == Ipc ? "ipc" : event == RefType ? "ref-type" : event == Rx ? "rx" : "tx";
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s-limit method=%u rc=%d",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, label, method, code);
        break;
      }
      constexpr const char* names[] = {"start","connect4","connect6","so_error","keychain-open","accounts-open","aks","acm","tx","rx","eof","tcp-close","ipc","sys-error","ref-async","ref-create","ref-combined","ref-blob","ref-other","unlink-failure","ref-type","error-domain-hint","error-code-missing","error-code-filtered","error-code-ambiguous","kt4-profile","necp-action","archive-root","archive-cause","plist17","error-record","flow-begin","flow-end","account-fields","keychain-request","keychain-outcome","reply-inline","reply-external","reply-partial","account-send","account-send-once","keychain-miss","keychain-error","keychain-unresolved","provision-stage","state-io","state-open"};
      static_assert(sizeof(names) / sizeof(*names) == Count);
      if (event == AccountFieldsEvent) {
        constexpr const char* phases[] = {"unknown","start","end","multiple"};
        logf("OrbitIOS t=%lld.%03ld role=%s stage=account-fields peer=%u ticket=%u phase=%s http=%d http-conflict=%u adi-43004=%u adi-domain-43004=%u linked-8004-43004=%u end-description=%u",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role,
             method, ticket, phases[tag & 3], code >= 100 && code <= 599 ? code : 0,
             unsigned(code == 600), unsigned((tag & 4) != 0), unsigned((tag & 8) != 0), unsigned((tag & 16) != 0),
             unsigned((tag & 32) != 0));
        break;
      }
      if (event == FlowBegin || event == FlowEnd) {
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s ticket=%u peer=%u window=%d aks-calls=%u adid-sends=%u",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, names[event], method >> 5, method & 31u, code, tag, label_id);
        break;
      }
      if (event == KeyOutcome || event == KeyRequest) {
        constexpr const char* ops[] = {"unknown","add","copy-matching","update","delete"};
        constexpr const char* cats[] = {"unknown","genp","inet","cert","keys","idnt"};
        constexpr const char* results[] = {"unknown","bool-true","bool-false","status-data",
            "missing","error","filtered","ambiguous","partial"};
        unsigned op = method & 7, cat = (method >> 3) & 7;
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s peer=%u op=%s class-hint=%s result=%s ticket=%u",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role,
             names[event], method >> 6, ops[op <= 4 ? op : 0], cats[cat <= 5 ? cat : 0],
             event == KeyRequest ? "pending" : results[code >= 0 && code <= 8 ? code : 0], tag);
        break;
      }
      if (event == ErrorDetail) {
        if (!method) {
          logf("OrbitIOS t=%lld.%03ld role=%s stage=error-record-limit",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role);
          break;
        }
        const char* name = domain_labels[label_id < label_count ? label_id : 0];
        const unsigned level = (method >> 17) & 63u;
        const unsigned count = method >> 23;
        if (code)
          logf("OrbitIOS t=%lld.%03ld role=%s stage=error-record depth=%u domains=%u repeats=%u rc=%d tag=%u domain=%s ticket=%u",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
               role, level, method & 131071u, count, code, tag, name, ticket);
        else
          logf("OrbitIOS t=%lld.%03ld role=%s stage=error-record depth=%u domains=%u repeats=%u code=filtered tag=%u domain=%s ticket=%u",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
               role, level, method & 131071u, count, tag, name, ticket);
        break;
      }
      if (event == PlistStatus) {
        constexpr const char* results[] = {"unknown","no-error-record","unsupported-or-incomplete",
            "limit","error-record","ambiguous"};
        const auto* label = code > 0 && code <= 5 ? results[code] : results[0];
        logf("OrbitIOS t=%lld.%03ld role=%s stage=plist17 peer=%u result=%s",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role, method, label);
        break;
      }
      if (event == ArchiveRoot || event == ArchiveCause) {
        if (code)
          logf("OrbitIOS t=%lld.%03ld role=%s stage=%s domains=%u rc=%d",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role, names[event], method, code);
        else
          logf("OrbitIOS t=%lld.%03ld role=%s stage=%s domains=%u code=unavailable",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role, names[event], method);
        break;
      }
      if (event == AccountRequest || event == AccountResponse) {
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s peer=%u format=%d ticket=%u",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000),
             role, names[event], method, code, ticket);
        break;
      }
      if (event == ProvisionStage || event == StateIO || event == StateOpen) {
        logf("OrbitIOS t=%lld.%03ld role=%s stage=%s method=%u rc=%d",
             static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role, names[event], method, code);
        break;
      }
      if (event >= KeyMiss) {
        constexpr const char* ops[] = {"unknown", "add", "copy-matching", "update", "delete"};
        const char* op = method <= 4 ? ops[method] : ops[0];
        if (event == KeyUnknown)
          logf("OrbitIOS t=%lld.%03ld role=%s stage=%s op=%s",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role, names[event], op);
        else
          logf("OrbitIOS t=%lld.%03ld role=%s stage=%s op=%s rc=%d",
               static_cast<long long>(ts.tv_sec), static_cast<long>(ts.tv_nsec / 1000000), role, names[event], op, code);
        break;
      }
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
  if (!role || static_cast<unsigned>(fd) >= 1024 || code == 35 || code == 4) return; // Darwin EAGAIN/EINTR
  auto kind = read ? (!code && empty ? End : Rx) : Tx;
  const unsigned bit = kind == End ? 4 : read ? 2 : 1;
  auto state = sockets[fd].load(std::memory_order_relaxed);
  const unsigned ticket = (state & ~last_rx) >> 3;
  if (!ticket) return;
  while (!code) {
    // Only akd needs direction changes on reused connections. A change
    // indicates traffic, never a request boundary or authentication result.
    const bool track = kind != End && !strcmp(role, "akd");
    if ((state & bit) && (!track || bool(state & last_rx) == read)) return;
    unsigned next = state | bit;
    if (track) next = read ? next | last_rx : next & ~last_rx;
    if (sockets[fd].compare_exchange_strong(state, next, std::memory_order_relaxed)) break;
    if (((state & ~last_rx) >> 3) != ticket) return;
  }
  emit(kind, code, ticket);
}
inline unsigned peer(const char* comm) {
  constexpr const char* names[] = {"launchd","akd","adid","accountsd","appleaccountd",
      "securityd","trustd","apsd","cdpd","amsaccountsd","mobileactivation","identityservices",
      "ctkd","devicecheckd","transparencyd","appleidsetupd","Preferences","followupd",
      "AuthKitUIService","AuthenticationServicesAgent","AppleAccountUIService","nsurlsessiond"};
  unsigned i = 0;
  for (auto name : names) {
    ++i;
    if (!strncmp(comm, name, 17) || (strlen(name) > 16 && !strncmp(comm, name, 16) && !comm[16]) || (strlen(name) >= 15 && !strncmp(comm, name, 15) && !comm[15])) return i;
  }
  return 0;
}

struct Method {
  Event event;
  unsigned selector;
  const int32_t& result;
  ~Method() {
    if (event == AKS && role && !strcmp(role, "ctkd"))
      aks_calls.fetch_add(1, std::memory_order_relaxed);
    if (event != Count) emit(event, result, selector);
  }
};
}  // namespace idroid::orbit_trace

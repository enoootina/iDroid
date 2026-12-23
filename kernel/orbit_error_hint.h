// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "orbit_trace.h"
#include <string_view>

namespace idroid::orbit_trace {
// A hint about an inline message, never proof of a server response. Ignore
// out-of-line data. Never retain a body pointer or print strings/unknown codes.
struct ErrorHint {
  unsigned domains = 0;
  int code = 0;
  bool ambiguous = false;
  bool filtered = false;
  Event event() const {
    if (ambiguous) return MixedCode;
    if (filtered) return HiddenCode;
    return code ? ErrorDomainHint : MissingCode;
  }
};
inline ErrorHint error_hint(const char* from, unsigned to, const uint8_t* bytes, size_t len) {
  ErrorHint h{};
  if (!from || !bytes || !len || len > 32768) return h;
  if (!((!strcmp(from, "akd") && (to == peer("Preferences") || to == peer("accountsd") || to == peer("appleaccountd"))) ||
        (!strcmp(from, "ctkd") && to == peer("akd")) ||
        (!strcmp(from, "securityd") && to == peer("akd")) ||
        (!strcmp(from, "adid") && to == peer("akd")))) return h;
  const std::string_view body(reinterpret_cast<const char*>(bytes), len);
  constexpr std::string_view domains[] = {"AKAuthenticationErrorDomain", "AKErrorDomain",
      "NSOSStatusErrorDomain", "NSURLErrorDomain", "TKErrorDomain", "NSCocoaErrorDomain",
      "AAErrorDomain", "ACErrorDomain", "AKAppleIDAuthenticationErrorDomain"};
  unsigned bit = 1;
  for (auto domain : domains) {
    if (body.find(domain) != std::string_view::npos) h.domains |= bit;
    bit <<= 1;
  }
  if (!h.domains) return h;
  // Same aligned XPC signed integer encoding as ipc.cpp. Only classify
  // explicit code fields, never adjacent arbitrary integers or userInfo.
  for (size_t i = 0; i + 20 <= len; i += 4) {
    size_t off = 0;
    if (!memcmp(bytes+i, "NSCode", 7) || !memcmp(bytes+i, "code", 5)) off = i+8;
    else if (!memcmp(bytes+i, "ErrorCode", 10) || !memcmp(bytes+i, "errorCode", 10)) off = i+12;
    else continue;
    if (off + 12 > len) continue;
    uint32_t type;
    int64_t value;
    memcpy(&type, bytes+off, 4);
    if (type != 0x3000) continue;
    memcpy(&value, bytes+off+4, 8);
    switch (value) {
      case -50: case -25291: case -25293: case -25300: case -25308:
      case -26275: case -34018: case -1001: case -1003: case -1004:
      case -1005: case -1009: case -1200: case -1202: case -536870201:
      case -7001: case -7003: case -7005: case -7006: case -7026:
      case -7091: case -7092: case -7101: case -7114:
        if (h.code && h.code != value) h.ambiguous = true;
        h.code = static_cast<int>(value);
        break;
      default: h.filtered = true;
    }
  }
  if ((h.domains & (h.domains - 1)) || (h.filtered && h.code)) h.ambiguous = true;
  if (h.ambiguous || h.filtered) h.code = 0;
  return h;
}
}  // namespace idroid::orbit_trace

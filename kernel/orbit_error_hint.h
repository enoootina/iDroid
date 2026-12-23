// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "orbit_trace.h"
#include "orbit_archive.h"
#include "orbit_plist17.h"
#include <string_view>

namespace idroid::orbit_trace {
// A local hint only. Use bounded copies already owned by IPC, never guest
// addresses. Never retain a body pointer or print strings/unknown codes.
// Decode only complete NSDomain strings, including UTF-16LE and trailing NUL.
inline unsigned label_for(unsigned domain, std::string_view raw) {
  if (domain && domain < 65536 && !(domain & (domain-1)))
    return 1u + static_cast<unsigned>(__builtin_ctz(domain));
  if (domain != 65536 || raw.empty() || raw.size() > 162) return 0;
  char ascii[81]{};
  const unsigned step = raw.size() >= 2 && !raw[1] ? 2 : 1;
  if (raw.size()%step || raw.size()/step > sizeof ascii) return 0;
  size_t len = 0;
  for (size_t j=0; j<raw.size(); j+=step) {
    if (step==2 && raw[j+1]) return 0;
    if (!raw[j] && j+step == raw.size()) break;
    if (raw[j] < 32 || raw[j] > 126) return 0;
    ascii[len++] = raw[j];
  }
  for (unsigned j=1; j<label_count; ++j)
    if (std::string_view(ascii,len) == domain_labels[j]) return j;
  return 0;
}
struct ErrorHint {
  unsigned domains = 0;
  int code = 0;
  bool ambiguous = false;
  bool filtered = false;
  unsigned cause_domain = 0;
  int cause_code = 0;
  bool primary = false;
  unsigned plist17 = 0;
  AccountFields fields{};
  // Only bounded diagnostic codes cross the IPC lock. Group identical diagnostic
  // tuples, never infer that two unlisted domains represent the same service.
  struct Detail { unsigned domain; int code; unsigned level; unsigned repeats; unsigned group; unsigned tag; unsigned label; };
  Detail details[8]{};
  unsigned used = 0;
  bool overflow = false;
  void add(unsigned domain, int value, unsigned level, unsigned repeats = 1, unsigned group = 0, unsigned tag = 0, unsigned label = 0) {
    for (unsigned j = 0; j < used; ++j) {
      auto& row = details[j];
      if (row.domain == domain && row.code == value && row.level == level &&
          row.group == group && (group || (value && domain != 65536))) {
        row.repeats += repeats;
        return;
      }
    }
    if (used == 8) { overflow = true; return; }
    details[used++] = {domain,value,level,repeats,group,tag,label};
  }
  void include(const ErrorHint& other) {
    const unsigned offset = used;
    for (unsigned j = 0; j < other.used; ++j) {
      const auto& d = other.details[j];
      add(d.domain,d.code,d.level,d.repeats,d.group ? offset+j+1 : 0,d.tag ? offset+d.tag : 0,d.label);
    }
    overflow |= other.overflow;
  }
  Event event() const {
    if (ambiguous) return MixedCode;
    if (filtered) return HiddenCode;
    return code ? ErrorDomainHint : MissingCode;
  }
};
inline bool reply_route(const char* from, unsigned to) {
  if (!from || !to) return false;
  const bool ui = to == peer("Preferences") || to == peer("AuthKitUIService") ||
                  to == peer("AuthenticationServicesAgent") || to == peer("AppleAccountUIService");
  if (!strcmp(from, "AuthKitUIService") || !strcmp(from, "AuthenticationServicesAgent") ||
      !strcmp(from, "AppleAccountUIService")) return ui || to == peer("akd");
  if (!strcmp(from, "nsurlsessiond")) return to == peer("akd") || to == peer("accountsd");
  if (!strcmp(from, "akd")) return ui || to == peer("accountsd") || to == peer("appleaccountd") ||
      to == peer("adid") || to == peer("nsurlsessiond");
  if (!strcmp(from, "accountsd")) return ui || to == peer("akd") || to == peer("appleaccountd");
  if (!strcmp(from, "appleaccountd")) return ui || to == peer("akd") || to == peer("accountsd");
  if (!strcmp(from, "securityd")) return to == peer("akd") || to == peer("accountsd") ||
      to == peer("appleaccountd") || to == peer("ctkd") || ui;
  if (!strcmp(from, "mobileactivationd")) return to == peer("cdpd") || to == peer("akd");
  return to == peer("akd") && (!strcmp(from, "ctkd") || !strcmp(from, "securityd") ||
         !strcmp(from, "adid") || !strcmp(from, "cdpd") || !strcmp(from, "trustd"));
}
// Fixed presence flags only. Never log the body or infer sign-in success.
inline int account_shape(const uint8_t* bytes, size_t n) {
  if (!bytes || !n) return 0;
  if (n > 32768) return 32;
  std::string_view view(reinterpret_cast<const char*>(bytes),n);
  int shape = 1;
  if (view.find("bplist") != view.npos) shape |= 2;
  if (view.find("NSError") != view.npos || view.find("NSDomain") != view.npos) shape |= 4;
  if (view.find("NSCode") != view.npos || view.find("errorCode") != view.npos) shape |= 8;
  if (view.find("NSKeyedArchiver") != view.npos) shape |= 16;
  if (view.find("bplist16") != view.npos) shape |= 64;
  if (view.find("bplist17") != view.npos) shape |= 128;
  if (view.find("bplist00") != view.npos && view.find("NSKeyedArchiver") == view.npos) shape |= 256;
  return shape;
}
// Archived NSError domains may be UTF-16BE in a binary plist. Look only
// for the same fixed domain names, without decoding any archived values.
inline bool archived_domain(std::string_view body, std::string_view name) {
  if (name.empty() || name.size() > 64) return false;
  char encoded[128]{};
  for (size_t i = 0; i < name.size(); ++i) encoded[2*i+1] = name[i];
  return body.find(std::string_view(encoded, name.size()*2)) != std::string_view::npos;
}
inline ErrorHint error_hint(const char* from, unsigned to, const uint8_t* bytes, size_t len) {
  ErrorHint h{};
  if (!bytes || !len || len > 32768 || !reply_route(from, to)) return h;
  const std::string_view body(reinterpret_cast<const char*>(bytes), len);
  constexpr std::string_view domains[] = {"AKAuthenticationErrorDomain", "AKErrorDomain",
      "NSOSStatusErrorDomain", "NSURLErrorDomain", "TKErrorDomain", "NSCocoaErrorDomain",
      "AAErrorDomain", "ACErrorDomain", "AKAppleIDAuthenticationErrorDomain",
      "CDPErrorDomain", "MobileActivationErrorDomain", "NSPOSIXErrorDomain",
      "AKAnisetteErrorDomain", "kCFErrorDomainCFNetwork", "NSMachErrorDomain", "ASAuthorizationError"};
  const bool archive = body.find("bplist") != std::string_view::npos;
  unsigned bit = 1;
  for (auto domain : domains) {
    if (body.find(domain) != std::string_view::npos || (archive && archived_domain(body, domain))) h.domains |= bit;
    bit <<= 1;
  }
  auto accept = [](ErrorHint& h, int64_t value) {
    switch (value) {
      case -4: case -34: case -36: case -108: case -128:
      case -25243: case -25256: case -25299: case -25304: case -25307:
      case -25311: case -25316: case -25320: case -25294:
      case -50: case -25291: case -25293: case -25300: case -25308:
      // Diagnostic statuses reported in upstream iDroid issue #1454.
      case -45059: case -26276: case -26275: case -34018: case -1001: case -1003: case -1004:
      case -999: case -1000: case -1002: case -1006: case -1007: case -1008:
      case -1011: case -1012: case -1013: case -1015: case -1016: case -1017:
      case -1201: case -1203: case -1204: case -1205: case -1206:
      case -1005: case -1009: case -1200: case -1202: case -536870201:
      case -43004: case -7018: case -8001: case -8004: case -8007:
      case -7001: case -7003: case -7005: case -7006: case -7026:
      case -7091: case -7092: case -7101: case -7114:
        if (h.code && h.code != value) h.ambiguous = true;
        h.code = static_cast<int>(value);
        break;
      default: h.filtered = true;
    }
  };
  if (archive) {
    ErrorHint main{}, nested{}, other{}, records{};
    // Compare before redaction. These views and values live only while
    // parsing this segment. IDs have no meaning outside one message.
    struct Local { std::string_view name; int64_t value; unsigned domain, level; };
    Local seen[8]{};
    unsigned distinct = 0;
    auto visit = [&](unsigned domain, int64_t value, unsigned depth, std::string_view name = {}) {
      auto& record = depth == 1 ? main : depth == 2 ? nested : other;
      ErrorHint safe{};
      accept(safe,value);
      unsigned group = 0;
      if (!safe.code || domain == 65536) {
        for (unsigned j = 0; j < distinct; ++j) {
          const auto& prev = seen[j];
          if (prev.domain == domain && prev.level == depth && prev.value == value &&
              (domain != 65536 || (!name.empty() && name == prev.name))) {
            ++records.details[j].repeats;
            return;
          }
        }
        group = distinct+1;
      }
      const auto before = records.used;
      unsigned tag = 0;
      if (domain == 65536) {
        tag = distinct+1;
        for (unsigned k=0; k<distinct; ++k)
          if (!name.empty() && seen[k].name == name && seen[k].domain == domain) {
            tag = records.details[k].tag;
            break;
          }
      }
      // Small signed status codes are diagnostic only in a parsed NSError.
      // Keep them out of the heuristic byte scanner and success classification.
      const unsigned label = label_for(domain,name);
      const int diagnostic = !name.empty() && value >= -32768 && value <= 4095
          ? static_cast<int>(value) : safe.code;
      records.add(domain,diagnostic,depth,1,group,tag,label);
      if (records.used != before) {
        seen[before] = {name,value,domain,depth};
        distinct = records.used;
      }
      if (record.domains && (record.domains != domain || !safe.code ||
          record.code != safe.code || domain == (1u << 16))) record.ambiguous = true;
      record.domains |= domain;
      accept(record, value);
    };
    // A bplist17 container supplies its own end offset. Only read complete
    // records. Never fall back to an arbitrary byte search for a code.
    size_t cursor17 = 0;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
      size_t pos = body.find("bplist17",cursor17);
      if (pos == body.npos) break;
      size_t consumed = 0;
      const auto status = Plist17(bytes+pos).inspect(len-pos,consumed,domains,visit,&main.fields);
      h.plist17 = status;
      if (!consumed) {
        h.domains = 0;
        return h;
      }
      cursor17 = pos + consumed;
      if (body.find("bplist17",cursor17) == body.npos) break;
      if (attempt == 3) { h.plist17 = 3; h.domains = 0; return h; }
    }
    if (h.plist17) {
      main.plist17 = main.ambiguous ? 5 : main.domains ? 4 : 1;
      main.primary = main.domains && !main.ambiguous;
      if (main.filtered || main.ambiguous) main.code = 0;
      if (main.primary && nested.domains && !nested.ambiguous) {
        main.cause_domain = nested.domains;
        main.cause_code = nested.filtered ? 0 : nested.code;
      }
      main.include(records);
      return main;
    }
    // XPC frames can include more than one length-prefixed plist. Limit
    // attempts and the total bytes parsed under the IPC lock.
    size_t left = len, cursor = 0;
    for (int attempt = 0; attempt < 6; ++attempt) {
      const size_t pos = body.find("bplist00",cursor);
      if (pos == std::string_view::npos) break;
      cursor = pos + 8;
      size_t size = len;
      if (pos) {
        if (pos < 4) continue;
        uint32_t prefix;
        memcpy(&prefix, bytes+pos-4,4);
        size = prefix;
        if (!prefix && pos >= 8) memcpy(&prefix, bytes+pos-8,4);
        if (!size) size = prefix;
      }
      if (size < 42 || size > len-pos || size > left) continue;
      // Track adjacent levels only on the explicit, bounded root path of
      // this single archive. Never link errors across replies or archives.
      unsigned parent_level = 0;
      auto archive_visit = [&](unsigned domain, int64_t value, unsigned level, std::string_view name = {}) {
        if (name == "AKUnderlyingADIErrors" && value == -43004) {
          records.fields.adi_domain = true;
          if (parent_level && level == parent_level+1) records.fields.adi_link = true;
        }
        parent_level = (name == "AKAnisetteError" || domain == (1u << 12)) && value == -8004 ? level : 0;
        visit(domain,value,level,name);
      };
      ErrorArchive(bytes+pos,size).inspect(domains,archive_visit);
      left -= size;
      cursor = pos+size;
    }
    if (main.domains || other.domains || nested.domains) {
      auto record = main.domains ? main : other.domains ? other : nested;
      record.primary = main.domains && !main.ambiguous;
      if (record.filtered || record.ambiguous) record.code = 0;
      if (record.primary && nested.domains && !nested.ambiguous) {
        record.cause_domain = nested.domains;
        record.cause_code = nested.filtered ? 0 : nested.code;
      }
      record.fields.include(records.fields);
      record.include(records);
      return record;
    }
  }
  if (!h.domains && body.find("NSDomain") != body.npos &&
      (body.find("NSCode") != body.npos || body.find("errorCode") != body.npos))
    h.domains = 1u << 16;
  // A non-archive XPC payload may carry a status without an NSError.
  // Read only exact aligned, zero-terminated field names and typed integers.
  if (!archive && strcmp(from,"securityd")) {
    for (size_t j=0; j+24<=len; j+=4) {
      size_t skip = 0;
      bool adi = false;
      if (!memcmp(bytes+j,"HTTPStatusCode",15) || !memcmp(bytes+j,"httpStatusCode",15)) skip = 16;
      else if (!memcmp(bytes+j,"ADIErrorCode",13) || !memcmp(bytes+j,"adiErrorCode",13)) {
        skip = 16;
        adi = true;
      }
      if (!skip || len-j < skip+12) continue;
      uint32_t type;
      uint64_t n;
      memcpy(&type,bytes+j+skip,4);
      memcpy(&n,bytes+j+skip+4,8);
      if (type != 0x3000 && type != 0x4000) continue;
      if (!adi) h.fields.status(n);
      else if (type == 0x3000 && n == uint64_t(-43004)) h.fields.adi_error = true;
    }
  }
  if (!h.domains) return h;
  // Same aligned XPC 64-bit integer encoding as ipc.cpp. Only classify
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
    if (type != 0x3000 && type != 0x4000) continue;
    memcpy(&value, bytes+off+4, 8);
    accept(h,value);
    ErrorHint single{};
    accept(single,value);
    h.add(h.domains,single.code,0);
  }
  if ((h.domains & (h.domains - 1)) || (h.filtered && h.code)) h.ambiguous = true;
  if (h.ambiguous || h.filtered) h.code = 0;
  return h;
}
// Do not associate a code in one segment with a domain in another.
template<class Message>
inline ErrorHint message_hint(const char* from, unsigned to, const Message& msg, Event& coverage) {
  coverage = Count;
  ErrorHint h = error_hint(from, to, msg.body, msg.body_len);
  if (!reply_route(from, to)) return h;
  size_t left = 32768;
  coverage = msg.body_len > left || msg.ndesc > 8 ? ReplyPartial : ReplyInline;
  if (coverage == ReplyPartial) return {};
  left -= msg.body_len;
  for (uint32_t i = 0; i < msg.ndesc; ++i) {
    const auto& d = msg.descs[i];
    if ((d.type != 1 && d.type != 3) || !d.size) continue;
    if (!d.data || d.size > left) { coverage = ReplyPartial; break; }
    coverage = ReplyExternal;
    left -= d.size;
    auto part = error_hint(from, to, d.data, d.size);
    h.fields.include(part.fields);
    if (!part.domains) {
      if (!h.plist17) h.plist17 = part.plist17;
      continue;
    }
    if (!h.domains) {
      part.fields = h.fields;
      h = part;
    }
    else {
      h.include(part);
      const bool same = h.code && h.code == part.code && h.domains == part.domains &&
          h.domains != (1u << 16) && h.primary == part.primary &&
          h.cause_domain == part.cause_domain && h.cause_code == part.cause_code;
      if (same) continue;
      if (part.plist17 || h.plist17) h.plist17 = 5;
      h.domains |= part.domains;
      h.ambiguous = true;
      h.code = 0;
      h.primary = false;
      h.cause_domain = 0;
      h.cause_code = 0;
    }
  }
  // Never attribute an inline code if a second segment could contradict it.
  return coverage == ReplyPartial ? ErrorHint{} : h;
}

// Interface identifiers: Apple Security OSX/sec/ipc/securityd_client.h
// (SecXPCOperation), OSX/sec/Security/SecuritydXPC.c and ipc/client.c.
// Classify only a single aligned uint64 operation. No queries or item data
// are retained. The value 0 in our trace means unknown, not SecItemAdd.
template<class Message>
inline unsigned key_operation(const Message& msg) {
  if (msg.ndesc > 8 || msg.body_len > 32768) return 0;
  size_t remaining = 32768;
  unsigned result = 0;
  auto visit = [&](const uint8_t* data, size_t n) {
    if (n > remaining || (!data && n)) return false;
    remaining -= n;
    for (size_t i = 0; i + 12 <= n; i += 4) {
      if (memcmp(data + i, "operation", 10)) continue;
      if (result || n - i < 24) return false;
      uint32_t type;
      uint64_t op;
      memcpy(&type, data + i + 12, 4);
      memcpy(&op, data + i + 16, 8);
      if (type != 0x4000 || op > 3) return false;
      result = static_cast<unsigned>(op) + 1;
    }
    return true;
  };
  if (!visit(msg.body, msg.body_len)) return 0;
  for (uint32_t i = 0; i < msg.ndesc; ++i) {
    const auto& d = msg.descs[i];
    if ((d.type == 1 || d.type == 3) && !visit(d.data, d.size)) return 0;
  }
  return result;
}
// Match only fixed class labels in an encoded keychain query. An absent
// or conflicting class is unknown. Never read or log item contents.
inline unsigned item_class_hint(const uint8_t* b, size_t n) {
  if (!b || n > 32768) return 0;
  unsigned result = 0;
  constexpr const char* labels[] = {"genp","inet","cert","keys","idnt"};
  for (size_t j = 0; j+13 <= n; ++j) {
    if (memcmp(b+j,"\x0c\x05" "class" "\x0c\x04",9)) continue;
    for (unsigned k = 0; k < 5; ++k) if (!memcmp(b+j+9,labels[k],4)) {
      if (result && result != k+1) return 0;
      result = k+1;
    }
  }
  return result;
}
// XPC result hints, not a general XPC decoder. SecuritydXPC.c uses
// "status" for kSecXPCKeyResult. Never infer success from an empty reply.
inline unsigned key_status(const uint8_t* b, size_t n) {
  if (!b || n > 32768) return 0;
  unsigned found = 0;
  for (size_t j = 0; j+16 <= n; j+=4) {
    if (!memcmp(b+j,"error",6)) return 0;
    if (memcmp(b+j,"status",7)) continue;
    if (found) return 0;
    uint32_t type, value;
    memcpy(&type,b+j+8,4);
    memcpy(&value,b+j+12,4);
    if (type == 0x2000 && value <= 1) found = value ? 1 : 2;
    else if (type == 0x8000 && value && value <= n-j-16) found = 3;
    else return 0;
  }
  return found;
}
// A port descriptor alone does not preclude a valid inline result.
template<class Message>
inline unsigned message_status(const Message& msg, Event coverage) {
  if ((coverage != ReplyExternal && coverage != ReplyInline) || msg.ndesc > 8) return 0;
  unsigned status = key_status(msg.body,msg.body_len);
  if (!status && msg.body && msg.body_len && msg.body_len <= 32768) {
    const std::string_view body(reinterpret_cast<const char*>(msg.body),msg.body_len);
    if (body.find("error") != body.npos || body.find("status") != body.npos) return 0;
  }
  for (uint32_t j=0; j<msg.ndesc; ++j) {
    const auto& d=msg.descs[j];
    if ((d.type != 1 && d.type != 3) || !d.size) continue;
    if (status || !d.data) return 0;
    status = key_status(d.data,d.size);
    if (!status) return 0;
  }
  return status;
}
inline Event key_result(const ErrorHint& h) {
  if (h.domains != 4 || h.event() != ErrorDomainHint) return KeyUnknown;
  return h.code == -25300 ? KeyMiss : KeyError;
}
}  // namespace idroid::orbit_trace

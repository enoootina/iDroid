// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <cstring>
#include <string_view>

namespace idroid::orbit_trace {
// Wire conventions: https://github.com/seemoo-lab/plist17lib (format notes).
// Narrow structural reader for NSError fields. No object instantiation,
// heap allocation, guest addresses, or copying of strings into the log.
// Evidence from explicitly typed fields only. Never infer an HTTP result
// from an NSError code or infer a provisioning phase from ticket order.
struct AccountFields {
  unsigned http = 0, phases = 0;
  bool adi_error = false, end_description = false;
  bool adi_domain = false, adi_link = false;
  unsigned flags() const {
    return phases | ((adi_error || adi_domain) ? 4u : 0u) | (adi_domain ? 8u : 0u) | (adi_link ? 16u : 0u) |
           (end_description ? 32u : 0u);
  }
  void status(uint64_t n) {
    if (n < 100 || n > 599 || (http && http != n)) http = 600;
    else http = static_cast<unsigned>(n);
  }
  void include(const AccountFields& other) {
    if (other.http) status(other.http);
    phases |= other.phases;
    adi_error |= other.adi_error;
    end_description |= other.end_description;
    adi_domain |= other.adi_domain;
    adi_link |= other.adi_link;
  }
};
class Plist17 {
  const uint8_t* b;
  struct Token {
    size_t start{}, data{}, size{}, end{};
    unsigned kind{};
  };
  uint16_t starts[768];
  size_t used = 0;
  uint64_t le(size_t p, size_t n) const {
    uint64_t x = 0;
    for (size_t j = 0; j < n; ++j) x |= uint64_t(b[p+j]) << (8*j);
    return x;
  }
  bool token(size_t p, size_t limit, Token& t) const {
    if (p >= limit) return false;
    t.start = p;
    const unsigned tag = b[p++];
    t.kind = tag >> 4;
    size_t n = tag & 15;
    switch (t.kind) {
      case 10: case 13: {
        if (n || limit-p < 8) return false;
        uint64_t last = le(p,8);
        p += 8;
        if (last < p-1 || last >= limit) return false;
        n = last+1-p;
        break;
      }
      case 1: case 15:
        if (n > 8) return false;
        break;
      case 2:
        if (n != 2 && n != 3) return false;
        n = size_t(1) << n;
        break;
      case 4: case 6: case 7: case 8:
        if (n == 15) {
          if (p >= limit || b[p] < 0x11 || b[p] > 0x18) return false;
          const size_t width = b[p++] & 15;
          if (width > limit-p) return false;
          n = le(p,width);
          p += width;
          if (n > limit) return false;
        }
        if (t.kind == 6) n *= 2;
        if (t.kind == 8 && (!n || n > 8)) return false;
        break;
      case 11: case 12: case 14:
        if (n) return false;
        break;
      default: return false;
    }
    if (n > limit-p) return false;
    t.data = p; t.size = n; t.end = p+n;
    return true;
  }
  // Accept only references to earlier, complete objects at real boundaries.
  bool follow(Token& t) const {
    for (int hops = 0; t.kind == 8; ++hops) {
      if (hops >= 6) return false;
      const auto target = le(t.data,t.size);
      size_t lo = 0, hi = used;
      while (lo < hi) {
        size_t mid = (lo+hi)/2;
        if (starts[mid] < target) lo = mid+1;
        else hi = mid;
      }
      const size_t limit = t.start;
      if (lo == used || starts[lo] != target || !token(target,limit,t)) return false;
    }
    return true;
  }
  bool matches(const Token& t, std::string_view key) const {
    if (t.kind != 6 && t.kind != 7) return false;
    const size_t step = t.kind == 6 ? 2 : 1;
    const size_t length = key.size()*step;
    if (t.size != length && t.size != length+step) return false;
    for (size_t j = 0; j < t.size; ++j) {
      auto expected = j < length && j%step == 0 ? uint8_t(key[j/step]) : 0;
      if (b[t.data+j] != expected) return false;
    }
    return true;
  }
  struct Record {
    size_t at{}, info{}, cause{};
    unsigned domain{};
    uint16_t domainPos{}, domainLen{};
    int64_t code{};
    bool has_code{}, adi{}, anisette{};
  };
 public:
  explicit Plist17(const uint8_t* bytes) : b(bytes) {}
  // Result 1: valid, 2: unsupported/truncated, 3: resource limit,
  // 4: recognized error, 5: ambiguous fields. consumed excludes XPC padding.
  template<class Domains, class Visit>
  unsigned inspect(size_t len, size_t& consumed, const Domains& domains, Visit visit, AccountFields* fields = nullptr) {
    AccountFields parsed{};
    consumed = 0;
    used = 0;
    Token root;
    if (!b || len < 17 || len > 32768 || memcmp(b,"bplist17",8) ||
        !token(8,len,root) || (root.kind != 10 && root.kind != 13)) return 2;
    struct Frame { size_t end; int record; unsigned field; bool value; };
    Frame stack[18];
    Record records[48]{};
    size_t nr = 0, depth = 0, p = 8;
    do {
      while (depth && stack[depth-1].end == p) {
        if (stack[depth-1].value) return 2;
        --depth;
      }
      if (!depth && p != 8) break;
      if (used == 768) return 3;
      Token raw;
      if (!token(p,depth ? stack[depth-1].end : root.end,raw)) return 2;
      Token item = raw;
      if (!follow(item)) return 2;
      starts[used++] = static_cast<uint16_t>(p);
      if (depth && stack[depth-1].record >= 0) {
        auto& f = stack[depth-1];
        auto& r = records[f.record];
        if (!f.value) {
          if (matches(item,"NSDomain")) f.field = 1;
          else if (matches(item,"NSCode") || matches(item,"errorCode")) f.field = 2;
          else if (matches(item,"NSUnderlyingError") || matches(item,"NSUnderlyingErrorKey")) f.field = 3;
          else if (matches(item,"NSUserInfo")) f.field = 4;
          else if (matches(item,"HTTPStatusCode") || matches(item,"httpStatusCode") ||
                   matches(item,"NSHTTPStatusCode") || matches(item,"HTTPResponseStatusCode")) f.field = 5;
          else if (matches(item,"operation") || matches(item,"selector") || matches(item,"method")) f.field = 6;
          else if (matches(item,"NSDebugDescription") || matches(item,"NSLocalizedDescription")) f.field = 8;
          else if (matches(item,"ADIErrorCode") || matches(item,"adiErrorCode")) f.field = 7;
          else f.field = 0;
        } else if (f.field == 8) {
          // Exact public diagnostic strings only. No text is copied to the trace.
          if (matches(item,"ADIProvisioningEnd failed. Error: -43004")) {
            parsed.phases |= 2;
            parsed.end_description = true;
            parsed.adi_error = true;
          }
        } else if (f.field == 5) {
          parsed.status(item.kind == 1 ? le(item.data,item.size) : 0);
        } else if (f.field == 6) {
          if (matches(item,"ADIProvisioningStart") || matches(item,"startProvisioning")) parsed.phases |= 1;
          if (matches(item,"ADIProvisioningEnd") || matches(item,"endProvisioning")) parsed.phases |= 2;
        } else if (f.field == 7 && item.kind == 1 && (item.size == 4 || item.size == 8)) {
          const uint64_t expected = item.size == 4 ? uint64_t(uint32_t(-43004)) : uint64_t(-43004);
          if (le(item.data,item.size) == expected) parsed.adi_error = true;
        } else if (f.field == 1 && (item.kind == 6 || item.kind == 7) && item.size) {
          if (r.domain) return 5;
          r.adi = matches(item,"AKUnderlyingADIErrors");
          r.anisette = matches(item,"AKAnisetteError") || matches(item,"AKAnisetteErrorDomain");
          r.domainPos = static_cast<uint16_t>(item.data);
          r.domainLen = static_cast<uint16_t>(item.size);
          r.domain = 1u << 16;
          unsigned bit = 1;
          for (auto name : domains) {
            if (matches(item,name)) { r.domain = bit; break; }
            bit <<= 1;
          }
        } else if (f.field == 2 && item.kind == 1) {
          if (r.has_code) return 5;
          uint64_t v = le(item.data,item.size);
          if (item.size && item.size < 8 && (b[item.end-1] & 128))
            v |= UINT64_MAX << (item.size*8);
          r.code = static_cast<int64_t>(v);
          r.has_code = true;
        } else if ((f.field == 3 || f.field == 4) && item.kind == 13) {
          auto& link = f.field == 3 ? r.cause : r.info;
          if (link) return 5;
          link = item.start;
        }
        f.value = !f.value;
      }
      if (raw.kind == 10 || raw.kind == 13) {
        if (depth == 18 || (raw.kind == 13 && nr == 48)) return 3;
        int idx = -1;
        if (raw.kind == 13) { idx = static_cast<int>(nr++); records[idx].at = p; }
        stack[depth++] = {raw.end,idx,0,false};
        p = raw.data;
      } else p = raw.end;
    } while (true);
    consumed = root.end;
    auto cause_of = [&](const Record& r) {
      if (r.info) for (size_t k = 0; k < nr; ++k) {
        if (records[k].at != r.info || !records[k].cause) continue;
        if (r.cause && r.cause != records[k].cause) return size_t(0);
        return records[k].cause;
      }
      return r.cause;
    };
    // Follow explicit links only. Precompute them once and bound all walks.
    int child[48];
    bool linked[48]{};
    for (size_t j = 0; j < nr; ++j) {
      child[j] = -1;
      if (!records[j].domain || !records[j].has_code) continue;
      if (records[j].adi && records[j].code == -43004) parsed.adi_domain = true;
      const auto next = cause_of(records[j]);
      if (!next) continue;
      for (size_t k = 0; k < nr; ++k) {
        if (records[k].at == next && records[k].domain && records[k].has_code) {
          child[j] = static_cast<int>(k);
          linked[k] = true;
          if (records[j].anisette && records[j].code == -8004 &&
              records[k].adi && records[k].code == -43004) parsed.adi_link = true;
          break;
        }
      }
    }
    for (size_t j = 0; j < nr; ++j) {
      int pos = static_cast<int>(j);
      for (size_t step = 0; pos >= 0; ++step) {
        if (step >= nr) { consumed = 0; return 5; }
        pos = child[pos];
      }
    }
    auto report = [&](const Record& row, unsigned level) {
      // Only a transient view during comparison. No guest text leaves inspect.
      visit(row.domain,row.code,level,std::string_view(
          reinterpret_cast<const char*>(b + row.domainPos),row.domainLen));
    };
    unsigned total = 0;
    for (size_t j = 0; j < nr; ++j) {
      const auto& r = records[j];
      if (!r.domain || !r.has_code) continue;
      if (linked[j]) continue;
      ++total;
      report(r,1u);
      unsigned level = 2;
      for (int k = child[j]; k >= 0; k = child[k])
        report(records[k],level++);
    }
    if (fields) fields->include(parsed);
    return total ? 4 : 1;
  }
};
}  // namespace idroid::orbit_trace

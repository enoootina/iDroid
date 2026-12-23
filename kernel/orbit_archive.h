// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <cstring>
#include <string_view>

namespace idroid::orbit_trace {
// A non-recursive, read-only view of small bplist00 error records. Object
// references are checked against the trailer. No unarchiving or allocation.
class ErrorArchive {
  const uint8_t* b;
  size_t end, table = 0, count = 0, root = 0, off = 0, ref = 0;
  static uint64_t number(const uint8_t* p, size_t width) {
    uint64_t v = 0;
    for (size_t i = 0; i < width; ++i) v = (v << 8) | p[i];
    return v;
  }
  size_t object(size_t id) const {
    if (id >= count) return 0;
    auto p = number(b + table + id * off, off);
    return p >= 8 && p < table ? p : 0;
  }
  bool span(size_t& p, unsigned kind, size_t unit, size_t& n) const {
    if (!p || p >= table || (b[p] & 240u) != kind) return false;
    n = b[p++] & 15u;
    if (n == 15) {
      if (p >= table || (b[p] != 16 && b[p] != 17)) return false;
      const size_t width = b[p++] == 16 ? 1 : 2;
      if (width > table - p) return false;
      n = number(b+p, width);
      p += width;
    }
    return n <= (table - p) / unit;
  }
  bool equals(size_t p, std::string_view key) const {
    const bool wide = p && (b[p] >> 4) == 6;
    size_t n;
    if (!span(p, wide ? 96 : 80, wide ? 2 : 1, n) || n != key.size()) return false;
    for (char ch : key) {
      if (wide && b[p++]) return false;
      if (b[p++] != static_cast<uint8_t>(ch)) return false;
    }
    return true;
  }
  size_t field(size_t p, std::string_view key) const {
    size_t n, found = 0;
    if (!span(p, 208, 2*ref, n) || n > 48) return 0;
    for (size_t i = 0; i < n; ++i) {
      if (!equals(object(number(b+p+i*ref, ref)), key)) continue;
      if (found) return 0;
      found = object(number(b+p+(n+i)*ref, ref));
      if (!found) return 0;
    }
    return found;
  }
  size_t resolve(size_t p, size_t objects) const {
    if (!p || (b[p] >> 4) != 8) return p;
    size_t width = (b[p] & 15u) + 1, n;
    if (width > 4 || width >= table-p || !span(objects, 160, ref, n)) return 0;
    auto index = number(b+p+1,width);
    return index < n ? object(number(b+objects+index*ref,ref)) : 0;
  }
 public:
  ErrorArchive(const uint8_t* bytes, size_t size) : b(bytes), end(size) {}
  template<class Domains, class Visit>
  void inspect(const Domains& domains, Visit visit) {
    if (!b || end < 42 || end > 32768 || memcmp(b,"bplist00",8)) return;
    auto t = b + end - 32;
    off = t[6]; ref = t[7];
    count = number(t+8,8); root = number(t+16,8); table = number(t+24,8);
    if (!off || off > 8 || !ref || ref > 8 || !count || count > 512 ||
        table < 9 || table > end-32 || count*off != end-32-table || !object(root)) return;
    const size_t objects = field(object(root), "$objects");
    // Only the archive root or the explicit keyed-archive root is primary.
    // Other records can be unrelated. Only an explicit underlying-error
    // link establishes a nested cause.
    size_t primary = object(root);
    if (objects) primary = resolve(field(field(primary, "$top"), "root"), objects);
    // Do not infer parentage from object-table order. Keep explicit
    // underlying links only, including the alternate key spelling.
    auto cause_of = [&](size_t p) {
      auto link = [&](size_t container) {
        size_t first = resolve(field(container,"NSUnderlyingError"),objects);
        size_t second = resolve(field(container,"NSUnderlyingErrorKey"),objects);
        if (first && second && first != second) return size_t(0);
        return first ? first : second;
      };
      const size_t direct = link(p);
      const size_t nested = link(resolve(field(p,"NSUserInfo"),objects));
      if (direct && nested && direct != nested) return size_t(0);
      return direct ? direct : nested;
    };
    auto inspect_record = [&](size_t dict, unsigned depth) {
      if (!dict || (b[dict] >> 4) != 13) return;
      size_t code = field(dict,"NSCode");
      if (!code) code = field(dict,"errorCode");
      const auto domain = resolve(field(dict,"NSDomain"), objects);
      if (!code || !domain || ((b[domain] >> 4) != 5 && (b[domain] >> 4) != 6)) return;
      size_t text = domain, n;
      if (!span(text, b[domain] & 240u, (b[domain] >> 4) == 6 ? 2 : 1, n) || !n) return;
      if (b[code] != 0x13 && b[code] != 0x12) return;
      const size_t width = b[code] == 0x13 ? 8 : 4;
      if (table-code <= width) return;
      const auto raw = number(b+code+1,width);
      const int64_t value = width == 8 ? static_cast<int64_t>(raw) : static_cast<int32_t>(raw);
      unsigned bit = 1;
      for (auto name : domains) {
        if (equals(domain, name)) { visit(bit,value,depth); return; }
        bit <<= 1;
      }
      for (std::string_view label : {"AKUnderlyingADIErrors","AKAnisetteError","AKAuthenticationError"}) {
        if (equals(domain,label)) { visit(1u << 16,value,depth,label); return; }
      }
      visit(1u << 16,value,depth); // unlisted domain, never expose its text
    };
    size_t path[8]{};
    unsigned used = 0;
    for (size_t p = primary; p && used < 8; p = cause_of(p)) {
      for (unsigned j = 0; j < used; ++j) if (path[j] == p) return;
      path[used++] = p;
    }
    for (unsigned j = 0; j < used; ++j) inspect_record(path[j],j+1);
    unsigned budget = 32;
    for (size_t j = 0; j < count && budget; ++j) {
      const auto dict = object(j);
      if (!dict || (b[dict] >> 4) != 13) continue;
      bool known = false;
      for (unsigned k=0; k<used; ++k) if (dict == path[k]) known = true;
      if (known) continue;
      --budget;
      inspect_record(dict,0);
    }
  }
};
}  // namespace idroid::orbit_trace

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
    unsigned budget = 32;
    for (size_t i = 0; i < count; ++i) {
      const auto dict = object(i);
      if (!dict || (b[dict] >> 4) != 13) continue;
      if (!budget--) return;
      const auto code = field(dict,"NSCode");
      if (!code || b[code] != 0x13 || table-code < 9) continue;
      const auto domain = resolve(field(dict,"NSDomain"), objects);
      unsigned bit = 1;
      for (auto name : domains) {
        if (equals(domain, name)) {
          const uint64_t raw = number(b+code+1,8);
          visit(bit, static_cast<int64_t>(raw));
          break;
        }
        bit <<= 1;
      }
    }
  }
};
}  // namespace idroid::orbit_trace

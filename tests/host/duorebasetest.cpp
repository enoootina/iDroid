// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/duo_rebase.h"

#include <array>
#include <cassert>

using idroid::duo::rebase_v5_page;
int main() {
  constexpr uint64_t base = 0x180000000;
  constexpr uint64_t start = base + 0x4000;
  std::array<uint8_t, 4096> page{};
  auto put = [&](size_t i, uint64_t word) { memcpy(page.data() + i, &word, 8); };
  auto get = [&](size_t i) { uint64_t word; memcpy(&word, page.data() + i, 8); return word; };
  unsigned calls = 0;
  auto sign = [&](uint64_t t, uint64_t slot, uint16_t d, bool addr, bool data, uint64_t& val) {
    assert(t == start && slot == start + 40 && d == 0x39e4 && addr && data);
    ++calls;
    val = 0xabcdef;
    return true;
  };
  auto allowed = [](uint64_t t, bool insn) { return !insn && t >= base && t < base + 0x8000; };
  put(24, (uint64_t{2} << 52) | (uint64_t{0xab} << 34) | 0x10);
  put(40, (uint64_t{1} << 63) | (uint64_t{3} << 50) | (uint64_t{0x39e4} << 34) | 0x4000);
  assert(rebase_v5_page(page, 24, base, start, allowed, sign));
  assert(calls == 1 && get(24) == ((uint64_t{0xab} << 56) | (base + 0x10)) && get(40) == 0xabcdef);
  assert(!rebase_v5_page(page, 3, base, start, allowed, sign));
  assert(!rebase_v5_page(page, 4096, base, start, allowed, sign));
  put(4088, uint64_t{1} << 52);
  assert(!rebase_v5_page(page, 4088, base, start, allowed, sign));
  put(0, uint64_t{1} << 42);
  assert(!rebase_v5_page(page, 0, base, start, allowed, sign));
  put(0, uint64_t{1} << 63);
  assert(!rebase_v5_page(page, 0, base, start, allowed, sign));
  put(0, 0x8000);
  assert(!rebase_v5_page(page, 0, base, start, allowed, sign));
  assert(!rebase_v5_page(page, 0, UINT64_MAX, start, allowed, sign));
  assert(rebase_v5_page(page, 0xffff, base, start, allowed, sign));
  assert(calls == 1);
}

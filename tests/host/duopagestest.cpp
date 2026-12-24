// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/duo_pages.h"
#include "../../kernel/duo_cache.h"
#include "../../kernel/codesign_parse.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

using namespace idroid::duo;
using idroid::trap::codesign_parse::sha256;

static void put32(uint8_t* p, uint32_t v) {
  for (size_t i = 0; i != 4; ++i) p[i] = v >> (24 - 8 * i);
}

static bool check(std::vector<uint8_t>& file, size_t limit, CdHash& result) {
  FILE* f = tmpfile();
  assert(f && fwrite(file.data(), 1, file.size(), f) == file.size() && fflush(f) == 0);
  CachePart part;
  part.fd = fileno(f);
  part.signature_offset = limit;
  part.signature_size = file.size() - limit;
  std::string error;
  bool ok = check_cache_pages(part, result, error);
  fclose(f);
  return ok;
}

static void test_pages(unsigned shift) {
  const size_t page = 1u << shift;
  const size_t limit = page + 13, cd_size = 88 + 3 + 64, sig_size = 20 + cd_size;
  std::vector<uint8_t> file(limit + sig_size, 0);
  for (size_t i = 0; i < limit; ++i) file[i] = (i * 13 + 19) & 255;
  uint8_t* sig = file.data() + limit;
  put32(sig, 0xfade0cc0); put32(sig + 4, sig_size); put32(sig + 8, 1); put32(sig + 16, 20);
  uint8_t* cd = sig + 20;
  put32(cd, 0xfade0c02); put32(cd + 4, cd_size); put32(cd + 8, 0x20400);
  put32(cd + 16, 91); put32(cd + 20, 88); put32(cd + 28, 2); put32(cd + 32, limit);
  cd[36] = 32; cd[37] = 2; cd[39] = shift;
  memcpy(cd + 88, "id", 3);
  sha256(file.data(), page, cd + 91);
  sha256(file.data() + page, 13, cd + 123);
  CdHash id, original;
  assert(check(file, limit, original));
  FILE* live = tmpfile();
  assert(live && fwrite(file.data(), 1, file.size(), live) == file.size() && fflush(live) == 0);
  CachePart part;
  part.fd = fileno(live);
  part.signature_offset = limit;
  part.signature_size = sig_size;
  CodePages pages;
  std::string error;
  assert(pages.load(part, id, error) && id == original);
  std::array<uint8_t, 6> out;
  assert(pages.read(part.fd, page - 2, out, error));
  assert(memcmp(out.data(), file.data() + page - 2, out.size()) == 0);
  uint8_t changed = file[page + 1] ^ 1;
  assert(pwrite(part.fd, &changed, 1, page + 1) == 1);
  assert(!pages.read(part.fd, page - 2, out, error));
  assert((out == std::array<uint8_t, 6>{}));
  assert(!pages.read(part.fd, UINT64_MAX, out, error));
  assert(!pages.read(part.fd, limit - 1, out, error));
  // Restore the file page and change the slot table on disk. Existing reads
  // continue to use the table whose identity the caller already checked.
  assert(pwrite(part.fd, &file[page + 1], 1, page + 1) == 1);
  changed = cd[123] ^ 1;
  assert(pwrite(part.fd, &changed, 1, limit + 20 + 123) == 1);
  assert(pages.read(part.fd, page - 2, out, error));
  fclose(live);
  file[limit - 1] ^= 1;
  assert(!check(file, limit, id));
  // A new self-consistent directory has a different identity.
  sha256(file.data() + page, 13, cd + 123);
  assert(check(file, limit, id) && id != original);
  file[0] ^= 1;
  assert(!check(file, limit, id));
  file[0] ^= 1;
  put32(cd + 32, limit - 1);
  assert(!check(file, limit, id));
  put32(cd + 32, limit);
  put32(cd + 28, 1);
  assert(!check(file, limit, id));
  put32(cd + 28, 2);
  put32(cd + 44, 80);
  assert(!check(file, limit, id));
  put32(cd + 44, 0);
  put32(sig + 16, 12);
  assert(!check(file, limit, id));
}

int main() {
  test_pages(12);
  test_pages(14);
  FILE* f = tmpfile();
  assert(f);
  SystemTrustCache trust;
  CdHash hash{};
  assert(!trust.contains_unrestricted(hash) && !trust.load(fileno(f)));
  fclose(f);
}

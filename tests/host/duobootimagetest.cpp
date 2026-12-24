// SPDX-License-Identifier: GPL-3.0-or-later
// Linux/libstdc++ host test. Link duo_image.cpp and duo_pages.cpp with
// -Wl,--wrap=_ZNK6idroid3duo16SystemTrustCache21contains_unrestrictedERKSt5arrayIhLm20EE
#include "../../kernel/duo_image.h"
#include "../../kernel/duo_pages.h"
#include "../../kernel/codesign_parse.h"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

namespace {
using namespace idroid::duo;
using idroid::trap::codesign_parse::sha256;
using Bytes = std::vector<uint8_t>;

// Only the selected synthetic CodeDirectory belongs to this test trust table.
// All format validation, hashing and file reads use the production objects.
const SystemTrustCache* fixture_trust = nullptr;
CdHash fixture_cdhash{};

constexpr uint32_t arm64 = 0x0100000c, subtype = 0x8000000c;
constexpr uint32_t page = 16384, signature_off = 2 * page;
constexpr uint32_t code_off = 0x1400, code_word = 0xd503201f;
constexpr size_t text = 32, data = text + 72, linkedit = data + 72, entry = linkedit + 72;
constexpr uint32_t dylinker = 7, executable = 2;

void put32(Bytes& b, size_t off, uint32_t v) { memcpy(b.data() + off, &v, 4); }
void put64(Bytes& b, size_t off, uint64_t v) { memcpy(b.data() + off, &v, 8); }
void be32(Bytes& b, size_t off, uint32_t v) {
  for (int i = 0; i < 4; ++i) b[off + i] = v >> (24 - 8 * i);
}
void segment(Bytes& b, size_t off, const char* name, uint64_t vmaddr, uint64_t size,
             uint64_t fileoff, uint64_t filesize, uint32_t prot) {
  put32(b, off, 0x19); put32(b, off + 4, 72);
  memcpy(b.data() + off + 8, name, strlen(name));
  put64(b, off + 24, vmaddr); put64(b, off + 32, size);
  put64(b, off + 40, fileoff); put64(b, off + 48, filesize);
  put32(b, off + 56, prot); put32(b, off + 60, prot);
}

// Self-contained Mach-O fixtures, with a preferred base of zero for dyld and
// 4 GiB for an executable. Code spans only the first half of the __TEXT VMA.
Bytes thin(uint32_t type, uint32_t cpu_subtype = subtype) {
  constexpr size_t cd_size = 96 + 64, sig_size = 20 + cd_size;
  Bytes b(signature_off + sig_size, 0);
  const uint64_t base = type == dylinker ? 0 : 0x100000000ull;
  const size_t entry_size = type == dylinker ? 288 : 24;
  const size_t build = entry + entry_size, signing = build + 24;
  put32(b, 0, 0xfeedfacf); put32(b, 4, arm64); put32(b, 8, cpu_subtype);
  put32(b, 12, type); put32(b, 16, 6); put32(b, 20, signing + 16 - 32);
  put32(b, 24, 0x200085);
  segment(b, text, "__TEXT", base, 2 * page, 0, page, 5);
  segment(b, data, "__DATA", base + 2 * page, page, page, page, 3);
  segment(b, linkedit, "__LINKEDIT", base + 3 * page, page, signature_off, sig_size, 1);
  if (type == dylinker) {
    put32(b, entry, 5); put32(b, entry + 4, entry_size);
    put32(b, entry + 8, 6); put32(b, entry + 12, 68);
    put64(b, entry + 16 + 32 * 8, base + code_off);
  } else {
    put32(b, entry, 0x80000028); put32(b, entry + 4, entry_size);
    put64(b, entry + 8, code_off);
  }
  put32(b, build, 0x32); put32(b, build + 4, 24); put32(b, build + 8, 2);
  put32(b, signing, 0x1d); put32(b, signing + 4, 16);
  put32(b, signing + 8, signature_off); put32(b, signing + 12, sig_size);
  put32(b, code_off, code_word);
  be32(b, signature_off, 0xfade0cc0); be32(b, signature_off + 4, sig_size);
  be32(b, signature_off + 8, 1); be32(b, signature_off + 16, 20);
  const size_t cd = signature_off + 20;
  be32(b, cd, 0xfade0c02); be32(b, cd + 4, cd_size); be32(b, cd + 8, 0x20400);
  be32(b, cd + 16, 96); be32(b, cd + 20, 88); be32(b, cd + 28, 2);
  be32(b, cd + 32, signature_off); b[cd + 36] = 32; b[cd + 37] = 2; b[cd + 39] = 14;
  memcpy(b.data() + cd + 88, "fixture", 8);
  return b;
}

CdHash seal(Bytes& b) {
  const size_t cd = signature_off + 20;
  for (size_t i = 0; i < 2; ++i) sha256(b.data() + i * page, page, b.data() + cd + 96 + i * 32);
  uint8_t digest[32];
  sha256(b.data() + cd, b.size() - cd, digest);
  CdHash id;
  memcpy(id.data(), digest, id.size());
  return id;
}

struct File {
  int fd, reader;
  explicit File(const Bytes& b) {
    char path[] = "/tmp/duobootimage-XXXXXX";
    fd = mkstemp(path);
    assert(fd >= 0 && write(fd, b.data(), b.size()) == static_cast<ssize_t>(b.size()));
    reader = open(path, O_RDONLY | O_CLOEXEC);
    assert(reader >= 0 && unlink(path) == 0);
  }
  ~File() { close(reader); close(fd); }
  int open_fd() const { return dup(reader); }
};

void test_thin(const SystemTrustCache& trust, uint32_t type) {
  const uint64_t base = type == dylinker ? 0 : 0x100000000ull;
  Bytes bytes = thin(type);
  if (type == dylinker) put32(bytes, entry + 16 + 33 * 8, 0x60000800u); // CPSR.BTYPE=2
  fixture_cdhash = seal(bytes);
  File file(bytes);
  std::string err;
  BootImage image;
  fixture_trust = nullptr;
  assert(image.initial_btype() == 0xff);
  assert(!image.load(file.open_fd(), type, trust, err)); // Real empty release table.
  assert(image.initial_btype() == 0xff);
  fixture_trust = &trust;
  assert(image.load(file.open_fd(), type, trust, err));
  assert(image.initial_btype() == (type == dylinker ? 2 : 0xff));
  assert(image.cdhash() == fixture_cdhash && image.header_address() == base);
  assert(image.entry_address() == base + code_off);
  assert(image.min_address() == base && image.end_address() == base + 4 * page);
  uint32_t word;
  assert(image.fetch(base + code_off, word, err) && word == code_word);
  assert(!image.fetch(base + code_off + 1, word, err));
  assert(!image.fetch(base + page, word, err));       // RX, but the bytes are zero-fill.
  assert(!image.fetch(base + 2 * page, word, err));   // Authenticated data, no execute permission.
  assert(!image.fetch(UINT64_MAX - 3, word, err));
  // Replace both the instruction and its on-disk slot hash. An open image
  // must still use the table authenticated when the file was accepted.
  put32(bytes, code_off, code_word ^ 1);
  assert(seal(bytes) != fixture_cdhash);
  assert(pwrite(file.fd, bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()));
  assert(!image.fetch(base + code_off, word, err));
  BootImage changed;
  assert(!changed.load(file.open_fd(), type, trust, err));
}

void test_data_reads(const SystemTrustCache& trust) {
  Bytes bytes = thin(executable);
  const uint64_t base = 0x100000000ull, data_address = base + 2 * page;
  // Give the immutable data distinct bytes at its two ends and leave a VM gap
  // before linkedit. Its file size and VM size end at different offsets.
  put32(bytes, data + 56, 1);
  put32(bytes, data + 60, 1);
  put64(bytes, data + 48, 12);
  put64(bytes, data + 32, page / 2);
  for (size_t i = 0; i < 12; ++i) bytes[page + i] = 0x80 + i;
  fixture_cdhash = seal(bytes);
  File file(bytes);
  BootImage image;
  std::string err;
  assert(image.load(file.open_fd(), executable, trust, err));
  std::array<uint8_t, 8> out;
  assert(image.read_data(image.header_address(), out, err));
  assert(memcmp(out.data(), bytes.data(), out.size()) == 0);
  assert(image.read_data(data_address, out, err));
  assert(memcmp(out.data(), bytes.data() + page, out.size()) == 0);
  assert(image.read_data(data_address + 8, out, err));
  assert((out == std::array<uint8_t, 8>{0x88, 0x89, 0x8a, 0x8b, 0, 0, 0, 0}));
  assert(image.read_data(data_address + 12, out, err));
  assert((out == std::array<uint8_t, 8>{}));
  uint32_t word;
  assert(!image.fetch(data_address, word, err));

  auto denied = [&](uint64_t address) {
    out.fill(0xa5);
    const auto previous = out;
    assert(!image.read_data(address, out, err));
    assert(out == previous);
  };
  denied(base - 1);                     // Outside the first segment.
  denied(data_address - 4);             // Spans two segments.
  denied(data_address + page / 2 - 4);  // Reaches into a gap.
  denied(data_address + page / 2);      // Entirely within the gap.
  denied(base + 3 * page);              // Signature outside the signed prefix.
  denied(UINT64_MAX - 3);

  // A file change after opening invalidates a read that also asks for zero-fill.
  bytes[page + 10] ^= 1;
  assert(pwrite(file.fd, &bytes[page + 10], 1, page + 10) == 1);
  denied(data_address + 8);

  auto deny_protection = [&](uint32_t maximum, uint32_t initial) {
    put32(bytes, data + 56, maximum);
    put32(bytes, data + 60, initial);
    fixture_cdhash = seal(bytes);
    File other(bytes);
    assert(image.load(other.open_fd(), executable, trust, err));
    denied(data_address);
    denied(data_address + 12);
  };
  deny_protection(1, 0);  // Lacks current read permission.
  deny_protection(3, 3);  // Writes require private guest storage.
  deny_protection(3, 1);  // May become writable.
}

void test_invalid_layout(const SystemTrustCache& trust) {
  auto rejects = [&](Bytes bytes) {
    fixture_cdhash = seal(bytes);
    File file(bytes);
    BootImage image;
    std::string err;
    assert(!image.load(file.open_fd(), dylinker, trust, err));
  };
  auto bytes = thin(dylinker);
  put64(bytes, entry + 16 + 32 * 8, page); // Entry targets unsigned zero-fill.
  rejects(bytes);
  bytes = thin(dylinker);
  put32(bytes, text + 56, 7); put32(bytes, text + 60, 7);
  rejects(bytes);
  bytes = thin(dylinker);
  put64(bytes, data + 24, page);
  rejects(bytes);
  bytes = thin(dylinker);
  put32(bytes, entry + 12, 67);
  rejects(bytes);
}

void test_fat(const SystemTrustCache& trust) {
  Bytes plain = thin(dylinker, 0x80000002), x1 = thin(dylinker);
  (void)seal(plain);
  fixture_cdhash = seal(x1);
  constexpr uint32_t first = page, second = page * 4;
  Bytes fat(second + x1.size());
  be32(fat, 0, 0xcafebabe); be32(fat, 4, 2);
  auto arch = [&](size_t offset, uint32_t sub, uint32_t pos, size_t size) {
    be32(fat, offset, arm64); be32(fat, offset + 4, sub); be32(fat, offset + 8, pos);
    be32(fat, offset + 12, size); be32(fat, offset + 16, 14);
  };
  arch(8, 0x80000002, first, plain.size()); arch(28, subtype, second, x1.size());
  memcpy(fat.data() + first, plain.data(), plain.size());
  memcpy(fat.data() + second, x1.data(), x1.size());
  std::string err;
  BootImage image;
  File file(fat);
  assert(image.load(file.open_fd(), dylinker, trust, err));
  uint32_t word;
  assert(image.fetch(code_off, word, err) && word == code_word);
  std::array<uint8_t, 4> selected_subtype{};
  assert(image.read_data(8, selected_subtype, err));
  assert(memcmp(selected_subtype.data(), x1.data() + 8, selected_subtype.size()) == 0);
  // Both slices remain disjoint. The outer x1 subtype no longer agrees
  // with the ABI capability bits of the authenticated inner header.
  be32(fat, 28 + 4, 12);
  File invalid(fat);
  BootImage mismatch;
  assert(!mismatch.load(invalid.open_fd(), dylinker, trust, err));
}
} // namespace

// GNU ld wraps this one method in this host test only. Use its real answer for
// every trust object except the explicit synthetic fixture above.
extern "C" bool real_contains(const SystemTrustCache*, const CdHash&)
    asm("__real__ZNK6idroid3duo16SystemTrustCache21contains_unrestrictedERKSt5arrayIhLm20EE");
extern "C" bool wrap_contains(const SystemTrustCache*, const CdHash&)
    asm("__wrap__ZNK6idroid3duo16SystemTrustCache21contains_unrestrictedERKSt5arrayIhLm20EE");
extern "C" bool wrap_contains(const SystemTrustCache* cache, const CdHash& hash) {
  return cache == fixture_trust ? hash == fixture_cdhash : real_contains(cache, hash);
}

int main() {
  const SystemTrustCache trust;
  test_thin(trust, dylinker);
  test_thin(trust, executable);
  test_data_reads(trust);
  test_invalid_layout(trust);
  test_fat(trust);
}

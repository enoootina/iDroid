// SPDX-License-Identifier: GPL-3.0-or-later

// Standalone bounds/privacy regression for the opt-in, metadata-only IOKit endpoint.
// c++ -std=c++20 -O2 tests/host/acm_audit_test.cpp -o /tmp/acm_audit_test
#include "../../kernel/acm_audit.h"

#include <cstdio>
#include <cstdlib>
#include <vector>

using idroid::acm_audit::Metadata;
using Bytes = std::vector<uint8_t>;
static unsigned checks;

static void expect(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "FAIL: %s\n", what);
    exit(1);
  }
}

static void u32(Bytes& b, uint32_t v) {
  for (unsigned i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
static void u64(Bytes& b, uint64_t v) {
  for (unsigned i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
static void overwrite32(Bytes& b, size_t at, uint32_t v) {
  for (unsigned i = 0; i < 4; ++i) b.at(at + i) = static_cast<uint8_t>(v >> (8 * i));
}

static Bytes method(const Bytes& input, uint32_t scalar_count = 0, bool async = false,
                    uint32_t refs = 0, uint64_t ool_address = 0, uint64_t ool_size = 0) {
  Bytes b;
  if (async) {
    u32(b, refs);
    for (uint32_t i = 0; i < refs; ++i) u64(b, UINT64_MAX);
  }
  u32(b, 0);  // selector
  u32(b, scalar_count);
  for (uint32_t i = 0; i < scalar_count; ++i) u64(b, UINT64_MAX);
  u32(b, static_cast<uint32_t>(input.size()));
  b.insert(b.end(), input.begin(), input.end());
  while (b.size() % 4) b.push_back(0);
  u64(b, ool_address);
  u64(b, ool_size);
  u32(b, 21);  // requested inline output capacity, not an ACM success response
  u32(b, 0);
  u64(b, 1);  // deliberately inaccessible output address: never dereferenced
  u64(b, 8192);
  return b;
}

static bool empty(const Metadata& m) {
  return m.selector == 0 && m.scalar_input == 0 && m.inline_input == 0 && m.ool_input == 0 &&
         m.scalar_output == 0 && m.inline_output == 0 && m.ool_output == 0 &&
         m.async_references == 0 && m.command == -1;
}

static bool inspect(const Bytes& b, bool async, Metadata& m) {
  return idroid::acm_audit::inspect(b.data(), b.size(), async, m);
}

int main() {
  expect(!idroid::acm_audit::enabled, "CLI gate defaults to OFF");
  Bytes header = {'D', 'R', 'C', 'S', 0x24, 0, 0, 0};
  const Bytes valid = method(header);
  Metadata m;
  expect(inspect(valid, false, m), "well-formed synchronous MIG envelope");
  expect(m.command == 0x24 && m.inline_input == 8 && m.inline_output == 21 &&
         m.ool_output == 8192, "known candidate header, counts and lengths only");

  Bytes nonzero_header = header;
  nonzero_header[7] = 0x02;
  expect(inspect(method(nonzero_header), false, m) && m.command == 0x24 && m.inline_input == 8,
         "nonzero header byte retains known candidate opcode");

  // Every prefix must fail without retaining values decoded before the truncation.
  for (size_t n = 0; n < valid.size(); ++n) {
    m.command = 0x34;
    m.ool_input = UINT64_MAX;
    expect(!idroid::acm_audit::inspect(valid.data(), n, false, m), "truncated MIG envelope rejected");
    expect(empty(m), "failed parse clears metadata");
  }
  expect(!idroid::acm_audit::inspect(nullptr, 52, false, m) && empty(m), "null input rejected");

  Bytes bad = valid;
  overwrite32(bad, 4, UINT32_MAX);
  expect(!inspect(bad, false, m) && empty(m), "overflowing scalar count rejected before skip");
  bad = valid;
  overwrite32(bad, 8, UINT32_MAX);
  expect(!inspect(bad, false, m) && empty(m), "overflowing inline count rejected before skip");
  bad = valid;
  overwrite32(bad, bad.size() - 24, 4097);
  expect(!inspect(bad, false, m) && empty(m), "oversize inline output rejected");
  bad = valid;
  overwrite32(bad, bad.size() - 20, 17);
  expect(!inspect(bad, false, m) && empty(m), "oversize scalar output rejected");
  bad = valid;
  bad.push_back(0);
  expect(!inspect(bad, false, m) && empty(m), "unexplained trailing bytes rejected");

  Bytes unfamiliar = header;
  unfamiliar[0] = 'X';
  expect(inspect(method(unfamiliar), false, m) && m.command == -1, "unknown marker stays unlabelled");
  unfamiliar = header;
  unfamiliar[5] = 0xa5;
  unfamiliar[6] = 0x5a;
  expect(inspect(method(unfamiliar), false, m) && m.command == 0x24,
         "opaque header padding does not hide known candidate opcode");
  unfamiliar = header;
  unfamiliar[4] = 0xff;
  expect(inspect(method(unfamiliar), false, m) && m.command == -1, "unknown opcode stays unlabelled");
  unfamiliar = header;
  unfamiliar.resize(7);
  expect(inspect(method(unfamiliar), false, m) && m.command == -1, "short header not interpreted");
  expect(inspect(method(header, 1), false, m) && m.command == -1, "scalar-taking call not labelled as ACM frame");
  bad = valid;
  overwrite32(bad, 0, 1);
  expect(inspect(bad, false, m) && m.command == -1, "other selector not labelled as perform-command");
  expect(inspect(method(Bytes(4096, 0xa5)), false, m) && m.command == -1,
         "maximum inline input needs no payload copy or interpretation");
  expect(!inspect(method(Bytes(4097, 0xa5)), false, m) && empty(m), "oversize inline input rejected");

  // Even impossible pointers and lengths are just MIG metadata. This endpoint performs
  // no command and must not touch out-of-line memory while rejecting the request.
  expect(inspect(method({}, 0, false, 0, 1, UINT64_MAX), false, m) &&
         m.ool_input == UINT64_MAX && m.command == -1, "out-of-line input never dereferenced");
  expect(inspect(method(header, 0, false, 0, 1, 8), false, m) && m.command == -1,
         "ambiguous inline plus out-of-line input stays unlabelled");
  const Bytes async = method(header, 0, true, 8);
  expect(inspect(async, true, m) && m.async_references == 8 && m.command == 0x24,
         "async reference values skipped, count retained");
  expect(!inspect(method(header, 0, true, 9), true, m) && empty(m), "oversize async references rejected");
  for (size_t n = 0; n < async.size(); ++n)
    expect(!idroid::acm_audit::inspect(async.data(), n, true, m) && empty(m), "truncated async envelope rejected");

  idroid::acm_audit::Budget budget;
  for (uint32_t n = 0; n < idroid::acm_audit::kMaxRecords; ++n)
    expect(budget.take(), "record within hard bound permitted");
  for (unsigned n = 0; n < 1024; ++n) expect(!budget.take(), "record beyond hard bound suppressed");
  expect(budget.used.load() == idroid::acm_audit::kMaxRecords, "budget saturates without wraparound");
  printf("acm_audit_test: %u checks passed\n", checks);
}

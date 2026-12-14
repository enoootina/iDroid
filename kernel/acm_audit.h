// SPDX-License-Identifier: GPL-3.0-or-later

// Metadata-only ACM investigation. The opt-in endpoint never implements an ACM command.
// The IOKit MIG envelope follows xnu-12377.1.9/osfmk/device/device.defs (routines
// io_connect_method / io_connect_async_method). Candidate ACM header/opcode names come
// from MinimalAppleACMAbi.h in https://github.com/TongHuaQWQ/MinimalAppleACM,
// blob 66099d480aaceb865564845070eb3540a0d43c87, for macOS 27.3 (26C5035r).
// Header offsets 5..7 are opaque padding/subflags; a nonzero byte is present in
// tests/minimal_acm_host_test.c in that repository, blob 417a20f309d151bfe0e0657cc028b152fa524f90.
// These are comparison labels, not a claim that the guest iOS uses that command ABI.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace idroid::acm_audit {

// Set only by the host CLI before IOKit initialization and the first guest fork.
// Guest exec maps a new image in the same kernel process, so it preserves this gate.
inline bool enabled = false;
inline constexpr uint32_t kMaxRecords = 128;
static_assert(std::atomic<uint32_t>::is_always_lock_free);

struct Budget {
  std::atomic<uint32_t> used{0};
  bool take() {
    uint32_t n = used.load(std::memory_order_relaxed);
    while (n < kMaxRecords) {
      if (used.compare_exchange_weak(n, n + 1, std::memory_order_relaxed)) return true;
    }
    return false;
  }
};

// Never retains input bytes, pointers, scalar values, async references or ACM handles.
struct Metadata {
  uint32_t selector = 0;
  uint32_t scalar_input = 0;
  uint32_t inline_input = 0;
  uint64_t ool_input = 0;
  uint32_t scalar_output = 0;
  uint32_t inline_output = 0;
  uint64_t ool_output = 0;
  uint32_t async_references = 0;
  int command = -1;  // Only a known opcode behind the complete candidate header.
};

namespace detail {
class Reader {
 public:
  Reader(const uint8_t* p, size_t n) : data_(p), size_(n) {}
  bool u32(uint32_t& v) { return read(&v, sizeof v); }
  bool u64(uint64_t& v) { return read(&v, sizeof v); }
  bool skip(size_t n) {
    if (n > size_ - pos_) return false;
    pos_ += n;
    return true;
  }
  const uint8_t* cursor() const { return data_ + pos_; }
  bool done() const { return pos_ == size_; }

 private:
  bool read(void* out, size_t n) {
    if (n > size_ - pos_) return false;
    memcpy(out, data_ + pos_, n);
    pos_ += n;
    return true;
  }
  const uint8_t* data_;
  size_t size_, pos_ = 0;
};

inline bool known_command(uint8_t command) {
  switch (command) {
    case 0x01: case 0x02: case 0x03: case 0x04: case 0x09: case 0x12: case 0x13:
    case 0x16: case 0x19: case 0x1a: case 0x24: case 0x25: case 0x28: case 0x29:
    case 0x2c: case 0x34:
      return true;
    default:
      return false;
  }
}
}  // namespace detail

// Input is rq.data, after MIG's descriptors and NDR record. In particular this parser
// does not inspect or dereference either out-of-line address. A failed parse leaves no
// partially decoded values for a diagnostic to accidentally print.
inline bool inspect(const uint8_t* data, size_t size, bool async, Metadata& out) {
  out = {};
  if (!data || size < 52) return false;
  detail::Reader rd(data, size);
  Metadata m;
  if (async && (!rd.u32(m.async_references) || m.async_references > 8 ||
                !rd.skip(size_t{m.async_references} * 8))) return false;
  if (!rd.u32(m.selector) || !rd.u32(m.scalar_input) || m.scalar_input > 16 ||
      !rd.skip(size_t{m.scalar_input} * 8) || !rd.u32(m.inline_input) ||
      m.inline_input > 4096) return false;
  const uint8_t* input = rd.cursor();
  if (!rd.skip((size_t{m.inline_input} + 3) & ~size_t{3})) return false;
  uint64_t input_address, output_address;
  if (!rd.u64(input_address) || !rd.u64(m.ool_input) || !rd.u32(m.inline_output) ||
      !rd.u32(m.scalar_output) || !rd.u64(output_address) || !rd.u64(m.ool_output) ||
      m.inline_output > 4096 || m.scalar_output > 16 || !rd.done()) return false;
  (void)output_address;

  // Only identify an inline command if its eight-byte candidate header is complete,
  // its fixed marker matches, and its opcode is in the published table. Bytes 5..7
  // are opaque padding/subflags: never interpreted, retained or logged. Out-of-line
  // data is deliberately never inspected.
  if (m.selector == 0 && m.scalar_input == 0 && !input_address && !m.ool_input &&
      m.inline_input >= 8 && memcmp(input, "DRCS", 4) == 0 &&
      detail::known_command(input[4]))
    m.command = input[4];
  out = m;
  return true;
}

}  // namespace idroid::acm_audit

// SPDX-License-Identifier: GPL-3.0-or-later

// Opt-in experiment for an empty ACM context, not credential/policy/key support.
// Interface facts only: MinimalAppleACMAbi.h blob 66099d480aaceb865564845070eb3540a0d43c87
// and tests/minimal_acm_host_test.c blob 417a20f309d151bfe0e0657cc028b152fa524f90 in
// https://github.com/TongHuaQWQ/MinimalAppleACM (macOS 27.3 / 26C5035r).
// iOS-family comparison: https://github.com/tiann/iDroid/pull/1988, reviewed source
// nitestarzz/iDroid 0b92f50683e3dd49f96f33c9cad8f34034d4a232 (iPadOS 27.2.1).
// That source documents version2 at header byte7 and a 21-byte Create response
// with a zeroed five-byte tail; its reported UI test did not cover Apple Account.
// It also describes GetExternalForm (0x13) as a 24-byte request with no output:
// the client library copies its existing 16-byte identifier after this call succeeds.
// Header bytes5..6 and the response-field meanings remain hypotheses for this
// iPhone guest. The experiment does not claim authorization or verified credentials.
// IOKit envelope/return codes: XNU xnu-12377.1.9 osfmk/device/device.defs and
// iokit/IOKit/IOReturn.h (blob e36d37b374d1443c7721ade372a92ccc60d1d129).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "acm_audit.h"
#include "acm_context.h"

namespace idroid::acm_context_bridge {

// Host CLI only, before IOKit initialization/fork. Never derived from guest input.
inline bool enabled = false;

// Internal kernel-object routing, not an ACM wire field. A transferred connection
// must never become an index into another process's unrelated g_conns vector.
// Bit63 belongs to GPU event ports; every upper bit except bit62 must be zero here.
inline constexpr uint64_t kRouteTag = uint64_t{1} << 62;
inline constexpr bool is_connection(uint64_t data) {
  return (data & ~uint64_t{0xffffffff}) == kRouteTag;
}
inline constexpr uint64_t connection(uint32_t type) { return kRouteTag | type; }
inline constexpr uint32_t connection_type(uint64_t data) { return static_cast<uint32_t>(data); }

// Native audit run49388388060, source c9656d11: selector0, inline8/output21, opcode0x24.
// This confirms only the opcode/shape, not the reference header profile or reply tail.
// Set to -1 to close Create dispatch; no runtime override exists.
inline constexpr int kObservedCreateOpcode = 0x24;

inline constexpr int32_t kError = static_cast<int32_t>(0xe00002bc);
inline constexpr int32_t kNoResources = static_cast<int32_t>(0xe00002be);
inline constexpr int32_t kNotPrivileged = static_cast<int32_t>(0xe00002c1);
inline constexpr int32_t kBadArgument = static_cast<int32_t>(0xe00002c2);
inline constexpr int32_t kUnsupported = static_cast<int32_t>(0xe00002c7);
inline constexpr int32_t kNotFound = static_cast<int32_t>(0xe00002f0);

// The MIG payload only: RetCode is supplied by mig.cpp. No pointers or descriptors.
// Success Create: inline count4 + data21 + pad3 + scalar count4 + OOL size8 = 40.
// Success GetExternalForm/Delete: inline count4 + scalar count4 + OOL size8 = 16.
struct Reply {
  int32_t status = kUnsupported;
  uint32_t size = 0;
  std::array<uint8_t, 40> payload{};
};

namespace detail {
inline int32_t result_status(acm_context::Result result) {
  using acm_context::Result;
  switch (result) {
    case Result::Success: return 0;
    case Result::InvalidOwner: return kNotPrivileged;
    case Result::NotFound: return kNotFound;
    case Result::Full: case Result::HistoryFull: return kNoResources;
    case Result::EntropyFailure: case Result::EntropyCollision: return kError;
  }
  return kError;
}

inline Reply failure(int32_t status) {
  Reply out;
  out.status = status;
  return out;
}

inline Reply created(const acm_context::Handle& handle) {
  Reply out;
  out.status = 0;
  out.size = 40;
  out.payload[0] = 21;  // Little-endian inline byte count, not an ACM status prefix.
  memcpy(out.payload.data() + 4, handle.bytes.data(), handle.bytes.size());
  // Keep the five-byte raw-response tail zero, matching the closer iPadOS 27.2.1
  // reference rather than the macOS example's LE1. The native guest must still
  // demonstrate that it accepts this empty-context response.
  return out;
}

// A compile-time gate, also exercised in the disabled state by the host fixture.
// No runtime choice of opcode, additional Create variants, or legacy formats exists.
template<int CreateOpcode>
Reply perform(acm_context::Pool& pool, const uint8_t* data, size_t size,
              bool async, bool has_descriptors) {
  static_assert(CreateOpcode == -1 || CreateOpcode == 0x24);
  if (async || has_descriptors) return failure(kUnsupported);
  acm_audit::Metadata m;
  if (!acm_audit::inspect(data, size, false, m)) return failure(kBadArgument);
  if (m.selector != 0 || m.scalar_input || m.scalar_output || m.ool_input || m.ool_output)
    return failure(kUnsupported);

  // inspect validated the complete MIG message. With no scalars its inline data
  // starts at byte12. Even zero-length OOL buffers must have a zero address: no
  // supplied address is ever dereferenced or included in a diagnostic.
  const uint8_t* input = data + 12;
  const size_t tail = 12 + ((size_t{m.inline_input} + 3) & ~size_t{3});
  uint64_t input_address = 0, output_address = 0;
  memcpy(&input_address, data + tail, 8);
  memcpy(&output_address, data + tail + 24, 8);
  if (input_address || output_address) return failure(kUnsupported);
  if (m.inline_input < 8 || memcmp(input, "DRCS", 4) != 0 ||
      input[5] != 0 || input[6] != 0 || input[7] != 2)
    return failure(kUnsupported);

  if constexpr (CreateOpcode >= 0) {
    if (input[4] == CreateOpcode) {
      // Deliberately accept only the observed request/capacity shape. No inferred
      // flags, legacy Create, larger response variants or truncated success.
      if (m.inline_input != 8 || m.inline_output != 21) return failure(kBadArgument);
      acm_context::Handle handle;
      const auto result = pool.create(acm_context::current_owner(), handle);
      if (result != acm_context::Result::Success) return failure(result_status(result));
      return created(handle);
    }
  }
  if (input[4] == 0x13) {
    // Reference GetExternalForm shape, pending a matching native trace. This only
    // validates the creator's live context; it grants no cross-process access and
    // returns no credentials, policy result, handle bytes or serialized context.
    if (m.inline_input != 24 || m.inline_output != 0) return failure(kBadArgument);
    acm_context::Handle handle;
    memcpy(handle.bytes.data(), input + 8, handle.bytes.size());
    const auto result = pool.lookup(acm_context::current_owner(), handle);
    if (result != acm_context::Result::Success) return failure(result_status(result));
    Reply out;
    out.status = 0;
    out.size = 16;
    return out;
  }
  if (input[4] == 0x02) {
    // Reference-only Delete hypothesis. Connection close is intentionally unrelated.
    if (m.inline_input != 24 || m.inline_output != 0) return failure(kBadArgument);
    acm_context::Handle handle;
    memcpy(handle.bytes.data(), input + 8, handle.bytes.size());
    const auto result = pool.destroy(acm_context::current_owner(), handle);
    if (result != acm_context::Result::Success) return failure(result_status(result));
    Reply out;
    out.status = 0;
    out.size = 16;
    return out;
  }
  // Includes import, credentials, policy, data, seeds, and key operations.
  return failure(kUnsupported);
}
}  // namespace detail

inline Reply dispatch(acm_context::Pool& pool, const uint8_t* data, size_t size,
                      bool async, bool has_descriptors) {
  return detail::perform<kObservedCreateOpcode>(pool, data, size, async, has_descriptors);
}

}  // namespace idroid::acm_context_bridge

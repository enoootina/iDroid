// SPDX-License-Identifier: GPL-3.0-or-later

// Exercises the experimental frame; only opcode/shape, not profile/tail semantics,
// have been observed by native audit run49388388060 (source c9656d11).
// Link with kernel/acm_context.cpp, kernel/shm.cpp, kernel/log.cpp and -pthread.
#include "../../kernel/acm_context_bridge.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {
int test_task = 3;
int32_t test_pid = 100;
int32_t live_task_pid = 100;
unsigned checks;
}

namespace idroid::ipc {
int current_task() { return test_task; }
int32_t pid_of_task(int task) { return task >= 0 && task < 512 ? live_task_pid : -1; }
}
namespace idroid::proc {
int32_t self_pid() { return test_pid; }
}

using namespace idroid;
namespace bridge = acm_context_bridge;
using Bytes = std::vector<uint8_t>;

static void expect(bool ok, const char* label) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "FAIL acm_context_bridge_test: %s\n", label);
    exit(1);
  }
}

static void put32(Bytes& out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(value >> (i * 8)));
}

static void put_at(Bytes& out, size_t offset, uint64_t value, size_t size) {
  for (size_t i = 0; i < size; ++i) out[offset + i] = static_cast<uint8_t>(value >> (i * 8));
}

static Bytes header(uint8_t command = 0x24) {
  return {'D', 'R', 'C', 'S', command, 0, 0, 2};
}

static Bytes method(const Bytes& input, uint32_t capacity = 21) {
  Bytes out;
  put32(out, 0);  // selector
  put32(out, 0);  // scalar input count
  put32(out, static_cast<uint32_t>(input.size()));
  out.insert(out.end(), input.begin(), input.end());
  while (out.size() & 3) out.push_back(0);
  out.insert(out.end(), 16, 0);  // OOL input address and size
  put32(out, capacity);
  put32(out, 0);  // scalar output count
  out.insert(out.end(), 16, 0);  // OOL output address and size
  return out;
}

static bridge::Reply reference(acm_context::Pool& pool, const Bytes& request,
                               bool async = false, bool descriptors = false) {
  // The same opcode as the observed production dispatch, with controllable entropy.
  return bridge::detail::perform<0x24>(pool, request.data(), request.size(), async, descriptors);
}

static bool zero(const bridge::Reply& reply) {
  for (uint8_t byte : reply.payload) if (byte) return false;
  return reply.size == 0;
}

static void rejected(const bridge::Reply& reply, int32_t status, const char* label) {
  expect(reply.status == status && zero(reply), label);
}

struct Entropy {
  unsigned calls = 0;
  bool fail = false;
};

static bool entropy(void* context, uint8_t* out, size_t size) {
  auto& e = *static_cast<Entropy*>(context);
  ++e.calls;
  memset(out, static_cast<uint8_t>(e.calls), e.fail ? size / 2 : size);
  return !e.fail;
}

static acm_context::Handle handle_of(const bridge::Reply& reply) {
  expect(reply.status == 0 && reply.size == 40, "Create has the exact MIG payload size");
  acm_context::Handle handle;
  memcpy(handle.bytes.data(), reply.payload.data() + 4, handle.bytes.size());
  return handle;
}

static void negative_frames() {
  acm_context::State state;
  Entropy e;
  acm_context::Pool pool(state, entropy, &e);
  const Bytes create = method(header());
  for (size_t n = 0; n < create.size(); ++n) {
    const Bytes prefix(create.begin(), create.begin() + n);
    rejected(reference(pool, prefix), bridge::kBadArgument, "truncated MIG request cannot allocate");
  }
  rejected(bridge::detail::perform<0x24>(pool, nullptr, create.size(), false, false),
           bridge::kBadArgument, "null request cannot allocate");
  Bytes changed = create;
  changed.push_back(0);
  rejected(reference(pool, changed), bridge::kBadArgument, "trailing MIG bytes rejected");
  changed = create;
  put_at(changed, 8, UINT32_MAX, 4);
  rejected(reference(pool, changed), bridge::kBadArgument, "oversize inline count rejected");
  changed = create;
  put_at(changed, 4, 17, 4);
  rejected(reference(pool, changed), bridge::kBadArgument, "oversize scalar count rejected");
  changed = create;
  put_at(changed, 4, 1, 4);
  changed.insert(changed.begin() + 8, 8, 0);
  rejected(reference(pool, changed), bridge::kUnsupported, "valid scalar input is outside experiment");
  changed = create;
  put_at(changed, 40, 1, 4);
  rejected(reference(pool, changed), bridge::kUnsupported, "scalar output is outside experiment");
  changed = create;
  put_at(changed, 0, 2, 4);
  rejected(reference(pool, changed), bridge::kUnsupported, "selector2 remains unsupported");
  for (size_t offset : {size_t{20}, size_t{28}, size_t{44}, size_t{52}}) {
    changed = create;
    put_at(changed, offset, 1, 8);
    rejected(reference(pool, changed), bridge::kUnsupported, "OOL address or length rejected without dereference");
  }
  rejected(reference(pool, create, true), bridge::kUnsupported, "async cannot allocate");
  rejected(reference(pool, create, false, true), bridge::kUnsupported, "descriptors cannot allocate");
  for (size_t offset : {size_t{0}, size_t{5}, size_t{6}, size_t{7}}) {
    Bytes input = header();
    input[offset] ^= 1;
    rejected(reference(pool, method(input)), bridge::kUnsupported, "unknown header profile rejected");
  }
  for (uint32_t capacity : {0u, 20u, 22u, 4096u})
    rejected(reference(pool, method(header(), capacity)), bridge::kBadArgument,
             "unobserved output capacity rejected before allocation");
  Bytes extra = header();
  extra.push_back(0);
  rejected(reference(pool, method(extra)), bridge::kBadArgument, "extra Create input rejected");
  rejected(reference(pool, method(header(0x02), 0)), bridge::kBadArgument,
           "Delete cannot read a missing handle");
  extra = header(0x02);
  extra.insert(extra.end(), 16, 0);
  rejected(reference(pool, method(extra, 1)), bridge::kBadArgument, "Delete rejects output capacity");
  for (uint8_t command : {0x01, 0x03, 0x04, 0x09, 0x12, 0x16, 0x19,
                          0x1a, 0x25, 0x28, 0x29, 0x2c, 0x34, 0xff})
    rejected(reference(pool, method(header(command))), bridge::kUnsupported,
             "non-Create commands cannot claim credentials or policy success");
  expect(e.calls == 0, "all rejected frames left entropy and pool untouched");

  rejected(bridge::detail::perform<-1>(pool, create.data(), create.size(), false, false),
           bridge::kUnsupported, "disabled compile-time Create gate stays closed");
  expect(e.calls == 0, "closed Create gate cannot allocate");
}

static void packing_ownership_and_errors() {
  test_task = 3;
  test_pid = live_task_pid = 100;
  acm_context::State state;
  Entropy e;
  acm_context::Pool pool(state, entropy, &e);
  const Bytes create = method(header());
  const auto reply = reference(pool, create);
  const auto handle = handle_of(reply);
  expect(reply.payload[0] == 21 && reply.payload[1] == 0 && reply.payload[2] == 0 &&
         reply.payload[3] == 0, "MIG inline length has no extra ACM status prefix");
  expect(reply.payload[20] == 0 && reply.payload[21] == 0 && reply.payload[22] == 0 &&
         reply.payload[23] == 0 && reply.payload[24] == 0, "iPadOS reference tail is zero at raw offsets16..20");
  for (size_t i = 25; i < reply.payload.size(); ++i)
    expect(reply.payload[i] == 0, "padding, scalar count and OOL length are zero");
  expect(pool.lookup(acm_context::current_owner(), handle) == acm_context::Result::Success,
         "returned handle refers to an actual live empty context");
  Bytes input = header(0x02);
  input.insert(input.end(), handle.bytes.begin(), handle.bytes.end());
  const Bytes remove = method(input, 0);
  test_pid = live_task_pid = 101;
  rejected(reference(pool, remove), bridge::kNotFound, "fresh foreign owner cannot delete");
  test_pid = 100;
  rejected(reference(pool, remove), bridge::kNotPrivileged, "mismatched live task cannot delete");
  live_task_pid = 100;
  expect(pool.lookup(acm_context::current_owner(), handle) == acm_context::Result::Success,
         "failed deletes preserve the owner's context");
  const auto removed = reference(pool, remove);
  expect(removed.status == 0 && removed.size == 16, "Delete produces empty inline/scalar/OOL MIG outputs");
  for (uint8_t byte : removed.payload) expect(byte == 0, "Delete does not expose a handle");
  rejected(reference(pool, remove), bridge::kNotFound, "stale Delete cannot succeed");

  e.fail = true;
  rejected(reference(pool, create), bridge::kError, "partial entropy failure has no success payload");
  e.fail = false;
  live_task_pid = 101;
  const unsigned calls = e.calls;
  rejected(reference(pool, create), bridge::kNotPrivileged, "invalid owner cannot create");
  expect(e.calls == calls, "invalid owner is rejected before entropy");
  live_task_pid = 100;
  for (size_t i = 0; i < acm_context::kCapacity; ++i)
    expect(reference(pool, create).status == 0, "failed requests have not consumed active pool slots");
  rejected(reference(pool, create), bridge::kNoResources, "exhaustion has no success payload");
}

static void external_form_is_owner_only() {
  test_task = 3;
  test_pid = live_task_pid = 100;
  acm_context::State state;
  Entropy e;
  acm_context::Pool pool(state, entropy, &e);
  const auto handle = handle_of(reference(pool, method(header())));
  Bytes input = header(0x13);
  input.insert(input.end(), handle.bytes.begin(), handle.bytes.end());
  const Bytes request = method(input, 0);
  const unsigned entropy_calls = e.calls;
  const auto reply = reference(pool, request);
  expect(reply.status == 0 && reply.size == 16,
         "GetExternalForm validates the owner's live handle with exact empty MIG outputs");
  for (uint8_t byte : reply.payload)
    expect(byte == 0, "GetExternalForm returns no handle, context data or policy result");
  expect(reference(pool, request).status == 0,
         "repeated GetExternalForm does not consume the live context");

  test_task = 4;
  rejected(reference(pool, request), bridge::kNotFound,
           "another task cannot export the handle even with the same PID");
  test_task = 3;
  test_pid = live_task_pid = 101;
  rejected(reference(pool, request), bridge::kNotFound,
           "a reused task with a different PID cannot export the handle");
  test_pid = 100;
  rejected(reference(pool, request), bridge::kNotPrivileged,
           "mismatched live task identity cannot export");
  live_task_pid = 100;

  Bytes unknown = input;
  unknown.back() ^= 0x80;
  rejected(reference(pool, method(unknown, 0)), bridge::kNotFound,
           "unknown handle cannot export");
  unknown = header(0x13);
  unknown.insert(unknown.end(), 16, 0);
  rejected(reference(pool, method(unknown, 0)), bridge::kNotFound,
           "zero handle cannot export");
  for (size_t length : {size_t{8}, size_t{23}, size_t{25}}) {
    Bytes malformed = input;
    malformed.resize(length, 0);
    rejected(reference(pool, method(malformed, 0)), bridge::kBadArgument,
             "GetExternalForm rejects missing, short and excess handle bytes");
  }
  for (uint32_t capacity : {1u, 16u, 21u})
    rejected(reference(pool, method(input, capacity)), bridge::kBadArgument,
             "GetExternalForm rejects any requested output bytes");
  Bytes malformed = request;
  malformed.pop_back();
  rejected(reference(pool, malformed), bridge::kBadArgument,
           "truncated GetExternalForm MIG envelope rejected");
  malformed = input;
  malformed[7] = 0;
  rejected(reference(pool, method(malformed, 0)), bridge::kUnsupported,
           "GetExternalForm requires the reference header profile");
  rejected(reference(pool, request, true), bridge::kUnsupported,
           "GetExternalForm cannot use an asynchronous frame");
  rejected(reference(pool, request, false, true), bridge::kUnsupported,
           "GetExternalForm cannot use descriptors");

  for (uint8_t command : {0x12, 0x25, 0x03, 0x28}) {
    Bytes unsupported = input;
    unsupported[4] = command;
    rejected(reference(pool, method(unsupported, command == 0x25 ? 9 : 0)),
             bridge::kUnsupported, "export cannot authorize import, policy or context data");
  }
  expect(e.calls == entropy_calls, "export and all rejected requests allocate no new context");
  expect(pool.lookup(acm_context::current_owner(), handle) == acm_context::Result::Success,
         "export and malformed requests preserve the original live context");
  input[4] = 0x02;
  expect(reference(pool, method(input, 0)).status == 0,
         "owner can delete the context after exporting it");
  rejected(reference(pool, request), bridge::kNotFound,
           "deleted context cannot be exported or recreated by export");
  expect(e.calls == entropy_calls, "stale export does not allocate a replacement");
}

int main() {
  expect(!bridge::enabled && !acm_audit::enabled, "both modes are default OFF");
  expect(bridge::is_connection(bridge::connection(0)) &&
         bridge::connection_type(bridge::connection(UINT32_MAX)) == UINT32_MAX,
         "stable route retains the complete connection type");
  expect(!bridge::is_connection(0) && !bridge::is_connection(UINT32_MAX) &&
         !bridge::is_connection(bridge::kRouteTag | (uint64_t{1} << 63)) &&
         !bridge::is_connection(bridge::kRouteTag | (uint64_t{1} << 32)),
         "local indices, GPU tags and unknown upper bits are not ACM routes");
  negative_frames();
  packing_ownership_and_errors();
  external_form_is_owner_only();
  printf("acm_context_bridge_test: %u checks passed\n", checks);
}

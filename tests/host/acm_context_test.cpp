// SPDX-License-Identifier: GPL-3.0-or-later

// Empty-context storage only; no firmware, IOKit calls or authorization results.
// On ARM Linux, or with the Android NDK, compile with -std=gnu++20 -O2 -pthread and
// kernel/acm_context.cpp, kernel/shm.cpp, kernel/log.cpp.
#include "../../kernel/acm_context.h"

#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

namespace {
int test_task = 0;
int32_t test_pid = 100;
int32_t live_task_pid = 100;
unsigned checks;
}

// Only identity-table access is stubbed. The production capture function verifies the
// association; the pool and its process-shared kernel lock are the actual implementation.
namespace idroid::ipc {
int current_task() { return test_task; }
int32_t pid_of_task(int task) { return task >= 0 && task < 512 ? live_task_pid : -1; }
}
namespace idroid::proc {
int32_t self_pid() { return test_pid; }
}

using namespace idroid::acm_context;

static void expect(bool ok, const char* label) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "FAIL acm_context_test: %s\n", label);
    exit(1);
  }
}

static Owner identity(int task, int32_t pid) {
  test_task = task;
  test_pid = live_task_pid = pid;
  return current_owner();
}

static bool same(const Handle& a, const Handle& b) { return a.bytes == b.bytes; }
static bool cleared(const Handle& h) { return same(h, Handle{}); }
static Handle synthetic(uint8_t value) {
  Handle h;
  h.bytes.fill(value);
  return h;
}

class SharedState {
 public:
  SharedState() {
    mapping_ = mmap(nullptr, sizeof(State), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    expect(mapping_ != MAP_FAILED, "shared state allocation");
    state = new (mapping_) State();
  }
  ~SharedState() {
    state->~State();
    munmap(mapping_, sizeof(State));
  }
  State* state;
 private:
  void* mapping_;
};

struct Feed {
  Handle values[3]{};
  unsigned count = 1;
  unsigned calls = 0;
  bool fail = false;
};

static bool feed(void* context, uint8_t* out, size_t size) {
  Feed& f = *static_cast<Feed*>(context);
  if (size != sizeof(Handle)) return false;
  const unsigned index = f.calls++;
  const Handle& value = f.values[index < f.count ? index : f.count - 1];
  // Also exercise a provider that leaves partial bytes before reporting failure.
  memcpy(out, value.bytes.data(), f.fail ? 8 : 16);
  return !f.fail;
}

static void isolation_and_reuse() {
  const Owner first = identity(3, 100);
  expect(first.valid(), "real task/PID association captured");
  live_task_pid = 101;
  expect(!current_owner().valid(), "task/PID mismatch rejected");
  expect(!identity(-1, 100).valid(), "invalid task rejected");
  expect(!identity(3, 0).valid(), "invalid PID rejected");
  const Owner reused_task = identity(3, 101);
  const Owner other_task = identity(4, 100);

  SharedState shared;
  Pool pool(*shared.state);
  Handle handle = synthetic(0xa5);
  expect(pool.create({}, handle) == Result::InvalidOwner && cleared(handle), "invalid owner cannot create");
  expect(pool.create(first, handle) == Result::Success && !cleared(handle), "CSPRNG-backed empty context created");
  expect(pool.lookup(first, handle) == Result::Success, "creator lookup");
  expect(pool.lookup(reused_task, handle) == Result::NotFound, "reused task slot cannot access old owner's context");
  expect(pool.lookup(other_task, handle) == Result::NotFound, "same PID with different task denied");
  expect(pool.destroy(reused_task, handle) == Result::NotFound, "foreign destroy denied");
  expect(pool.lookup(first, handle) == Result::Success, "foreign destroy did not mutate context");
  expect(pool.lookup(first, {}) == Result::NotFound, "zero handle rejected");
  expect(pool.lookup(first, synthetic(0x62)) == Result::NotFound, "unknown handle rejected");
  expect(pool.lookup({}, handle) == Result::InvalidOwner, "invalid lookup owner rejected");
  expect(pool.destroy({}, handle) == Result::InvalidOwner, "invalid destroy owner rejected");
  const Handle old = handle;
  expect(pool.destroy(first, old) == Result::Success, "creator destroy");
  expect(pool.lookup(first, old) == Result::NotFound && pool.destroy(first, old) == Result::NotFound,
         "deleted handle stays invalid");
  expect(pool.create(first, handle) == Result::Success && !same(handle, old), "slot reused with fresh handle");
  expect(pool.lookup(first, old) == Result::NotFound, "slot reuse does not revive stale handle");
}

static void entropy_and_collisions() {
  const Owner owner = identity(5, 102);
  SharedState shared;
  Feed f{{synthetic(0x31)}, 1, 0, true};
  Pool injected(*shared.state, feed, &f);
  Handle handle = synthetic(0xa5);
  expect(injected.create(owner, handle) == Result::EntropyFailure && cleared(handle),
         "partial entropy failure is explicit and clears output");
  Pool missing(*shared.state, nullptr);
  expect(missing.create(owner, handle) == Result::EntropyFailure && cleared(handle),
         "missing entropy provider cannot create");
  f.fail = false;
  f.calls = 0;
  expect(injected.create(owner, handle) == Result::Success, "entropy failure left room available");
  const Handle first = handle;
  f.calls = 0;
  expect(injected.create(owner, handle) == Result::EntropyCollision && cleared(handle),
         "repeated live-handle entropy is rejected");
  expect(f.calls == kEntropyAttempts, "collision retries are bounded");
  expect(injected.lookup(owner, first) == Result::Success, "collision did not mutate the live context");
  f = Feed{{first, synthetic(0x32)}, 2};
  expect(injected.create(owner, handle) == Result::Success && same(handle, synthetic(0x32)) && f.calls == 2,
         "a collision is retried with fresh entropy");
  expect(injected.destroy(owner, first) == Result::Success, "first context deleted");
  f = Feed{{first}, 1};
  expect(injected.create(owner, handle) == Result::EntropyCollision && cleared(handle),
         "deleted handle cannot be reissued even when entropy repeats");
  f = Feed{};
  expect(injected.create(owner, handle) == Result::EntropyCollision && cleared(handle),
         "zero entropy cannot become a handle");
}

static void capacity_limit() {
  const Owner owner = identity(6, 103);
  SharedState shared;
  Pool pool(*shared.state);
  Handle handles[kCapacity];
  for (Handle& handle : handles) expect(pool.create(owner, handle) == Result::Success, "fill active pool");
  Handle overflow = synthetic(0x5a);
  expect(pool.create(owner, overflow) == Result::Full && cleared(overflow), "active pool exhaustion is explicit");
  expect(pool.destroy(owner, handles[0]) == Result::Success, "free one active slot");
  expect(pool.create(owner, overflow) == Result::Success, "active slot can be reused");
  expect(pool.lookup(owner, handles[0]) == Result::NotFound, "reused slot rejects stale handle");
}

static void shared_concurrency_and_history_limit() {
  constexpr unsigned workers = 4, iterations = 16;
  SharedState shared;
  Pool pool(*shared.state);
  int start[2];
  expect(pipe(start) == 0, "worker start pipe");
  pid_t children[workers];
  for (unsigned i = 0; i < workers; ++i) {
    children[i] = fork();
    expect(children[i] >= 0, "worker fork");
    if (children[i] == 0) {
      close(start[1]);
      char token;
      ssize_t n;
      do { n = read(start[0], &token, 1); } while (n < 0 && errno == EINTR);
      close(start[0]);
      if (n != 1) _exit(2);
      const Owner owner = identity(20 + static_cast<int>(i), 200 + static_cast<int32_t>(i));
      for (unsigned j = 0; j < iterations; ++j) {
        Handle handle;
        if (pool.create(owner, handle) != Result::Success ||
            pool.lookup(owner, handle) != Result::Success ||
            pool.destroy(owner, handle) != Result::Success ||
            pool.lookup(owner, handle) != Result::NotFound) _exit(3);
      }
      _exit(0);
    }
  }
  close(start[0]);
  const char go[workers]{};
  expect(write(start[1], go, sizeof go) == sizeof go, "release concurrent workers");
  close(start[1]);
  for (pid_t child : children) {
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    expect(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "shared-lock worker completed");
  }
  // All four processes must have updated one shared history without lost reservations.
  // No token values leave the mapping or appear in output.
  const Owner owner = identity(30, 300);
  for (size_t i = workers * iterations; i < kHistoryCapacity; ++i) {
    Handle handle;
    expect(pool.create(owner, handle) == Result::Success && pool.destroy(owner, handle) == Result::Success,
           "remaining shared history capacity");
  }
  Handle handle = synthetic(0x5a);
  expect(pool.create(owner, handle) == Result::HistoryFull && cleared(handle),
         "bounded history exhaustion cannot revive old tokens");
}

int main() {
  isolation_and_reuse();
  entropy_and_collisions();
  capacity_limit();
  shared_concurrency_and_history_limit();
  printf("acm_context_test: %u checks passed\n", checks);
}

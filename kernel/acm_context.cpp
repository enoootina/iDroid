// SPDX-License-Identifier: GPL-3.0-or-later

#include "acm_context.h"

#include <cerrno>
#include <sys/random.h>

#include "ipc.h"
#include "proc.h"

namespace idroid::acm_context {
namespace {

bool equal(const Handle& a, const Handle& b) {
  uint8_t difference = 0;
  for (size_t i = 0; i < a.bytes.size(); ++i) difference |= a.bytes[i] ^ b.bytes[i];
  return difference == 0;
}

bool zero(const Handle& handle) {
  uint8_t bits = 0;
  for (uint8_t byte : handle.bytes) bits |= byte;
  return bits == 0;
}

}  // namespace

Owner current_owner() {
  const int task = ipc::current_task();
  const int32_t pid = proc::self_pid();
  if (pid <= 0 || ipc::pid_of_task(task) != pid) return {};
  return Owner(task, pid);
}

bool host_entropy(void*, uint8_t* out, size_t size) {
  size_t done = 0;
  while (done < size) {
    const ssize_t n = getrandom(out + done, size - done, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) { errno = EIO; return false; }
    done += static_cast<size_t>(n);
  }
  return true;
}

Result Pool::room(size_t& free_slot) {
  if (state_.issued_count_.load(std::memory_order_acquire) >= kHistoryCapacity)
    return Result::HistoryFull;
  for (size_t i = 0; i < state_.entries_.size(); ++i) {
    if (!state_.entries_[i].live.load(std::memory_order_acquire)) {
      free_slot = i;
      return Result::Success;
    }
  }
  return Result::Full;
}

Result Pool::create(Owner owner, Handle& out) {
  out = {};
  if (!owner.valid()) return Result::InvalidOwner;
  for (unsigned attempt = 0; attempt < kEntropyAttempts; ++attempt) {
    size_t slot = 0;
    {
      shm::Hold hold(state_.lock_);
      const Result r = room(slot);
      if (r != Result::Success) return r;
    }
    // getrandom can block and a test callback can fail: neither may hold the pool lock.
    Handle candidate;
    if (!entropy_ || !entropy_(entropy_context_, candidate.bytes.data(), candidate.bytes.size()))
      return Result::EntropyFailure;

    shm::Hold hold(state_.lock_);
    const Result r = room(slot);  // Another process may have consumed the room meanwhile.
    if (r != Result::Success) return r;
    if (zero(candidate)) continue;
    const uint32_t issued = state_.issued_count_.load(std::memory_order_acquire);
    bool duplicate = false;
    for (uint32_t i = 0; i < issued; ++i) duplicate |= equal(state_.issued_[i], candidate);
    if (duplicate) continue;

    // Reserve the handle in history before publishing a live entry. If a process dies
    // holding shm::Lock and the lock is recovered, an abandoned reservation is harmless:
    // it reduces capacity, but cannot resurrect a deleted/partially published handle.
    state_.issued_[issued] = candidate;
    state_.issued_count_.store(issued + 1, std::memory_order_release);
    State::Entry& entry = state_.entries_[slot];
    entry.owner = owner;
    entry.handle = candidate;
    entry.live.store(1, std::memory_order_release);
    out = candidate;
    return Result::Success;
  }
  return Result::EntropyCollision;
}

Result Pool::lookup(Owner owner, const Handle& handle) {
  if (!owner.valid()) return Result::InvalidOwner;
  if (zero(handle)) return Result::NotFound;
  shm::Hold hold(state_.lock_);
  for (const State::Entry& entry : state_.entries_) {
    if (entry.live.load(std::memory_order_acquire) && equal(entry.handle, handle))
      return entry.owner.equals(owner) ? Result::Success : Result::NotFound;
  }
  return Result::NotFound;
}

Result Pool::destroy(Owner owner, const Handle& handle) {
  if (!owner.valid()) return Result::InvalidOwner;
  if (zero(handle)) return Result::NotFound;
  shm::Hold hold(state_.lock_);
  for (State::Entry& entry : state_.entries_) {
    if (!entry.live.load(std::memory_order_acquire) || !equal(entry.handle, handle)) continue;
    if (!entry.owner.equals(owner)) return Result::NotFound;
    entry.live.store(0, std::memory_order_release);
    entry.owner = {};
    entry.handle = {};
    // The bounded issued_ ledger deliberately retains the old opaque value. Forgetting
    // it would allow faulty/repeating entropy to turn a stale handle into a live one.
    return Result::Success;
  }
  return Result::NotFound;
}

}  // namespace idroid::acm_context

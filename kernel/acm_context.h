// SPDX-License-Identifier: GPL-3.0-or-later

// Storage for empty contexts. No guest ABI, imports, authorization decisions,
// credentials, keys, policy results or logging live here.
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "shm.h"

namespace idroid::acm_context {

class Pool;

// The existing kernel's task/PID lifetime identity, not a guest-supplied audit token.
// proc assigns guest PIDs under its lock; task_destroy and task_port_name use the same
// pair to distinguish reuse of an IPC task slot. It is local to one boot's shared arena.
// Neither an inherited audit session nor a thread's assumed credentials is an owner.
class Owner {
 public:
  Owner() = default;
  bool valid() const { return task_ >= 0 && pid_ > 0; }

 private:
  friend Owner current_owner();
  friend class Pool;
  Owner(int32_t task, int32_t pid) : task_(task), pid_(pid) {}
  bool equals(const Owner& other) const { return task_ == other.task_ && pid_ == other.pid_; }
  int32_t task_ = -1;
  int32_t pid_ = 0;
};

// Capture afresh before each operation, outside the pool lock. Verifies that the IPC
// table still associates current_task() with self_pid(); returns an invalid Owner otherwise.
Owner current_owner();

struct Handle {
  std::array<uint8_t, 16> bytes{};
};

enum class Result {
  Success,
  InvalidOwner,
  NotFound,       // Unknown, deleted, or owned by a different process.
  Full,
  HistoryFull,    // Never discard history and make an old handle valid again.
  EntropyFailure,
  EntropyCollision,
};

inline constexpr size_t kCapacity = 64;
inline constexpr size_t kHistoryCapacity = 1024;
inline constexpr unsigned kEntropyAttempts = 8;
static_assert(std::atomic<uint32_t>::is_always_lock_free);

// Construct once in shared memory before fork. Contains no process-local pointers.
// This core deliberately has no automatic process-exit/import lifetime policy: a future
// caller must supply that policy after the guest contract has been established.
class State {
 public:
  State() = default;
  State(const State&) = delete;
  State& operator=(const State&) = delete;

 private:
  friend class Pool;
  struct Entry {
    Owner owner;
    Handle handle;
    std::atomic<uint32_t> live{0};
  };
  shm::Lock lock_;
  std::array<Entry, kCapacity> entries_{};
  std::array<Handle, kHistoryCapacity> issued_{};
  std::atomic<uint32_t> issued_count_{0};
};

// A callback is held only by the local Pool view, never in State. The production default
// fills the complete buffer with getrandom(), or fails; tests may inject failures/repeats.
using Entropy = bool (*)(void* context, uint8_t* out, size_t size);
bool host_entropy(void* context, uint8_t* out, size_t size);

class Pool {
 public:
  explicit Pool(State& state, Entropy entropy = host_entropy, void* context = nullptr)
      : state_(state), entropy_(entropy), entropy_context_(context) {}
  Result create(Owner owner, Handle& out);
  Result lookup(Owner owner, const Handle& handle);
  Result destroy(Owner owner, const Handle& handle);

 private:
  Result room(size_t& free_slot);  // caller holds state_.lock_
  State& state_;
  Entropy entropy_;
  void* entropy_context_;
};

}  // namespace idroid::acm_context

// SPDX-License-Identifier: GPL-3.0-or-later
// Darwin arm64 AIO ABI. Real regular-file operations on a bounded worker.
// Based on XNU bsd/sys/aio.h and bsd/kern/kern_aio.c. No fake completion,
// payload logging, or new permissions for a file descriptor.
#include "bsd_aio.h"
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <new>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "darwin.h"
#include "gen/trap_names.inc"
#include "kevent.h"
#include "log.h"
#include "memobj.h"
#include "shm.h"
#include "signals.h"
#include "vm.h"

namespace idroid::trap {
namespace {
namespace d = idroid::darwin;
using namespace idroid::gen;
struct Aiocb {
  int32_t fd, pad0;
  int64_t offset;
  uint64_t buffer, bytes;
  int32_t priority, pad1;
  int32_t notify, signo;
  uint64_t value, function, attributes;
  int32_t opcode, pad2;
};
static_assert(sizeof(Aiocb) == 80 && offsetof(Aiocb, notify) == 40 &&
              offsetof(Aiocb, opcode) == 72);
enum State { Free, Pending, Running, Done };
enum Operation { Read, Write, Sync, DataSync };
struct Request {
  State state = Free;
  Operation operation = Read;
  Aiocb cb{};
  uint64_t key = 0, order = 0, event = 0;
  int held_fd = -1, error = 0;
  int64_t result = 0;
};
constexpr unsigned kCapacity = 64;
constexpr uint64_t kMaxBytes = 64ull << 20;
Request g_requests[kCapacity];
std::atomic<bool> g_delivered[kCapacity];
shm::Lock g_lock;
std::atomic<uint32_t> g_change{0};
uint64_t g_order = 0;
pthread_t g_worker;
std::atomic<bool> g_started{false};
bool g_stopping = false;
std::atomic<unsigned> g_samples{0};

int64_t now_ns() {
  timespec t{};
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000LL + t.tv_nsec;
}
void wake() {
  g_change.fetch_add(1, std::memory_order_release);
  shm::wake_all(&g_change);
}
void clear(unsigned i) {
  g_requests[i] = {};
  g_delivered[i].store(false, std::memory_order_relaxed);
}
void reap_delivered() {
  for (unsigned i = 0; i < kCapacity; ++i)
    if (g_requests[i].state == Done && g_delivered[i].load(std::memory_order_acquire)) clear(i);
}
int find(uint64_t key) {
  for (unsigned i = 0; i < kCapacity; ++i)
    if (g_requests[i].state != Free && g_requests[i].key == key) return static_cast<int>(i);
  return -1;
}
bool private_locked(int fd) {
  if (fd <= kLogFd) return false;
  for (const auto& r : g_requests)
    if (r.state != Free && r.held_fd == fd) return true;
  return false;
}
// Called under the AIO lock; the kevent layer never takes that lock.
void finish(unsigned i, int error, int64_t result, bool notify = true) {
  Request& r = g_requests[i];
  if (r.held_fd >= 0) close(r.held_fd);
  r.held_fd = -1;
  r.error = error;
  r.result = result;
  r.state = Done;
  if (r.event && notify) kevent::aio_complete(r.event, error, result);
  wake();
}
void* worker(void*) {
  for (;;) {
    int index = -1;
    Request work;
    uint32_t seq;
    {
      shm::Hold hold(g_lock);
      if (g_stopping) return nullptr;
      for (unsigned i = 0; i < kCapacity; ++i) {
        const auto& r = g_requests[i];
        if (r.state == Pending && (index < 0 || r.order < g_requests[index].order))
          index = static_cast<int>(i);
      }
      if (index >= 0) {
        g_requests[index].state = Running;
        work = g_requests[index];
      }
      seq = g_change.load(std::memory_order_acquire);
    }
    if (index < 0) { shm::wait(&g_change, seq, -1); continue; }
    ssize_t value = -1;
    do {
      switch (work.operation) {
        case Read:
          value = pread(work.held_fd, reinterpret_cast<void*>(work.cb.buffer),
                        work.cb.bytes, work.cb.offset);
          if (value < 0 && errno == EFAULT &&
              memobj::prepare_write(work.cb.buffer, work.cb.bytes))
            value = pread(work.held_fd, reinterpret_cast<void*>(work.cb.buffer),
                          work.cb.bytes, work.cb.offset);
          break;
        case Write:
          value = pwrite(work.held_fd, reinterpret_cast<const void*>(work.cb.buffer),
                         work.cb.bytes, work.cb.offset);
          break;
        case Sync: value = fsync(work.held_fd); break;
        case DataSync: value = fdatasync(work.held_fd); break;
      }
    } while (value < 0 && errno == EINTR);
    const int error = value < 0 ? d::err(errno) : 0;
    {
      shm::Hold hold(g_lock);
      finish(static_cast<unsigned>(index), error, value, !g_stopping);
    }
  }
}

Sys submit(uint64_t key, Operation op) {
  Aiocb cb{};
  if (!copy_in(&cb, key, sizeof cb)) return Sys::fail(d::EFAULT_);
  auto report = [&](int error) {
    // Metadata only; a small budget per process. Never log file names,
    // offsets, buffer addresses or contents.
    if (g_samples.fetch_add(1, std::memory_order_relaxed) < 16)
      logf("NETFIX AIO operation=%d notify=%d result=%d", int(op), cb.notify, error);
    return error ? Sys::fail(error) : Sys::ok();
  };
  if (cb.notify != 0 && cb.notify != 4) return report(d::ENOTSUP_);
  if (op == Read || op == Write) {
    if (cb.priority < 0 || cb.offset < 0 || cb.bytes > INT_MAX) return report(d::EINVAL_);
    if (!cb.buffer || !vm::range_in_guest(cb.buffer, cb.bytes)) return report(d::EFAULT_);
    if (cb.bytes > kMaxBytes) return report(d::EAGAIN_);
  }
  shm::Hold hold(g_lock);
  reap_delivered();
  if (g_stopping || find(key) >= 0) return report(d::EAGAIN_);
  if (private_locked(cb.fd) || cb.fd == kLogFd || is_log_file(cb.fd)) return report(d::EBADF_);
  const int flags = fcntl(cb.fd, F_GETFL);
  if (flags < 0) return report(d::err(errno));
  if ((op == Read && (flags & O_ACCMODE) == O_WRONLY) ||
      (op != Read && (flags & O_ACCMODE) == O_RDONLY)) return report(d::EBADF_);
  if (op != Read && d::is_macos_sealed_fd(cb.fd)) return report(d::EROFS_);
  struct stat st{};
  if (fstat(cb.fd, &st) < 0) return report(d::err(errno));
  // Initial implementation: regular files, never a socket, pipe,
  // device node, or host control descriptor.
  if (!S_ISREG(st.st_mode)) return report(d::ESPIPE_);
  unsigned i = 0;
  while (i < kCapacity && g_requests[i].state != Free) ++i;
  if (i == kCapacity) return report(d::EAGAIN_);
  const int held = fcntl(cb.fd, F_DUPFD_CLOEXEC, kLogFd + 1);
  if (held < 0) return report(d::err(errno));
  if (!g_started.load(std::memory_order_relaxed)) {
    if (create_host_thread(&g_worker, nullptr, worker, nullptr)) {
      close(held);
      return report(d::EAGAIN_);
    }
    g_started.store(true, std::memory_order_release);
  }
  uint64_t event = 0;
  if (cb.notify == 4) {
    int error = kevent::aio_register(cb.signo, key, cb.value, &g_delivered[i], &event);
    if (error) { close(held); return report(error); }
  }
  Request& r = g_requests[i];
  r.state = Pending; r.operation = op; r.cb = cb; r.key = key;
  r.order = ++g_order; r.event = event; r.held_fd = held;
  wake();
  return report(0);
}

Sys suspend(const uint64_t* a) {
  const int count = static_cast<int>(a[1]);
  if (count < 1 || count > static_cast<int>(kCapacity)) return Sys::fail(d::EINVAL_);
  uint64_t keys[kCapacity]{};
  if (!copy_in(keys, a[0], count * sizeof(uint64_t))) return Sys::fail(d::EFAULT_);
  int64_t deadline = -1;
  if (a[2]) {
    d::timespec_ t{};
    if (!copy_in(&t, a[2], sizeof t)) return Sys::fail(d::EFAULT_);
    if (t.sec < 0 || t.nsec < 0 || t.nsec >= 1000000000) return Sys::fail(d::EINVAL_);
    const int64_t now = now_ns();
    deadline = t.sec > (INT64_MAX - now - t.nsec) / 1000000000LL ?
        INT64_MAX : now + t.sec * 1000000000LL + t.nsec;
  }
  for (;;) {
    uint32_t seq;
    {
      shm::Hold hold(g_lock);
      reap_delivered();
      bool any = false;
      for (int j = 0; j < count; ++j) {
        int i = keys[j] ? find(keys[j]) : -1;
        if (i < 0) continue;
        any = true;
        if (g_requests[i].state == Done) return Sys::ok();
      }
      if (!any) return Sys::fail(d::EINVAL_);
      seq = g_change.load(std::memory_order_acquire);
    }
    const int64_t left = deadline < 0 ? -1 : deadline - now_ns();
    if (deadline >= 0 && left <= 0) return Sys::fail(d::EAGAIN_);
    bool interrupted = false;
    shm::wait(&g_change, seq, left, &interrupted);
    if (interrupted) return Sys::fail(d::EINTR_);
  }
}
}

bool aio_private_fd(int fd) {
  if (fd <= kLogFd || !g_started.load(std::memory_order_acquire)) return false;
  shm::Hold hold(g_lock);
  return private_locked(fd);
}
void aio_before_close(int fd) {
  if (!g_started.load(std::memory_order_acquire)) return;
  // Cancel queued work and let a running regular-file operation finish
  // before the guest closes/reuses the original descriptor.
  for (;;) {
    uint32_t seq;
    bool running = false;
    {
      shm::Hold hold(g_lock);
      reap_delivered();
      for (unsigned i = 0; i < kCapacity; ++i) {
        auto& r = g_requests[i];
        if (r.state == Free || r.cb.fd != fd) continue;
        if (r.state == Pending) finish(i, d::ECANCELED_, -1);
        else if (r.state == Running) running = true;
      }
      if (!running) return;
      seq = g_change.load(std::memory_order_acquire);
    }
    shm::wait(&g_change, seq, -1);
  }
}
void aio_before_fork() { g_lock.lock(); }
void aio_after_fork(bool child) {
  if (!child) { g_lock.unlock(); return; }
  // Outstanding AIO requests are not inherited. Drop only the duplicated
  // descriptors, not the guest's descriptors or the parent's operations.
  for (unsigned i = 0; i < kCapacity; ++i) {
    if (g_requests[i].held_fd >= 0) close(g_requests[i].held_fd);
    clear(i);
  }
  g_started.store(false, std::memory_order_relaxed);
  g_stopping = false;
  g_change.store(0, std::memory_order_relaxed);
  g_samples.store(0, std::memory_order_relaxed);
  g_order = 0;
  new (&g_lock) shm::Lock();
}
void aio_reset_exec() {
  if (!g_started.load(std::memory_order_acquire)) return;
  bool join = false;
  {
    shm::Hold hold(g_lock);
    g_stopping = true;
    join = g_started.load(std::memory_order_relaxed);
    for (unsigned i = 0; i < kCapacity; ++i)
      if (g_requests[i].state == Pending) finish(i, d::ECANCELED_, -1, false);
    wake();
  }
  if (join) pthread_join(g_worker, nullptr);
  {
    shm::Hold hold(g_lock);
    for (unsigned i = 0; i < kCapacity; ++i) {
      if (g_requests[i].event) kevent::aio_remove(g_requests[i].event);
      clear(i);
    }
    g_started.store(false, std::memory_order_release);
    g_stopping = false;
  }
}

Sys aio_call(int n, const uint64_t* a) {
  switch (n) {
    case B_aio_read: return submit(a[0], Read);
    case B_aio_write: return submit(a[0], Write);
    case B_aio_fsync:
      if (a[0] == 0 || a[0] == 0x80) return submit(a[1], Sync);
      if (a[0] == d::O_DSYNC_) return submit(a[1], DataSync);
      return Sys::fail(d::EINVAL_);
    case B_aio_suspend: case B_aio_suspend_nocancel: return suspend(a);
    case B_lio_listio: return Sys::fail(d::ENOTSUP_); // group notification not implemented
    default: break;
  }
  shm::Hold hold(g_lock);
  reap_delivered();
  if (n == B_aio_cancel) {
    const int fd = static_cast<int>(a[0]);
    if (private_locked(fd) || fcntl(fd, F_GETFD) < 0) return Sys::fail(d::EBADF_);
    bool canceled = false, active = false;
    if (a[1]) {
      int i = find(a[1]);
      if (i < 0 || g_requests[i].cb.fd != fd) return Sys::fail(d::EINVAL_);
    }
    for (unsigned i = 0; i < kCapacity; ++i) {
      auto& r = g_requests[i];
      if (r.state == Free || r.cb.fd != fd || (a[1] && r.key != a[1])) continue;
      if (r.state == Pending) { finish(i, d::ECANCELED_, -1); canceled = true; }
      else if (r.state == Running) active = true;
    }
    return Sys::ok(active ? 4 : canceled ? 2 : 1);
  }
  const int i = find(a[0]);
  if (i < 0) return Sys::fail(d::EINVAL_);
  auto& r = g_requests[i];
  if (n == B_aio_error) return Sys::ok(r.state == Done ? r.error : d::EINPROGRESS_);
  if (n != B_aio_return) return Sys::fail(d::ENOSYS_);
  if (r.state != Done) return Sys::fail(d::EINPROGRESS_);
  if (r.event) kevent::aio_remove(r.event);
  if (g_delivered[i].load(std::memory_order_acquire)) {
    clear(i);
    return Sys::fail(d::EINVAL_);
  }
  const int64_t result = r.result;
  clear(i);
  // XNU returns the operation's stored result; aio_error gives its errno.
  return Sys::ok(static_cast<uint64_t>(result));
}
}

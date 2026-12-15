// SPDX-License-Identifier: GPL-3.0-or-later

// Linux host: g++ -std=c++20 tests/host/open_lock_test.cpp -o /tmp/open_lock_test
#include "../../kernel/open_lock.h"

#include <signal.h>
#include <sys/stat.h>
#include <cstdlib>

namespace d = idroid::darwin;
using idroid::trap::open_with_lock;

static void check(bool ok, int line) {
  if (!ok) {
    fprintf(stderr, "open_lock_test failed at line %d (errno %d)\n", line, errno);
    exit(1);
  }
}
#define CHECK(expr) check((expr), __LINE__)

int main() {
  char name[] = "./open-lock-XXXXXX";
  int base = mkstemp(name);
  CHECK(base >= 0);
  CHECK(unlink(name) == 0);
  CHECK(close(base) == 0);
  constexpr int shared = d::O_SHLOCK_;
  constexpr int exclusive = d::O_EXLOCK_;
  constexpr int nb = d::O_NONBLOCK_;
  constexpr int trunc = d::O_TRUNC_ | d::O_WRONLY_;
  auto reader = [&] {
    return open_with_lock(name, O_NOFOLLOW | O_NONBLOCK, 0, shared | d::O_NOFOLLOW_ | nb);
  };
  auto writer = [&] {
    return open_with_lock(name, O_WRONLY | O_NONBLOCK | O_TRUNC, 0, exclusive | nb | trunc);
  };
  CHECK(open_with_lock(name, O_NOFOLLOW, 0, 0x110) == -1 && errno == ENOENT);
  base = open_with_lock(name, O_CREAT | O_EXCL | O_RDWR, 0600, d::O_CREAT_ | d::O_EXCL_ | d::O_RDWR_);
  CHECK(base >= 0);
  CHECK(write(base, "abc", 3) == 3);
  int a = reader(), b = reader();
  CHECK(a >= 0 && b >= 0);
  CHECK(writer() == -1 && errno == EWOULDBLOCK);
  CHECK(close(a) == 0);
  CHECK(writer() == -1 && errno == EWOULDBLOCK);
  CHECK(open_with_lock(name, O_NONBLOCK, 0, shared | exclusive | nb) == -1 && errno == EWOULDBLOCK);
  CHECK(close(b) == 0);

  // Interrupt a real blocking open. No restart, no truncation and no leaked lock.
  CHECK(flock(base, LOCK_SH) == 0);
  struct sigaction action{};
  action.sa_handler = [](int) {};
  sigemptyset(&action.sa_mask);
  CHECK(sigaction(SIGALRM, &action, nullptr) == 0);
  alarm(1);
  CHECK(open_with_lock(name, O_WRONLY | O_TRUNC, 0, exclusive | trunc) == -1 && errno == EINTR);
  alarm(0);
  CHECK(flock(base, LOCK_UN) == 0);
  char data[3];
  CHECK(pread(base, data, 3, 0) == 3 && data[0] == 'a' && data[2] == 'c');

  int w = writer();
  CHECK(w >= 0 && lseek(base, 0, SEEK_END) == 0);
  CHECK(reader() == -1 && errno == EWOULDBLOCK);
  int copy = dup(w);
  CHECK(copy >= 0 && close(w) == 0);
  CHECK(flock(base, LOCK_SH | LOCK_NB) == -1 && errno == EWOULDBLOCK);
  CHECK(close(copy) == 0);
  CHECK(write(base, "abc", 3) == 3);
  int ro = open_with_lock(name, O_RDONLY | O_TRUNC | O_NONBLOCK, 0, exclusive | nb | d::O_TRUNC_);
  CHECK(ro >= 0 && lseek(base, 0, SEEK_END) == 0);
  CHECK(write(ro, "x", 1) == -1 && errno == EBADF);
  CHECK(close(ro) == 0);
  CHECK(close(base) == 0);
  CHECK(unlink(name) == 0);
  // A truncation error after locking must release the exclusive lock.
  CHECK(mkdir(name, 0700) == 0);
  CHECK(open_with_lock(name, O_TRUNC | O_NONBLOCK, 0, exclusive | nb | d::O_TRUNC_) == -1 &&
        errno == EISDIR);
  int dir = reader();
  CHECK(dir >= 0 && close(dir) == 0);
  CHECK(rmdir(name) == 0);
  puts("PASS open_lock_test");
}

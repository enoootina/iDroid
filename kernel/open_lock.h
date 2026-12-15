// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>

#include "darwin.h"

namespace idroid::trap {

// XNU open1 (bsd/vfs/vfs_syscalls.c): exclusive takes precedence and
// truncation follows the advisory lock. Use the same host locks as B_flock.
inline int open_with_lock(const char* path, int flags, mode_t mode, int guest_flags) {
  if (!(guest_flags & (darwin::O_EXLOCK_ | darwin::O_SHLOCK_)))
    return open(path, flags, mode);

  int fd = open(path, flags & ~O_TRUNC, mode);
  if (fd < 0) return -1;

  int op = (guest_flags & darwin::O_EXLOCK_) ? LOCK_EX : LOCK_SH;
  if (flags & O_NONBLOCK) op |= LOCK_NB;
  int result = flock(fd, op);
  if (result == 0 && (flags & O_TRUNC)) {
    if ((flags & O_ACCMODE) == O_RDONLY) {
      // Keep the descriptor read-only. Check write permission on the locked
      // inode, even if a concurrent rename replaced the original pathname.
      char link[48];
      snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
      result = truncate(link, 0);
    } else {
      result = ftruncate(fd, 0);
    }
  }
  if (result == 0) return fd;

  int error = errno;
  close(fd);
  errno = error;
  return -1;
}

}  // namespace idroid::trap

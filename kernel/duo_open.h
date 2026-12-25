// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace idroid::duo {

// Select only the two fixed bootstrap names. Root is retained by BootSession.
// This anchors name lookup, but does not authenticate the backing volume.
inline int open_system_boot_file(int root, bool linker) {
  constexpr int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
  int dir = openat(root, linker ? "usr" : "sbin", flags | O_DIRECTORY);
  if (dir < 0) return -1;
  if (linker) {
    int lib = openat(dir, "lib", flags | O_DIRECTORY);
    int saved = errno;
    close(dir);
    if (lib < 0) { errno = saved; return -1; }
    dir = lib;
  }
  int fd = openat(dir, linker ? "dyld" : "launchd", flags);
  int saved = errno;
  close(dir);
  if (fd < 0) errno = saved;
  return fd;
}

}  // namespace idroid::duo

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <sys/stat.h>

#include <cerrno>
#include <cstring>

namespace idroid::auth_storage {

// Inspect just the parent of an already resolved open path. The file may
// change after open returns. This describes one observation, not causality.
// The buffer is do_open's private stack copy, never guest memory.
inline const char* parent_state(char* path, const char* root) {
  const size_t n = strlen(root);
  if (!n || strncmp(path, root, n) || path[n] != '/' || !path[n + 1])
    return "parent-unknown";
  const char* relative = path + n;
  if (strstr(relative, "/../") || strstr(relative, "/./") || strstr(relative, "//"))
    return "parent-unknown";
  char* end = strrchr(path, '/');
  if (!end || !end[1] || !strcmp(end + 1, "..") || !strcmp(end + 1, "."))
    return "parent-unknown";
  const int saved = errno;
  *end = '\0';
  struct stat st{};
  const int result = lstat(path, &st);
  const int error = errno;
  *end = '/';
  errno = saved;
  if (result == 0 && S_ISDIR(st.st_mode)) return "parent-present";
  if (result != 0 && error == ENOENT) return "parent-missing";
  return "parent-unknown";
}

}  // namespace idroid::auth_storage

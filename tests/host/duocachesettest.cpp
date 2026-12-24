// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/duo_cache.h"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

using namespace idroid::duo;

template<typename T> static void put(std::vector<uint8_t>& file, size_t offset, T value) {
  memcpy(file.data() + offset, &value, sizeof value);
}

static void save(int dir, const char* name, const std::vector<uint8_t>& file) {
  int fd = openat(dir, name, O_CREAT | O_TRUNC | O_WRONLY, 0600);
  assert(fd >= 0);
  assert(write(fd, file.data(), file.size()) == static_cast<ssize_t>(file.size()));
  assert(close(fd) == 0);
}

int main() {
  char folder[] = "/tmp/ikernel-duo-XXXXXX";
  assert(mkdtemp(folder));
  int dir = open(folder, O_RDONLY | O_DIRECTORY);
  assert(dir >= 0);
  std::string name = std::string(cache_name) + ".01";
  std::vector<uint8_t> main(1024);
  memcpy(main.data(), "dyld_v1", 7);
  put(main, 16, 512u);
  put(main, 40, uint64_t{1000});
  put(main, 392, 600u);
  put(main, 396, 1u);
  main[88] = 1;
  main[600] = 2;
  memcpy(main.data() + 624, ".01", 4);
  auto child = main;
  child[88] = 2;
  save(dir, cache_name, main);
  CacheSet result;
  std::string error;
  assert(!open_cache_set(dir, result, error));  // absent companion
  save(dir, name.c_str(), child);
  assert(open_cache_set(dir, result, error));
  assert(result.parts.size() == 2 && result.parts[1].signature_size == 24);
  int retained = result.parts[0].fd;

  child[88] = 3;
  save(dir, name.c_str(), child);
  assert(!open_cache_set(dir, result, error));  // inconsistent UUID
  child[88] = 2;
  put(child, 48, uint64_t{25});
  save(dir, name.c_str(), child);
  assert(!open_cache_set(dir, result, error));  // signature extends past file
  unlinkat(dir, name.c_str(), 0);
  assert(symlinkat(cache_name, dir, name.c_str()) == 0);
  assert(!open_cache_set(dir, result, error));  // symlink
  main[600] = 1;
  save(dir, cache_name, main);
  assert(!open_cache_set(dir, result, error));  // duplicate UUID
  main[600] = 2;
  memcpy(main.data() + 624, "../", 4);
  save(dir, cache_name, main);
  assert(!open_cache_set(dir, result, error));  // path separator
  put(main, 392, 992u);
  save(dir, cache_name, main);
  assert(!open_cache_set(dir, result, error));  // table crosses signature
  assert(result.parts.size() == 2 && result.parts[0].fd == retained);
  unlinkat(dir, name.c_str(), 0);
  unlinkat(dir, cache_name, 0);
  close(dir);
  assert(rmdir(folder) == 0);
}

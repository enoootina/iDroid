// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/named_sem.h"

#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <new>

using namespace idroid;

int main() {
  void* p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return 1;
  auto* w = new (p) std::atomic<uint32_t>{0};
  if (named_sem::wait(w, true) != darwin::EAGAIN_) return 1;
  named_sem::post(w);
  int first = named_sem::wait(w, true);
  int second = named_sem::wait(w, true);
  std::printf("NETFIX_NAMED_SEM one-post first=%d second=%d expected=%d\n",
              first, second, darwin::EAGAIN_);
  if (first != 0 || second != darwin::EAGAIN_ || w->load() != 0) return 1;

  // One wait in a separate process must consume the only posted token.
  pid_t child = fork();
  if (child < 0) return 1;
  if (!child) _exit(named_sem::wait(w, false) == 0 ? 0 : 1);
  named_sem::post(w);
  int status;
  if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
  if (named_sem::wait(w, true) != darwin::EAGAIN_) return 1;
  munmap(p, 4096);
  std::puts("NETFIX_NAMED_SEM cross-process PASS");
  return 0;
}

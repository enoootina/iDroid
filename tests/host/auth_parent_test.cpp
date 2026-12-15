// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/auth_parent.h"

#include <unistd.h>

#include <cassert>
#include <cstdlib>
#include <string>

int main() {
  char root[] = "/tmp/netfix-parent-XXXXXX";
  assert(mkdtemp(root));
  auto check = [&](std::string value, const char* label) {
    std::string original(value);
    errno = EAGAIN;
    auto observed = idroid::auth_storage::parent_state(value.data(), root);
    assert(errno == EAGAIN && value == original && !strcmp(observed, label));
  };
  std::string dir(root);
  check(dir + "/file", "parent-present");
  check(dir + "/absent/file", "parent-missing");
  check(dir, "parent-unknown");
  check(dir + "-suffix/file", "parent-unknown");
  check(dir + "/../file", "parent-unknown");
  check(dir + "/./file", "parent-unknown");
  check(dir + "/dir/", "parent-unknown");
  check("/dev/null", "parent-unknown");
  std::string link = dir + "/link";
  assert(symlink(".", link.c_str()) == 0);
  check(link + "/file", "parent-unknown");
  assert(unlink(link.c_str()) == 0);
  assert(rmdir(root) == 0);
}

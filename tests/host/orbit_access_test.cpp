// SPDX-License-Identifier: GPL-3.0-or-later
namespace proc {
struct Cred { unsigned euid, egid; };
static Cred current;
const Cred& cred() { return current; }
bool in_group(const Cred&, unsigned group, unsigned gid) { return group == gid || group == 20; }
}
struct File { unsigned st_mode, st_uid, st_gid; };
struct Output { unsigned value; void put32(unsigned n) { value = n; } };
#define S_ISDIR(m) (((m) & 0170000) == 0040000)
#define S_ISLNK(m) (((m) & 0170000) == 0120000)
namespace d { bool is_read_only_host_path(const char* p) { return *p == 'r'; } }
namespace sandbox {
bool host_path_denied(const char* p, bool write) { return *p == 'd' || (write && *p == 'w'); }
}
unsigned query(File st, const char* host_path) {
  Output o{99};
  switch (0x200000) {
#include "orbit_access.inc"
  }
  return o.value;
}
int main() {
  int failed = 0;
  auto check = [&](unsigned uid, unsigned mode, unsigned expected, const char* path = "") {
    proc::current = {uid, 10};
    if (query({mode, 501, 20}, path) != expected) ++failed;
  };
  check(501, 0600, 6);
  check(502, 0600, 0);
  check(502, 0640, 4);
  check(501, 0007, 0);
  check(0, 0600, 6);
  check(0, 0100, 7);
  check(0, 0040000, 7);
  check(501, 0120000, 7);
  check(501, 0600, 4, "readonly");
  check(501, 0600, 4, "write denied");
  check(501, 0600, 0, "denied");
  return failed;
}

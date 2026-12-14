// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../../kernel/display_address.h"
#include <assert.h>

int main(void) {
  struct sockaddr_un a, b;
  socklen_t al = idroid_display_address(&a), bl = idroid_display_address(&b);
  assert(al > offsetof(struct sockaddr_un, sun_path) && al == bl);
  assert(a.sun_family == AF_UNIX && a.sun_path[0] == 0);
  assert(memcmp(&a, &b, sizeof(a)) == 0);
  char expected[sizeof(a.sun_path)];
  snprintf(expected, sizeof(expected), "%s.%lu", IDROID_DISPLAY_LINK_NAME, (unsigned long)getuid());
  assert(strcmp(a.sun_path + 1, expected) == 0);
  assert(al == offsetof(struct sockaddr_un, sun_path) + 1 + strlen(expected));
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  assert(idroid_display_same_uid(sv[0]) && idroid_display_same_uid(sv[1]));
  close(sv[0]);
  close(sv[1]);
  assert(!idroid_display_same_uid(-1));
  puts("display_address PASS");
  return 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "display_link.h"

// Abstract Unix socket names are global to the network namespace, not to an
// APK. Both ends run as the app's UID, including the development run-as relay.
// Scope the name to that UID and check the peer before accepting frame handles.
static inline socklen_t idroid_display_address(struct sockaddr_un* sa) {
  memset(sa, 0, sizeof(*sa));
  sa->sun_family = AF_UNIX;
  int n = snprintf(sa->sun_path + 1, sizeof(sa->sun_path) - 1,
                   "%s.%lu", IDROID_DISPLAY_LINK_NAME, (unsigned long)getuid());
  if (n <= 0 || (size_t)n >= sizeof(sa->sun_path) - 1) return 0;
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n);
}

static inline int idroid_display_same_uid(int fd) {
  struct ucred peer = {0};
  socklen_t size = sizeof(peer);
  return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
         size == sizeof(peer) && peer.uid == getuid();
}

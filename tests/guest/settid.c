// SPDX-License-Identifier: GPL-3.0-or-later

#include <assert.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <sys/kauth.h>
#include <unistd.h>

// Mach authenticates the sending task even while a thread temporarily acts
// as a different uid/gid for filesystem operations.
static void check_process_sender(void) {
  mach_port_t port = MACH_PORT_NULL;
  assert(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == KERN_SUCCESS);
  mach_msg_header_t sent = {0};
  sent.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
  sent.msgh_size = sizeof sent;
  sent.msgh_remote_port = port;
  sent.msgh_id = 0x7573;
  assert(mach_msg(&sent, MACH_SEND_MSG, sizeof sent, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) == KERN_SUCCESS);
  struct { mach_msg_header_t header; mach_msg_audit_trailer_t trailer; } received = {0};
  mach_msg_option_t options = MACH_RCV_MSG | MACH_RCV_TIMEOUT |
      MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
  assert(mach_msg(&received.header, options, 0, sizeof received, port, 1000, MACH_PORT_NULL) == KERN_SUCCESS);
  assert(received.header.msgh_id == sent.msgh_id);
  assert(received.trailer.msgh_sender.val[0] == 0 && received.trailer.msgh_sender.val[1] == 0);
  assert(received.trailer.msgh_audit.val[1] == 0 && received.trailer.msgh_audit.val[2] == 0);
  assert(received.trailer.msgh_audit.val[5] == (unsigned)getpid());
  assert(mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1) == KERN_SUCCESS);
}

int main(void) {
  assert(geteuid() == 0);
  assert(pthread_setugid_np(33, 33) == 0);
  assert(geteuid() == 33 && getegid() == 33);
  check_process_sender();

  assert(pthread_setugid_np(34, 34) == -1 && errno == EPERM);
  assert(geteuid() == 33 && getegid() == 33);
  assert(pthread_setugid_np(KAUTH_UID_NONE, KAUTH_GID_NONE) == 0);
  assert(geteuid() == 0 && getegid() == 0);

  assert(pthread_setugid_np(33, 33) == 0);
  assert(pthread_setugid_np(KAUTH_UID_NONE, 33) == 0);
  assert(geteuid() == 0 && getegid() == 0);
  assert(pthread_setugid_np(KAUTH_UID_NONE, KAUTH_GID_NONE) == -1 && errno == EPERM);

  assert(setuid(33) == 0 && geteuid() == 33);
  assert(pthread_setugid_np(34, 34) == -1 && errno == EPERM);
  puts("done");
}

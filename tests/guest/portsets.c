// SPDX-License-Identifier: GPL-3.0-or-later

// A port in several port sets: CFRunLoop puts its wake-up port into the set of every mode,
// so a message has to wake a receiver on any of them, and leaving one set must leave the
// others alone.
#include <mach/mach.h>
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

static mach_port_t g_set_a;
static int g_got;

static kern_return_t send_to(mach_port_t port, int id) {
  mach_msg_header_t h = {0};
  h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
  h.msgh_size = sizeof h;
  h.msgh_remote_port = port;
  h.msgh_id = id;
  return mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
}

// Receives one message on `from` within `ms`; its id, or -1.
static int receive_on(mach_port_t from, int ms) {
  struct { mach_msg_header_t h; mach_msg_trailer_t t; } m;
  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, from, ms, MACH_PORT_NULL);
  return kr == KERN_SUCCESS ? m.h.msgh_id : -1;
}

static void* waiter(void* arg) {
  (void)arg;
  g_got = receive_on(g_set_a, 3000);
  return NULL;
}

static int sets_of(mach_port_t port) {
  mach_port_status_t st;
  mach_msg_type_number_t n = MACH_PORT_RECEIVE_STATUS_COUNT;
  if (mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n)) return -1;
  return (int)st.mps_pset;
}

static struct kevent64_s receive_event(int kq, mach_port_t port, uint32_t options,
                                      void* buffer, uint32_t capacity) {
  struct kevent64_s change = {
    .ident = port, .filter = EVFILT_MACHPORT, .flags = EV_ADD | EV_ONESHOT,
    .fflags = options, .ext = {(uintptr_t)buffer, capacity}
  }, event = {0};
  struct timespec timeout = {1, 0};
  assert(kevent64(kq, &change, 1, &event, 1, 0, &timeout) == 1);
  assert(event.ident == port && event.filter == EVFILT_MACHPORT && !(event.flags & EV_ERROR));
  return event;
}

static void check_canary(const uint8_t* bytes, size_t start, size_t end) {
  for (size_t i = start; i < end; ++i) assert(bytes[i] == 0xa5);
}

static void machport_direct_receives(void) {
  mach_port_t port = MACH_PORT_NULL;
  assert(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == KERN_SUCCESS);
  int kq = kqueue();
  assert(kq >= 0);
  union { uint64_t align; uint8_t bytes[128]; } buffer;
  for (unsigned audit = 0; audit < 2; ++audit) {
    uint32_t options = MACH_RCV_MSG | (audit ? MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT) : 0);
    uint32_t full = sizeof(mach_msg_header_t) +
        (audit ? sizeof(mach_msg_audit_trailer_t) : sizeof(mach_msg_trailer_t));
    for (unsigned probe = 0; probe < 3; ++probe) {
      assert(send_to(port, 300 + 3 * audit + probe) == KERN_SUCCESS);
      memset(buffer.bytes, 0xa5, sizeof buffer.bytes);
      // Zero capacity selects an automatic buffer even without a data area.
      // Explicit buffers only report the member when LARGE_IDENTITY is set.
      uint32_t flags = options | (probe ? MACH_RCV_LARGE : 0) |
          (probe == 2 ? MACH_RCV_LARGE_IDENTITY : 0);
      struct kevent64_s event = receive_event(kq, port, flags, buffer.bytes,
                                              probe ? sizeof(mach_msg_header_t) : 0);
      assert(event.fflags == MACH_RCV_TOO_LARGE && event.ext[1] == sizeof(mach_msg_header_t));
      assert(event.ext[0] == (uintptr_t)buffer.bytes && event.data == (probe == 1 ? 0 : port));
      check_canary(buffer.bytes, 0, sizeof buffer.bytes);  // kevent probes do not write a fake header
      event = receive_event(kq, port, options, buffer.bytes, full);
      assert(event.fflags == 0 && event.ext[0] == (uintptr_t)buffer.bytes && event.ext[1] == full);
      mach_msg_header_t* header = (mach_msg_header_t*)buffer.bytes;
      assert(header->msgh_id == (mach_msg_id_t)(300 + 3 * audit + probe));
      mach_msg_trailer_t* trailer = (mach_msg_trailer_t*)(buffer.bytes + header->msgh_size);
      assert(trailer->msgh_trailer_size == full - sizeof *header);
      check_canary(buffer.bytes, full, sizeof buffer.bytes);
    }
  }

  // Without LARGE the oversized message is consumed. A complete error reply
  // has kernel tokens; linear kevent copyout cannot return a partial trailer.
  for (unsigned short_error = 0; short_error < 2; ++short_error) {
    struct { mach_msg_header_t header; uint8_t body[104]; } sent = {0};
    sent.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
    sent.header.msgh_size = sizeof sent;
    sent.header.msgh_remote_port = port;
    sent.header.msgh_id = 400 + short_error;
    assert(mach_msg(&sent.header, MACH_SEND_MSG, sizeof sent, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) == KERN_SUCCESS);
    memset(buffer.bytes, 0xa5, sizeof buffer.bytes);
    uint32_t full = sizeof(mach_msg_header_t) + sizeof(mach_msg_audit_trailer_t);
    struct kevent64_s event = receive_event(kq, port,
        MACH_RCV_MSG | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT), buffer.bytes, full - short_error);
    assert(event.ext[0] == (uintptr_t)buffer.bytes && event.data == 0);
    if (short_error) {
      assert(event.fflags == MACH_RCV_INVALID_DATA && event.ext[1] == 0);
      check_canary(buffer.bytes, 0, sizeof buffer.bytes);
    } else {
      assert(event.fflags == MACH_RCV_TOO_LARGE && event.ext[1] == full);
      mach_msg_header_t* header = (mach_msg_header_t*)buffer.bytes;
      assert(header->msgh_size == sizeof *header && header->msgh_id == sent.header.msgh_id);
      mach_msg_audit_trailer_t* trailer = (mach_msg_audit_trailer_t*)(buffer.bytes + sizeof *header);
      assert(trailer->msgh_sender.val[0] == 0 && trailer->msgh_sender.val[1] == 1);
      for (unsigned i = 0; i < 8; ++i) assert(trailer->msgh_audit.val[i] == 0);
      check_canary(buffer.bytes, full, sizeof buffer.bytes);
    }
    assert(receive_on(port, 0) == -1);  // consumed exactly once, including INVALID_DATA
  }
  close(kq);
  assert(mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1) == KERN_SUCCESS);
}

// kevent_qos is a private ABI: keep its public XNU layout local to this test.
struct test_kevent_qos {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  int32_t qos;
  uint64_t udata;
  uint32_t fflags, xflags;
  int64_t data;
  uint64_t ext[4];
};
_Static_assert(sizeof(struct test_kevent_qos) == 72, "kevent_qos ABI");

static void machport_data_receives(int stack) {
  enum { kFull = sizeof(mach_msg_header_t) + sizeof(mach_msg_audit_trailer_t) };
  struct { uint64_t before; uint8_t bytes[2 * kFull]; uint64_t after; } buffer;
  mach_port_t ports[2] = {MACH_PORT_NULL, MACH_PORT_NULL};
  struct test_kevent_qos changes[2] = {0}, events[2] = {0};
  int kq = kqueue();
  assert(kq >= 0);
  for (unsigned i = 0; i < 2; ++i) {
    assert(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &ports[i]) == KERN_SUCCESS);
    assert(send_to(ports[i], 500 + i) == KERN_SUCCESS);
    changes[i].ident = ports[i];
    changes[i].filter = EVFILT_MACHPORT;
    changes[i].flags = EV_ADD | EV_ONESHOT;
    changes[i].fflags = MACH_RCV_MSG | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
  }
  memset(&buffer, 0xa5, sizeof buffer);
  size_t available = sizeof buffer.bytes;
  unsigned flags = 1 | (stack ? 8 : 0);  // IMMEDIATE | optional STACK_DATA
  assert(syscall(374, kq, changes, 2, events, 2, buffer.bytes, &available, flags) == 2);
  assert(available == 0 && events[0].ext[0] != events[1].ext[0]);
  for (unsigned i = 0; i < 2; ++i) {
    assert(events[i].fflags == 0 && !(events[i].flags & EV_ERROR));
    assert(events[i].ext[1] == kFull && events[i].ext[3] == 0);
    uintptr_t at = events[i].ext[0], base = (uintptr_t)buffer.bytes;
    assert(at == base || at == base + kFull);
    mach_msg_header_t* header = (mach_msg_header_t*)at;
    assert(header->msgh_id == (events[i].ident == ports[0] ? 500 : 501));
  }
  check_canary((uint8_t*)&buffer, 0, sizeof buffer.before);
  check_canary((uint8_t*)&buffer.after, 0, sizeof buffer.after);

  if (stack) {
    // Exactly 76 bytes fit a header and audit trailer. One byte less keeps
    // the message queued and must not write anywhere in the data area.
    assert(send_to(ports[0], 600) == KERN_SUCCESS);
    memset(&buffer, 0xa5, sizeof buffer);
    available = kFull - 1;
    assert(syscall(374, kq, changes, 1, events, 1, buffer.bytes, &available, flags) == 1);
    assert(events[0].fflags == MACH_RCV_TOO_LARGE && events[0].ext[1] == sizeof(mach_msg_header_t));
    assert(events[0].data == ports[0] && available == kFull - 1);
    check_canary((uint8_t*)&buffer, 0, sizeof buffer);
    available = kFull;
    assert(syscall(374, kq, changes, 1, events, 1, buffer.bytes, &available, flags) == 1);
    assert(events[0].fflags == 0 && events[0].ext[0] == (uintptr_t)buffer.bytes);
    assert(events[0].ext[1] == kFull && available == 0);
    assert(((mach_msg_header_t*)buffer.bytes)->msgh_id == 600);
    check_canary(buffer.bytes, kFull, sizeof buffer.bytes);
    check_canary((uint8_t*)&buffer, 0, sizeof buffer.before);
    check_canary((uint8_t*)&buffer.after, 0, sizeof buffer.after);
  }
  close(kq);
  for (unsigned i = 0; i < 2; ++i)
    assert(mach_port_mod_refs(mach_task_self(), ports[i], MACH_PORT_RIGHT_RECEIVE, -1) == KERN_SUCCESS);
}

int main(void) {
  machport_direct_receives();
  machport_data_receives(0);
  machport_data_receives(1);
  mach_port_t self = mach_task_self(), port, set_b, set_c;
  int bad = 0;
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &port);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &g_set_a);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &set_b);
  mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &set_c);

  // A receiver waits on set A; the port then joins set B as well; a message wakes A's.
  bad |= mach_port_insert_member(self, port, g_set_a) != KERN_SUCCESS;
  pthread_t th;
  pthread_create(&th, NULL, waiter, NULL);
  usleep(200000);
  bad |= mach_port_insert_member(self, port, set_b) != KERN_SUCCESS;
  bad |= sets_of(port) != 1;  // mps_pset says whether it is in a set, not in how many
  bad |= send_to(port, 100) != KERN_SUCCESS;
  pthread_join(th, NULL);
  printf("receiver on the first set got %d\n", g_got);
  bad |= g_got != 100;

  // A queued message is seen through either set, and by one receiver only.
  bad |= send_to(port, 101) != KERN_SUCCESS;
  bad |= receive_on(set_b, 100) != 101;
  bad |= receive_on(g_set_a, 50) != -1;

  // Leaving B leaves A; leaving a set it is not in is an error.
  bad |= mach_port_extract_member(self, port, set_b) != KERN_SUCCESS;
  bad |= mach_port_extract_member(self, port, set_b) != KERN_NOT_IN_SET;
  bad |= sets_of(port) != 1;
  bad |= send_to(port, 102) != KERN_SUCCESS;
  bad |= receive_on(set_b, 50) != -1;
  bad |= receive_on(g_set_a, 100) != 102;

  // move_member takes it out of every set and into one.
  bad |= mach_port_insert_member(self, port, set_b) != KERN_SUCCESS;
  bad |= mach_port_move_member(self, port, set_c) != KERN_SUCCESS;
  bad |= sets_of(port) != 1;
  bad |= send_to(port, 103) != KERN_SUCCESS;
  bad |= receive_on(g_set_a, 50) != -1;
  bad |= receive_on(set_b, 50) != -1;
  bad |= receive_on(set_c, 100) != 103;
  bad |= mach_port_move_member(self, port, MACH_PORT_NULL) != KERN_SUCCESS;
  bad |= sets_of(port) != 0;

  // A set that goes away takes no port with it; many members fit in one set.
  bad |= mach_port_insert_member(self, port, set_b) != KERN_SUCCESS;
  bad |= mach_port_mod_refs(self, set_b, MACH_PORT_RIGHT_PORT_SET, -1) != KERN_SUCCESS;
  bad |= sets_of(port) != 0;
  mach_port_t many[200];
  for (int i = 0; i < 200; ++i) {
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &many[i]);
    bad |= mach_port_insert_member(self, many[i], set_c) != KERN_SUCCESS;
  }
  bad |= send_to(many[199], 104) != KERN_SUCCESS;
  bad |= receive_on(set_c, 100) != 104;
  // A port that dies leaves its sets.
  mach_port_urefs_t refs;
  bad |= mach_port_get_refs(self, set_c, MACH_PORT_RIGHT_PORT_SET, &refs) || refs != 1;
  bad |= mach_port_get_refs(self, many[0], MACH_PORT_RIGHT_SEND, &refs) || refs != 0;
  bad |= mach_port_insert_right(self, many[0], many[0], MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS;
  bad |= mach_port_get_refs(self, many[0], MACH_PORT_RIGHT_SEND, &refs) || refs != 1;
  bad |= mach_port_mod_refs(self, many[0], MACH_PORT_RIGHT_RECEIVE, -1) != KERN_SUCCESS;
  bad |= mach_port_get_refs(self, many[0], MACH_PORT_RIGHT_SEND, &refs) || refs != 0;
  bad |= mach_port_get_refs(self, many[0], MACH_PORT_RIGHT_DEAD_NAME, &refs) || refs != 1;
  bad |= send_to(many[1], 105) != KERN_SUCCESS;
  bad |= receive_on(set_c, 100) != 105;

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of Mach message passing (kernel/ipc.cpp): a round trip of a complex message
// carrying one out-of-line memory descriptor. The received descriptor's deallocate bit
// says whether the receiver owns the memory, as XNU's ipc_kmsg_deflate_memory_descriptor
// sets it: deallocate is true for a virtual copy and false for a physical one
// (mach_msg_destroy frees the memory only when it is true).
//   scripts/test-host.sh
#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/commpage.h"
#include "../../kernel/ipc.h"
#include "../../kernel/memobj.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/signals.h"
#include "../../kernel/vm.h"

namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
  abort();
}

// What kernel/ipc.cpp uses from the rest of ikernel; this test links it with shm.cpp only.
int create_host_thread(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*) {
  return -1;  // no helper thread is started on the paths this test takes
}
namespace commpage {
uint64_t absolute_time() { return 0; }
}
namespace vm {
int map_anon(uint64_t* addr, uint64_t size, uint64_t, uint32_t, int) {
  void* p = calloc(1, size ? size : 1);
  if (!p) return 12;  // ENOMEM
  *addr = reinterpret_cast<uint64_t>(p);
  return 0;
}
int deallocate(uint64_t addr, uint64_t size) {
  (void)size;
  free(reinterpret_cast<void*>(addr));
  return 0;
}
}  // namespace vm
namespace proc {
Cred g_cred{};
Cred g_thread_cred{};
bool g_assumed = false;
Cred& cred() { return g_assumed ? g_thread_cred : g_cred; }
const Cred& process_cred() { return g_cred; }
int32_t asid() { return 100000; }
// This isolated IPC harness has no process table or account service.
// Satisfy the metadata tracer's dependencies without fabricating a peer.
int32_t self_pid() { return ipc::pid_of_task(ipc::current_task()); }
bool path_of(int32_t, char* out, size_t cap) {
  if (cap) out[0] = '\0';
  return false;
}
}  // namespace proc
namespace trap {
int32_t audit_auid_of(int32_t) { return -1; }
}  // namespace trap
namespace gpu {
void event_port_gone(uint64_t) {}
}
namespace memobj {
void port_gone(uint64_t) {}
void task_gone(int) {}
}
namespace iosurface {
void port_gone(uint32_t) {}
}
namespace mig {
bool parse(Request&) { return false; }
uint64_t serve(trap::Ctx&, Kobj, const Request&, uint8_t*, uint32_t, uint32_t* out_size,
               uint64_t* reply_notifier) {
  *out_size = 0;
  *reply_notifier = 0;
  return 0;
}
}  // namespace mig
}  // namespace idroid

using namespace idroid;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

struct Received {
  uint32_t size, copy, type, deallocate;
  uint64_t address;
};

// Sends one complex message with an OOL memory descriptor (copy option `copy`, the
// sender keeps the memory) to `port`, receives it, and reports the descriptor as the
// receiver sees it.
static Received roundtrip(uint32_t port, uint32_t copy, uint32_t payload_size) {
  static uint8_t payload[256];
  for (uint32_t i = 0; i < payload_size; ++i) payload[i] = static_cast<uint8_t>(i * 7 + 1);

  uint8_t msg[24 + 4 + 16 + 8] = {};
  uint32_t bits = 0x80000000u | 20;  // MACH_MSGH_BITS_COMPLEX, remote MAKE_SEND
  uint32_t size = sizeof msg, remote = port, local = 0, id = 0x4242, ndesc = 1;
  uint64_t address = reinterpret_cast<uint64_t>(payload);
  memcpy(msg, &bits, 4);
  memcpy(msg + 4, &size, 4);
  memcpy(msg + 8, &remote, 4);
  memcpy(msg + 12, &local, 4);
  memcpy(msg + 20, &id, 4);
  memcpy(msg + 24, &ndesc, 4);
  memcpy(msg + 28, &address, 8);
  msg[28 + 8] = 0;  // deallocate: the sender keeps its memory
  msg[28 + 9] = static_cast<uint8_t>(copy);
  msg[28 + 11] = 1;  // MACH_MSG_OOL_DESCRIPTOR
  memcpy(msg + 28 + 12, &payload_size, 4);

  trap::Ctx ctx{};
  ipc::MsgArgs a{};
  a.options = 1;  // MACH_SEND_MSG
  a.bits = bits;
  a.send_size = size;
  a.remote = port;
  a.id = id;
  a.buf = reinterpret_cast<uint64_t>(msg);
  uint64_t r = ipc::mach_msg(ctx, a);
  check(r == ipc::MACH_MSG_SUCCESS, "send");

  uint8_t rcv[512 + 68] = {};
  ipc::MsgArgs b{};
  b.options = 2;  // MACH_RCV_MSG
  b.buf = reinterpret_cast<uint64_t>(rcv);
  b.rcv_size = sizeof rcv;
  b.rcv_name = port;
  r = ipc::mach_msg(ctx, b);
  check(r == ipc::MACH_MSG_SUCCESS, "receive");

  Received got{};
  uint32_t rbits, rsize, rndesc;
  memcpy(&rbits, rcv, 4);
  memcpy(&rsize, rcv + 4, 4);
  memcpy(&rndesc, rcv + 24, 4);
  check((rbits & 0x80000000u) != 0, "received complex");
  check(rsize == size, "received size");
  check(rndesc == 1, "received descriptor count");
  memcpy(&got.address, rcv + 28, 8);
  got.deallocate = rcv[28 + 8];
  got.copy = rcv[28 + 9];
  got.type = rcv[28 + 11];
  memcpy(&got.size, rcv + 28 + 12, 4);
  check(got.type == 1 && got.copy == copy && got.size == payload_size, "received descriptor");
  if (got.address) {
    check(memcmp(reinterpret_cast<void*>(got.address), payload, payload_size) == 0, "received memory");
    vm::deallocate(got.address, got.size);
  }
  uint32_t trailer_size;
  memcpy(&trailer_size, rcv + rsize + 4, 4);
  check(trailer_size == 8, "received trailer");
  return got;
}

// Sender metadata belongs to the queued message, not the credentials of the
// thread receiving it. Both security and audit trailers carry the same uid/gid
// snapshot. Discarding an oversized message instead yields a kernel error reply.
static void sender_trailer_regressions() {
  const proc::Cred saved = proc::g_cred, saved_thread = proc::g_thread_cred;
  const bool saved_assumed = proc::g_assumed;
  const uint32_t port = ipc::port_allocate(1);
  uint32_t sent[32] = {20, sizeof sent, port, 0, 0, 0x6363};
  trap::Ctx ctx{};
  ipc::MsgArgs a{};
  a.options = 1;
  a.bits = sent[0]; a.send_size = sizeof sent; a.remote = port; a.id = sent[5];
  a.buf = reinterpret_cast<uint64_t>(sent);
  for (bool kernel : {false, true}) {
    for (uint32_t elements : {2u, 3u}) {  // MACH_RCV_TRAILER_SENDER / AUDIT
      for (bool discard : {false, true}) {
        proc::g_cred = {501, 502, 503, 601, 602, 603};
        proc::g_thread_cred = {901, 902, 903, 904, 905, 906};
        proc::g_assumed = true;
        uint64_t r = kernel ? ipc::kernel_send(port, 20, reinterpret_cast<uint8_t*>(sent), sizeof sent)
                            : ipc::mach_msg(ctx, a);
        check(r == ipc::MACH_MSG_SUCCESS, "sender trailer enqueue");
        proc::g_assumed = false;
        proc::g_cred = {701, 702, 703, 801, 802, 803};
        uint8_t received[256];
        memset(received, 0xa5, sizeof received);
        const uint64_t options = 2 | 0x100 | (static_cast<uint64_t>(elements) << 24);
        const uint32_t trailer = ipc::receive_trailer_size(options);
        const uint32_t capacity = discard ? 24 + trailer : sizeof received;
        uint32_t got = 0;
        r = ipc::receive_into(port, options, reinterpret_cast<uint64_t>(received), capacity, &got);
        check(r == (discard ? ipc::MACH_RCV_TOO_LARGE : ipc::MACH_MSG_SUCCESS) &&
              got == (discard ? 24u : sizeof sent), "sender trailer receive status and size");
        const uint32_t offset = discard ? 24 : sizeof sent;
        const bool kernel_reply = kernel || discard;
        uint32_t token[2];
        memcpy(token, received + offset + 12, sizeof token);
        check(token[0] == (kernel_reply ? 0u : 502u) && token[1] == (kernel_reply ? 1u : 602u),
              kernel_reply ? "kernel security token is distinct from a guest sender" :
                             "security token preserves process credentials despite settid and later changes");
        if (elements == 3) {
          int32_t audit[8];
          memcpy(audit, received + offset + 20, sizeof audit);
          if (kernel_reply) {
            bool zero = true;
            for (int32_t field : audit) zero &= field == 0;
            check(zero, "kernel audit token has the canonical all-zero identity");
          } else {
            check(audit[0] == -1 && audit[1] == 502 && audit[2] == 602 &&
                  audit[3] == 501 && audit[4] == 601 &&
                  audit[5] == ipc::pid_of_task(ipc::current_task()) &&
                  audit[6] == 100000 && audit[7] == 1,
                  "guest audit snapshot remains intact");
          }
        }
        bool bounded = true;
        for (size_t i = offset + trailer; i < sizeof received; ++i)
          bounded &= received[i] == 0xa5;
        check(bounded, "sender trailer does not overwrite bytes after the requested format");
      }
    }
  }
  proc::g_cred = saved;
  proc::g_thread_cred = saved_thread;
  proc::g_assumed = saved_assumed;
  ipc::port_mod_refs(port, 1, -1);
}

static void linear_receive_regressions() {
  const uint32_t port = ipc::port_allocate(1);
  uint32_t sent[32] = {20, sizeof sent, port, 0, 0, 0x6464};
  trap::Ctx ctx{};
  ipc::MsgArgs a{};
  a.options = 1;
  a.bits = sent[0]; a.send_size = sizeof sent; a.remote = port; a.id = sent[5];
  a.buf = reinterpret_cast<uint64_t>(sent);
  check(ipc::mach_msg(ctx, a) == ipc::MACH_MSG_SUCCESS, "linear error enqueue");
  uint8_t received[96];
  memset(received, 0xa5, sizeof received);
  const uint64_t options = 2 | (3ull << 24);  // RCV_MSG, audit trailer
  // The queued message is 128 bytes; even its minimal error header plus
  // audit trailer needs 76. A linear 75-byte buffer cannot copy either.
  uint32_t got = 0;
  auto r = ipc::receive_into(port, options | 4 | 8, reinterpret_cast<uint64_t>(received), 75, &got, true);
  check(r == ipc::MACH_RCV_TOO_LARGE && got == sizeof sent, "linear LARGE probe reports queued size");
  bool untouched = true;
  for (uint8_t byte : received) untouched &= byte == 0xa5;
  check(untouched, "linear LARGE probe leaves the receive buffer untouched");
  got = UINT32_MAX;
  r = ipc::receive_into(port, options, reinterpret_cast<uint64_t>(received), 75, &got, true);
  check(r == ipc::MACH_RCV_INVALID_DATA && got == 0, "short linear error reply resets copied size");
  untouched = true;
  for (uint8_t byte : received) untouched &= byte == 0xa5;
  check(untouched, "short linear error reply performs no partial copyout");
  check(ipc::receive_into(port, options, reinterpret_cast<uint64_t>(received), sizeof received, &got, true)
        == ipc::MACH_RCV_TIMED_OUT, "short linear error consumes the oversized message once");
  ipc::port_mod_refs(port, 1, -1);
}

// A small receive buffer must report the size of the queued message, not
// the message plus trailer. Port-set receives must name the actual member,
// preserve the message and its payload, and deliver it on retry.
static void receive_regressions() {
  const uint32_t port = ipc::port_allocate(1), set = ipc::port_allocate(3);
  check(port && set && ipc::port_insert_member(port, set) == 0, "large probe port set");
  uint32_t sent[32] = {};
  sent[0] = 20;  // MAKE_SEND
  sent[1] = sizeof sent;
  sent[2] = port;
  sent[5] = 0x6262;
  for (unsigned i = 6; i < 32; ++i) sent[i] = 0xface0000u + i;
  trap::Ctx ctx{};
  ipc::MsgArgs a{};
  a.options = 1;
  a.bits = sent[0]; a.send_size = sizeof sent; a.remote = port; a.id = sent[5];
  a.buf = reinterpret_cast<uint64_t>(sent);
  check(ipc::mach_msg(ctx, a) == ipc::MACH_MSG_SUCCESS, "large probe send");
  uint32_t small[6] = {};
  uint32_t got = 0;
  auto r = ipc::receive_into(set, 2 | 4 | 8, reinterpret_cast<uint64_t>(small), sizeof small, &got);
  check(r == ipc::MACH_RCV_TOO_LARGE && small[1] == sizeof sent && got == sizeof sent,
        "large reports message size without trailer");
  check(small[3] == port, "large reports member identity");
  uint32_t retry[34] = {};
  r = ipc::receive_into(set, 2 | 4, reinterpret_cast<uint64_t>(retry), sizeof retry, &got);
  check(r == ipc::MACH_MSG_SUCCESS && got == sizeof sent && retry[1] == sizeof sent &&
        retry[3] == port && retry[5] == sent[5] &&
        memcmp(retry + 6, sent + 6, sizeof sent - 24) == 0, "large retry delivers untouched payload");
  check(ipc::receive_into(set, 2, reinterpret_cast<uint64_t>(retry), sizeof retry, &got)
        == ipc::MACH_RCV_TIMED_OUT, "large retry consumes exactly once");
  check(ipc::receive_into(0, 2, reinterpret_cast<uint64_t>(retry), sizeof retry, &got)
        == ipc::MACH_RCV_INVALID_NAME, "invalid initial receive remains an error");
  // Reproduce the 48-byte message / 48-byte capacity from the phone:
  // the trailer does not fit, so discard and return only the error header.
  a.send_size = sent[1] = 48;
  check(ipc::mach_msg(ctx, a) == ipc::MACH_MSG_SUCCESS, "discard probe send");
  uint32_t error_buf[14];
  for (auto& word : error_buf) word = 0xa5a5a5a5u;
  r = ipc::receive_into(set, 2, reinterpret_cast<uint64_t>(error_buf), 48, &got);
  check(r == ipc::MACH_RCV_TOO_LARGE && got == 24 && error_buf[1] == 24 &&
        error_buf[2] == 0 && error_buf[3] == port && error_buf[4] == 0 &&
        error_buf[5] == sent[5] && error_buf[7] == 8,
        "oversized discard returns minimal error header and trailer");
  check(error_buf[8] == 0xa5a5a5a5u && error_buf[12] == 0xa5a5a5a5u,
        "discard never copies body or writes beyond header and trailer");
  check(ipc::receive_into(set, 2, reinterpret_cast<uint64_t>(retry), sizeof retry, &got)
        == ipc::MACH_RCV_TIMED_OUT, "discard consumes exactly once");

  // XNU's error reply still delivers its minimal header when only part of
  // the requested trailer fits. A capacity shorter than the header remains
  // invalid. Check byte boundaries, including a partial trailer-size word.
  struct ErrorCapacity { uint32_t cap, options; };
  constexpr ErrorCapacity error_capacities[] = {
      {24, 2}, {28, 2}, {31, 2}, {32, 2}, {44, 2 | (3u << 24)}};
  for (const auto sample : error_capacities) {
    check(ipc::mach_msg(ctx, a) == ipc::MACH_MSG_SUCCESS, "short error trailer send");
    alignas(uint32_t) uint8_t limited[64];
    memset(limited, 0xa5, sizeof limited);
    got = 0;
    r = ipc::receive_into(set, sample.options, reinterpret_cast<uint64_t>(limited), sample.cap, &got);
    uint32_t header[6];
    memcpy(header, limited, sizeof header);
    check(r == ipc::MACH_RCV_TOO_LARGE && got == sizeof header &&
          header[1] == sizeof header && header[2] == 0 &&
          header[3] == port && header[5] == sent[5],
          "short error trailer preserves the minimal header and status");
    bool bounded = true;
    for (unsigned i = sample.cap; i < sizeof limited; ++i)
      bounded &= limited[i] == 0xa5;
    check(bounded, "short error trailer does not overrun its capacity");
    if (sample.cap >= 32) {
      uint32_t length;
      memcpy(&length, limited + 28, sizeof length);
      check(length == ipc::receive_trailer_size(sample.options),
            "short error trailer retains the requested trailer length");
    }
    check(ipc::receive_into(set, 2, reinterpret_cast<uint64_t>(retry), sizeof retry, &got)
          == ipc::MACH_RCV_TIMED_OUT, "short error trailer consumes exactly once");
  }
  check(ipc::mach_msg(ctx, a) == ipc::MACH_MSG_SUCCESS, "short error header send");
  memset(error_buf, 0xa5, sizeof error_buf);
  got = 0;
  r = ipc::receive_into(set, 2, reinterpret_cast<uint64_t>(error_buf), 23, &got);
  bool unchanged = true;
  for (auto word : error_buf) unchanged &= word == 0xa5a5a5a5u;
  check(r == ipc::MACH_RCV_INVALID_DATA && got == 0 && unchanged,
        "short error header remains invalid without touching the buffer");
  check(ipc::receive_into(set, 2, reinterpret_cast<uint64_t>(retry), sizeof retry, &got)
        == ipc::MACH_RCV_TIMED_OUT, "short error header consumes exactly once");
  ipc::port_mod_refs(set, 3, -1);
  ipc::port_destruct(port, 0, 0);

  // The receiving thread and the destroyer belong to the same task.
  // Wait on a fresh receive right, then destroy it while blocked.
  struct Wait {
    uint32_t port;
    std::atomic<bool> entered{false};
    uint64_t result = 0;
  } wait{ipc::port_allocate(1)};
  pthread_t th{};
  int started = pthread_create(&th, nullptr, [](void* opaque) -> void* {
    auto* w = static_cast<Wait*>(opaque);
    uint8_t buf[128] = {};
    trap::Ctx c{};
    ipc::MsgArgs b{};
    b.options = 2 | 0x100;
    b.rcv_name = w->port; b.rcv_size = sizeof buf; b.timeout_ms = 2000;
    b.buf = reinterpret_cast<uint64_t>(buf);
    w->entered.store(true, std::memory_order_release);
    w->result = ipc::mach_msg(c, b);
    return nullptr;
  }, &wait);
  check(started == 0, "start blocked receiver");
  if (started == 0) {
    for (unsigned i = 0; i < 1000 && !wait.entered.load(std::memory_order_acquire); ++i) usleep(1000);
    for (unsigned i=0;i<1000 && ipc::receive_waiters(wait.port)<=0;++i) usleep(1000);
    check(ipc::receive_waiters(wait.port)>0,"receiver actually blocked");
    check(ipc::port_destruct(wait.port, 0, 0) == 0, "destroy blocked receive right");
    pthread_join(th, nullptr);
    check(wait.result == ipc::MACH_RCV_PORT_DIED, "blocked receive reports port death");
  } else ipc::port_destruct(wait.port, 0, 0);

  // Transfer a receive right in a complex message while another thread
  // is blocked. The object survives; a waiter must restart, not report
  // its death or sleep until timeout.
  Wait transfer{ipc::port_allocate(1)};
  uint32_t relay=ipc::port_allocate(1);
  started=pthread_create(&th,nullptr,[](void* opaque)->void* {
    auto* w=static_cast<Wait*>(opaque);
    uint8_t buf[128]{};
    trap::Ctx c{};
    ipc::MsgArgs b{};
    b.options=2|0x100; b.rcv_name=w->port; b.rcv_size=sizeof buf;
    b.timeout_ms=2000; b.buf=reinterpret_cast<uint64_t>(buf);
    w->result=ipc::mach_msg(c,b);
    return nullptr;
  },&transfer);
  check(started==0,"start receiver before transfer");
  if (started==0) {
    for (unsigned i=0;i<1000&&ipc::receive_waiters(transfer.port)<=0;++i) usleep(1000);
    check(ipc::receive_waiters(transfer.port)>0,"transfer receiver actually blocked");
    uint32_t packet[10]={0x80000000u|20u,40,relay,0,0,0x7373,1,transfer.port,0,16u<<16};
    ipc::MsgArgs m{};
    m.options=1; m.bits=packet[0]; m.remote=relay; m.send_size=sizeof packet; m.id=packet[5];
    m.buf=reinterpret_cast<uint64_t>(packet);
    check(ipc::mach_msg(ctx,m)==ipc::MACH_MSG_SUCCESS,"move live receive right");
    pthread_join(th,nullptr);
    check(transfer.result==ipc::MACH_RCV_PORT_CHANGED,"transfer wakes with PORT_CHANGED");
    uint32_t received[32]{};
    uint32_t bytes=0;
    auto status=ipc::receive_into(relay,2,reinterpret_cast<uint64_t>(received),sizeof received,&bytes);
    check(status==ipc::MACH_MSG_SUCCESS&&received[6]==1&&received[7]!=0,"receive right still live");
    if (status==ipc::MACH_MSG_SUCCESS && received[7]) ipc::port_destruct(received[7],0,0);
  } else ipc::port_destruct(transfer.port,0,0);
  ipc::port_destruct(relay,0,0);
}

static void destination_regressions() {
  trap::Ctx ctx{};
  uint32_t target = ipc::port_allocate(1), notify = ipc::port_allocate(1), prev = 0;
  check(ipc::port_insert_right(target, target, 20) == 0, "make send reference");
  check(ipc::port_request_notification(target, 70, 1, notify, 21, &prev) == 0,
        "arm no-senders notification");
  uint32_t msg[6] = {19, 24, target, 0, 0, 0x4343}; // COPY_SEND
  ipc::MsgArgs a{};
  a.options = 1; a.bits = msg[0]; a.send_size = sizeof msg; a.remote = target;
  a.id = msg[5]; a.buf = reinterpret_cast<uint64_t>(msg);
  uint32_t got = 0, rcv[16]{};
  for (int i = 0; i < 32; ++i) {
    check(ipc::mach_msg(ctx, a) == ipc::MACH_MSG_SUCCESS, "copy send");
    check(ipc::receive_into(target, 2, reinterpret_cast<uint64_t>(rcv), sizeof rcv, &got)
          == ipc::MACH_MSG_SUCCESS, "consume destination reference");
  }
  check(ipc::port_deallocate(target) == 0, "release final sender");
  check(ipc::receive_into(notify, 2, reinterpret_cast<uint64_t>(rcv), sizeof rcv, &got)
        == ipc::MACH_MSG_SUCCESS && rcv[5] == 70,
        "no-senders after the last real send reference");
  check(ipc::port_insert_right(target, target, 20) == 0, "make send before death");
  check(ipc::port_mod_refs(target, 1, -1) == 0, "destroy receive right");
  msg[0] = 17; a.bits = 17;  // MOVE_SEND to an already dead name
  uint32_t refs = 0;
  check(ipc::port_get_refs(ipc::current_task(), target, 4, &refs) == 0 && refs == 1,
        "one dead reference before failed send");
  check(ipc::mach_msg(ctx, a) == ipc::MACH_SEND_INVALID_DEST,
        "dead destination still returns an error");
  check(ipc::port_get_refs(ipc::current_task(), target, 4, &refs) == 0 && refs == 1,
        "failed destination does not consume dead reference");
  ipc::port_deallocate(target);
  ipc::port_destruct(notify, 0, 0);
}

static void message_buffer_regressions() {
  trap::Ctx ctx{};
  uint32_t target = ipc::port_allocate(1);
  check(ipc::port_insert_right(target,target,21)==0,"create send-once right");
  uint32_t packet[7]={0x80000000u|18u,28,target,0,0,0x4444,1};
  ipc::MsgArgs a{};
  a.options=1; a.bits=packet[0]; a.send_size=sizeof packet; a.remote=target;
  a.id=packet[5]; a.buf=reinterpret_cast<uint64_t>(packet);
  check(ipc::mach_msg(ctx,a)==ipc::MACH_SEND_INVALID_DATA,"truncated complex descriptor rejected");
  uint32_t refs=0;
  check(ipc::port_get_refs(ipc::current_task(),target,2,&refs)==0&&refs==1,
        "malformed message preserves send-once destination");
  packet[0]=18; packet[1]=24;
  a.bits=18; a.send_size=24;
  uint32_t received[16]{};
  a.options=1|2|0x100; a.rcv_name=target; a.rcv_size=sizeof received;
  a.timeout_ms=100; a.rcv_buf=reinterpret_cast<uint64_t>(received);
  check(ipc::mach_msg(ctx,a)==ipc::MACH_MSG_SUCCESS&&received[5]==0x4444&&received[3]==target,
        "combined send/receive uses separate overwrite buffer");
  check(packet[0]==18&&packet[2]==target&&packet[5]==0x4444,"send header not overwritten");
  check(ipc::port_get_refs(ipc::current_task(),target,2,&refs)==0&&refs==0,
        "valid send consumes exactly one send-once right");
  ipc::port_destruct(target,0,0);
}

static void right_delta_regressions() {
  uint32_t p=ipc::port_allocate(1), refs=0;
  check(ipc::port_mod_refs(p,0,1)==17,"mod_refs cannot create a missing send right");
  check(ipc::port_mod_refs(p,1,1)==18,"receive reference cannot be duplicated by delta");
  check(ipc::port_insert_right(p,p,20)==0,"make an actual send right");
  check(ipc::port_mod_refs(p,0,1)==0,"increment an existing send right");
  check(ipc::port_mod_refs(p,0,-3)==18,"live send reference underflow rejected");
  check(ipc::port_get_refs(ipc::current_task(),p,0,&refs)==0&&refs==2,"failed delta preserves references");
  check(ipc::port_mod_refs(p,1,-1)==0,"destroy receive right");
  check(ipc::port_mod_refs(p,0,-1)==17,"send delta is not a dead-name delta");
  check(ipc::port_mod_refs(p,4,-3)==18,"dead-name underflow rejected");
  check(ipc::port_get_refs(ipc::current_task(),p,4,&refs)==0&&refs==2,"dead-name references remain intact");
  check(ipc::port_mod_refs(p,4,-2)==0,"drop both dead-name references");
}

static void semaphore_regression() {
  struct Wait { uint32_t sem; uint64_t result; } w{ipc::semaphore_create(0), 0};
  pthread_t th;
  int rc = pthread_create(&th, nullptr, [](void* arg) -> void* {
    auto* p = static_cast<Wait*>(arg);
    p->result = ipc::semaphore_wait(p->sem, 2000000000LL);
    return nullptr;
  }, &w);
  check(rc == 0, "start semaphore waiter");
  if (rc) { ipc::semaphore_destroy(w.sem); return; }
  for (unsigned i = 0; i < 1000 && ipc::semaphore_waiters(w.sem) <= 0; ++i) usleep(1000);
  check(ipc::semaphore_waiters(w.sem) > 0, "waiter blocked");
  check(ipc::semaphore_signal(w.sem, false) == 0, "signal blocked waiter");
  check(ipc::semaphore_destroy(w.sem) == 0, "destroy signaled semaphore");
  pthread_join(th, nullptr);
  check(w.result == 0, "signal survives semaphore destruction");
}

int main() {
  shm::init();
  ipc::init(static_cast<int32_t>(getpid()));
  sender_trailer_regressions();
  linear_receive_regressions();
  receive_regressions();
  destination_regressions();
  message_buffer_regressions();
  right_delta_regressions();
  semaphore_regression();
  uint32_t port = ipc::port_allocate(1);  // MACH_PORT_RIGHT_RECEIVE

  Received virt = roundtrip(port, 1, 64);  // MACH_MSG_VIRTUAL_COPY
  check(virt.deallocate == 1, "virtual copy: receiver deallocates");

  Received phys = roundtrip(port, 0, 64);  // MACH_MSG_PHYSICAL_COPY
  check(phys.deallocate == 0, "physical copy: receiver keeps it");

  // A watcher wins the race with failed-spawn cleanup. The parent then
  // attempts to tear down the same slot after another child has taken it.
  int first = ipc::task_create_for_spawn(101, ipc::current_task());
  check(first >= 0, "allocate first task");
  if (first >= 0) {
    ipc::task_destroy(first, 101);
    int next = ipc::task_create_for_spawn(102, ipc::current_task());
    check(next == first, "reuse task slot");
    ipc::task_destroy(first, 101);
    check(ipc::pid_of_task(next) == 102 && ipc::task_port_name(next, 102) != 0,
          "late cleanup preserves the new task and its port");
    if (next >= 0) ipc::task_destroy(next, 102);
    check(ipc::pid_of_task(next) == -1, "current owner can retire task");
  }

  if (failures) {
    fprintf(stderr, "msgtest: %d failed\n", failures);
    return 1;
  }
  printf("msgtest: all ok\n");
  return 0;
}

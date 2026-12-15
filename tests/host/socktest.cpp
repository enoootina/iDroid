// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the guest's MSG_OOB through kernel/bsd_net.cpp (built for Android, run on
// the device, or on arm64 Linux): Darwin's MSG_OOB is 0x1, as Linux's is, but the guest's
// send/receive flags are translated one by one and it was not among them, so a recv that
// asked for the urgent byte got ordinary stream data instead. Over a loopback TCP
// connection an urgent byte and a normal one are sent, and the guest's recv(MSG_OOB) must
// return the urgent one, as XNU's does.
//   scripts/test-host.sh
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>

#include "../../kernel/gen/trap_names.inc"
#include "../../kernel/path.h"
#include "../../kernel/trap.h"
#include "../../kernel/vm.h"

static std::string test_root = "/";
static uint32_t route_addr;
static int route_source = -1;

namespace idroid {
char g_exe_path[1024] = "/data/local/tmp/idroid/socktest";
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
  abort();
}
namespace path {
const char* root() { return test_root.c_str(); }
const char* shm_dir() { return "/unused"; }
size_t root_len() { return 1; }
int resolve(const char* guest, bool, char* host_out, char*, const char*) {
  snprintf(host_out, kMax, "%s", guest);
  return 0;
}
}  // namespace path
namespace memobj {
bool prepare_write(uint64_t, uint64_t) { return false; }
}  // namespace memobj
namespace kevent {
bool watch_network(int fd) {
  route_source = fd;
  return true;
}
void socket_connecting(int) {}
// This harness links bsd_net without the kevent engine. Guest network tests
// exercise the real readiness transitions; these are only linker substitutes.
void socket_opened_stream(int) {}
void socket_stream_transition(int) {}
void fd_replaced(int) {}
}  // namespace kevent
// bsd_net.cpp asks torch whether a socket fd is a writable /dev/idroid-torch descriptor, to
// refuse SCM_RIGHTS of its opener-scoped write access (kernel/torch.cpp). This test is not of
// torch, and no /dev/idroid-torch is opened here, so neither answer ever matches.
namespace torch {
bool is_inherited_writable(int) { return false; }
bool is_writable_fd(int) { return false; }
}  // namespace torch
}  // namespace idroid

namespace idroid::trap {
bool net_call(int n, const uint64_t* a, Sys* out);
uint32_t net_ipv4_source() { return route_addr; }
}

using namespace idroid;
using namespace idroid::gen;

// The guest's memory is the host's here, at an address in the guest range.
static uint8_t* gmem;
// Host harness for copy_in/out: real guest-memory bounds, no wider memory
// access. The production implementation remains in trap.cpp.
namespace idroid::trap {
bool copy_in(void* out, uint64_t address, size_t size) {
  const uint64_t lo = reinterpret_cast<uint64_t>(gmem);
  if (!gmem || address < lo || address - lo > (1u << 20) ||
      size > (1u << 20) - (address - lo)) return false;
  memcpy(out, reinterpret_cast<const void*>(address), size);
  return true;
}
bool copy_out(uint64_t address, const void* src, size_t size) {
  const uint64_t lo = reinterpret_cast<uint64_t>(gmem);
  if (!gmem || address < lo || address - lo > (1u << 20) ||
      size > (1u << 20) - (address - lo)) return false;
  memcpy(reinterpret_cast<void*>(address), src, size);
  return true;
}
}
static uint64_t G(size_t off) { return reinterpret_cast<uint64_t>(gmem + off); }
template <typename T>
static T* P(size_t off) { return reinterpret_cast<T*>(gmem + off); }

constexpr size_t kLen = 256, kAddr = 512, kPeer = 1024, kData = 1536;
static int failures;

static void check(const char* what, bool ok) {
  printf("%s: %s\n", what, ok ? "ok" : "FAILED");
  if (!ok) ++failures;
}

static bool guest_map() {
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
  const uint64_t hints[] = {vm::kGuestLo, vm::kGuestLo + (1ull << 32), vm::kGuestLo + (1ull << 33)};
  for (uint64_t hint : hints) {
    void* p = mmap(reinterpret_cast<void*>(hint), 1 << 20, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED) {
      gmem = static_cast<uint8_t*>(p);
      return true;
    }
  }
  perror("mmap guest memory");
  return false;
}

static trap::Sys call(int n, std::initializer_list<uint64_t> args) {
  uint64_t a[8] = {};
  size_t i = 0;
  for (uint64_t v : args) a[i++] = v;
  trap::Sys r;
  if (!trap::net_call(n, a, &r)) return trap::Sys::fail(-1);
  return r;
}

// Darwin's sockaddr_in: a length byte, a family byte, then the port and address, the
// same as the host's after those two.
static void darwin_in(size_t off, uint16_t port, uint32_t addr) {
  uint8_t* p = gmem + off;
  memset(p, 0, 16);
  p[0] = 16;
  p[1] = 2;
  memcpy(p + 2, &port, 2);
  memcpy(p + 4, &addr, 4);
}

static bool readable(int fd, int ms = 0) {
  pollfd p{fd, POLLIN, 0};
  return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

// Publish the same rename as Android's NetworkLink. Stand in for epoll_main
// by dispatching the actual inotify event; no guest NECP call is involved.
static bool publish_route(bool up, uint32_t source = htonl(0x0a000001),
                          uint32_t flags = 0, uint32_t stored_source = 0) {
  std::string file = test_root + "/../network-v4";
  std::string tmp = file + ".tmp";
  int fd = open(tmp.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) return false;
  uint32_t row[] = {stored_source ? stored_source : source, htonl(0xffffff00), 0, htonl(flags)};
  if (flags && write(fd, row, sizeof row) != sizeof row) { close(fd); return false; }
  close(fd);
  route_addr = up ? source : 0;
  if (rename(tmp.c_str(), file.c_str())) return false;
  if (route_source < 0) return true;  // initial publication
  if (!readable(route_source, 1000)) return false;
  trap::necp_route_event();
  return true;
}

// Exercise the real datagram queue and the firmware network monitor's
// Darwin ioctl filter. Route changes come from the same host stub as NECP.
static void link_monitor() {
  constexpr uint32_t set = 0x800c6502u, get = 0x400c6503u, current = 0x40046501u;
  auto apply = [&](int fd, uint32_t vendor, uint32_t group, uint32_t sub) {
    uint32_t filter[3] = {vendor, group, sub};
    memcpy(P<void>(kData), filter, sizeof filter);
    return !trap::net_event_ioctl(fd, set, G(kData)).err &&
           !trap::net_event_ioctl(fd, get, G(kPeer)).err && !memcmp(P<void>(kPeer), filter, sizeof filter);
  };
  auto receive = [&](int fd, uint32_t number, int32_t quality) {
    auto got = call(B_recvfrom, {uint64_t(fd), G(kData), 56, 0, 0, 0});
    if (got.err || got.v0 != 52) return false;
    auto* words = P<uint32_t>(kData);
    const uint32_t header[] = {52, 1, 1, 2, number, 20, 2, 0};
    return !memcmp(words, header, sizeof header) && !memcmp(words + 8, "en\0", 3) &&
           words[12] == static_cast<uint32_t>(quality) && !readable(fd) &&
           !trap::net_event_ioctl(fd, current, G(kLen)).err && *P<uint32_t>(kLen) == number;
  };
  auto release = [](int fd) { trap::net_fd_closed(fd); close(fd); };
  route_source = -1;
  route_addr = 0;
  auto a = call(B_socket, {32, SOCK_RAW, 1}), b = call(B_socket, {32, SOCK_RAW, 1});
  if (a.err || b.err) { check("PF_SYSTEM event sockets", false); return; }
  int fd = int(a.v0), second = int(b.v0);
  auto type_of = [](int fd) {
    *P<uint32_t>(kLen) = sizeof(int);
    auto got = call(B_getsockopt, {uint64_t(fd), 0xffff, 0x1008, G(kPeer), G(kLen)});
    return !got.err && *P<uint32_t>(kLen) == sizeof(int) ? *P<int>(kPeer) : -1;
  };
  check("raw event type independent of transport", type_of(fd) == SOCK_RAW);
  check("event filter invalid buffer", trap::net_event_ioctl(fd, set, 0).err == 14);
  check("event filter invalid fd", trap::net_event_ioctl(-1, set, G(kData)).err == 9);
  check("network and unrelated subscriptions", apply(fd, 1, 1, 0) && apply(second, 1, 2, 0));
  check("event has no initial replay", !readable(fd) && !readable(second));
  check("event updates on reconnect", publish_route(true) && receive(fd, 1, 100) && !readable(second));
  check("event stays quiet on IP handoff", publish_route(true, htonl(0x0a000002)) && !readable(fd));
  int alias = dup(fd);
  if (alias >= 0) trap::necp_duplicated(fd, alias);
  release(fd);
  check("event type follows duplicate", type_of(alias) == SOCK_RAW);
  check("wildcard joins while up", apply(second, 0, 0, 0) && !readable(second));
  check("event loss reaches dup and wildcard once", publish_route(false) &&
        receive(alias, 2, -2) && receive(second, 1, -2));
  check("event filter rejects other vendor", apply(second, 2, 1, 2) && publish_route(true) &&
        !readable(second) && receive(alias, 3, 100));
  check("event filter rejects other subclass", apply(second, 1, 1, 3) && publish_route(false) &&
        !readable(second) && receive(alias, 4, -2));
  check("link-specific filter", apply(second, 1, 1, 2));
  route_addr = htonl(0x0a000003);
  trap::necp_route_tick();
  check("periodic correction reaches both queues", receive(second, 2, 100) && receive(alias, 5, 100));
  trap::necp_route_tick();
  check("steady link has no duplicates", !readable(alias) && !readable(second));
  auto wifi = [&](uint32_t flags, uint32_t other = 0) {
    return publish_route(true, htonl(0x0a000003), flags, other);
  };
  check("poor Wi-Fi with unchanged IP", wifi(0x4c510032) &&
        receive(alias, 6, 50) && receive(second, 3, 50));
  check("same Wi-Fi band has no duplicates", wifi(0x4c510032) && !readable(alias) && !readable(second));
  check("minimal Wi-Fi is not down", wifi(0x4c510014) &&
        receive(alias, 7, 20) && receive(second, 4, 20));
  check("old source cannot lower handover quality", wifi(0x4c510014, htonl(0x0a000002)) &&
        receive(alias, 8, 100) && receive(second, 5, 100));
  check("legacy and invalid quality never abort TCP", wifi(1) && wifi(0x4c51000a) &&
        wifi(0x4c510064) && !readable(alias) && !readable(second));
  trap::necp_before_fork();
  pid_t child = fork();
  trap::necp_after_fork();
  if (child == 0) {
    trap::necp_reset(trap::NecpReset::Fork);
    route_addr = 0;
    trap::necp_route_tick();
    _exit(readable(alias) ? 0 : 1);
  }
  int status = 0;
  bool waited = child > 0 && waitpid(child, &status, 0) == child;
  route_addr = 0;
  trap::necp_route_tick();
  check("fork shares event state and queue", waited && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
        receive(second, 6, -2) && receive(alias, 9, -2));
  int watch = route_source;
  release(second);
  release(alias);
  check("event-only watch removed after last close", watch >= 0 && fcntl(watch, F_GETFD) < 0 && errno == EBADF);
  route_source = -1;
  int local[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, local)) {
    check("ordinary socket pair", false);
    return;
  }
  check("ordinary local datagram keeps its type", type_of(local[0]) == SOCK_DGRAM &&
        trap::net_event_ioctl(local[0], current, G(kLen)).err == 25);
  release(local[0]);
  release(local[1]);
  auto c = call(B_socket, {32, SOCK_RAW, 1});
  if (c.err) { check("reopened event socket", false); return; }
  int fd2 = int(c.v0);
  check("new subscription does not inherit old events", apply(fd2, 1, 1, 2) &&
        !trap::net_event_ioctl(fd2, current, G(kLen)).err && *P<uint32_t>(kLen) == 0 && !readable(fd2));
  check("CLOFORK flag is per descriptor", trap::necp_clofork(fd2, 2) == 2);
  trap::necp_before_fork();
  child = fork();
  trap::necp_after_fork();
  if (child == 0) {
    trap::necp_reset(trap::NecpReset::Fork);
    _exit(fcntl(fd2, F_GETFD) < 0 && errno == EBADF ? 0 : 1);
  }
  waited = child > 0 && waitpid(child, &status, 0) == child;
  check("CLOFORK closes child only", waited && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
        publish_route(true) && receive(fd2, 1, 100));
  release(fd2);
  route_source = -1;
}

static void necp_monitor() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[4096];
  snprintf(dir, sizeof dir, "%s/idroid-necp-XXXXXX", tmp);
  if (!mkdtemp(dir)) { check("NECP temporary directory", false); return; }
  test_root = std::string(dir) + "/root";
  check("NECP offline network", mkdir(test_root.c_str(), 0700) == 0 && publish_route(false));
  const uint8_t params[] = {250, 4, 0, 0, 0, 0, 0, 0, 0};
  memcpy(gmem + kData, params, sizeof params);
  auto add = [](int fd) {
    return !call(B_necp_client_action, {uint64_t(fd), 1, G(kAddr), 16, G(kData), 9}).err;
  };
  auto consume = [](int fd, bool up) {
    // COPY_UPDATED_RESULT, wildcard. The first TLV holds the path flags.
    memset(gmem + kPeer, 0, 16);
    auto result = call(B_necp_client_action, {uint64_t(fd), 16, G(kPeer), 16, G(2048), 256});
    return !result.err && result.v0 >= 9 && gmem[2048] == 7 && !!(gmem[2053] & 0x20) == up;
  };
  auto a = call(B_necp_open, {}), b = call(B_necp_open, {});
  int first = int(a.v0), second = int(b.v0);
  check("NECP clients on two descriptors", !a.err && !b.err && add(first) && add(first) && add(second));
  check("NECP initial results drained", consume(first, false) && readable(first) &&
        consume(first, false) && consume(second, false) && !readable(first) && !readable(second));
  check("NECP idle monitors wake on reconnect", publish_route(true) && readable(first) && readable(second));
  check("NECP all clients get the new route", consume(first, true) && readable(first) &&
        consume(first, true) && consume(second, true) && !readable(first) && !readable(second));
  check("NECP same route stays quiet", publish_route(true) && !readable(first) && !readable(second));
  // A VPN or network handoff can change the source address without losing the
  // IPv4 route. The unread result must reach every client, even though its path
  // flags still report a satisfied IPv4 route.
  check("NECP source change wakes idle monitors", publish_route(true, htonl(0x0a000002)) &&
        readable(first) && readable(second));
  check("NECP all clients get the changed source route", consume(first, true) && readable(first) &&
        consume(first, true) && consume(second, true) && !readable(first) && !readable(second));
  check("NECP unchanged source stays quiet", publish_route(true, htonl(0x0a000002)) &&
        !readable(first) && !readable(second));
  // The periodic probe must also catch a change if the panel did not publish it.
  route_addr = htonl(0x0a000003);
  trap::necp_route_tick();
  check("NECP source change without panel update", readable(first) && readable(second) &&
        consume(first, true) && consume(first, true) && consume(second, true) &&
        !readable(first) && !readable(second));
  trap::necp_route_tick();
  check("NECP repeated source probe stays quiet", !readable(first) && !readable(second));
  int alias = dup(first);
  if (alias >= 0) trap::necp_duplicated(first, alias);
  // No rename: the panel has stopped with an old network-v4 file in place.
  route_addr = 0;
  trap::necp_route_tick();
  check("NECP stale panel file", readable(first) && readable(second) && consume(second, false));
  trap::necp_before_fork();
  pid_t child = fork();
  trap::necp_after_fork();
  if (child == 0) {
    trap::necp_reset(trap::NecpReset::Fork);
    _exit(consume(alias, false) && consume(alias, false) && !readable(alias) ? 0 : 1);
  }
  int status = 0;
  check("NECP child drains inherited alias", child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0 && !readable(first) && !consume(first, false));
  check("NECP parent wakes after child read", publish_route(true) && readable(first) &&
        consume(first, true) && consume(first, true) && consume(second, true));
  trap::net_fd_closed(first);
  close(first);
  int replacement = eventfd(0, EFD_NONBLOCK);
  check("NECP closed number reused", alias >= 0 && replacement == first);
  check("NECP disconnect reaches only live descriptors", publish_route(false) &&
        !readable(replacement) && readable(alias) && readable(second) && consume(alias, false));
  trap::net_fd_closed(alias);
  trap::net_fd_closed(second);
  close(alias);
  close(second);
  close(replacement);
  check("NECP last close removes watch", fcntl(route_source, F_GETFD) == -1 && errno == EBADF);
  link_monitor();
  unlink((std::string(dir) + "/network-v4").c_str());
  rmdir(test_root.c_str());
  rmdir(dir);
  test_root = "/";
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  if (!guest_map()) return 1;
  necp_monitor();
  // New socket options are exercised below against real host descriptors.

  int linger_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (linger_fd >= 0) {
    *P<linger>(kData) = {1, 200};
    auto set = call(B_setsockopt, {uint64_t(linger_fd), 0xffff, 0x80, G(kData), sizeof(linger)});
    *P<uint32_t>(kLen) = sizeof(linger);
    auto get = call(B_getsockopt, {uint64_t(linger_fd), 0xffff, 0x80, G(kPeer), G(kLen)});
    check("Darwin SO_LINGER round trip", !set.err && !get.err &&
          P<linger>(kPeer)->l_onoff && P<linger>(kPeer)->l_linger == 200);
    *P<uint32_t>(kLen) = sizeof(linger);
    get = call(B_getsockopt, {uint64_t(linger_fd), 0xffff, 0x1080, G(kPeer), G(kLen)});
    check("SO_LINGER_SEC real seconds", !get.err && P<linger>(kPeer)->l_linger == 2);
    *P<uint32_t>(kLen) = sizeof(linger) - 1;
    get = call(B_getsockopt, {uint64_t(linger_fd), 0xffff, 0x80, G(kPeer), G(kLen)});
    check("SO_LINGER short buffer", get.err == 22);
    close(linger_fd);
  } else check("SO_LINGER test socket", false);

  // NECP COPY_INTERFACE: verify the XNU ABI byte offsets, not a local
  // struct whose layout could duplicate the kernel bug. A legacy 40-byte
  // buffer must be refused and the 48-byte reply must not touch its guard.
  trap::Sys r = call(B_necp_open, {0});
  int necp = static_cast<int>(r.v0);
  check("NECP open", r.err == 0 && necp >= 0);
  if (!r.err && necp >= 0) {
    auto copy = [&](uint32_t index, uint64_t len) {
      *P<uint32_t>(kLen) = index;
      memset(gmem + kData, 0xa5, 64);
      return call(B_necp_client_action, {static_cast<uint64_t>(necp), 9,
                                        G(kLen), 4, G(kData), len});
    };
    r = copy(4, 48);
    check("NECP en0 24-byte name and interface index",
          !r.err && !memcmp(gmem + kData, "en0", 4) &&
          *P<uint32_t>(kData+16) == 0 && *P<uint32_t>(kData+20) == 0 &&
          *P<uint32_t>(kData+24) == 4 && *P<uint32_t>(kData+28) == 1 &&
          *P<uint32_t>(kData+32) == 3 && *P<uint32_t>(kData+44) == 1500 &&
          *P<uint32_t>(kData+48) == 0xa5a5a5a5u);
    r = copy(1, 48);
    check("NECP lo0 layout", !r.err && !memcmp(gmem+kData, "lo0", 4) &&
          *P<uint32_t>(kData+24) == 1 && *P<uint32_t>(kData+32) == 1 &&
          *P<uint32_t>(kData+44) == 16384);
    r = copy(4, 40);
    check("NECP refuses legacy short buffer", r.err == 22 &&
          *P<uint32_t>(kData) == 0xa5a5a5a5u);
    r = copy(0xffffffffu, 48);
    check("NECP refuses unknown interface", r.err == 2 &&
          *P<uint32_t>(kData) == 0xa5a5a5a5u);
    trap::net_fd_closed(necp);
    close(necp);
  }
  // A listener on the loopback and one connection to it.
  r = call(B_socket, {2, SOCK_STREAM, 0});
  int listener = static_cast<int>(r.v0);
  check("socket(AF_INET, SOCK_STREAM)", r.err == 0 && listener >= 0);
  darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
  r = call(B_bind, {static_cast<uint64_t>(listener), G(kAddr), 16});
  check("bind(127.0.0.1:0)", r.err == 0);
  *P<uint32_t>(kLen) = 16;
  r = call(B_getsockname, {static_cast<uint64_t>(listener), G(kAddr), G(kLen)});
  uint16_t port = 0;
  memcpy(&port, gmem + kAddr + 2, sizeof port);
  check("getsockname", r.err == 0 && port != 0);
  r = call(B_listen, {static_cast<uint64_t>(listener), 8});
  check("listen", r.err == 0);

  int client = static_cast<int>(call(B_socket, {2, SOCK_STREAM, 0}).v0);
  darwin_in(kAddr, port, htonl(INADDR_LOOPBACK));
  r = call(B_connect, {static_cast<uint64_t>(client), G(kAddr), 16});
  check("connect to the listener", r.err == 0);
  *P<uint32_t>(kLen) = 16;
  r = call(B_accept, {static_cast<uint64_t>(listener), G(kPeer), G(kLen)});
  int server = static_cast<int>(r.v0);
  check("accept", r.err == 0 && server >= 0);

  // Both Darwin TCP records must describe this actual established socket,
  // not a zero-filled Linux record copied with the wrong offsets.
  for (int opt : {0x106,0x200}) {
    const uint32_t size=opt==0x106?112:440;
    memset(gmem+4096,0xa5,size+16);
    *P<uint32_t>(kLen)=size;
    auto q=call(B_getsockopt,{uint64_t(client),6,uint64_t(opt),G(4096),G(kLen)});
    check("Darwin TCP info state and MSS",!q.err && *P<uint32_t>(kLen)==size &&
          *P<uint8_t>(4096)==4 && *P<uint32_t>(4096+(opt==0x106?16:12))>0 &&
          *P<uint32_t>(4096+size)==0xa5a5a5a5u);
    *P<uint32_t>(kLen)=4;
    memset(gmem+4096,0xa5,16);
    q=call(B_getsockopt,{uint64_t(client),6,uint64_t(opt),G(4096),G(kLen)});
    check("Darwin TCP info truncated prefix",!q.err && *P<uint32_t>(kLen)==4 &&
          *P<uint8_t>(4096)==4 && *P<uint32_t>(4100)==0xa5a5a5a5u);
  }
  for (int opt : {0x1137,0x10000,0x20000,0x1086,28}) {
    const int level=opt==28?0:0xffff;
    *P<int>(kData)=opt==0x1086?200:1;
    auto set=call(B_setsockopt,{uint64_t(client),uint64_t(level),uint64_t(opt),G(kData),4});
    *P<uint32_t>(kLen)=4;
    auto get=call(B_getsockopt,{uint64_t(client),uint64_t(level),uint64_t(opt),G(kPeer),G(kLen)});
    const int expected=opt==0x1086?200:opt==0x10000||opt==0x20000?opt:1;
    check("socket flag or traffic class round trip",!set.err&&!get.err&&*P<int>(kPeer)==expected);
  }
  // An actual NECP client UUID can be associated with an actual socket.
  const int nf=static_cast<int>(call(B_necp_open,{}).v0);
  uint8_t params[9]={250,4,0,0,0,0,0,0,0};
  memcpy(gmem+8192,params,9);
  auto nr=call(B_necp_client_action,{uint64_t(nf),1,G(8208),16,G(8192),9});
  auto bind_uuid=call(B_setsockopt,{uint64_t(client),0xffff,0x1111,G(8208),16});
  *P<uint32_t>(kLen)=16;
  auto read_uuid=call(B_getsockopt,{uint64_t(client),0xffff,0x1111,G(8240),G(kLen)});
  check("NECP client association round trip",!nr.err&&!bind_uuid.err&&!read_uuid.err&&
       !memcmp(gmem+8208,gmem+8240,16));
  uint8_t attrs[]={7,3,0,0,0,'a','b','c',8,3,0,0,0,'d','e','f'};
  memcpy(gmem+8300,attrs,sizeof attrs);
  auto setattrs=call(B_setsockopt,{uint64_t(client),0xffff,0x1109,G(8300),sizeof attrs});
  *P<uint32_t>(kLen)=64;
  auto getattrs=call(B_getsockopt,{uint64_t(client),0xffff,0x1109,G(8400),G(kLen)});
  check("NECP attributes real round trip",!setattrs.err&&!getattrs.err&&
       *P<uint32_t>(kLen)==sizeof attrs&&!memcmp(gmem+8400,attrs,sizeof attrs));
  gmem[8301]=0xff;
  setattrs=call(B_setsockopt,{uint64_t(client),0xffff,0x1109,G(8300),sizeof attrs});
  check("NECP malformed TLV refused",setattrs.err==22);
  memset(gmem+8300,0,16);
  check("NECP null UUID refused",call(B_setsockopt,{uint64_t(client),0xffff,0x1111,G(8300),16}).err==22);
  gmem[8300]=1;
  check("NECP unknown UUID refused",call(B_setsockopt,{uint64_t(client),0xffff,0x1111,G(8300),16}).err==2);
  check("no unverified delegated identity",call(B_setsockopt,{uint64_t(client),0xffff,0x1108,G(8300),16}).err==13);
  int alias=dup(client);
  trap::necp_duplicated(client,alias);
  *P<uint32_t>(kLen)=4;
  auto alias_get=call(B_getsockopt,{uint64_t(alias),0xffff,0x1137,G(kPeer),G(kLen)});
  check("socket metadata follows dup",alias>=0&&!alias_get.err&&*P<int>(kPeer)==1);
  trap::net_fd_closed(alias); close(alias);
  trap::net_fd_closed(nf); close(nf);
  // The urgent byte arrives first, then a normal one. A recv that asks for the urgent
  // byte must get it, not the normal byte that follows it in the stream.
  const char urgent = 'A', normal = 'B';
  check("send an urgent byte", send(client, &urgent, 1, MSG_OOB) == 1);
  check("send a normal byte", send(client, &normal, 1, 0) == 1);
  memset(gmem + kData, 0, 16);
  r = call(B_recvfrom, {static_cast<uint64_t>(server), G(kData), 4, 0x1 /* Darwin MSG_OOB */, 0, 0});
  check("recv(MSG_OOB) returns the urgent byte",
        r.err == 0 && r.v0 == 1 && *P<char>(kData) == urgent);

  close(server);
  close(client);
  close(listener);
  if (failures) {
    fprintf(stderr, "socktest: %d failed\n", failures);
    return 1;
  }
  printf("socktest: all ok\n");
  return 0;
}

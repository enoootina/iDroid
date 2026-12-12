// SPDX-License-Identifier: GPL-3.0-or-later

// Loopback needs no external network. Pass a port to also fetch a local HTTP test page.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum { ip_out_if = 0x25e0 };  // Darwin private IP_OUT_IF

// Darwin arm64 layouts and constants from net/if_mib.h, net/route.h and sys/sockio.h.
// The iOS SDK omits the routing headers. No external connection is required.
static int interfaces(void) {
  struct ifaddrs* list;
  if (getifaddrs(&list)) { perror("getifaddrs"); return 1; }
  int loop = 0, link = 0, bad = 0;
  uint32_t ip = 0, mask = 0;
  for (struct ifaddrs* i = list; i; i = i->ifa_next) {
    if (!i->ifa_addr) continue;
    if (!strcmp(i->ifa_name, "lo0") && i->ifa_addr->sa_family == AF_INET)
      loop = ((struct sockaddr_in*)i->ifa_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
             i->ifa_dstaddr && ((struct sockaddr_in*)i->ifa_dstaddr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    if (strcmp(i->ifa_name, "en0")) continue;
    if (i->ifa_addr->sa_family == AF_LINK) link = 1;
    if (i->ifa_addr->sa_family == AF_INET) {
      ip = ((struct sockaddr_in*)i->ifa_addr)->sin_addr.s_addr;
      if (i->ifa_netmask) mask = ((struct sockaddr_in*)i->ifa_netmask)->sin_addr.s_addr;
    }
  }
  freeifaddrs(list);
  unsigned index = if_nametoindex("en0");
  bad |= !link || !loop || index != 4 || if_nametoindex("lo0") != 1;
  printf("interfaces: lo0 %d en0 %u addr %08x mask %08x\n", loop, index, ntohl(ip), ntohl(mask));

  const char* key = "net.link.generic.system.ifcount";
  int mib[6] = {0}, expected[] = {4, 18, 0, 1, 1}, count = 0;
  size_t len = sizeof count, n = 6;
  bad |= sysctlbyname(key, &count, &len, NULL, 0) || count != 4;
  bad |= sysctlnametomib(key, mib, &n) || n != 5 || memcmp(mib, expected, sizeof expected);
  int all[] = {4, 18, 0, 3, 0, 1};
  unsigned char data[360] = {};
  len = 0;
  bad |= sysctl(all, 6, NULL, &len, NULL, 0) || len != sizeof data;
  len = sizeof data;
  bad |= sysctl(all, 6, data, &len, NULL, 0) || len != sizeof data ||
         memcmp(data, "lo0", 4) || memcmp(data + 180, "en0", 4);
  int route[] = {CTL_NET, PF_ROUTE, 0, AF_INET, 2, 2};
  len = sizeof data;
  bad |= sysctl(route, 6, data, &len, NULL, 0) || (len && (len != 140 || data[4] != index));
  if (len == 140) printf("default gateway %u.%u.%u.%u\n", data[112], data[113], data[114], data[115]);

  size_t gateway_len = len;
  route[4] = 1;  // NET_RT_DUMP includes directly attached defaults
  route[5] = 0;
  len = sizeof data;
  bad |= sysctl(route, 6, data, &len, NULL, 0) || (len && data[4] != index);
  if (gateway_len) {
    bad |= len != 140 || !(data[8] & 2) || data[109] != AF_INET;
  } else if (len) {
    bad |= len != 144 || (data[8] & 2) || data[109] != AF_LINK || data[110] != index;
    printf("direct default link %u\n", data[110]);
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return 1;
  struct __attribute__((packed)) { int32_t size; void* buf; } conf = {47, data};
  memset(data, 0xaa, sizeof data);
  bad |= ioctl(fd, 0xc00c6924ul, &conf) || conf.size != 32 || memcmp(data, "lo0", 4) || data[32] != 0xaa;
  conf.size = sizeof data;
  bad |= ioctl(fd, 0xc00c6924ul, &conf) || conf.size != (ip ? 64 : 32);
  if (ip) bad |= memcmp(data + 32, "en0", 4) || memcmp(data + 52, &ip, sizeof ip);
  memset(data, 0, sizeof data);
  memcpy(data, "en0", 3);
  bad |= ioctl(fd, 0xc02c6938ul, data) || data[16] != 0x20;
  if (mask) bad |= ioctl(fd, 0xc0206925ul, data) || memcmp(data + 20, &mask, 4);
  bad |= ioctl(fd, 0xc0206922ul, data) != -1 || errno != EADDRNOTAVAIL;
  bad |= ioctl(fd, 0xc0206950ul, data) || ioctl(fd, 0xc080696eul, data);
  bad |= ioctl(fd, 0xc030694cul, data) || data[16] != (1500 & 255) || data[44] != 64;
  close(fd);
  printf("interface queries: %s\n", bad ? "failed" : "ok");
  return bad;
}

// A route reply follows the socket through dup and fork, including after the
// original descriptor closes. A timeout bounds the test if there is no reply.
static int routing_socket(void) {
  int orig = socket(PF_ROUTE, SOCK_RAW, 0);
  if (orig < 0) { perror("PF_ROUTE"); return 1; }
  // Reuse a closed kqueue's number. Fork must not close the replacement.
  int fd = kqueue();
  if (fd < 0 || close(fd) || dup2(orig, fd) != fd) { close(orig); return 1; }
  close(orig);
  uint8_t query[92] = {92, 0, 5, 4};
  if (write(fd, query, 1) != -1 || errno != EINVAL) { close(fd); return 1; }
  pid_t child = fork();
  if (child < 0) { close(fd); return 1; }
  if (!child) _exit(write(fd, query, sizeof query) == sizeof query ? 0 : 1);
  int status = 0;
  struct pollfd ready = {.fd = fd, .events = POLLIN};
  int bad = waitpid(child, &status, 0) != child || status || poll(&ready, 1, 3000) != 1 ||
            read(fd, query, sizeof query) != sizeof query || !(query[8] & 0x40) ||
            memcmp(query + 16, &child, sizeof child);
  // A full acknowledgement queue must fail instead of silently dropping a reply.
  int i = 0;
  while (i < 8192 && write(fd, query, sizeof query) == sizeof query) ++i;
  bad |= i == 8192 || (errno != EAGAIN && errno != ENOBUFS);
  close(fd);
  printf("routing socket: %s\n", bad ? "failed" : "ok");
  return bad;
}

// so_cinforeq64 in Darwin's sys/socket_private.h.
struct ConnInfo {
  uint32_t cid, flags, index;
  int32_t error;
  void* src;
  uint32_t src_len, pad;
  void* dst;
  uint32_t dst_len, aux_type;
  void* aux;
  uint32_t aux_len, pad2;
};

// A bound TCP port without a listener reliably refuses the connection.
static int refused(void) {
  int server = socket(AF_INET, SOCK_STREAM, 0), fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_len = sizeof addr, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t size = sizeof addr;
  struct pollfd ready = {fd, POLLOUT, 0};
  struct ConnInfo info = {};
  int error = 0;
  socklen_t len = sizeof error;
  int bad = server < 0 || fd < 0 || bind(server, (struct sockaddr*)&addr, size) ||
            getsockname(server, (struct sockaddr*)&addr, &size) || fcntl(fd, F_SETFL, O_NONBLOCK) ||
            connect(fd, (struct sockaddr*)&addr, size) != -1 || errno != EINPROGRESS ||
            poll(&ready, 1, 3000) != 1 || ioctl(fd, 0xc0407398ul, &info) != -1 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error != ECONNREFUSED ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error;
  if (server >= 0) close(server);
  if (fd >= 0) close(fd);
  printf("pending connection error: %s\n", bad ? "failed" : "ok");
  return bad;
}

static int datagram(struct sockaddr* addr);
static int sockopts_and_close_reuse(void);
static int netfix_options(void);
static int netfix_packetinfo(int family, int private_port);
static int netfix_min_mtu(void);
static int netfix_batch(int family);
static int netfix_preconnect(int family, int high_fd);
static int listener(void);
static int http(int port);

int main(int argc, char** argv) {
  struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in6 v6 = {.sin6_len = sizeof v6, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  // Fresh-stream tracking intentionally releases watches before the process forks.
  // Run the pre-connect checks before routing_socket() exercises fork.
  int bad = netfix_preconnect(AF_INET, 0);
  bad |= netfix_preconnect(AF_INET6, 0);
  bad |= netfix_preconnect(AF_INET, 1);
  bad |= datagram((struct sockaddr*)&v4) | datagram((struct sockaddr*)&v6) | sockopts_and_close_reuse() |
         listener() | interfaces() | routing_socket() | refused() | netfix_options() |
         netfix_batch(AF_INET) | netfix_batch(AF_INET6) |
         netfix_packetinfo(AF_INET, 0) | netfix_packetinfo(AF_INET, 105) |
         netfix_packetinfo(AF_INET6, 0) | netfix_min_mtu();
  if (argc == 2) bad |= http(atoi(argv[1]));
  puts(bad ? "FAILED" : "done");
  return bad;
}

// Darwin private LP64 msghdr_x ABI (sys/socket_private.h), syscall numbers
// from syscalls.master. Call the ABI directly rather than requiring private SDK headers.
struct netfix_msg_x {
  struct msghdr msg;
  size_t datalen;
};
_Static_assert(sizeof(struct netfix_msg_x) == 56, "Darwin LP64 msghdr_x");
enum { netfix_recv_x = 480, netfix_send_x = 481 };

static int netfix_batch(int family) {
  int fd = socket(family, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) return 1;
  int bad = 1;
  struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET,
                           .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in6 v6 = {.sin6_len = sizeof v6, .sin6_family = AF_INET6,
                            .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  struct sockaddr* addr = family == AF_INET ? (struct sockaddr*)&v4 : (struct sockaddr*)&v6;
  socklen_t len = addr->sa_len;
  if (bind(fd, addr, len) || getsockname(fd, addr, &len) || connect(fd, addr, len)) goto out;
  char sent[2][4] = {"one", "two"}, received[3][8] = {};
  struct iovec si[2] = {{sent[0], 3}, {sent[1], 3}};
  struct iovec ri[3] = {{received[0], 8}, {received[1], 8}, {received[2], 8}};
  struct netfix_msg_x tx[2] = {}, rx[3] = {};
  for (int i = 0; i < 2; ++i) {
    tx[i].msg.msg_iov = &si[i];
    tx[i].msg.msg_iovlen = 1;
  }
  for (int i = 0; i < 3; ++i) {
    rx[i].msg.msg_iov = &ri[i];
    rx[i].msg.msg_iovlen = 1;
  }
  if (syscall(netfix_send_x, fd, tx, 2, 0) != 2 || tx[0].datalen || tx[1].datalen) goto out;
  struct pollfd ready = {fd, POLLIN, 0};
  if (poll(&ready, 1, 2000) != 1) goto out;
  if (syscall(netfix_recv_x, fd, rx, 3, MSG_DONTWAIT) != 2 ||
      rx[0].datalen != 3 || rx[1].datalen != 3 ||
      memcmp(received[0], sent[0], 3) || memcmp(received[1], sent[1], 3)) goto out;
  if (syscall(netfix_recv_x, fd, rx, 1, MSG_DONTWAIT) != -1 || errno != EAGAIN) goto out;
  if (syscall(netfix_send_x, fd, tx, 0, 0) != -1 || errno != EINVAL) goto out;
  bad = 0;
out:
  close(fd);
  printf("NETFIX UDP batch family %d: %s\n", family, bad ? "failed" : "ok");
  return bad;
}

// Register before connect/listen, then transition through a duplicate of
// each descriptor. A fresh TCP socket must not produce Linux's early HUP.
static int netfix_preconnect(int family, int high_fd) {
  int server = -1, client = -1, sd = -1, cd = -1, kq = -1, accepted = -1;
  int bad = 1, skipped = 0, seen_read = 0, seen_write = 0;
  struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET,
                           .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in6 v6 = {.sin6_len = sizeof v6, .sin6_family = AF_INET6,
                            .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  struct sockaddr* addr = family == AF_INET ? (struct sockaddr*)&v4 : (struct sockaddr*)&v6;
  socklen_t len = addr->sa_len;
  struct timespec quiet = {0, 100000000}, wait = {3, 0};
  struct kevent64_s ev[2] = {}, got[2] = {};
  server = socket(family, SOCK_STREAM, IPPROTO_TCP);
  client = socket(family, SOCK_STREAM, IPPROTO_TCP);
  if (server < 0 || client < 0) goto out;
  if (high_fd) {
    int high = fcntl(client, F_DUPFD, 1024);
    if (high < 0) {
      printf("NETFIX high-fd readiness: skipped (descriptor limit, errno %d)\n", errno);
      skipped = 1;
      bad = 0;
      goto out;
    }
    close(client);
    client = high;
  }
  sd = dup(server);
  cd = dup(client);
  kq = kqueue();
  if (sd < 0 || cd < 0 || kq < 0 || fcntl(server, F_SETFL, O_NONBLOCK) ||
      fcntl(client, F_SETFL, O_NONBLOCK)) goto out;
  if (bind(server, addr, len) || getsockname(server, addr, &len)) goto out;
  ev[0] = (struct kevent64_s){.ident = (uint64_t)server, .filter = EVFILT_READ, .flags = EV_ADD | EV_ONESHOT};
  ev[1] = (struct kevent64_s){.ident = (uint64_t)client, .filter = EVFILT_WRITE, .flags = EV_ADD | EV_ONESHOT};
  if (kevent64(kq, ev, 2, NULL, 0, 0, NULL)) goto out;
  if (kevent64(kq, NULL, 0, got, 2, 0, &quiet) != 0) goto out;
  if (listen(sd, 1)) goto out;
  if (connect(cd, addr, len) && errno != EINPROGRESS) goto out;
  for (int attempt = 0; attempt < 2 && !(seen_read && seen_write); ++attempt) {
    int n = kevent64(kq, NULL, 0, got, 2, 0, &wait);
    if (n <= 0) goto out;
    for (int i = 0; i < n; ++i) {
      if (got[i].flags & (EV_EOF | EV_ERROR)) goto out;
      if (got[i].ident == (uint64_t)server && got[i].filter == EVFILT_READ) seen_read = 1;
      else if (got[i].ident == (uint64_t)client && got[i].filter == EVFILT_WRITE) seen_write = 1;
      else goto out;
    }
  }
  if (!seen_read || !seen_write) goto out;
  int err = -1;
  len = sizeof err;
  if (getsockopt(client, SOL_SOCKET, SO_ERROR, &err, &len) || err) goto out;
  accepted = accept(server, NULL, NULL);
  if (accepted < 0) goto out;
  bad = 0;
out:
  if (accepted >= 0) close(accepted);
  if (kq >= 0) close(kq);
  if (sd >= 0) close(sd);
  if (cd >= 0) close(cd);
  if (server >= 0) close(server);
  if (client >= 0) close(client);
  printf("NETFIX preconnect family %d high-fd %d: %s\n", family, high_fd, bad ? "failed" : skipped ? "skipped" : "ok");
  return bad;
}

// Verify actual received ancillary bytes, not just setsockopt success.
// Also exercise the IPv4 -> private AF_UNIX conversion with options enabled
// before bind, and independent disabling of the destination record.
static int netfix_packetinfo(int family, int private_port) {
  int rx = -1, tx = -1, bad = 1, on = 1, off = 0, actual = 0;
  struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET,
                           .sin_port = htons(private_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct sockaddr_in6 v6 = {.sin6_len = sizeof v6, .sin6_family = AF_INET6,
                            .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  struct sockaddr* addr = family == AF_INET ? (struct sockaddr*)&v4 : (struct sockaddr*)&v6;
  socklen_t len = addr->sa_len;
  rx = socket(family, SOCK_DGRAM, IPPROTO_UDP);
  tx = socket(family, SOCK_DGRAM, IPPROTO_UDP);
  if (rx < 0 || tx < 0) goto out;
  if (family == AF_INET) {
    if (setsockopt(rx, IPPROTO_IP, 7, &on, sizeof on) ||
        setsockopt(rx, IPPROTO_IP, 20, &on, sizeof on)) goto out;
    int ttl = 37;
    if (!private_port && (setsockopt(rx, IPPROTO_IP, 24, &on, sizeof on) ||
                          setsockopt(tx, IPPROTO_IP, 4, &ttl, sizeof ttl))) goto out;
  } else {
    if (setsockopt(rx, IPPROTO_IPV6, 61, &on, sizeof on) ||
        setsockopt(rx, IPPROTO_IPV6, 37, &on, sizeof on)) goto out;
  }
  if (bind(rx, addr, len) || getsockname(rx, addr, &len)) goto out;
  for (int round = 0; round < (family == AF_INET ? 2 : 1); ++round) {
    if (round && setsockopt(rx, IPPROTO_IP, 7, &off, sizeof off)) goto out;
    if (family == AF_INET) {
      socklen_t size = sizeof actual;
      if (getsockopt(rx, IPPROTO_IP, 7, &actual, &size) || actual != !round) goto out;
      size = sizeof actual;
      if (getsockopt(rx, IPPROTO_IP, 20, &actual, &size) || !actual) goto out;
    }
    if (sendto(tx, "x", 1, 0, addr, len) != 1) goto out;
    struct pollfd ready = {rx, POLLIN, 0};
    if (poll(&ready, 1, 3000) != 1) goto out;
    char data = 0;
    union { struct cmsghdr align; unsigned char bytes[128]; } control = {0};
    struct iovec iov = {&data, 1};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1, .msg_control=control.bytes,
                         .msg_controllen=sizeof control.bytes};
    if (recvmsg(rx, &msg, 0) != 1 || data != 'x' || (msg.msg_flags & MSG_CTRUNC)) goto out;
    int dst = 0, iface = 0, hop = 0, ttl = 0;
    for (struct cmsghdr* h = CMSG_FIRSTHDR(&msg); h; h = CMSG_NXTHDR(&msg, h)) {
      unsigned char* p = CMSG_DATA(h);
      if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == 7 &&
          h->cmsg_len == CMSG_LEN(4)) {
        uint32_t ip; memcpy(&ip, p, 4);
        dst = ip == htonl(INADDR_LOOPBACK);
      } else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == 20 &&
                 h->cmsg_len >= CMSG_LEN(11)) {
        uint16_t index; memcpy(&index, p + 2, 2);
        iface = p[1] == AF_LINK && index == if_nametoindex("lo0");
      } else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == 24 &&
                 h->cmsg_len == CMSG_LEN(1)) {
        ttl = p[0] == 37;
      } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == 46 &&
                 h->cmsg_len == CMSG_LEN(20)) {
        uint32_t index; memcpy(&index, p + 16, 4);
        dst = !memcmp(p, &v6.sin6_addr, 16);
        iface = index == if_nametoindex("lo0");
      } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == 47 &&
                 h->cmsg_len == CMSG_LEN(4)) {
        int value; memcpy(&value, p, 4);
        hop = value > 0 && value <= 255;
      }
    }
    if (dst != !round || !iface || (family == AF_INET6 && !hop) ||
        (family == AF_INET && !private_port && !ttl)) goto out;
  }
  bad = 0;
out:
  if (rx >= 0) close(rx);
  if (tx >= 0) close(tx);
  printf("NETFIX packetinfo family %d private %d: %s\n", family, !!private_port, bad ? "failed" : "ok");
  return bad;
}

// Test the actual IPv6 send limit, with fragmentation disabled, then
// explicitly restore the uncapped host behavior. Loopback needs no external net.
static int netfix_min_mtu(void) {
  int rx = -1, tx = -1, bad = 1, on = 1, off = 0;
  struct sockaddr_in6 addr = {.sin6_len = sizeof addr, .sin6_family = AF_INET6,
                              .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  socklen_t len = sizeof addr;
  char data[1233] = {0};
  rx = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
  tx = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
  if (rx < 0 || tx < 0) goto out;
  if (bind(rx, (struct sockaddr*)&addr, len) ||
      getsockname(rx, (struct sockaddr*)&addr, &len) ||
      setsockopt(tx, IPPROTO_IPV6, 42, &on, sizeof on) ||
      setsockopt(tx, IPPROTO_IPV6, 62, &on, sizeof on)) goto out;
  if (sendto(tx, data, 1232, 0, (struct sockaddr*)&addr, len) != 1232) goto out;
  if (sendto(tx, data, sizeof data, 0, (struct sockaddr*)&addr, len) != -1 ||
      errno != EMSGSIZE) goto out;
  if (setsockopt(tx, IPPROTO_IPV6, 42, &off, sizeof off) ||
      sendto(tx, data, sizeof data, 0, (struct sockaddr*)&addr, len) != sizeof data) goto out;
  bad = 0;
out:
  if (rx >= 0) close(rx);
  if (tx >= 0) close(tx);
  printf("NETFIX IPv6 explicit MTU cap: %s\n", bad ? "failed" : "ok");
  return bad;
}

// Local-only regression: no public DNS or external server needed.
static int netfix_options(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) return 1;
  int kq = -1, bad = 1, ttl = 42, actual = 0;
  socklen_t len = sizeof actual;
  if (setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) ||
      getsockopt(fd, IPPROTO_IP, IP_TTL, &actual, &len) || actual != ttl) goto out;
  if (setsockopt(fd, IPPROTO_IP, 0x7fff, &ttl, sizeof ttl) != -1 ||
      errno != ENOPROTOOPT) goto out;
  // SO_RECV_ANYIF: the supported enable on an unbound UDP socket.
  // This is a guest-kernel compatibility test, not a claim about multicast
  // on Android or arbitrary interface binding.
  int anyif = 1;
  if (setsockopt(fd, SOL_SOCKET, 0x1104, &anyif, sizeof anyif)) goto out;
  if (setsockopt(fd, SOL_SOCKET, 0x1104, &anyif, 1) != -1 ||
      errno != EINVAL) goto out;
  anyif = 2;
  if (setsockopt(fd, SOL_SOCKET, 0x1104, &anyif, sizeof anyif) != -1 ||
      errno != ENOPROTOOPT) goto out;
  int fd6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
  if (fd6 < 0) goto out;
  anyif = 1;
  int rc6 = setsockopt(fd6, SOL_SOCKET, 0x1104, &anyif, sizeof anyif);
  close(fd6);
  if (rc6) goto out;
  struct sockaddr_in addr = {.sin_len = sizeof addr, .sin_family = AF_INET,
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  len = sizeof addr;
  if (bind(fd, (struct sockaddr*)&addr, len) ||
      getsockname(fd, (struct sockaddr*)&addr, &len) ||
      connect(fd, (struct sockaddr*)&addr, len)) goto out;
  if (send(fd, "ping", 4, 0) != 4) goto out;
  struct pollfd ready = {fd, POLLIN, 0};
  if (poll(&ready, 1, 2000) != 1) goto out;
  len = sizeof actual;
  if (getsockopt(fd, SOL_SOCKET, 0x1020, &actual, &len) || actual != 4) goto out;
  kq = kqueue();
  if (kq < 0) goto out;
  struct kevent64_s ev = {.ident = (uint64_t)fd, .filter = EVFILT_WRITE, .flags = EV_ADD};
  struct timespec timeout = {3, 0};
  if (kevent64(kq, &ev, 1, &ev, 1, 0, &timeout) != 1 ||
      ev.filter != EVFILT_WRITE || (ev.flags & (EV_ERROR | EV_EOF)) || ev.data <= 0) goto out;
  bad = 0;
out:
  if (kq >= 0) close(kq);
  close(fd);
  printf("NETFIX options and writable event: %s\n", bad ? "failed" : "ok");
  return bad;
}

static int sockopts_and_close_reuse(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) return 1;
  // Dirty padding in Darwin struct timeval must not fail setsockopt(SO_RCVTIMEO) on Linux.
  struct timeval tv;
  memset(&tv, 0xaa, sizeof tv);
  tv.tv_sec = 1;
  tv.tv_usec = 250000;
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) return 1;
  struct timeval got = {0, 0};
  socklen_t len = sizeof got;
  // (Linux keeps the timeout in ticks, rounded up: 252 ms at 250 Hz.)
  if (getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &got, &len) != 0 || len != sizeof got ||
      got.tv_sec != 1 || got.tv_usec < 250000 || got.tv_usec >= 260000) return 1;
  int nosig = 0;
  len = sizeof nosig;
  if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof nosig) != 0 ||
      getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, &len) != 0 || nosig != 1) return 1;
  // Closing an fd with a registered knote must drop it so a reused fd never fires the old knote.
  int kq = kqueue();
  if (kq < 0) return 1;
  struct kevent64_s ev = {.ident = (uint64_t)fd, .filter = EVFILT_WRITE, .flags = EV_ADD, .udata = 0xdeadbeef};
  if (kevent64(kq, &ev, 1, NULL, 0, 0, NULL) != 0) return 1;
  close(fd);
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &nosig, &len) == 0 || errno != EBADF) return 1;
  int reused = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (reused < 0) return 1;
  struct timespec zero = {0, 50000000};
  int n = kevent64(kq, NULL, 0, &ev, 1, 0, &zero);
  close(reused);
  close(kq);
  if (n != 0) return 1;
  return 0;
}

// A listening socket takes a connection from this device: readable once one waits, and the
// connection has the listener's O_NONBLOCK and the peer's address in Darwin's layout.
static int listener(void) {
  int ls = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_len = sizeof addr, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY)};
  socklen_t size = sizeof addr;
  if (ls < 0 || fcntl(ls, F_SETFL, O_NONBLOCK) || bind(ls, (struct sockaddr*)&addr, size) || listen(ls, 4) ||
      getsockname(ls, (struct sockaddr*)&addr, &size)) { perror("listen"); return 1; }
  struct sockaddr_storage from;
  socklen_t len = sizeof from;
  if (accept(ls, (struct sockaddr*)&from, &len) != -1 || errno != EWOULDBLOCK) { perror("accept, nothing waiting"); return 1; }
  int kq = kqueue();
  struct kevent64_s ev = {.ident = ls, .filter = EVFILT_READ, .flags = EV_ADD};
  struct timespec none = {0, 50000000}, wait = {3, 0};
  if (kevent64(kq, &ev, 1, &ev, 1, 0, &none) != 0) { printf("TCP listen: readable with nothing waiting\n"); return 1; }
  int c = socket(AF_INET, SOCK_STREAM, 0);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (c < 0 || connect(c, (struct sockaddr*)&addr, sizeof addr)) { perror("connect"); return 1; }
  if (kevent64(kq, NULL, 0, &ev, 1, 0, &wait) != 1 || ev.filter != EVFILT_READ || ev.data < 1) {
    printf("TCP listen: not readable with a connection waiting\n");
    return 1;
  }
  len = sizeof from;
  int s = accept(ls, (struct sockaddr*)&from, &len);
  struct sockaddr_in* peer = (struct sockaddr_in*)&from;
  if (s < 0 || len != sizeof *peer || peer->sin_len != sizeof *peer || peer->sin_family != AF_INET ||
      peer->sin_addr.s_addr != htonl(INADDR_LOOPBACK) || !(fcntl(s, F_GETFL) & O_NONBLOCK)) {
    printf("TCP listen: accept %d len %u family %u\n", s, len, peer->sin_family);
    return 1;
  }
  char buf[8];
  struct pollfd p = {s, POLLIN, 0};
  int bad = write(c, "ping", 4) != 4 || poll(&p, 1, 2000) != 1 || read(s, buf, sizeof buf) != 4 || memcmp(buf, "ping", 4);
  struct sockaddr_in dst;
  struct ConnInfo info = {.dst = &dst, .dst_len = sizeof dst};
  bad |= ioctl(c, 0xc0407398ul, &info) || info.index != 1 || info.error || !(info.flags & 2) ||
         info.src_len != sizeof dst || info.dst_len != sizeof dst || dst.sin_family != AF_INET ||
         dst.sin_port != addr.sin_port || dst.sin_addr.s_addr != addr.sin_addr.s_addr;
  printf("TCP listen: %s\n", bad ? "failed" : "ok");
  close(s);
  close(c);
  close(ls);
  close(kq);
  return bad;
}

static int datagram(struct sockaddr* addr) {
  int fd = socket(addr->sa_family, SOCK_DGRAM, IPPROTO_UDP);
  socklen_t size = addr->sa_len;
  if (fd < 0 || bind(fd, addr, size) || getsockname(fd, addr, &size)) { perror("bind"); return 1; }
  if (addr->sa_family == AF_INET) {
    int index = -1, tos = 0x20, actual = 0;
    socklen_t n = sizeof index;
    if (getsockopt(fd, IPPROTO_IP, ip_out_if, &index, &n) || index ||
        setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof tos) ||
        getsockopt(fd, IPPROTO_IP, IP_TOS, &actual, &n) || actual != tos) return 1;
  }
  char buf[16];
  struct sockaddr_storage from;
  socklen_t len = sizeof from;
  struct pollfd p = {fd, POLLIN, 0};
  int bad = sendto(fd, "ping", 4, 0, addr, size) != 4 || poll(&p, 1, 2000) != 1 ||
            recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr*)&from, &len) != 4 ||
            memcmp(buf, "ping", 4) || len != size || memcmp(&from, addr, len);
  printf("UDP family %u: %s\n", addr->sa_family, bad ? "failed" : "ok");
  close(fd);
  return bad;
}

static int http(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_len = sizeof addr, .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  sa_endpoints_t ep = {.sae_dstaddr = (struct sockaddr*)&addr, .sae_dstaddrlen = sizeof addr};
  if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK)) return 1;
  // Network.framework registers the private EVFILT_SOCK before connecting.
  enum { sock_filter = -13, connected = 0x800, disconnected = 0x1000 };
  int kq = kqueue();
  struct kevent64_s ev = {.ident = fd, .filter = sock_filter, .flags = EV_ADD | EV_ONESHOT,
                          .fflags = connected | disconnected};
  if (kevent64(kq, &ev, 1, NULL, 0, 0, NULL)) return 1;
  if (connectx(fd, &ep, 0, 0, NULL, 0, NULL, NULL) && errno != EINPROGRESS) { perror("connectx"); return 1; }
  struct timespec timeout = {3, 0};
  struct kevent64_s read_event = {.ident = fd, .filter = EVFILT_READ, .flags = EV_ADD};
  if (kevent64(kq, &read_event, 1, &ev, 1, 0, &timeout) != 1 ||
      ev.filter != sock_filter || ev.fflags != connected) return 1;
  int error = -1;
  socklen_t len = sizeof error;
  struct pollfd p = {fd, POLLOUT, 0};
  if (poll(&p, 1, 3000) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error) return 1;
  int index = 0;
  if (getsockopt(fd, IPPROTO_IP, ip_out_if, &index, &len) || len != sizeof index || index != 4) return 1;
  const char request[] = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
  struct iovec parts[] = {{(void*)request, 4}, {(void*)(request + 4), sizeof request - 5}};
  struct msghdr msg = {.msg_iov = parts, .msg_iovlen = 2};
  if (sendmsg(fd, &msg, 0) != sizeof request - 1) return 1;
  char response[256] = {0};
  p.events = POLLIN;
  if (kevent64(kq, NULL, 0, &ev, 1, 0, &timeout) != 1 || ev.filter != EVFILT_READ) return 1;
  close(kq);
  size_t used = 0;
  while (used < 12) {
    if (poll(&p, 1, 3000) != 1) return 1;
    struct iovec dst = {response + used, sizeof response - 1 - used};
    struct msghdr reply = {.msg_iov = &dst, .msg_iovlen = 1};
    ssize_t n = recvmsg(fd, &reply, 0);
    if (n <= 0) return 1;
    used += n;
  }
  printf("HTTP: %.12s\n", response);
  close(fd);
  return strncmp(response, "HTTP/", 5) || strncmp(response + 9, "200", 3);
}

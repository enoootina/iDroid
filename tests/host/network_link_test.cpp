// SPDX-License-Identifier: GPL-3.0-or-later
// Test Darwin ifreq copies and the panel format together, with the actual
// host-selected route. The source probe is a UDP connect with no send.
#include "../../kernel/network_link.h"
#include "../../kernel/trap.h"
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>

namespace {
std::string root_dir;
alignas(8) unsigned char req[32];
constexpr uint64_t base = 0x10000;
}
namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char*, ...) {}
namespace path {
const char* root() { return root_dir.c_str(); }
size_t root_len() { return root_dir.size(); }
}
namespace proc { int32_t self_pid() { return 1; } }
namespace trap {
bool net_loopback(const sockaddr_storage&) { return false; }
bool net_ioctl(int, uint32_t, uint64_t, Sys*);
bool copy_out(uint64_t a, const void* p, size_t n) {
  if (a < base || n > sizeof req || a - base > sizeof req - n) return false;
  memcpy(req + (a - base), p, n);
  return true;
}
bool copy_in(void* p, uint64_t a, size_t n) {
  if (a < base || n > sizeof req || a - base > sizeof req - n) return false;
  memcpy(p, req + (a - base), n);
  return true;
}
}  // namespace trap
}  // namespace idroid

int main() {
  using namespace idroid;
  char dir[] = "/tmp/idroid-ifstate-XXXXXX";
  assert(mkdtemp(dir));
  root_dir = std::string(dir) + "/root";
  assert(mkdir(root_dir.c_str(), 0700) == 0);
  const std::string snapshot = std::string(dir) + "/network-v4";
  const uint32_t src = trap::net_ipv4_source();
  const uint32_t stored = src ? src : htonl(0xc0000202);
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  assert(fd >= 0);
  auto verify = [&](const char* name, int32_t expected) {
    trap::Sys r;
    memset(req, 0xa5, sizeof req);
    memcpy(req, name, 4);  // lo0 or en0, including the terminator
    assert(trap::net_ioctl(fd, 0xc020698au, base, &r) && !r.err);
    int32_t metric;
    memcpy(&metric, req + 16, sizeof metric);
    assert(metric == expected);
    assert(trap::net_ioctl(fd, 0xc02069aau, base, &r) && !r.err);
    assert(req[16] == 6 && req[17] == 0 && static_cast<int8_t>(req[18]) == expected);
    assert(req[19] == (expected == -2) && req[20] == 0xa5);
  };
  for (int q : {100, 50, 20, 10, 0, -2}) {
    uint32_t flags = q == 0 ? 1u : (0x4c510000u | static_cast<uint8_t>(q));
    network_link::Route row{stored, htonl(0xffffff00), 0, htonl(flags)};
    int out = open(snapshot.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(out >= 0 && write(out, &row, sizeof row) == sizeof row);
    close(out);
    const int expected = q == 50 || q == 20 ? q : 100;
    assert(network_link::quality(stored) == expected && network_link::quality(0) == -2);
    verify("en0", src ? expected : -2);
    verify("lo0", 100);
  }
  trap::Sys r;
  assert(trap::net_ioctl(fd, 0xc02069aau, 0, &r) && r.err == 14);
  assert(truncate(snapshot.c_str(), 7) == 0 && network_link::quality(stored) == 100);
  close(fd);
  assert(!unlink(snapshot.c_str()) && !rmdir(root_dir.c_str()) && !rmdir(dir));
  puts("PASS: en0 quality, availability, loopback and malformed records");
}

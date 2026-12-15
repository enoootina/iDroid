// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/auth_storage.h"
#include "../../kernel/gen/trap_names.inc"

#include <cstdio>
#include <initializer_list>

namespace idroid {
uint32_t g_log_mask = 0;
}

int main() {
  using namespace idroid;
  using namespace gen;
  int failures = 0;
  auto check = [&](bool ok, const char* name) {
    if (!ok) {
      std::fprintf(stderr, "auth_storage FAIL %s\n", name);
      ++failures;
    }
  };
  auth_trace::g_role.store("adid");
  check(!auth_storage::active(), "default off");
  g_log_mask = static_cast<uint32_t>(Log::kAuthStorage);
  check(auth_storage::active(), "adid enabled");
  auth_trace::g_role.store("adid-helper");
  check(!auth_storage::active(), "exact role");
  auth_trace::g_role.store(nullptr);
  check(!auth_storage::active(), "no role");

  uint64_t a[9] = {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX};
  auto expect = [&](int n, const char* wanted) {
    const char* label = auth_storage::label(n, a);
    check(wanted ? label && std::string_view(label) == wanted : !label, kBsd[n].name);
  };
  auto opening = [&](int n, int index) {
    a[index] = darwin::O_CLOEXEC_;
    expect(n, "open-read");
    for (int flags : {darwin::O_RDWR_, darwin::O_WRONLY_, darwin::O_TRUNC_}) {
      a[index] = flags;
      expect(n, "open-write");
    }
    a[index] = darwin::O_CREAT_ | darwin::O_RDWR_;
    expect(n, "open-create");
    a[index] = UINT64_MAX;
  };
  for (int n : {B_open, B_open_nocancel, B_open_extended, B_open_dprotected_np}) opening(n, 1);
  for (int n : {B_openat, B_openat_nocancel, B_openat_dprotected_np}) opening(n, 2);
  for (int n : {B_guarded_open_np, B_guarded_open_dprotected_np}) opening(n, 3);

  auto io = [&](int n, const char* label) {
    for (unsigned fd = 0; fd <= 2; ++fd) {
      a[0] = fd;
      expect(n, nullptr);
      a[0] |= 1ULL << 32;
      expect(n, nullptr);
    }
    a[0] = 3;
    expect(n, label);
  };
  for (int n : {B_read, B_read_nocancel, B_readv, B_readv_nocancel, B_pread,
                B_pread_nocancel, B_preadv, B_preadv_nocancel}) io(n, "read");
  for (int n : {B_write, B_write_nocancel, B_writev, B_writev_nocancel, B_pwrite,
                B_pwrite_nocancel, B_pwritev, B_pwritev_nocancel, B_guarded_write_np,
                B_guarded_pwrite_np, B_guarded_writev_np}) io(n, "write");
  expect(B_lstat64, "stat");
  expect(B_fstatat64, "stat");
  expect(B_mkdirat, "mkdir");
  expect(B_renameatx_np, "rename");
  expect(B_unlinkat, "unlink");
  expect(B_fileport_makefd, "fileport-makefd");
  expect(B_fileport_makeport, "fileport-makeport");
  expect(B_fsync_nocancel, "sync");
  expect(B_fcntl, nullptr);
  a[1] = 51;
  expect(B_fcntl, "sync");
  a[1] = 85;
  expect(B_fcntl_nocancel, "sync");
  expect(B_recvmsg_nocancel, "recvmsg");
  expect(B_sendmsg_x, "sendmsg");
  expect(B_getpid, nullptr);
  if (!failures) std::puts("NETFIX_AUTH_STORAGE_TEST PASS");
  return failures ? 1 : 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "auth_trace.h"
#include "darwin.h"
#include "gen/trap_names.inc"

namespace idroid::auth_storage {

inline bool active() {
  if (!log_on(Log::kAuthStorage)) return false;
  const char* role = auth_trace::active();
  return role && std::string_view(role) == "adid";
}

// Describe intent only. O_CREAT can also open an existing file.
inline const char* open_label(uint64_t flags) {
  if (flags & darwin::O_CREAT_) return "open-create";
  if (flags & (darwin::O_ACCMODE_ | darwin::O_TRUNC_)) return "open-write";
  return "open-read";
}

// Inspect only scalar syscall arguments. Never follow a guest pointer or
// report a descriptor, path, byte count, flag or message payload.
inline const char* label(int n, const uint64_t* a) {
  using namespace gen;
  switch (n) {
    case B_open: case B_open_nocancel: case B_open_extended: case B_open_dprotected_np:
      return open_label(a[1]);
    case B_openat: case B_openat_nocancel: case B_openat_dprotected_np:
      return open_label(a[2]);
    case B_guarded_open_np: case B_guarded_open_dprotected_np:
      return open_label(a[3]);
    case B_stat: case B_lstat: case B_fstat: case B_fstatat:
    case B_stat_extended: case B_lstat_extended: case B_fstat_extended:
    case B_stat64: case B_lstat64: case B_fstat64: case B_fstatat64:
    case B_stat64_extended: case B_lstat64_extended: case B_fstat64_extended:
      return "stat";
    case B_mkdir: case B_mkdirat: case B_mkdir_extended: return "mkdir";
    case B_rename: case B_renameat: case B_renameatx_np: return "rename";
    case B_unlink: case B_unlinkat: return "unlink";
    case B_fileport_makefd: return "fileport-makefd";
    case B_fileport_makeport: return "fileport-makeport";
    case B_sync: case B_fsync: case B_fsync_nocancel: case B_fdatasync:
    case B_msync: case B_msync_nocancel: case B_aio_fsync: return "sync";
    case B_fcntl: case B_fcntl_nocancel:
      // F_FULLFSYNC and F_BARRIERFSYNC, as in do_fcntl.
      return (static_cast<int>(a[1]) == 51 || static_cast<int>(a[1]) == 85) ? "sync" : nullptr;
    case B_recvmsg: case B_recvmsg_nocancel: case B_recvmsg_x: return "recvmsg";
    case B_sendmsg: case B_sendmsg_nocancel: case B_sendmsg_x: return "sendmsg";
    case B_read: case B_read_nocancel: case B_readv: case B_readv_nocancel:
    case B_pread: case B_pread_nocancel: case B_preadv: case B_preadv_nocancel:
      return static_cast<uint32_t>(a[0]) <= 2 ? nullptr : "read";
    case B_write: case B_write_nocancel: case B_writev: case B_writev_nocancel:
    case B_pwrite: case B_pwrite_nocancel: case B_pwritev: case B_pwritev_nocancel:
    case B_guarded_write_np: case B_guarded_pwrite_np: case B_guarded_writev_np:
      return static_cast<uint32_t>(a[0]) <= 2 ? nullptr : "write";
    default: return nullptr;
  }
}

}  // namespace idroid::auth_storage

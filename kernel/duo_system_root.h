// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#ifdef IDROID_DUO_SYSTEM_ROOT
#include <cstdint>

namespace idroid::duo {
// These functions belong to the APFS reader linked into this process.
extern "C" uint64_t DuoMountRelease(int volume_fd, int archive_fd);
extern "C" int DuoOpenReleaseFile(uint64_t handle, const char* canonical_path);
extern "C" void DuoUnmountRelease(uint64_t handle);

class SystemRoot {
 public:
  SystemRoot(int volume, int archive) : handle_(DuoMountRelease(volume, archive)) {}
  ~SystemRoot() { if (handle_) DuoUnmountRelease(handle_); }
  SystemRoot(const SystemRoot&) = delete;
  SystemRoot& operator=(const SystemRoot&) = delete;
  explicit operator bool() const { return handle_ != 0; }
  int open(const char* path) const { return handle_ ? DuoOpenReleaseFile(handle_, path) : -1; }
 private:
  const uint64_t handle_;
};
}
#endif

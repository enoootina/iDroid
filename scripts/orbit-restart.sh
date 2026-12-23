#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
c++ -std=c++20 -Wall -Wextra -Werror -O2 -Ikernel tests/host/orbit_trace_test.cpp -o "$d/trace"
"$d/trace"
mkdir -p "$d"/{ios,pad}/root "$d/ios/root/private/var/Keychains"
c++ -std=c++20 -Wall -Wextra -Werror -O2 -Ikernel tests/host/ios_aks_restart.cpp -o "$d/boot"
"$d/boot" write "$d/ios/root" "$d/item"
for i in 1 2 3; do "$d/boot" reload "$d/ios/root/." "$d/item"; done
"$d/boot" isolated "$d/pad/root" "$d/item"
mv "$d/ios/aks.key" "$d/backup"
"$d/boot" refuse "$d/ios/root" "$d/item"
test ! -e "$d/ios/aks.key"
cp "$d/pad/aks.key" "$d/ios/aks.key"
"$d/boot" refuse "$d/ios/root" "$d/item"
cmp "$d/pad/aks.key" "$d/ios/aks.key"
mv "$d/backup" "$d/ios/aks.key"
"$d/boot" reload "$d/ios/root" "$d/item"
printf broken > "$d/ios/.ios-aks-v1"
"$d/boot" refuse "$d/ios/root" "$d/item"
test "$(cat "$d/ios/.ios-aks-v1")" = broken
for suffix in '' -wal -journal; do
  mkdir -p "$d/old$suffix/root/private/var/Keychains"
  printf sample > "$d/old$suffix/root/private/var/Keychains/keychain-2.db$suffix"
  "$d/boot" refuse "$d/old$suffix/root" "$d/item"
  test ! -e "$d/old$suffix/aks.key"
done
# Concurrent first launches must all load the same persisted key.
mkdir -p "$d/race/root"
jobs=()
for i in 1 2 3 4; do
  "$d/boot" write "$d/race/root" "$d/race/item$i" &
  jobs+=("$!")
done
for pid in "${jobs[@]}"; do wait "$pid"; done
for i in 1 2 3 4; do "$d/boot" reload "$d/race/root" "$d/race/item$i"; done
echo 'Restart tests passed'
# Interrupt the first directory or key sync, and simulate a stalled write.
cat > "$d/io.cpp" <<'CPP'
#include "ios_aks.h"
#include <cassert>
extern "C" int __real_fsync(int);
extern "C" ssize_t __real_write(int, const void*, size_t);
static bool stall, interrupt;
extern "C" int __wrap_fsync(int fd) {
  if (interrupt) { interrupt = false; errno = EINTR; return -1; }
  return __real_fsync(fd);
}
extern "C" ssize_t __wrap_write(int fd, const void* p, size_t n) {
  return stall ? 0 : __real_write(fd, p, n);
}
int main(int argc, char** argv) {
  using namespace idroid::aks;
  assert(argc == 2);
  interrupt = true;
  assert(!strcmp(init_ios_store(argv[1]), "created") && !interrupt);
  interrupt = true;
  assert(!strcmp(init_ios_store(argv[1]), "verified") && !interrupt);
  const auto dst = key_store::parent_dir_of(argv[1]) + "/aks.key";
  uint8_t sample[kMasterKeySize] = {1};
  stall = true;
  assert(!key_store::write_key_atomic(dst, sample) && errno == EIO);
  stall = false;
  assert(!strcmp(init_ios_store(argv[1]), "verified"));
}
CPP
mkdir -p "$d/io/root"
c++ -std=c++20 -Wall -Wextra -Werror -O2 -Ikernel "$d/io.cpp" -Wl,--wrap=fsync,--wrap=write -o "$d/io-test"
timeout 10 "$d/io-test" "$d/io/root"
echo 'Interrupted sync and stalled-write tests passed'

sed -n '/^    case B_fdatasync:$/p; /^    case B_fsync: case B_fsync_nocancel: {$/,/^    }$/p' kernel/bsd_fs.cpp > "$d/orbit_fsync_case.inc"
test -s "$d/orbit_fsync_case.inc"
sed -n '/^    case 48: .*F_NOCACHE/,/^    }$/p' kernel/bsd.cpp > "$d/orbit_hint.inc"
sed -n '/^    case B_msync:/p; /^    case B_msync_nocancel:/p' kernel/bsd.cpp > "$d/orbit_mapped.inc"
c++ -std=c++20 -Wall -Wextra -Werror -O2 -I"$d" tests/host/orbit_fsync_test.cpp -Wl,--wrap=fsync -o "$d/flush"
"$d/flush" "$d"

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

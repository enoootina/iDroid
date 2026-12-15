#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# The Ubuntu 24.04 default llvm-objcopy cannot globalize a Mach-O symbol.
# Use the version in the hosted kernel build record. Scope the apt key to
# the LLVM repository (https://apt.llvm.org/, Ubuntu Noble).
set -euo pipefail
tmp="$RUNNER_TEMP/netfix-llvm"
mkdir -p "$tmp/bin"
curl -fsSL --retry 3 https://apt.llvm.org/llvm-snapshot.gpg.key -o "$tmp/release.asc"
test "$(gpg --show-keys --with-colons "$tmp/release.asc" | awk -F: '$1=="fpr" && !n++ {print $10}')" = 6084F3CF814B57C1CF12EFD515CF4D18AF4F7421
sudo install -m644 "$tmp/release.asc" /usr/share/keyrings/netfix-llvm.asc
echo "deb [signed-by=/usr/share/keyrings/netfix-llvm.asc] https://apt.llvm.org/noble/ llvm-toolchain-noble-23 main" | sudo tee /etc/apt/sources.list.d/netfix-llvm.list >/dev/null
sudo apt-get -o Acquire::Retries=3 -qq update
sudo apt-get -qy --no-install-recommends install llvm-23 > /dev/null
for name in llvm-objcopy llvm-objdump llvm-nm; do
    ln -s "/usr/lib/llvm-23/bin/$name" "$tmp/bin/$name"
done
"$tmp/bin/llvm-objcopy" --version
echo "$tmp/bin" >> "$GITHUB_PATH"
# Test both operations the generator needs on an ordinary throwaway file.
echo 'static int local(void) { return 7; } int probe(void) { return local(); }' |
    "$XNU_LINUX_CLANG" -target arm64e-apple-ios27.0 -x c -c - -o "$tmp/input.o"
"$tmp/bin/llvm-objcopy" --remove-section=__DATA,__mod_init_func --globalize-symbol=_local "$tmp/input.o" "$tmp/output.o"
"$tmp/bin/llvm-nm" -g "$tmp/output.o" | grep -w _local

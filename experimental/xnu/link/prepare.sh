#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Only run in the workflow's disposable, pinned ASoftware checkout.
set -euo pipefail
test "$(git rev-parse HEAD)" = 1fdda34971a6e85e234e20c5048365165d9d9fed
test -n "$GITHUB_ENV"
test -f kernel/patches/oneios-hosted/net/OneiOSWifi.cpp
mkdir -p scripts/lib
# The upstream layout links the workspace but omits this helper.
printf '%s\n' 'oneios_tool() { test -x "$ONEIOS_TOOL" && export ONEIOS_TOOL; }' > scripts/lib/oneios-tool.sh
chmod +x kernel/fetch.sh kernel/linux/*.sh
python3 - <<'PY'
from pathlib import Path
src = Path("kernel/hosted-patches")
extra = Path("kernel/asoft-patches")
series = src / "series"
for folder in (src, extra):
    for line in (folder / "series").read_text().splitlines():
        name = line.partition("#")[0].strip()
        if not name:
            continue
        if not name.endswith(".patch") or Path(name).name != name or not (folder / name).is_file():
            raise SystemExit("missing source patch "+name)
        if folder == extra:
            (src / name).symlink_to(Path("../../") / folder / name)
            with series.open("a") as out:
                out.write(name+"\n")
PY
df -h .
clang --version
rustc --version
bash kernel/fetch.sh
sudo apt-get -qq update
sudo apt-get -qy --no-install-recommends install llvm clang lld flex bison libbsd-dev uuid-dev libblocksruntime-dev ninja-build autoconf automake libtool libxml2-dev > /dev/null
swift_root=$(dirname "$(dirname "$(readlink -f "$(command -v swiftc)")")")/lib/swift
test -f "$swift_root/dispatch/dispatch.h"
test -f "$swift_root/linux/libdispatch.so"
echo "CPPFLAGS=-I$swift_root -I$swift_root/Block" >> "$GITHUB_ENV"
echo "LDFLAGS=-L$swift_root/linux -Wl,-rpath,$swift_root/linux" >> "$GITHUB_ENV"
echo "$swift_root/linux" | sudo tee /etc/ld.so.conf.d/netfix-swift.conf >/dev/null
sudo ldconfig

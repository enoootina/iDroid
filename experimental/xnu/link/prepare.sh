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
# Companion projects of the hosted archive generators. Exact pins from
# akshaynexus/OneiOS c2d281a, scripts/setup/get-references.sh.
. kernel/pins.sh
pin_fetch "$PWD/external" NativeAdreno https://github.com/Droid-VM/NativeAdreno.git 627836d507ef08037fff2f9b12e9274ba7b2a4f3 wip/hackintosh
pin_fetch "$PWD/external" AdrenoPM4 https://github.com/UniXNU/AdrenoPM4.git 282606b528b2595bc4274ea7490b62b323f35a5f main
pin_fetch "$PWD/external" ArmSmmu4K https://github.com/UniXNU/ArmSmmu4K.git 83969cd874503e65997ff7639f7dcf3d0a92cd17 main
pin_fetch "$PWD/external" NativeMetal https://github.com/Droid-VM/NativeMetal.git b0d6a07a3da3e23486593aff235904177e94a3ff wip/hackintosh
pin_fetch "$PWD/external" NativeMobileDisplay https://github.com/Droid-VM/NativeMobileDisplay.git ed08bd437b93772d4c41d74633af12446918f18a wip/hackintosh
pin_fetch "$PWD/external" NativeHidInput https://github.com/UniXNU/ShengHidInput.git 24f1f3fbed6feff42e1ca02e2ce386a5c3c36da8 main

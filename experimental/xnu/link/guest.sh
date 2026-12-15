#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Rebuild from the staged kit and compare to the audited collection, on the same disposable ARM64 host.
# Working directory: a pinned netfix-xnu-check checkout under build/.
set -euo pipefail
export GUEST=$PWD/build/test-guest XNU_PROFILE=cover
test "$(uname -m)" = aarch64
test "$(git rev-parse HEAD)" = aa8f1b83d38f4aefaa3f81e1486b3805d0ed8fcc
test -s ../audited/kernel.kc
test -s ../audited/kernel.kc.hashes
digest=$(sha256sum ../audited/kernel.kc | cut -d' ' -f1)
test "$digest" != ce25df67668dc0f51ec3142ab428df209279f7b892f7b4f13620693a2eacf3b6
unset CPPFLAGS LDFLAGS
sudo apt-get -qy --no-install-recommends install qemu-system-arm libandroid-json-java python3-pil tesseract-ocr tesseract-ocr-eng >/dev/null
curl -fsSL --retry 3 --max-time 180 'https://github.com/alpersamur3/asoft-ios-android/releases/download/v0.1.9.3/ASoftware-iOS-Android-0.1.9.3.apk' -o build/engine.apk
python3 -B experimental/xnu/stage.py build/adapter build/engine.apk build/check host
python3 -B ../../experimental/xnu/link/phone_kit.py ../phone build/check
cp ../../experimental/xnu/link/{return_home,wifi_setup,test_wifi_setup}.py experimental/xnu/host/
python3 -B - <<'PYHOME'
from pathlib import Path
p=Path("experimental/xnu/host/interaction.py")
s=p.read_text()
anchor = '                wanted = "returned"'
if s.count(anchor) != 1:
    raise ValueError("unrecognized interaction test")
p.write_text(s.replace(anchor, '''                from return_home import confirm_home
                finger.home()
                return confirm_home(lambda:read_frame(client), finger, classify, recognize)'''))
PYHOME
/usr/bin/python3 -B -m unittest discover -s experimental/xnu/host >/dev/null
javac --release 17 -cp /usr/share/java/com.android.json.jar -d build/classes build/check/src/*.java
JDK=$(dirname "$(dirname "$(readlink -f "$(which javac)")")")
C=build/adapter/app/src/main/cpp
cc -O3 -fPIC -shared -I"$JDK/include" -I"$JDK/include/linux" "$C/unpack.c" "$C"/lzfse/*.c -o build/libunpack.so
cc -O2 -Wall -I"$C" experimental/xnu/host/display.c "$C/xhd.c" -o build/probe-frame
mkdir -p "$GUEST"
for stage in decrypt kit kernel; do
    bash experimental/xnu/host/run.sh "$stage"
done
# Demand identical output from the isolated helper VM and the host recipe.
bash experimental/xnu/host/run.sh manifest
echo "$digest  $GUEST/hosted27/image/kernel.kc" | sha256sum -c
cmp ../audited/kernel.kc.hashes "$GUEST/hosted27/image/kernel.kc.hashes"
ui=0
bash experimental/xnu/host/run.sh boot || ui=$?
if test "$ui" -ne 0 && grep -Fq "RuntimeError: network check could not confirm lease" build/errors; then
    echo "One fresh boot after an unconfirmed association in the disposable guest"
    ui=0
    bash experimental/xnu/host/run.sh boot || ui=$?
fi
/usr/bin/python3 -B - <<'PY'
import sys
sys.path.insert(0,"experimental/xnu/host")
import wifi_setup
joined, _, ack, queries, replies, quality = wifi_setup.stats(wifi_setup.BOOT.read_bytes())
if not (joined and ack and queries and replies and quality == 100):
    raise SystemExit("new en0 quality, lease and positive DNS replies must all be observed")
print("PASS audited XNU, ASoftware association, lease, quality=100 and DNS")
PY
touch ../phone/network-verified
exit "$ui"

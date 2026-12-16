#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# From build/control only. No rebuilding the product, no guest changes, no uploaded files.
set -euo pipefail
ulimit -c 0
test "$(uname -m)" = aarch64
test "$(git rev-parse HEAD)" = aa8f1b83d38f4aefaa3f81e1486b3805d0ed8fcc
base=../../experimental/xnu
export GUEST=$PWD/build/test-guest XNU_PROFILE="$1"
kc=317f55306786437d3a80071f067c97764d9e2c0276beffb44516639271bd0375
phase() {
    java -Xmx2g -Djava.library.path="$PWD/build" -cp build/classes:/usr/share/java/com.android.json.jar \
      com.asoft.ios.ArmCheck "$PWD/build/check" "$GUEST" "$1" >"build/$1.out" 2>"build/$1.err"
}
case "$1" in
prepare)
    apk=../apk/NetFix-XNU.apk
    echo "dee9929c2ff00f60bbb9aaaeaa157271f435a32f5efda15450ebc66987bd3683  $apk" | sha256sum -c
    sudo apt-get -qy --no-install-recommends install qemu-system-arm libandroid-json-java python3-pil tesseract-ocr tesseract-ocr-eng >/dev/null
    /usr/bin/python3 -B "$base/performance/test_scroll.py"
    curl -fsSL --retry 3 --max-time 180 'https://github.com/alpersamur3/asoft-ios-android/releases/download/v0.1.9.3/ASoftware-iOS-Android-0.1.9.3.apk' -o build/engine.apk
    python3 -B experimental/xnu/stage.py build/adapter build/engine.apk build/check host
    mkdir -p ../phone/notices
    for name in netfix-phone.tar hosted27.json; do
        unzip -p "$apk" "assets/setup/$name" >"../phone/$name"
    done
    python3 -B "$base/link/phone_kit.py" ../phone build/check
    for name in lib/arm64-v8a/libxnuhost.so assets/helper/{Image.gz,initrd.gz}.bin \
            assets/setup/{phone/jobs/hosted27-kernel.sh,phone/jobs/hosted27-seed.sh,phone/prelude.sh,hosted27.json,netfix-phone.tar,distribution.txt}; do
        unzip -p "$apk" "$name" | cmp - "build/check/$name"
    done
    cp "$base/common/XnuJobs.java" "$base/common/XnuSession.java" build/check/src/
    cp "$base/performance/scroll.py" experimental/xnu/host/
    /usr/bin/python3 -B experimental/xnu/host/scroll.py stage
    javac --release 17 -cp /usr/share/java/com.android.json.jar -d build/classes build/check/src/*.java
    JDK=$(dirname "$(dirname "$(readlink -f "$(which javac)")")")
    C=build/adapter/app/src/main/cpp
    cc -O3 -fPIC -shared -I"$JDK/include" -I"$JDK/include/linux" "$C/unpack.c" "$C"/lzfse/*.c -o build/libunpack.so
    cc -O2 -Wall -I"$C" experimental/xnu/host/display.c "$C/xhd.c" -o build/probe-frame
    ;;
image)
    mkdir -p "$GUEST"
    for stage in decrypt kit kernel manifest; do
        echo "Preparing through $stage"
        phase "$stage"
    done
    echo "$kc  $GUEST/hosted27/image/kernel.kc" | sha256sum -c
    echo "2466d1c08713398ba6337b2f535eb5178c0c66c77836fb02a2cc297656cc0c90  $GUEST/hosted27/image/overlay/userland/boot-contract.json" | sha256sum -c
    ;;
regular|reduced)
    # Identical installed image. Each run gets a new writable store. The runner is disposable.
    test "$GUEST" = "$PWD/build/test-guest"
    if test -d "$GUEST/hosted27/run"; then
        mv "$GUEST/hosted27/run" build/control-run
    fi
    echo "$kc  $GUEST/hosted27/image/kernel.kc" | sha256sum -c
    phase boot || result=$?
    /usr/bin/python3 -B experimental/xnu/host/scroll.py report
    exit "${result:-0}"
    ;;
*) exit 2 ;;
esac

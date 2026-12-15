#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# No production signing key or device data. Generate an ephemeral test APK.
set -euo pipefail
F=experimental/xnu/host/viewer_fixture
S=build/viewer
APP=build/panel/experimental/xnu
UP=build/adapter/app/src/main
J="$UP/java/com/asoft/ios"
B="$ANDROID_HOME/build-tools/36.0.0"
SDK="$ANDROID_HOME/platforms/android-36/android.jar"
NDK="$ANDROID_HOME/ndk/29.0.14206865"
if [[ ! -d "$NDK" || ! -f "$SDK" || ! -x "$B/apksigner" ]]; then
    sdkmanager "ndk;29.0.14206865" "platforms;android-36" "build-tools;36.0.0" > build/ndk-install.log
fi
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android33-clang"
mkdir -p "$S"/{classes,dex,lib/x86_64}
"$CC" -O2 -Wall -shared -fPIC -I"$UP/cpp" "$UP/cpp"/{xhd,xhscreen}.c -o "$S/lib/x86_64/libxhscreen.so" -landroid -lnativewindow -llog -ldl
"$CC" -O2 -Wall -shared -fPIC -I"$UP/cpp" "$UP/cpp/xhd.c" "$F/peer.c" -o "$S/lib/x86_64/libfixture.so" -llog
"$B/aapt2" link -I "$SDK" --manifest "$F/AndroidManifest.xml" --version-name "1" --version-code 1 -o "$S/base.apk"
javac --release 17 -cp "$SDK" -d "$S/classes" "$F/XnuRuntime.java" "$APP/android/XnuViewer.java" \
    "$APP/common/XnuViewport.java" "$J"/Hosted{Gesture,Screen,ScreenView,Touch,InputLink}.java
"$B/d8" --min-api 33 --lib "$SDK" --output "$S/dex" $(find "$S/classes" -name '*.class')
(cd "$S" && zip -q -j base.apk dex/classes.dex && zip -qr base.apk lib)
"$B/zipalign" -f -P 16 4 "$S/base.apk" "$S/aligned.apk"
testkey=$(mktemp -d)
trap 'rm -rf -- "$testkey"' EXIT
export PASS_FIXTURE="$(openssl rand -hex 21)"
keytool -genkeypair -alias viewer -keyalg RSA -keysize 2048 -dname 'CN=Isolated emulator test' \
   -storetype PKCS12 -storepass:env PASS_FIXTURE -keystore "$testkey/key.p12" -validity 1
"$B/apksigner" sign --ks "$testkey/key.p12" --ks-pass env:PASS_FIXTURE --out "$S/fixture.apk" "$S/aligned.apk"

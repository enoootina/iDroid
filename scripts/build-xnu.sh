#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Standalone experimental package. Never reads the NetFix Next signing material.
set -euo pipefail
cd "$(dirname "$0")/.."
O=build/dual
A="$O/app"
BT="$ANDROID_HOME/build-tools/36.0.0"
JAR="$ANDROID_HOME/platforms/android-36/android.jar"
CC="$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android33-clang"
rm -rf "$O"
mkdir -p "$O"/{classes,gen,dex}
python3 -B experimental/xnu/stage.py build/adapter build/engine.apk "$O" android
cp -R app "$A"
# Run the existing NetFix package preparation step on a private staging copy.
sed -n '/^python3 - "\$APP" <<.PY_NETFIX.$/,/^PY_NETFIX$/p' scripts/build-apk.sh | sed '1d;$d' > "$O/stage-next.py"
test -s "$O/stage-next.py"
python3 "$O/stage-next.py" "$A"
cp build/hosted/LICENSE "$O/assets/xnulicenses/LICENSE.hosted"
cp build/hosted/LICENSE.OneiOS build/hosted/LICENSES.md "$O/assets/xnulicenses/"
if [ "${2:-}" != java-only ]; then
    python3 -B experimental/xnu/link/phone_kit.py build/phone "$O"
fi
python3 -B experimental/xnu/package.py "$1"
"$BT/aapt2" compile --dir "$A/res" -o "$O/res.zip"
"$BT/aapt2" link -I "$JAR" --manifest "$A/AndroidManifest.xml" --java "$O/gen" \
    --version-name "0.6-$(git rev-parse --short HEAD)" --version-code 6 -o "$O/base.apk" "$O/res.zip"
javac --release 17 -cp "$JAR" -d "$O/classes" $(find "$A/src" "$O/src" "$O/gen" -name '*.java')
mkdir -p "$O/tests"
javac --release 17 -cp "$O/classes:$JAR" -d "$O/tests" experimental/xnu/tests/*.java
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.SessionTest
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.ViewportTest
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.DisplayStateTest
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.NetworkTest
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.JobsTest
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.ReportTest
java -cp "$O/classes:$O/tests:$JAR" com.asoft.ios.FoldTest
"$BT/d8" --lib "$JAR" --min-api 33 --output "$O/dex" $(find "$O/classes" -name '*.class')
(cd "$O/dex" && zip -q -j ../base.apk classes*.dex)
if [ "${2:-}" = java-only ]; then exit; fi
scripts/build.sh
scripts/build-fwprep.sh android
N="$O/lib/arm64-v8a"
cp build/android/ikernel "$N/libikernel.so"
cp build/android/fwprep "$N/libfwprep.so"
"$CC" -O2 -Wall -Wextra -shared -fPIC -I "$PWD/kernel" -o "$N/libidroidpanel.so" "$A/jni/display.c" \
    -landroid -lnativewindow -llog -ldl
"$CC" -O2 -Wall -Wextra -fPIE -pie -o "$N/libidroidrelay.so" tools/display-relay.c
(cd "$O" && zip -q -r base.apk lib assets -n .bin)
"$BT/zipalign" -P 16 -f 4 "$O/base.apk" "$O/aligned.apk"
testkey=$(mktemp -d)
trap 'rm -rf -- "$testkey"' EXIT
export TEST_PASSWORD="$(openssl rand -hex 21)"
keytool -genkeypair -alias test -keyalg RSA -keysize 3072 -dname 'CN=NetFix XNU isolated test' \
   -storetype PKCS12 -storepass:env TEST_PASSWORD -keystore "$testkey/sign.p12" -validity 3650
mkdir -p build/verified
file=build/verified/NetFix-XNU.apk
"$BT/apksigner" sign --ks "$testkey/sign.p12" --ks-pass env:TEST_PASSWORD --out "$file" "$O/aligned.apk"
"$BT/apksigner" verify --verbose "$file"
"$BT/zipalign" -c -P 16 4 "$file"
"$BT/aapt2" dump badging "$file" > "$O/badging"
grep "^package: name='dev.enoootina.netfix.xnu.fold'" "$O/badging"
grep "^launchable-activity: name='dev.enoootina.netfix.xnu.fold.DualActivity'" "$O/badging"
unzip -tq "$file"
(cd build/verified && sha256sum NetFix-XNU.apk > NetFix-XNU.apk.sha256)

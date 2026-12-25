#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-adi-parent ]]; then GITHUB_RUN_NUMBER=40; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-desktop-141 ]]; then GITHUB_RUN_NUMBER=41; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-desktop-142 ]]; then GITHUB_RUN_NUMBER=42; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-desktop-145 ]]; then GITHUB_RUN_NUMBER=45; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-ios-account-146 ]]; then GITHUB_RUN_NUMBER=46; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-fold-147 ]]; then GITHUB_RUN_NUMBER=47; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-fold-148 ]]; then GITHUB_RUN_NUMBER=48; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-fold-149 ]]; then GITHUB_RUN_NUMBER=49; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-macos-fold-150 ]]; then GITHUB_RUN_NUMBER=50; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-duo-151 ]]; then GITHUB_RUN_NUMBER=51; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-duo-152 ]]; then GITHUB_RUN_NUMBER=52; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-duo-153 ]]; then GITHUB_RUN_NUMBER=53; fi
if [[ "${GITHUB_REF_NAME:-}" == codex/orbit-duo-154 ]]; then GITHUB_RUN_NUMBER=54; fi
export VERSION_NAME="Orbit-1.$GITHUB_RUN_NUMBER" VERSION_CODE=$((10000+GITHUB_RUN_NUMBER))
if [[ "${GITHUB_REF_NAME:-}" == codex/duo-thread-pauth ]]; then
    export VERSION_NAME=Orbit-1.66-test VERSION_CODE=10066
fi
export ANDROID_NDK="$ANDROID_HOME/ndk/29.0.14206865"
sdk="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
if [ ! -d "$ANDROID_NDK" ]; then yes | "$sdk" "ndk;29.0.14206865" >/dev/null || test -d "$ANDROID_NDK"; fi
if [ ! -f "$ANDROID_HOME/platforms/android-37.0/android.jar" ] && [ ! -f "$ANDROID_HOME/platforms/android-37/android.jar" ]; then
  yes | "$sdk" 'platforms;android-37.0' >/dev/null || test -f "$ANDROID_HOME/platforms/android-37.0/android.jar"
fi
# Android-independent profile and JCA tests. Hardware status is device-only.
probe_classes="$(mktemp -d)"
javac --release 8 -Xlint:-options -d "$probe_classes" app/src/dev/idroid/panel/OrbitP256.java app/src/dev/idroid/panel/OrbitCompactStore.java tests/host/OrbitP256Test.java tests/host/OrbitCompactStoreTest.java tests/host/OrbitRestartTest.java
java -ea -cp "$probe_classes" dev.idroid.panel.OrbitP256Test
cc -fPIC -shared -Wall -Wextra -Werror tests/host/orbit_no_link.c -o "$probe_classes/no-link.so"
(
  set -eu
  export LD_PRELOAD="$probe_classes/no-link.so"
  java -ea -cp "$probe_classes" dev.idroid.panel.OrbitCompactStoreTest
  umask 077
  home=$(mktemp -d)
  trap 'rm -rf "$home"' EXIT
  java -ea -cp "$probe_classes" dev.idroid.panel.OrbitRestartTest "$home" enroll &
  first=$!
  java -ea -cp "$probe_classes" dev.idroid.panel.OrbitRestartTest "$home" enroll &
  second=$!
  wait "$first"
  wait "$second"
  java -ea -cp "$probe_classes" dev.idroid.panel.OrbitRestartTest "$home" read
  mv "$home/orbit-compact-v1.ref" "$home/original.test"
  java -ea -cp "$probe_classes" dev.idroid.panel.OrbitRestartTest "$home" enroll
  cmp "$home/original.test" "$home/orbit-compact-v1.ref"
)
python3 tests/host/orbit_access_test.py
scripts/build.sh
scripts/build-fwprep.sh android
if [[ "${GITHUB_REF_NAME:-}" == codex/duo-thread-pauth ]]; then
    c++ -std=c++20 -Wall -Wextra -Werror -Ikernel tests/host/duoguestpactest.cpp -o "$probe_classes/guest-pac"
    "$probe_classes/guest-pac"
    c++ -std=c++20 -Wall -Wextra -Werror -Ikernel tests/host/duopointertest.cpp kernel/duo_pointer.cpp -o "$probe_classes/guest-pointer"
    "$probe_classes/guest-pointer"
    rootlib="$PWD/build/android/libduoroot.so"
    compiler="$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
    env GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="$compiler" \
        sh tools/fwprep/with-apfs.sh build -buildmode=c-shared -tags duoroot -trimpath \
        -ldflags="-s -w" -o "$rootlib" .
    cmake -S . -B build/android -DDUO_ROOT_LIBRARY="$rootlib"
    cmake --build build/android --target ikernelduo
    "$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" build/android/ikernelduo
fi
for unit in iokit.cpp ipc.cpp; do
  ninja -C build/android -t deps > build/android/orbit-deps
  grep -F "kernel/$unit" build/android/orbit-deps >/dev/null
done
grep -F 'kernel/aks.h' build/android/orbit-deps >/dev/null
sha256sum build/android/ikernel build/android/fwprep
# Keep Java and native class paths intact. Give the app and its providers a private namespace.
python3 - <<'PY'
from pathlib import Path
import re
p=Path('app/AndroidManifest.xml')
s=p.read_text().replace('dev.idroid.panel','dev.idroid.orbit').replace('android:name=".','android:name="dev.idroid.panel.').replace('android:label="iDroid"','android:label="Orbit"')
p.write_text(s)
# Launcher shortcuts use the application ID for the owner and the original
# Java namespace for the class. Mixing them up opens a different install.
p=Path("app/res/xml/shortcuts.xml")
s=p.read_text().replace('android:targetPackage="dev.idroid.panel"', 'android:targetPackage="dev.idroid.orbit"')
assert 'android:targetClass="dev.idroid.panel.SettingsActivity"' in s
p.write_text(s)
for p in Path("app/src").rglob("*.java"):
    s=p.read_text()
    n=re.sub(r'"dev\.idroid\.panel(?="|\.(?:files|logs|privilege|shizuku)\b)', '"dev.idroid.orbit', s)
    if p.name=='UpdateCheck.java':
        # Upstream APKs are a different app and must never be offered as Orbit updates.
        n=n.replace('static void onLaunch(Activity a) {','static void onLaunch(Activity a) { if ("dev.idroid.orbit".equals(a.getPackageName())) return;')
        n=n.replace('static void check(Context c, Result result) {','static void check(Context c, Result result) { if ("dev.idroid.orbit".equals(c.getPackageName())) { result.done(null, "Install the next signed Orbit APK manually."); return; }')
    if n!=s: p.write_text(n)
p=Path('scripts/build-apk.sh')
s=p.read_text().split('# Hardware rendering, where it is built')[0].replace('link --debug-mode','link --custom-package dev.idroid.panel')
assert 'libidroidrelay.so' in s and 'genkeypair' not in s
Path('scripts/orbit-ui.sh').write_text(s)
PY
sh scripts/orbit-ui.sh
BT=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)
# Carry the original 1.40 resources from its published CI build. Verify the inner
# APK against the digest emitted by that run before reading any of its entries.
base_apk=build/orbit-140-base/orbit.apk
echo "e27115b62bb547500ec8f22ae76cc1b716f4195fbe4354984459ab3d0d6a01a0  $base_apk" | sha256sum -c -
python3 - <<'PY'
import os,zipfile,pathlib
with zipfile.ZipFile('build/orbit-140-base/orbit.apk') as old,zipfile.ZipFile('build/apk/base.apk') as ui,zipfile.ZipFile('unsigned.apk','w') as dst:
    helper='assets/daemons-mac/idroid-mac-input'
    rebuilt=pathlib.Path('build/guest-installer/idroid-mac-input').read_bytes()
    for x in ui.infolist():
        dst.writestr(x,rebuilt if x.filename == helper else ui.read(x))
    for x in old.infolist():
        if not x.filename.startswith(('lib/','assets/')) or x.filename in ui.namelist():continue
        buf=old.read(x)
        if x.filename == helper: buf=rebuilt
        if x.filename=='lib/arm64-v8a/libfwprep.so':buf=pathlib.Path('build/android/fwprep').read_bytes()
        if x.filename=='assets/revision.txt':buf=(os.environ['GITHUB_SHA']+'\n').encode()
        dst.writestr(x,buf)
    if helper not in dst.namelist(): dst.writestr(helper,rebuilt)
    if os.environ.get('GITHUB_REF_NAME') == 'codex/duo-thread-pauth':
        dst.write('docs/licenses/QEMU-LGPL-2.1.txt', 'assets/licenses/QEMU-LGPL-2.1.txt', compress_type=zipfile.ZIP_DEFLATED)
        for name, source in [('libikernelduo.so','ikernelduo'),('libduoroot.so','libduoroot.so')]:
            dst.write('build/android/'+source, 'lib/arm64-v8a/'+name, compress_type=zipfile.ZIP_DEFLATED)
    assert len(set(dst.namelist()))==len(dst.namelist())
PY
"$BT/zipalign" -P 16 -f 4 unsigned.apk orbit.apk
"$BT/zipalign" -c -P 16 4 orbit.apk
"$BT/aapt2" dump badging orbit.apk > badging.txt
grep -F "package: name='dev.idroid.orbit' versionCode='$VERSION_CODE'" badging.txt
grep -F "launchable-activity: name='dev.idroid.panel." badging.txt
unzip -p orbit.apk assets/daemons-mac/idroid-mac-input | cmp - build/guest-installer/idroid-mac-input
unzip -p orbit.apk lib/arm64-v8a/libfwprep.so | cmp - build/android/fwprep
unzip -p orbit.apk lib/arm64-v8a/libikernel.so | cmp - build/android/ikernel
"$BT/aapt2" dump xmltree orbit.apk --file AndroidManifest.xml > manifest.txt
for provider in logs files privilege shizuku; do
  grep -F "dev.idroid.orbit.$provider" manifest.txt >/dev/null
done
if grep -F 'dev.idroid.panel.logs' manifest.txt; then exit 1; fi
"$BT/aapt2" dump xmltree orbit.apk --file res/xml/shortcuts.xml > shortcuts.txt
grep -F 'targetPackage' shortcuts.txt | grep -F '"dev.idroid.orbit"'
grep -F 'targetClass' shortcuts.txt | grep -F '"dev.idroid.panel.SettingsActivity"'
grep -F '"dev.idroid.panel.SettingsActivity"' manifest.txt
if grep -F '"dev.idroid.panel"' shortcuts.txt; then exit 1; fi
cp "$BT/lib/apksigner.jar" .
sha256sum orbit.apk apksigner.jar

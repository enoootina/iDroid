#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")"
sdk="$ANDROID_HOME"
bt=$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)
jar="$sdk/platforms/android-35/android.jar"
export PATH="$sdk/emulator:$sdk/platform-tools:$bt:$PATH"
mkdir -p out
javac --release 8 -cp "$jar" -d out Check.java
d8 --lib "$jar" --min-api 31 --output out out/dev/idroid/keystorelab/Check.class
aapt2 link -I "$jar" --manifest AndroidManifest.xml -o out/base.apk
(cd out && zip -q base.apk classes.dex)
zipalign -f 4 out/base.apk out/check.apk
pw=$(openssl rand -hex 18)
export pw
keytool -genkeypair -keystore out/debug.p12 -alias lab -keyalg RSA -validity 2 -dname CN=Lab -storepass:env pw
apksigner sign --ks out/debug.p12 --ks-pass env:pw out/check.apk
rm out/debug.p12
unset pw
image='system-images;android-35;google_apis;x86_64'
export ANDROID_USER_HOME="$HOME/.android" ANDROID_AVD_HOME="$HOME/.android/avd"
mkdir -p "$ANDROID_AVD_HOME"
avdmanager create avd --name lab --package "$image" --device pixel_6 --force </dev/null
if [ ! -f "$ANDROID_AVD_HOME/lab.ini" ]; then find "$HOME" -name lab.ini -print; exit 1; fi
emulator -list-avds
emulator -avd lab -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -camera-back none >out/emulator.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in {1..120}; do
  kill -0 "$pid" || { tail -12 out/emulator.log; exit 1; }
  if [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; then break; fi
  sleep 2
done
adb install out/check.apk
for phase in create reload; do
  adb shell am force-stop dev.idroid.keystorelab
  adb shell am instrument -w -e phase "$phase" dev.idroid.keystorelab/.Check | tee out/status
  grep -F "result=PASS_$phase" out/status
done
adb uninstall dev.idroid.keystorelab
# Only the disposable lab AVD. Compare the same package and key policy
# after enrolling a screen lock. No credential is reused or retained.
test "$(adb shell getprop ro.boot.qemu | tr -d '\r')" = 1 || test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$(adb emu avd name | sed -n 1p | tr -d '\r')" = lab
pin=$(shuf -i 10000000-99999999 -n 1)
adb shell locksettings set-pin "$pin" >/dev/null
unset pin
adb install out/check.apk
for phase in create reload; do
  adb shell am force-stop dev.idroid.keystorelab
  adb shell am instrument -w -e phase "$phase" dev.idroid.keystorelab/.Check | tee out/secure
  grep -F "result=PASS_$phase" out/secure
done
grep -F 'secureLock=true' out/secure
grep -F 'credentialKey=created' out/secure
adb uninstall dev.idroid.keystorelab

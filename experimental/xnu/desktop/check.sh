#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# A read-only client and an independent synthetic emitter running solely on an emulator.
set -euo pipefail
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/emulator:$PATH"
dir=experimental/xnu/desktop
out=build/usb
mkdir -p "$out"/{pc,runner,dist}
javac --release 11 -encoding UTF-8 -d "$out/pc" "$dir/NetFixMonitor.java" "$dir/MonitorTest.java"
java -cp "$out/pc" MonitorTest
(cd "$out/pc" && jar --create --file ../dist/NetFix-USB.jar --main-class NetFixMonitor NetFixMonitor*.class)
cp "$dir"/README.ru.md "$out/dist/"
sed 's/$/\r/' "$dir/NetFix-USB.cmd" > "$out/dist/NetFix-USB.cmd"
bt="$ANDROID_HOME/build-tools/36.0.0"
sdk="$ANDROID_HOME/platforms/android-36/android.jar"
image="system-images;android-35;google_apis;x86_64"
sdkmanager --install emulator "platforms;android-36" "build-tools;36.0.0" "$image" > "$out/sdk.txt"
cat > "$out/AndroidManifest.xml" <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.enoootina.netfix.viewerfixture">
  <uses-sdk android:minSdkVersion="33" android:targetSdkVersion="33" />
  <application android:allowBackup="false">
    <activity android:name=".UsbEmitter" android:exported="true" />
  </application>
</manifest>
XML
javac --release 17 -cp "$sdk" -d "$out/runner" "$dir/UsbEmitter.java"
"$bt/aapt2" link -I "$sdk" --manifest "$out/AndroidManifest.xml" -o "$out/test.apk"
"$bt/d8" --min-api 33 --lib "$sdk" --output "$out" "$out/runner/dev/enoootina/netfix/viewerfixture/UsbEmitter.class"
(cd "$out" && zip -q test.apk classes.dex)
key=$(mktemp -d)
trap 'rm -rf -- "$key"; adb -s emulator-5554 emu kill >/dev/null 2>&1 || true' EXIT
export TEMP_PASS="$(openssl rand -hex 21)"
keytool -genkeypair -alias test -keyalg RSA -keysize 2048 -dname "CN=Emulator only" -storetype PKCS12 -storepass:env TEMP_PASS -keystore "$key/t.p12" -validity 1
"$bt/apksigner" sign --ks "$key/t.p12" --ks-pass env:TEMP_PASS "$out/test.apk"
sudo chgrp "$(id -gn)" /dev/kvm
sudo chmod g+rw /dev/kvm
export ANDROID_USER_HOME="$HOME/.android"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd --name usbtest --package "$image" --device pixel_7
emulator -avd usbtest -port 5554 -no-audio -no-window -no-boot-anim -no-snapshot -gpu swiftshader -memory 3072 > "$out/boot.txt" 2>&1 &
timeout 200 adb -s emulator-5554 wait-for-device
for i in $(seq 1 120); do
  if adb -s emulator-5554 shell getprop sys.boot_completed | grep -q 1; then break; fi
  sleep 2
done
test "$(adb -s emulator-5554 shell getprop ro.kernel.qemu)" = 1
sleep 8
adb -s emulator-5554 install "$out/test.apk"
adb -s emulator-5554 shell am start -W -n dev.enoootina.netfix.viewerfixture/.UsbEmitter
sleep 1
# A valid-looking line from another UID must not be included.
adb -s emulator-5554 shell log -t hosted 'input: 12 frames sent, 8 dropped in 5 s'
java -cp "$out/pc" MonitorTest "$ANDROID_HOME/platform-tools/adb"
echo "Verified UID and tag filtering in the emulator"

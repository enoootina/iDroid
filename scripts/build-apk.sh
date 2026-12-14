#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the Android app (app/) into build/apk/idroid.apk with the SDK's command line
# tools (no Gradle). The app carries ikernel (build/android/ikernel, scripts/build.sh) as
# a native library: the one place in a package an app may execute a file from.
# Debuggable, so that run-as can put the firmware into its data directory.
set -e
cd "$(dirname "$0")/.."
SDK="${ANDROID_HOME:-$HOME/dev/env/android-sdk}"
BT="${NETFIX_BUILD_TOOLS:-$SDK/build-tools/$(ls "$SDK/build-tools" | sort -V | tail -1)}"
JAR="$SDK/platforms/android-36/android.jar"
[ -f "$JAR" ] || JAR="$(ls "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -1)"
O=build/apk
# The version, from git: the name is the last tag's ("v0.3" makes 0.3), with what came after
# it as git describe says it ("0.3-2-gabc1234", "-dirty" with uncommitted changes); the code
# is the number of commits, which only grows. Without git (a source archive) VERSION_NAME and
# VERSION_CODE give them.
if [ -z "$VERSION_NAME" ]; then
  VERSION_NAME="$(git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null | sed 's/^v//')"
  if [ -z "$VERSION_NAME" ]; then
    REV="$(git rev-parse --short HEAD 2>/dev/null || true)"
    VERSION_NAME="0.0-experimental${REV:+-g$REV}"
    # A fork may have history but no tags. Do not confuse this version warning
    # with the "build-apk.sh: no ..." missing-component checks in APK CI.
    echo "build-apk.sh: warning: no git tag: version $VERSION_NAME"
  fi
fi
if [ -z "$VERSION_CODE" ]; then
  VERSION_CODE="$(git rev-list --count HEAD 2>/dev/null)"
  [ -n "$VERSION_CODE" ] || { VERSION_CODE=1; echo "build-apk.sh: warning: no git history: version code 1"; }
fi
rm -rf "$O" && mkdir -p "$O/classes" "$O/dex" "$O/gen"
# This branch builds a separately installed experimental app. Work in a staged
# copy so the upstream Java package and its test sources remain unchanged.
APP="$O/netfix-app"
cp -R app "$APP"
python3 - "$APP" <<'PY_NETFIX'
from pathlib import Path
import sys
app = Path(sys.argv[1])
for p in app.rglob("*"):
    if p.is_file() and p.suffix in (".java", ".xml", ".c", ".h"):
        text = p.read_text(encoding="utf-8")
        text = text.replace("dev.idroid.panel", "dev.enoootina.netfix.next")
        text = text.replace("dev/idroid/panel", "dev/enoootina/netfix/next")
        text = text.replace("dev_idroid_panel", "dev_enoootina_netfix_next")
        if p.suffix == ".xml" and p.parent.name.startswith("values"):
            text = "\n".join(line if 'name="about_trademark"' in line else
                             line.replace("iDroid", "NetFix Next")
                             for line in text.split("\n"))
        p.write_text(text, encoding="utf-8")
def change(path, old, new):
    p = app / path
    text = p.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit("NETFIX staging anchor missing or ambiguous: " + path)
    p.write_text(text.replace(old, new), encoding="utf-8")
# The JNI source now lives under build/apk/netfix-app, not app/jni.
# Resolve its shared protocol header from the original kernel include directory.
change("jni/display.c", '#include "../../kernel/display_link.h"', '#include "display_link.h"')
change("jni/display.c", '#include "../../kernel/display_address.h"', '#include "display_address.h"')
change("AndroidManifest.xml", 'android:label="iDroid"', 'android:label="NetFix Next"')
java = "src/dev/idroid/panel/"
# The panel may otherwise mistake the original app's loopback listener for its
# own boot. Use a distinct default pair and always pass it to the native kernel.
change(java + "PanelLink.java", "static final int PORT = 27042;", "static final int PORT = 27242;")
change(java + "Kernel.java", "if (override == null && port != PanelLink.PORT)", "if (override == null)")
# Do not suggest upstream APKs (different identity and signing certificate).
change(java + "UpdateCheck.java", 'static final String REPO = "tiann/iDroid";',
       'static final String REPO = "enoootina/iDroid";')
change(java + "MainActivity.java", "UpdateCheck.onLaunch(this);",
       "/* NetFix Next: no automatic release offers. */")
# Original project artwork is not the identity of this modified build.
icon = '''<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">
    <path android:fillColor="#4A90E2" android:pathData="M24,28 L36,28 L72,66 L72,28 L84,28 L84,80 L72,80 L36,42 L36,80 L24,80 Z"/>
</vector>
'''
(app / "res/drawable/ic_launcher_foreground.xml").write_text(icon, encoding="utf-8")
(app / "res/drawable/ic_launcher_monochrome.xml").write_text(icon.replace("#4A90E2", "#FFFFFF"), encoding="utf-8")
(app / (java + "BootAnimation.java")).write_text('''// SPDX-License-Identifier: GPL-3.0-or-later
package dev.enoootina.netfix.next;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
final class BootAnimation {
    static final float INTRO = 0.6f, WIDTH = 232, TOP = -116, BOTTOM = 116;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    void draw(Canvas c, float cx, float cy, float unit, float t) {
        c.save();
        c.translate(cx, cy);
        c.scale(unit, unit);
        paint.setColor(0xFF4A90E2);
        Path n = new Path();
        n.moveTo(-64, -64); n.lineTo(-40, -64); n.lineTo(40, 24);
        n.lineTo(40, -64); n.lineTo(64, -64); n.lineTo(64, 64);
        n.lineTo(40, 64); n.lineTo(-40, -24); n.lineTo(-40, 64);
        n.lineTo(-64, 64); n.close();
        c.drawPath(n, paint);
        c.restore();
    }
}
''', encoding="utf-8")
PY_NETFIX
"$BT/aapt2" compile --dir "$APP/res" -o "$O/res.zip"
"$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest "$APP/AndroidManifest.xml" --java "$O/gen" \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" "$O/res.zip"
javac --release 8 -Xlint:-options -cp "$JAR" -d "$O/classes" $(find "$APP/src" "$O/gen" -name '*.java')
"$BT/d8" --lib "$JAR" --min-api 26 --output "$O/dex" $(find "$O/classes" -name '*.class')
(cd "$O/dex" && zip -q -j ../base.apk classes.dex)
mkdir -p "$O/lib/arm64-v8a"
cp build/android/ikernel "$O/lib/arm64-v8a/libikernel.so"
# The display link's two native pieces: the app's library and the relay a host of another user
# runs as the app's (tools/display-relay.c), a program named as a library so that it is unpacked.
NDK="${ANDROID_NDK:-$SDK/ndk/29.0.14206865}"
CC="$NDK/toolchains/llvm/prebuilt/$(ls "$NDK/toolchains/llvm/prebuilt" | head -1)/bin/aarch64-linux-android29-clang"
"$CC" -O2 -Wall -Wextra -shared -fPIC -I "$PWD/kernel" -o "$O/lib/arm64-v8a/libidroidpanel.so" "$APP/jni/display.c" \
  -landroid -lnativewindow -llog -ldl
"$CC" -O2 -Wall -Wextra -fPIE -pie -o "$O/lib/arm64-v8a/libidroidrelay.so" tools/display-relay.c
(cd "$O" && zip -q base.apk lib/arm64-v8a/libikernel.so lib/arm64-v8a/libidroidpanel.so lib/arm64-v8a/libidroidrelay.so)
if [ -n "${NETFIX_REUSE_APK:-}" ]; then
  # The Linux candidate workflow verifies the base signature, SHA256 and
  # unchanged component sources before we copy only its immutable payload.
  # fwprep now changes the launchd preparation; never reuse its old binary.
  scripts/build-fwprep.sh android
  cp build/android/fwprep "$O/lib/arm64-v8a/libfwprep.so"
  (cd "$O" && zip -q base.apk lib/arm64-v8a/libfwprep.so)
  test -s build/gpu/host/bin/gpu-host
  test -s build/gpu/host/lib/libreims_vgpu.so
  test -s build/gpu/host/bin/reims-vgpu-compile
  STRIP="$(dirname "$CC")/llvm-strip"
  "$STRIP" -o "$O/lib/arm64-v8a/libgpuhost.so" build/gpu/host/bin/gpu-host
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu.so" build/gpu/host/lib/libreims_vgpu.so
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu_compile.so" build/gpu/host/bin/reims-vgpu-compile
  (cd "$O" && zip -q base.apk lib/arm64-v8a/libgpuhost.so lib/arm64-v8a/libreims_vgpu.so lib/arm64-v8a/libreims_vgpu_compile.so)
  python3 scripts/reuse-apk-payload.py --copy "$NETFIX_REUSE_APK" "$O/base.apk"
else
# Hardware rendering, where it is built (scripts/build-gpu.sh; gpu/README.md): the GPU's
# host, its library and the library's compile helper, programs named as libraries like
# ikernel, without their debug information; and iOS's side, the Metal bundle, as assets
# the app puts into the root (app/src/.../Gpu.java).
if [ -f build/gpu/host/bin/gpu-host ] && { [ -d build/gpu/bundle/reims-graphics.bundle ] || [ -d build/gpu/bundle-mac/reims-graphics.bundle ]; }; then
  STRIP="$(dirname "$CC")/llvm-strip"
  "$STRIP" -o "$O/lib/arm64-v8a/libgpuhost.so" build/gpu/host/bin/gpu-host
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu.so" build/gpu/host/lib/libreims_vgpu.so
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu_compile.so" build/gpu/host/bin/reims-vgpu-compile
  GPU_ASSETS=""
  if [ -d build/gpu/bundle/reims-graphics.bundle ]; then
    mkdir -p "$O/assets/gpu"
    cp -R build/gpu/bundle/reims-graphics.bundle "$O/assets/gpu/"
    GPU_ASSETS="$GPU_ASSETS assets/gpu"
  fi
  # The watch's (build-gpu.sh bundle), where it is built.
  if [ -d build/gpu/bundle-watch/reims-graphics.bundle ]; then
    mkdir -p "$O/assets/gpu-watch"
    cp -R build/gpu/bundle-watch/reims-graphics.bundle "$O/assets/gpu-watch/"
    GPU_ASSETS="$GPU_ASSETS assets/gpu-watch"
  fi
  # macOS Metal bundle (Contents/MacOS layout), where it is built.
  if [ -d build/gpu/bundle-mac/reims-graphics.bundle ]; then
    mkdir -p "$O/assets/gpu-mac"
    cp -R build/gpu/bundle-mac/reims-graphics.bundle "$O/assets/gpu-mac/"
    GPU_ASSETS="$GPU_ASSETS assets/gpu-mac"
  fi
  (cd "$O" && zip -q -r base.apk lib/arm64-v8a/libgpuhost.so lib/arm64-v8a/libreims_vgpu.so \
    lib/arm64-v8a/libreims_vgpu_compile.so $GPU_ASSETS)
  # Turnip and what loads it (scripts/build-gpu.sh driver), which the host takes where the
  # device's own driver is below the floor (app/src/.../Gpu.java), with their licenses.
  if [ -f build/gpu/driver/libvulkan_freedreno.so ]; then
    cp build/gpu/driver/*.so "$O/lib/arm64-v8a/"
    DRIVER_LIBS="$(cd build/gpu/driver && ls *.so | sed 's|^|lib/arm64-v8a/|')"
    (cd "$O" && zip -q base.apk $DRIVER_LIBS)
  else
    echo "build-apk.sh: no build/gpu/driver: no Turnip where the device's driver is below the floor"
  fi
else
  echo "build-apk.sh: no build/gpu: the app will draw on the CPU"
fi
# The firmware's preparation on the device (tools/fwprep, Go with cgo for LZFSE): what the
# app's first-run guide runs after the download (app/src/.../FirmwareInstall.java).
if command -v go >/dev/null; then
  scripts/build-fwprep.sh android
  cp build/android/fwprep "$O/lib/arm64-v8a/libfwprep.so"
  (cd "$O" && zip -q base.apk lib/arm64-v8a/libfwprep.so)
  # The licenses of what it links, Go's and the modules' (the module cache writes a capital
  # as "!" and the small letter), for the settings' license page (SettingsActivity).
  MODS="$(go env GOMODCACHE)"
  mkdir -p "$O/assets"
  {
    echo "== Go $(go env GOVERSION)"; cat "$(go env GOROOT)/LICENSE"; echo
    go version -m build/android/fwprep | awk '$1 == "dep" { print $2, $3 }' | while read -r mod ver; do
      dir="$MODS/$(echo "$mod" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')@$ver"
      lic="$(ls "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/UNLICENSE* 2>/dev/null | head -1)"
      echo "== $mod $ver"
      if [ -n "$lic" ]; then cat "$lic"; else echo "(no license file: https://pkg.go.dev/$mod@$ver)"; fi
      echo
    done
  } > "$O/assets/NOTICES.txt"
  (cd "$O" && zip -q base.apk assets/NOTICES.txt)
else
  echo "build-apk.sh: no Go: the app cannot prepare a downloaded firmware"
fi
# The licenses of Turnip and libadrenotools, where the package carries them (above).
if [ -f "$O/lib/arm64-v8a/libvulkan_freedreno.so" ]; then
  mkdir -p "$O/assets"
  cat build/gpu/driver/LICENSES.txt >> "$O/assets/NOTICES.txt"
  (cd "$O" && zip -q base.apk assets/NOTICES.txt)
fi
if [ -f build/camera/ISP.mediacapture ]; then
  mkdir -p "$O/assets/camera"
  cp build/camera/ISP.mediacapture "$O/assets/camera/"
  (cd "$O" && zip -q base.apk assets/camera/ISP.mediacapture)
else
  echo "build-apk.sh: no build/camera/ISP.mediacapture: guest camera unavailable"
fi
# The speaker's driver (scripts/build-audio.sh), which the app puts into the root at every boot
# (app/src/.../GuestFiles.java).
if [ -f build/guest-audio/iDroidAudio.driver/iDroidAudio ]; then
  mkdir -p "$O/assets/audio"
  cp -R build/guest-audio/iDroidAudio.driver "$O/assets/audio/"
  (cd "$O" && zip -q -r base.apk assets/audio)
else
  echo "build-apk.sh: no build/guest-audio: iOS will have no sound device"
fi
# GuestFiles installs the bundled daemons in /usr/libexec and registers their jobs.
mkdir -p "$O/assets/daemons"
for daemon in build/guest-installer/idroid-installd build/guest-dns/idroid-dns; do
  if [ -f "$daemon" ]; then
    cp "$daemon" "$O/assets/daemons/"
  else
    echo "build-apk.sh: no $daemon"
  fi
done
(cd "$O" && zip -q -r base.apk assets/daemons)
if [ -d build/guest-installer/clip ]; then
  mkdir -p "$O/assets/clip"
  cp -R build/guest-installer/clip/Payload "$O/assets/clip/"
  (cd "$O" && zip -q -r base.apk assets/clip)
fi
# The app's own license, for the settings' license page.
mkdir -p "$O/assets" && cp LICENSE "$O/assets/LICENSE"
(cd "$O" && zip -q base.apk assets/LICENSE)
fi
"$BT/zipalign" -f 4 "$O/base.apk" "$O/aligned.apk"
# NetFix Next is a separate install with a dedicated, user-owned key.
# Refuse an ephemeral key rather than create an APK that cannot be updated.
KS=build/netfix-next.p12
if [ ! -s "$KS" ] || [ -z "${NETFIX_KS_PASS:-}" ]; then
  echo "build-apk.sh: permanent NetFix Next signing key required" >&2
  exit 1
fi
"$BT/apksigner" sign --ks "$KS" --ks-key-alias netfix \
  --ks-pass env:NETFIX_KS_PASS --key-pass env:NETFIX_KS_PASS \
  --out "$O/idroid.apk" "$O/aligned.apk"
# Verify the candidate before it is handed to the artifact uploader.
if ! "$BT/apksigner" verify --verbose --print-certs "$O/idroid.apk"; then
  rm -f "$O/idroid.apk"
  exit 1
fi
"$BT/aapt2" dump badging "$O/idroid.apk" | grep -q "^package: name='dev.enoootina.netfix.next'"
ls -l "$O/idroid.apk"
echo "build-apk.sh: version $VERSION_NAME ($VERSION_CODE)"

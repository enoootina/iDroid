#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Local use only. Never upload private signing material to CI.
set -euo pipefail
umask 077
if [ "$#" != 4 ]; then
    echo "Usage: bash orbit-sign.sh unsigned.apk Orbit-release.p12 Orbit-recovery.txt output.apk" >&2
    exit 2
fi
: "${APKSIGNER_JAR:?Set APKSIGNER_JAR to the trusted Android SDK build-tools lib/apksigner.jar}"
cert=811c1c7363acc31424240ae0af3d01ca0ef1ae5215a44d19c8d899e8d687a8c2
test ! -e "$4" && test ! -L "$4" || exit 1
got=$(keytool -exportcert -alias orbit -keystore "$2" -storepass:file "$3" | sha256sum | cut -d' ' -f1)
[ "$got" = "$cert" ] || { echo "Wrong signing key"; exit 1; }
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
java -jar "$APKSIGNER_JAR" sign --ks "$2" --ks-key-alias orbit --ks-pass "file:$3" --v4-signing-enabled false --out "$dir/signed.apk" "$1"
java -jar "$APKSIGNER_JAR" verify --verbose --print-certs "$dir/signed.apk" > "$dir/check"
grep -Fx "Number of signers: 1" "$dir/check"
grep -F "certificate SHA-256 digest: $cert" "$dir/check"
grep -E '^Verified using v[23] scheme .*: true' "$dir/check"
cp -n "$dir/signed.apk" "$4"
cmp "$4" "$dir/signed.apk"
sha256sum "$4"

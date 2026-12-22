#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run once on your own machine with gh authenticated. Reuse an existing backup.
set -euo pipefail
set +x
umask 077
repo=enoootina/iDroid
dir="$HOME/.idroid-signing"
key="$dir/macos-account.p12"
gh auth status --hostname github.com >/dev/null
mkdir -p "$dir"
chmod 700 "$dir"
if [[ ! -f "$key" ]]; then
    existing=$(gh secret list --repo "$repo" --json name --jq '.[].name')
    if grep -qx IDROID_MACOS_SIGNING <<<"$existing"; then
        echo "Secret already exists. Restore the original .p12 backup first." >&2
        exit 1
    fi
fi
read -rsp 'Local backup password (16+ characters): ' PASS
echo
[[ ${#PASS} -ge 16 ]] || exit 1
export PASS
trap 'unset PASS' EXIT
if [[ ! -f "$key" ]]; then
    read -rsp 'Repeat password: ' confirmation
    echo
    [[ "$confirmation" == "$PASS" ]] || exit 1
    unset confirmation
    keytool -genkeypair -storetype PKCS12 -keystore "$key" -alias idroid -keyalg RSA -keysize 3072 -validity 12000 -dname 'CN=iDroid macOS local builds' -storepass:env PASS -keypass:env PASS
fi
keytool -exportcert -alias idroid -keystore "$key" -storepass:env PASS | openssl dgst -sha256
# One atomic secret. No private material in command arguments, output or git.
{ printf '%s\n' "$PASS"; openssl base64 -A -in "$key"; } | env -u PASS gh secret set IDROID_MACOS_SIGNING --repo "$repo"
echo "Back up $key and its password separately. Never commit them."

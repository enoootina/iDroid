#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# One GUI session only. Load the original Apple agents, without editing the OS.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo "Run without sudo in the iDroid macOS Terminal." >&2
    exit 1
fi
domain="gui/$uid"
launchctl print "$domain" >/dev/null 2>&1 || { echo "GUI domain unavailable"; exit 1; }
failed=0
for short in commerce amsengagementd; do
    label=com.apple.$short
    target="$domain/$label"
    if launchctl print "$target" >/dev/null 2>&1; then
        echo "$label already registered"
        continue
    fi
    plist="/System/Library/LaunchAgents.orig/$label.plist"
    if [ ! -f "$plist" ] || [ -L "$plist" ] ||
       [ "$(plutil -extract Label raw -o - "$plist" 2>/dev/null)" != "$label" ]; then
        echo "$label original plist missing or mismatched"
        failed=1
        continue
    fi
    if launchctl bootstrap "$domain" "$plist" && launchctl print "$target" >/dev/null 2>&1; then
        echo "$label registered"
    else
        echo "$label unavailable"
        failed=1
    fi
done
for name in amsaccountsd appstoreagent jetpackassetd; do
    if launchctl print "$domain/com.apple.$name" >/dev/null 2>&1; then
        echo "$name visible"
    else
        echo "$name not visible in GUI"
    fi
done
echo "Reopen App Store. No password or sign-out required."
exit "$failed"

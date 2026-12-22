#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# User-session helper for iDroid macOS. No privileged operations or account data.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo 'Run in iDroid macOS Terminal without sudo.'
    exit 1
fi
job=dev.idroid.store-login
domain=gui/$uid
dir="$HOME/Library/LaunchAgents"
dest="$dir/$job.plist"
launchctl print "$domain" >/dev/null 2>&1 || { echo "GUI unavailable"; exit 1; }
if [ -L "$dest" ] || { [ -e "$dest" ] && ! grep -Fq '<!-- iDroid Store login v1 -->' "$dest"; }; then
    echo "Unrecognized file, left unchanged"
    exit 1
fi
case "${1:-install}" in
    remove)
        if [ -f "$dest" ]; then
            if launchctl print "$domain/$job" >/dev/null 2>&1; then
                launchctl bootout "$domain/$job" || exit 1
            fi
            rm "$dest"
        fi
        echo 'Autostart removed. Current Store services left unchanged.'
        exit 0 ;;
    status)
        if [ -f "$dest" ]; then echo "Login file present"; else echo "Login file absent"; fi
        for label in "$job" com.apple.commerce com.apple.amsengagementd; do
            if launchctl print "$domain/$label" >/dev/null 2>&1; then
                echo "$label registered"
            else
                echo "$label not visible"
            fi
        done
        exit 0 ;;
    install) ;;
    *) exit 2 ;;
esac
mkdir -p "$dir"
tmp=$(mktemp "$dir/.store.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- iDroid Store login v1 -->
<plist version="1.0"><dict>
<key>Label</key><string>dev.idroid.store-login</string>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array>
<string>/bin/sh</string><string>-c</string>
<string>
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
domain=gui/$(id -u)
for delay in 0 2 5; do
    sleep "$delay"
    missing=0
    for short in commerce amsengagementd; do
        label=com.apple.$short
        target=$domain/$label
        if launchctl print "$target" >/dev/null 2>&amp;1; then continue; fi
        src=/System/Library/LaunchAgents.orig/$label.plist
        if [ -f "$src" ] &amp;&amp; [ ! -L "$src" ] &amp;&amp; [ "$(plutil -extract Label raw -o - "$src" 2>/dev/null)" = "$label" ]; then
            launchctl bootstrap "$domain" "$src" || :
        fi
        launchctl print "$target" >/dev/null 2>&amp;1 || missing=1
    done
    if [ "$missing" = 0 ]; then exit 0; fi
done
exit 1
</string></array>
</dict></plist>
PLIST
plutil -lint "$tmp" >/dev/null
if [ -f "$dest" ]; then
    cmp -s "$tmp" "$dest" || { echo "Different helper installed, left unchanged"; exit 1; }
else
    mv -n "$tmp" "$dest" || exit 1
    [ ! -e "$tmp" ] || exit 1
fi
if ! launchctl print "$domain/$job" >/dev/null 2>&1; then
    launchctl bootstrap "$domain" "$dest" || { echo "Login job registration failed"; exit 1; }
else
    launchctl kickstart "$domain/$job" || :
fi
for tick in 1 2 3 4 5 6 7 8 9 10; do
    if launchctl print "$domain/com.apple.commerce" >/dev/null 2>&1 &&
       launchctl print "$domain/com.apple.amsengagementd" >/dev/null 2>&1; then
        echo 'Installed. Both Store services registered.'
        exit 0
    fi
    sleep 1
done
echo 'Login file installed, services not confirmed. Run status.'
exit 1

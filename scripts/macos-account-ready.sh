#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Optional iDroid macOS login experiment. Never read credentials or change Apple jobs.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo 'Only for iDroid macOS, without sudo.'
    exit 1
fi
job=dev.idroid.account-ready
domain=gui/$uid
dir="$HOME/Library/LaunchAgents"
dest="$dir/$job.plist"
launchctl print "$domain" >/dev/null 2>&1 || exit 1
[ ! -L "$dir" ] && [ ! -L "$dest" ] || exit 1
mkdir -p "$dir"
tmp=$(mktemp "$dir/.ready.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>dev.idroid.account-ready</string>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array>
<string>/bin/sh</string><string>-c</string>
<string>
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
domain=gui/$(id -u)
ready=0
for delay in 0 2 3 5 10 10 15 15; do
    sleep "$delay"
    launchctl print "$domain/com.apple.commerce" >/dev/null 2>&amp;1 || continue
    launchctl print "$domain/com.apple.amsengagementd" >/dev/null 2>&amp;1 || continue
    printf 'show State:/Network/Interface/en0/IPv4\n' | scutil | grep -Eq '^[[:space:]]*[0-9]+ : [0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$' || continue
    printf 'show State:/Network/Interface/en0/LinkQuality\n' | scutil | awk '$1=="LinkQuality" &amp;&amp; $2==":" &amp;&amp; $3~/^[0-9]+$/ &amp;&amp; $3>0 {ok=1} END{exit !ok}' || continue
    ready=1
    break
done
[ "$ready" = 1 ] || exit 20
result=0
for name in accountsd akd appleaccountd amsaccountsd; do
    target="$domain/com.apple.$name"
    state=$(launchctl print "$target" 2>/dev/null) || { result=21; continue; }
    printf '%s\n' "$state" | grep -Eq '^[[:space:]]*pid = [1-9][0-9]*' &amp;&amp; continue
    launchctl kickstart "$target" >/dev/null 2>&amp;1 || result=22
done
exit "$result"
</string></array>
</dict></plist>
PLIST
plutil -lint "$tmp" >/dev/null
if [ -e "$dest" ]; then
    [ -f "$dest" ] && cmp -s "$tmp" "$dest" || { echo 'Different file, left unchanged'; exit 1; }
fi
loaded() { launchctl print "$domain/$job" >/dev/null 2>&1; }
case "${1:-install}" in
    remove)
        [ -f "$dest" ] || exit 0
        if loaded; then launchctl bootout "$domain/$job" || exit 1; fi
        rm "$dest"
        echo 'Removed only account-ready.'
        exit 0 ;;
    status) ;;
    install)
        if [ ! -f "$dest" ]; then
            if loaded; then echo 'Name in use'; exit 1; fi
            mv -n "$tmp" "$dest"
            [ ! -e "$tmp" ] || exit 1
        fi
        if ! loaded; then
            launchctl bootstrap "$domain" "$dest" || { echo 'Bootstrap failed. Use remove.'; exit 1; }
        fi ;;
    *) exit 2 ;;
esac
loaded || { echo 'Not loaded'; exit 1; }
for delay in 0 1 2 4 5 10 10 15 15 5; do
    sleep "$delay"
    code=$(launchctl print "$domain/$job" | awk '/last exit code = [0-9]+$/ {print $NF; exit}')
    case "$code" in
        0) echo 'Ready. Start requests accepted or already running. Account and downloads unverified.'; exit 0 ;;
        20) echo 'Waiting failed: check Store agents, en0 IPv4 and LinkQuality.'; break ;;
        21) echo 'An account job is not visible in GUI.'; break ;;
        22) echo 'A start request was denied.'; break ;;
        '') ;;
        *) echo "Helper exited $code"; break ;;
    esac
done
sh /System/Library/xpc/idroid-account-check
exit 1

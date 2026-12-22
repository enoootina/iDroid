#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# One-session trial of the original user agent only. No account or keychain commands.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo "Use iDroid macOS Terminal without sudo."
    exit 1
fi
domain=gui/$uid
label=com.apple.ctkd
src=/System/Library/LaunchAgents.orig/$label.plist
launchctl print "$domain" >/dev/null 2>&1 || exit 1
if pgrep -u "$uid" -x 'App Store' >/dev/null 2>&1; then
    echo 'Quit App Store with Command-Q first.'
    exit 1
else
    [ "$?" = 1 ] || exit 1
fi
if ! launchctl print "$domain/$label" >/dev/null 2>&1; then
    if [ ! -f "$src" ] || [ -L "$src" ] ||
       [ "$(plutil -extract Label raw -o - "$src" 2>/dev/null)" != "$label" ]; then
        echo 'Original ctkd user agent missing or mismatched. Stopped.'
        exit 1
    fi
    launchctl bootstrap "$domain" "$src" || exit 1
    launchctl print "$domain/$label" >/dev/null 2>&1 || exit 1
    echo 'ctkd registered for current user session.'
else
    echo 'ctkd already registered.'
fi
snapshot() {
    date '+%H:%M:%S'
    launchctl print "$domain/$label" 2>/dev/null | awk '
        $1=="runs" && $2=="=" && $3~/^[0-9]+$/ {runs=$3}
        $1=="pid" && $2=="=" && $3~/^[0-9]+$/ {pid=$3}
        $1=="last" && $2=="exit" && $3=="code" && $5~/^-?[0-9]+$/ {code=$5}
        END {print "ctkd runs=" (length(runs)?runs:"?"),"pid=" (pid?pid:"-"),"last_exit=" (length(code)?code:"?")}'
    for path in /Applications/Pages*.app /Applications/Pages*.appdownload; do
        [ -d "$path" ] || continue
        du -sk "$path" 2>/dev/null | awk '$1~/^[0-9]+$/ {print "Pages local KiB=" $1}'
    done
}
sleep 3
snapshot
open -a 'App Store'
echo 'Try Pages once now if idle. No password. Checking for 75 seconds.'
sleep 15
snapshot
sleep 30
snapshot
sleep 30
snapshot
echo 'Done. Agent registration alone does not confirm a download.'

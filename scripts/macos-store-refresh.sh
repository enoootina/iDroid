#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# One-shot refresh after restoring Apple user agents. Run with App Store closed.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo 'Use iDroid macOS Terminal without sudo.'
    exit 1
fi
domain=gui/$uid
check_closed() {
    if pgrep -u "$uid" -x 'App Store' >/dev/null 2>&1; then
        echo 'Quit App Store with Command-Q first.'
        exit 1
    else
        [ "$?" = 1 ] || { echo 'Cannot check App Store state.'; exit 1; }
    fi
}
check_closed
for name in commerce amsengagementd; do
    launchctl print "$domain/com.apple.$name" >/dev/null 2>&1 || {
        echo "$name unavailable. No restart."
        exit 1
    }
done
# Probe only unauthenticated HTTPS root paths. A 4xx still establishes HTTP reachability.
for host in apps.apple.com buy.itunes.apple.com osxapps.itunes.apple.com; do
    rc=0
    code=$(curl -q -sI --connect-timeout 4 --max-time 7 -o /dev/null -w '%{http_code}' "https://$host/" 2>/dev/null) || rc=$?
    case "$code" in [0-9][0-9][0-9]) ;; *) code=unknown ;; esac
    echo "$host curl=$rc HTTP=$code"
done
check_closed
# Only target jobs in this user's GUI domain. Never kill system jobs or account services.
for name in appstoreagent appstored; do
    target="$domain/com.apple.$name"
    getpid() {
        launchctl print "$target" 2>/dev/null | awk '$1=="pid" && $2=="=" && $3~/^[0-9]+$/ {print $3;exit}'
    }
    old=$(getpid)
    if [ -z "$old" ]; then echo "$name no active GUI job"; continue; fi
    owner=$(ps -p "$old" -o uid= 2>/dev/null | awk 'NR==1 {print $1}')
    if [ "$owner" != "$uid" ]; then echo "$name owner mismatch or unknown, skipped"; continue; fi
    if ! launchctl kill SIGTERM "$target" 2>/dev/null; then
        echo "$name termination refused"
        continue
    fi
    for tick in 1 2 3 4 5; do
        sleep 1
        [ "$(getpid)" = "$old" ] || break
    done
    if [ "$(getpid)" = "$old" ]; then
        echo "$name still active, no forced termination"
    elif launchctl kickstart "$target" 2>/dev/null; then
        new=$(getpid)
        if [ -n "$new" ] && [ "$new" != "$old" ]; then
            echo "$name restarted"
        else
            echo "$name restart unconfirmed"
        fi
    else
        echo "$name waiting for on-demand launch"
    fi
done
open -a 'App Store'
sleep 4
ps -axo comm= | awk -F/ '$NF~/^(appstored|appstoreagent|commerce|App Store|storekitagent)$/ {a[$NF]=1} END {printf "Visible:";for(n in a) printf " %s",n;print ""}'

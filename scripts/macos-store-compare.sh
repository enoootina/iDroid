#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Compare launchd job run counters without reading account data or changing jobs.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo 'Use iDroid macOS Terminal without sudo.'
    exit 1
fi
snapshot() {
    launchctl print system/com.apple.mobileactivationd 2>/dev/null | awk '
        $1=="runs" && $2=="=" && $3~/^[0-9]+$/ && !seen++ {print $3; exit}'
}
count() {
    value=$(snapshot)
    if [ -z "$value" ]; then
        echo 'No readable mobileactivationd run counter. Stopping.' >&2
        exit 1
    fi
    echo "$value"
}
window() {
    for tick in 1 2 3 4; do
        sleep 5
        now=$(count) || return 1
        if [ "$now" -lt "$last" ]; then
            echo 'Counter reset. Comparison invalid.'
            return 1
        fi
        printf ' +%s' "$((now-last))"
        last=$now
    done
    echo
}
for app in 'Music' 'TV' 'App Store'; do
    if pgrep -x "$app" >/dev/null 2>&1; then
        echo "Close $app using Command-Q, then run again."
        exit 1
    fi
done
start=$(count)
last=$start
printf 'Idle 20s, initial runs=%s:' "$start"
window
idle=$last
echo 'Opening App Store. Leave it on the catalog for 20s.'
open -a 'App Store' || exit 1
window
catalog=$last
echo 'Click Sign In now. Leave the form open for 20s. Do not enter credentials.'
window
printf 'New runs per 20s: idle=%s catalog=%s form=%s\n' "$((idle-start))" "$((catalog-idle))" "$((last-catalog))"
launchctl print system/com.apple.mobileactivationd 2>/dev/null | awk '
    $1=="last" && $2=="exit" && $3=="code" && $5~/^-?[0-9]+$/ {print "last exit code:",$5; exit}
    $1=="last" && $2=="terminating" && $3=="signal" && $5~/^[A-Z0-9]+$/ {print "last signal:",$5; exit}'

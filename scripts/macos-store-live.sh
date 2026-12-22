#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only stream. No raw messages or credentials written to disk or terminal.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
if [ "$(id -u)" = 0 ] || [ "$(uname -s)" != Darwin ]; then
    echo "Use the guest macOS Terminal, without sudo."
    exit 1
fi
if launchctl print system/com.apple.logd >/dev/null 2>&1; then
    echo "logd registered"
else
    echo "logd not visible"
fi
predicate='process IN {"App Store","AppStore","appstoreagent","appstored","amsaccountsd","accountsd","akd","itunescloudd","storeaccountd","commerce","amsengagementd","StoreAccountService","storekitagent","secd","securityd","AppleAccountAuthAgent"} OR subsystem BEGINSWITH "com.apple.AppleMediaServices" OR subsystem BEGINSWITH "com.apple.AppStore" OR process == "logger"'
capture() {
    /usr/bin/log stream --style compact --level info --predicate "$predicate" 2>/dev/null &
    pid=$!
    stop() {
        kill -INT "$pid" 2>/dev/null || :
        sleep 1
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    }
    trap stop EXIT
    trap 'exit 1' HUP TERM INT
    sleep 2
    if ! kill -0 "$pid" 2>/dev/null; then
        echo 'Stream unavailable. Do not retry sign-in.' >&2
        return
    fi
    logger -t idroid-store 'idroid-store-live-marker' 2>/dev/null || :
    echo "READY - try App Store once, then return and press Enter." >&2
    read -r ignored || :
    if ! kill -0 "$pid" 2>/dev/null; then echo 'Stream stopped early.' >&2; fi
}
capture | awk '
/idroid-store-live-marker/ {marker=1; next}
/^[0-9][0-9][0-9][0-9]-/ {rows++}
/App Store|AppStore|appstoreagent|appstored|amsaccountsd|AppleMediaServices/ {store++}
/failed lookup|No such process|connection invalidated|Connection interrupted/ {ipc++}
/[Kk]eychain|SecItem|errSec/ && /[Ee]rror|[Ff]ail|errSec/ {kc++}
/[Nn]ot entitled|[Mm]issing entitlement|[Pp]ermission denied/ {denied++}
/[Uu]nable to save|[Ff]ailed to save|[Ff]ailed to persist/ {save++}
{
    line=$0
    while (match(line, /(AMSErrorDomain|ASDErrorDomain|AKAuthenticationError|AKAnisetteError|ACErrorDomain|NSURLErrorDomain|NSOSStatusErrorDomain|NSCocoaErrorDomain|SKErrorDomain|SSErrorDomain|ASDError|AKAuthenticationErrorDomain|kCFErrorDomainCFNetwork) Code=-?[0-9]+/)) {
        pair=substr(line,RSTART,RLENGTH)
        line=substr(line,RSTART+RLENGTH)
        split(pair, parts, "=")
        if (length(parts[2]) <= 7 && (pair in counts || n < 12)) {
            if (!(pair in counts)) n++
            counts[pair]++
        }
    }
}
END {
    printf "marker=%d rows=%d store=%d\n",marker,rows,store
    printf "IPC=%d keychain=%d permission=%d save=%d\n",ipc,kc,denied,save
    for (pair in counts) print pair, "count=" counts[pair]
    if (!store) print "No Store events; inconclusive"
}'

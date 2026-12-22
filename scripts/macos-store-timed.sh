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
# Close our own stream explicitly. No interactive stdin or unbounded wait.
capture() {
    /usr/bin/log stream --style compact --level info --predicate "$predicate" </dev/null 2>/dev/null &
    pid=$!
    stop() {
        kill -TERM "$pid" 2>/dev/null || return 0
        sleep 1
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || :
        fi
    }
    trap 'stop; exit 1' HUP TERM INT
    echo "20s: Open App Store, click Sign In, leave the form open. No password." >&2
    for remaining in 15 10 5 0; do
        sleep 5
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Stream stopped early" >&2
            break
        fi
        echo "$remaining s" >&2
    done
    stop
    trap - HUP TERM INT
    echo "Reading summary..." >&2
}
capture | awk '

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
    printf "rows=%d store=%d\n",rows,store
    printf "IPC=%d keychain=%d permission=%d save=%d\n",ipc,kc,denied,save
    for (pair in counts) print pair, "count=" counts[pair]
    if (!store) print "No Store events; inconclusive"
}'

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
# Use the actual process owner and Apple executable, independent of job labels.
store_pid() {
    ps -axww -o uid=,pid=,comm= | awk -v u="$uid" -v n="$1" '
    $1==u && $2~/^[0-9]+$/ && $2>1 {
        pid=$2
        sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, "")
        if ($0 == "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/" n ||
             $0 == "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Versions/A/Support/" n) {
            found=pid; count++
        }
    }
    END {if(count==1) print found; else if(count>1) print "multiple"}'
}
agent=$(store_pid appstoreagent)
daemon=$(store_pid appstored)
case "$agent" in ''|multiple) echo "No unique user appstoreagent. No changes."; exit 1 ;; esac
stop_user_job() {
    case "$2" in ''|multiple) echo "$1 no unique user process, skipped"; return ;; esac
    check_closed
    if [ "$(store_pid "$1")" != "$2" ]; then echo "$1 changed before refresh, skipped"; return; fi
    if ! kill -TERM "$2" 2>/dev/null; then echo "$1 TERM refused"; return; fi
    for tick in 1 2 3 4 5; do
        sleep 1
        if [ "$(store_pid "$1")" != "$2" ]; then return; fi
    done
    echo "$1 still active, no forced termination"
}
stop_user_job appstoreagent "$agent"
stop_user_job appstored "$daemon"
# Normal GUI demand restarts the jobs. Only a different, validated PID counts.
open -a 'App Store'
for tick in 1 2 3 4 5 6 7 8; do
    sleep 1
    now=$(store_pid appstoreagent)
    other=$(store_pid appstored)
    if [ -n "$now" ] && [ "$now" != "$agent" ] && [ -n "$other" ]; then break; fi
done
report() {
    case "$2" in ''|multiple) echo "$1 not targeted"; return ;; esac
    case "$3" in ''|multiple) echo "$1 restart unconfirmed"; return 1 ;; esac
    if [ "$2" = "$3" ]; then echo "$1 unchanged PID=$2"; return 1; fi
    echo "$1 restarted PID=$2 -> $3"
}
rc=0
report appstoreagent "$agent" "$now" || rc=1
report appstored "$daemon" "$other" || rc=1
exit "$rc"

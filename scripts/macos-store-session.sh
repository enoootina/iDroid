#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only. Emit fixed service names, counts and numeric error codes only.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ]; then
    echo 'Run in macOS Terminal without sudo.'
    exit 1
fi
for name in amsaccountsd accountsd akd appstoreagent appstored commerce amsengagementd itunescloudd securityd; do
    visible=no
    for domain in "gui/$uid" "user/$uid" system; do
        if launchctl print "$domain/com.apple.$name" >/dev/null 2>&1; then
            visible=yes
            break
        fi
    done
    printf '%s visible=%s\n' "$name" "$visible"
done
predicate='process IN {"App Store","AppStore","appstoreagent","appstored","amsaccountsd","accountsd","akd","itunescloudd","storeaccountd","commerce","amsengagementd"}'
(/usr/bin/log show --last 15m --info --style compact --predicate "$predicate" 2>/dev/null && printf '\n__done__\n') |
awk '
/^__done__$/ {complete=1; next}
/failed lookup|No such process|connection invalidated|Connection interrupted/ {ipc++}
/[Kk]eychain|SecItem|errSec/ && /[Ee]rror|[Ff]ail|errSec/ {kc++}
{
    line=$0
    while (match(line, /(AMSErrorDomain|ASDErrorDomain|AKAuthenticationError|AKAnisetteError|ACErrorDomain|NSURLErrorDomain|NSOSStatusErrorDomain|NSCocoaErrorDomain|SKErrorDomain|SSErrorDomain) Code=-?[0-9]+/)) {
        pair=substr(line,RSTART,RLENGTH)
        line=substr(line,RSTART+RLENGTH)
        split(pair, parts, "=")
        if (length(parts[2]) <= 7 && (pair in counts || n < 16)) {
            if (!(pair in counts)) n++
            counts[pair]++
        }
    }
}
END {
    if (!complete) {print "log unavailable"; exit}
    printf "15m: IPC=%d keychain=%d\n",ipc,kc
    for (pair in counts) print pair, "count=" counts[pair]
    if (!n) print "No matching error codes"
}'

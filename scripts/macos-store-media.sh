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
for short in commerce amsengagementd itunescloudd; do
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
echo "Reopen App Store and check Sign In. Return here and press Enter for diagnostics."
read -r ignored || exit 0
predicate='process IN {"App Store","AppStore","appstoreagent","appstored","amsaccountsd","accountsd","akd","itunescloudd","storeaccountd","commerce","amsengagementd","StoreAccountService","storeuid","storekitagent","AppleAccountAuthAgent","secd","securityd"}'
(/usr/bin/log show --last 5m --info --style compact --predicate "$predicate" 2>/dev/null && printf '\n__done__\n') |
awk '
/^__done__$/ {complete=1; next}
/^[0-9][0-9][0-9][0-9]-/ {records++}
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
    printf "5m: log rows=%d IPC=%d keychain=%d\n",records,ipc,kc
    for (pair in counts) print pair, "count=" counts[pair]
    if (!n) print "No matching codes; inconclusive"
}'

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Session-only compatibility trial for stock Apple approval agents.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo 'Use iDroid macOS Terminal without sudo.'
    exit 1
fi
domain=gui/$uid
launchctl print "$domain" >/dev/null 2>&1 || exit 1
if pgrep -u "$uid" -x 'App Store' >/dev/null 2>&1; then
    echo 'Quit App Store with Command-Q first.'
    exit 1
else
    [ "$?" = 1 ] || exit 1
fi
agents='askpermissiond AskPermissionUI'
for name in $agents; do
    label=com.apple.$name
    if launchctl print "$domain/$label" >/dev/null 2>&1; then
        echo "$name already registered"
        continue
    fi
    src=/System/Library/LaunchAgents.orig/$label.plist
    if [ ! -f "$src" ] || [ -L "$src" ] ||
       [ "$(plutil -extract Label raw -o - "$src" 2>/dev/null)" != "$label" ]; then
        echo "$name original missing or mismatched"
        continue
    fi
    if launchctl bootstrap "$domain" "$src" 2>/dev/null &&
       launchctl print "$domain/$label" >/dev/null 2>&1; then
        echo "$name registered this session"
    else
        echo "$name registration unconfirmed"
    fi
done
snapshot() {
    date '+%Y-%m-%d %H:%M:%S'
    for name in $agents; do
        launchctl print "$domain/com.apple.$name" 2>/dev/null | awk -v n="$name" '
        $1=="runs" && $2=="=" && $3~/^[0-9]+$/ {print n,"runs=" $3;found=1;exit}
        END {if(!found) print n,"runs=unknown"}'
    done
    launchctl print system/com.apple.appstored 2>/dev/null | awk '
    $1=="pid" && $2=="=" && $3~/^[0-9]+$/ {print "system appstored PID=" $3;found=1;exit}
    END {if(!found) print "system appstored PID unknown"}'
}
sleep 2
snapshot
open -a 'App Store'
echo 'Try Pages once now. No password. Checking again in 40 seconds.'
sleep 40
snapshot
echo 'Reading 24h Store history. Old events may be unrelated.'
pred='process IN {"appstored","appstoreagent","App Store","amsaccountsd","storekitagent","commerce","askpermissiond","AskPermissionUI","AMSUIPaymentViewService_macOS"} OR (process == "launchd" AND (eventMessage CONTAINS[c] "appstore" OR eventMessage CONTAINS[c] "askpermission"))'
(
    /usr/bin/log show --last 1d --info --style compact --predicate "$pred" 2>/dev/null &&
        printf '\n__complete__\n'
) | awk '
/^__complete__$/ {complete=1;next}
/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]/ {
    rows++
    last=substr($0,1,19)
    line=tolower($0)
    if(line~/failed lookup|no such process|could not connect to service|connection invalidated|service unavailable|connection interrupted|couldn.t communicate/) {
        what="other"
        if(line~/askpermission/) what="approval"
        else if(line~/fairplay/) what="FairPlay"
        else if(line~/itunescloud/) what="itunescloud"
        else if(line~/mobileactivation/) what="activation"
        else if(line~/storekit/) what="StoreKit"
        else if(line~/nsurlsession/) what="URLSession"
        else if(line~/commerce/) what="commerce"
        else if(line~/installd/) what="installer"
        else if(line~/appstored/) what="appstored"
        ipc[what]++; stamp[what]=last
    }
    while(match($0,/(AMSErrorDomain|ASDErrorDomain|ASDServerErrorDomain|AMSServerErrorDomain|SKErrorDomain|AKAuthenticationErrorDomain|NSURLErrorDomain|NSCocoaErrorDomain|NSPOSIXErrorDomain|NSOSStatusErrorDomain|PKInstallErrorDomain|IXErrorDomain|MIInstallerErrorDomain|SSErrorDomain|kCFErrorDomainCFNetwork) Code=-?[0-9]+/)) {
        code=substr($0,RSTART,RLENGTH)
        $0=substr($0,RSTART+RLENGTH)
        split(code,c,"=")
        if(length(c[2])<=7 && (code in hits || n<12)) {
            if(!(code in hits)) n++
            hits[code]++; when[code]=last
        }
    }
}
END {
    if(!complete) print "Log query failed or incomplete"
    printf "Store rows=%d newest=%s\n",rows,(rows?last:"unknown")
    for(k in ipc) print stamp[k],"IPC",k,ipc[k]
    for(k in hits) print when[k],k,hits[k]
    if(!rows) print "No usable history"
}'

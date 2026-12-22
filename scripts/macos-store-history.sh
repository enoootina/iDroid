#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read existing guest history only. No raw messages or personal fields leave awk.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
if [ "$(uname -s)" != Darwin ] || [ "$(id -u)" = 0 ]; then
    echo 'Use guest macOS Terminal without sudo.'
    exit 1
fi
echo 'Reading existing history (up to 90s). No action required.'
(
    /usr/bin/log show --style syslog --last 2h --info 2>&1 &
    pid=$!
    trap 'kill -TERM "$pid" 2>/dev/null || :; exit 1' INT TERM HUP
    tick=0
    while [ "$tick" -lt 45 ]; do
        tick=$((tick+1))
        kill -0 "$pid" 2>/dev/null || break
        sleep 2
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || :
        printf '\n__timeout__\n'
        sleep 1
        kill -KILL "$pid" 2>/dev/null || :
    fi
    if wait "$pid"; then printf '\n__done__\n'; else printf '\n__failed__\n'; fi
) | awk '
/^__timeout__$/ {timeout=1; next}
/^__done__$/ {done=1; next}
/^__failed__$/ {failed=1; next}
{
    lines++
    line=tolower($0)
    if(line~/^log:.*(permission denied|not permitted|access denied)/) denied=1
    time="?"
    if(match($0,/[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) {
        time=substr($0,RSTART,8)
        dated++
        newest=time
    }
    if(line~/launchd\[|kernel\[|logd\[|windowserver\[/) control++
    if(line!~/appstored|appstoreagent|app store\[|com[.]apple[.]appstore|applemediaservices|amsaccountsd|amsuipayment|storekitagent|storedownloadd|storeassetd|commerce\[|askpermission|itunesstored/) next
    store++
    if(time!="?") latest=time
    if(line~/fail|error|denied|timed? out|no such process|not entitled|invalidated|unavailable|not permitted|could not/) {
        key="other"
        if(line~/failed lookup|no such process|xpc.*invalidated/) key="IPC"
        else if(line~/not entitled|permission denied|not permitted/) key="permissions"
        else if(line~/nsurlerror|cfnetwork|timed? out/) key="network"
        else if(line~/keychain|secitem/) key="keychain"
        else if(line~/fairplay/) key="FairPlay"
        else if(line~/purchase|transaction/) key="purchase"
        else if(line~/install/) key="install"
        else if(line~/download/) key="download"
        total[key]++; seen[key]=time
    }
    while(match($0,/(AMSErrorDomain|ASDErrorDomain|ASDServerErrorDomain|AMSServerErrorDomain|SKErrorDomain|AKAuthenticationErrorDomain|NSURLErrorDomain|NSCocoaErrorDomain|NSPOSIXErrorDomain|NSOSStatusErrorDomain|PKInstallErrorDomain|IXErrorDomain|MIInstallerErrorDomain|SSErrorDomain|kCFErrorDomainCFNetwork)[ ,:]+[Cc]ode[ =:]+-?[0-9]+/)) {
        pair=substr($0,RSTART,RLENGTH)
        $0=substr($0,RSTART+RLENGTH)
        if(match(pair,/-?[0-9]+$/) && RLENGTH<=7) {
            number=substr(pair,RSTART,RLENGTH)
            sub(/[ ,:].*/,"",pair)
            k=pair " " number
            if(k in codes || n<12) {
                if(!(k in codes)) n++
                codes[k]++; at[k]=time
            }
        }
    }
}
END {
    print "query=" (timeout?"partial":(failed||!done?"failed":"complete")), "access_error=" (denied+0)
    printf "lines=%d timed=%d control=%d latest=%s\n",lines,dated,control,(newest?newest:"?")
    printf "Store matches=%d latest=%s\n",store,(latest?latest:"?")
    for(k in total) print seen[k],k,total[k]
    for(k in codes) print at[k],k,codes[k]
}'

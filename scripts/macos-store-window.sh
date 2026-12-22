#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read local guest logs around a known action. Only emit fixed labels, times and codes.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
if [ "$(uname -s)" != Darwin ] || [ "$(id -u)" = 0 ]; then
    echo 'Use guest macOS Terminal without sudo.'
    exit 1
fi
case "${1-} ${2-} ${3-}" in
    ????-??-??\ ??:??:??\ ??:??:??) ;;
    *) echo 'Usage: sh window.sh YYYY-MM-DD HH:MM:SS HH:MM:SS'; exit 2 ;;
esac
case "$1$2$3" in *[!0-9:-]*) exit 2 ;; esac
echo "Local history $1 $2 to $3"
(
    /usr/bin/log show --style syslog --timezone local --start "$1 $2" --end "$1 $3" --info 2>&1 &
    pid=$!
    trap 'kill -TERM "$pid" 2>/dev/null || :; exit 1' INT TERM HUP
    tick=0
    while [ "$tick" -lt 30 ]; do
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
) | awk -v start="$1 $2" -v stop="$1 $3" '
function emit(group, key) {
    key=who " " group
    if(!(key in counts)) {
        if(num>=80) {dropped++;return}
        order[++num]=key
        since[key]=t
    }
    counts[key]++; untilTime[key]=t
}
BEGIN {
    n=split("appstoreagent appstored amsaccountsd amsuipaymentviewservice_macos storekitagent commerce nsurlsessiond itunesstored storedownloadd installd launchd akd accountsd amsengagementd itunescloudd securityd storeassetd",proc)
    proc[++n]="app store"
    m=split("fairplaydeviceidentityd fairplayd itunescloudd mobileactivationd askpermissiond amsengagementd amsaccountsd commerce appstoreagent appstored storekitagent nsurlsessiond storedownloadd storeassetd mobileassetd dasd installd akd accountsd securityd appstoredaemon",svc)
    h=split("purchase download install auth account bag network keychain anisette receipt payment storefront license transaction timeout cancel permission entitlement sandbox token signature unavailable",hint)
}
/^__timeout__$/ {timeout=1; next}
/^__done__$/ {done=1; next}
/^__failed__$/ {failed=1; next}
{
    stamp=substr($0,1,19)
    if(stamp<start || stamp>stop || substr(stamp,14,1)!=":" || substr(stamp,17,1)!=":") next
    t=substr(stamp,12,8)
    if(t~/[^0-9:]/) next
    if(!rows++) first=t
    last=t
    l=tolower($0)
    page=(l~/com[.]apple[.]iwork[.]pages|(^|[^0-9])(409201541|361309726)([^0-9]|$)|pages[.]app/)
    if(!page && l!~/appstored|appstoreagent|app store[(\[]|com[.]apple[.]appstore|applemediaservices|amsaccountsd|amsuipayment|storekitagent|storedownloadd|storeassetd|commerce[(\[]|askpermission|itunesstored|amserrordomain|asderrordomain/) next
    store++
    who="other"
    head=substr(l,1,200)
    if(match(head,/\[[0-9]+(:[^]]+)?\]/)) {
        prefix=substr(head,1,RSTART-1)
        sub(/\([^()]*\)[[:space:]]*$/, "", prefix)
        for(i=1;i<=n;i++) if(prefix~("(^|[ /])" proc[i] "[[:space:]]*$")) {who=proc[i];break}
    }
    if(who=="appstoreagent") agent++
    if(who=="appstored") daemon++
    if(page) {pages++;who="Pages/" who}
    ctx=""
    for(i=1;i<=h;i++) if(index(l,hint[i]) && length(ctx)<30) ctx=ctx "+" hint[i]
    if(page) emit("item" ctx)
    if(l~/failed lookup|no such process|connection.*invalidated|code[ =:]+4099|xpc.*interrupt/) {
        target="?"
        for(i=1;i<=m;i++) if(index(l,"com.apple." svc[i]) || index(l,"com.apple.xpc." svc[i])) {target=svc[i];break}
        if(l~/failed lookup|no such process/) emit("lookup mention=" target)
        else emit("IPC mention=" target)
    }
    if((who=="appstored" || who=="appstoreagent") && l~/purchase|download|transaction/ && l~/failed|denied|timed out|not permitted|could not|unavailable|cancelled/) emit("issue" ctx)
    while(match($0,/(AMSErrorDomain|ASDErrorDomain|ASDServerErrorDomain|AMSServerErrorDomain|SKErrorDomain|AKAuthenticationErrorDomain|NSURLErrorDomain|NSCocoaErrorDomain|NSPOSIXErrorDomain|NSOSStatusErrorDomain|PKInstallErrorDomain|IXErrorDomain|MIInstallerErrorDomain|SSErrorDomain|kCFErrorDomainCFNetwork)[ ,:]+[Cc]ode[ =:]+-?[0-9]+/)) {
        pair=substr($0,RSTART,RLENGTH)
        $0=substr($0,RSTART+RLENGTH)
        if(match(pair,/-?[0-9]+$/) && RLENGTH<=7) {
            number=substr(pair,RSTART,RLENGTH)
            sub(/[ ,:].*/,"",pair)
            emit(pair " " number " " ctx)
        }
    }
}
END {
    print "query=" (timeout?"partial":(failed||!done?"failed":"complete"))
    printf "rows=%d %s..%s store=%d Pages=%d agent=%d daemon=%d\n",rows,first,last,store,pages,agent,daemon
    for(pass=0;pass<3;pass++) for(j=1;j<=num;j++) {
        key=order[j]
        rank=(key~/^Pages\//?0:(key~/lookup|issue|Domain/?1:2))
        if(rank==pass && shown++<25) print since[key],untilTime[key],key,"x" counts[key]
    }
    if(shown>25 || dropped) print "Some groups omitted"
}'

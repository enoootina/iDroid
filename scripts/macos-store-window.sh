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
BEGIN {
    n=split("appstoreagent appstored amsaccountsd amsuipaymentviewservice_macos storekitagent commerce nsurlsessiond itunesstored storedownloadd installd launchd",procs)
    m=split("fairplaydeviceidentityd fairplayd itunescloudd mobileactivationd askpermissiond amsengagementd amsaccountsd commerce appstoreagent appstored storekitagent nsurlsessiond storedownloadd storeassetd mobileassetd dasd installd akd accountsd securityd",svc)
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
    if(l!~/appstored|appstoreagent|app store\[|com[.]apple[.]appstore|applemediaservices|amsaccountsd|amsuipayment|storekitagent|storedownloadd|storeassetd|commerce\[|askpermission|itunesstored|com[.]apple[.]iwork[.]pages|409201541/) next
    store++
    who="other"
    for(i=1;i<=n;i++) if(index(l,procs[i] "[")) {who=procs[i];break}
    if(index(l,"app store[")) who="Store"
    if(l~/com[.]apple[.]iwork[.]pages|409201541|pages[.]app/) {pages++;who="Pages/" who}
    if(l~/appstoreagent\[1529\]/) agent++
    if(l~/appstored\[307\]/) daemon++
    if(l~/failed lookup|no such process|connection.*invalidated|code[ =:]+4099|xpc.*interrupt/) {
        target="unknown"
        for(i=1;i<=m;i++) if(index(l,"com.apple." svc[i])) {target=svc[i];break}
        k=who " IPC mention=" target
        if(k in ipc || a<8) {
            if(!(k in ipc)) a++
            ipc[k]++; recent[k]=t
        }
    }
    while(match($0,/(AMSErrorDomain|ASDErrorDomain|ASDServerErrorDomain|AMSServerErrorDomain|SKErrorDomain|AKAuthenticationErrorDomain|NSURLErrorDomain|NSCocoaErrorDomain|NSPOSIXErrorDomain|NSOSStatusErrorDomain|PKInstallErrorDomain|IXErrorDomain|MIInstallerErrorDomain|SSErrorDomain|kCFErrorDomainCFNetwork)[ ,:]+[Cc]ode[ =:]+-?[0-9]+/)) {
        pair=substr($0,RSTART,RLENGTH)
        $0=substr($0,RSTART+RLENGTH)
        if(match(pair,/-?[0-9]+$/) && RLENGTH<=7) {
            number=substr(pair,RSTART,RLENGTH)
            sub(/[ ,:].*/,"",pair)
            k=who " " pair " " number
            if(k in codes || b<14) {
                if(!(k in codes)) b++
                codes[k]++; at[k]=t
            }
        }
    }
}
END {
    print "query=" (timeout?"partial":(failed||!done?"failed":"complete"))
    printf "window rows=%d first=%s last=%s\n",rows,first,last
    printf "store=%d Pages=%d agent1529=%d daemon307=%d\n",store,pages,agent,daemon
    for(k in ipc) print recent[k],k,ipc[k]
    for(k in codes) print at[k],k,codes[k]
}'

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
function source(s, i) {
    for(i=1;i<=np;i++) if(index(s,p[i] "[") || index(s,p[i] "(") || index(s,p[i] ":")) return p[i]
    return "?"
}
function add(k) {
    if(!(k in hits)) {
        if(num>=120) {extra++;return}
        keys[++num]=k; first[k]=t
    }
    hits[k]++; last[k]=t
}
BEGIN {
    np=split("appstoreagent appstored amsaccountsd amsuipaymentviewservice_macos storekitagent commerce nsurlsessiond itunesstored storedownloadd installd launchd akd accountsd amsengagementd itunescloudd securityd storeassetd",p)
    p[++np]="app store"
    nh=split("request purchase download install queue enqueue pending waiting start complete cancel fail error invalid denied missing notfound unavailable network timeout blocked account authentication authorize token keychain transaction receipt bag cache expired disabled fallback",h)
    # Only stock Apple labels from the local system directories may appear in output.
    cmd="for f in /System/Library/LaunchAgents*/com.apple.*.plist /System/Library/LaunchDaemons*/com.apple.*.plist; do [ -f \"$f\" ] && echo \"${f##*/}\"; done"
    while((cmd | getline f)>0) {
        sub(/[.]plist$/,"",f)
        if(f~/^com[.]apple[.][a-zA-Z0-9._-]+$/) labels[tolower(f)]=f
    }
    close(cmd)
}
/^__timeout__$/ {timeout=1; next}
/^__done__$/ {done=1; next}
/^__failed__$/ {failed=1; next}
{
    stamp=substr($0,1,19)
    if(stamp<start || stamp>stop) next
    t=substr(stamp,12,8)
    if(t!~/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) next
    rows++
    l=tolower($0)
    page=(l~/com[.]apple[.]iwork[.]pages|(^|[^0-9])(409201541|361309726)([^0-9]|$)|pages[.]app/)
    lookup=(l~/failed lookup|no such process/)
    if(!page && !lookup && l!~/amserrordomain|asderrordomain|storekit|appstore|app store/) next
    who=source(substr(l,1,220))
    if(lookup) {
        caller=who
        if(match(l,/requestor[ :=]+|requester[ :=]+/)) caller=source(substr(l,RSTART+RLENGTH,86))
        if(caller=="?" && l~/appstoreagent|appstored|app store|storekit|amsaccountsd|applemediaservices/) caller="Store-related"
        if(caller~/appstore|app store|storekit|amsaccountsd|commerce|itunesstored|storedownload|Store-related|amsuipayment/) {
            tail=l
            if(match(l,/name[ :=]+com[.]apple[.]/)) tail=substr(l,RSTART)
            target="unmapped"
            while(match(tail,/com[.]apple[.][a-z0-9._-]+/)) {
                name=substr(tail,RSTART,RLENGTH)
                tail=substr(tail,RSTART+RLENGTH)
                sub(/^com[.]apple[.]xpc[.]/,"com.apple.",name)
                while(length(name)>10) {
                    if(name in labels) {target=labels[name];break}
                    if(!sub(/[.][^.]*$/,"",name)) break
                }
                if(target!="unmapped") break
            }
            add("lookup " caller " ~ " target)
        }
    }
    if(!page && l!~/amserrordomain|asderrordomain/ && !(who~/appstore|app store|storekit/ && l~/install|download|purchase/ && l~/fail|error|denied|blocked|cancel|timeout/)) next
    detail=""
    for(i=1;i<=nh;i++) if(index(l,h[i]) && length(detail)<54) detail=detail " " h[i]
    if(page) add("Pages " who detail)
    else if(match(l,/(ams|asd)errordomain[ ,:]+code[ =:]+-?[0-9]+/)) {
        code=substr(l,RSTART,RLENGTH)
        if(length(code)<30) add(who " " code detail)
    } else add(who " issue" detail)
}
END {
    print "query=" (timeout?"partial":(failed||!done?"failed":"complete")), "rows=" rows+0
    for(pass=0;pass<3;pass++) for(j=1;j<=num;j++) {
        key=keys[j]
        rank=(key~/^Pages /?0:(key~/^lookup /?1:2))
        if(rank==pass && shown++<26) print first[key],last[key],key,"x" hits[key]
    }
    if(shown>26 || extra) print "Some groups omitted"
}'

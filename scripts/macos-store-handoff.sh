#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read local unified logs, never echo record contents, identifiers or paths.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
if [ "$(uname -s)" != Darwin ] || [ "$(id -u)" = 0 ]; then
    echo 'Use guest macOS Terminal without sudo.'
    exit 1
fi
case $# in
    0)
        start=$(date '+%Y-%m-%d %H:%M:%S')
        echo "Start $start. Try Pages once now if idle. Do not enter credentials."
        sleep 55
        end=$(date '+%Y-%m-%d %H:%M:%S') ;;
    3)
        case "$1$2$3" in *[!0-9:-]*) exit 2 ;; esac
        start="$1 $2"; end="$1 $3" ;;
    *) exit 2 ;;
esac
echo "Reading $start to $end"
for job in "gui/$(id -u)/com.apple.commerce" "gui/$(id -u)/com.apple.amsengagementd" system/com.apple.appstored; do
    if launchctl print "$job" >/dev/null 2>&1; then
        echo "${job##*/} registered"
    else
        echo "${job##*/} not visible"
    fi
done
(
    /usr/bin/log show --start "$start" --end "$end" --timezone local --style ndjson --info 2>/dev/null &
    pid=$!
    trap 'kill -TERM "$pid" 2>/dev/null || :; exit 1' INT TERM HUP
    tick=0
    while [ "$tick" -lt 45 ] && kill -0 "$pid" 2>/dev/null; do
        tick=$((tick+1))
        sleep 2
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || :
        echo __partial__
        sleep 1
        kill -KILL "$pid" 2>/dev/null || :
    fi
    if wait "$pid"; then echo __done__; else echo __failed__; fi
) | awk '
function field(s,key, val) {
    if(!match(s,"\"" key "\"[[:space:]]*:[[:space:]]*\"")) return ""
    val=substr(s,RSTART+RLENGTH)
    sub(/".*/,"",val)
    return val
}
function remember(k,rank) {
    if(!(k in totals)) {
        if(num>=180){drop++;return}
        list[++num]=k; first[k]=t; priority[k]=rank
    }
    totals[k]++
}
BEGIN {
    n=split("appstoreagent appstored amsaccountsd storekitagent commerce nsurlsessiond installd installcoordinationd storedownloadd storeassetd storeaccountd itunesstored launchd dasd mobileactivationd fairplayd",p)
    p[++n]="app store"
    for(i=1;i<=n;i++) known[p[i]]=1
    cmd="ps -axww -o pid=,comm="
    while((cmd | getline entry)>0) {
        sub(/^[[:space:]]+/,"",entry)
        pid=entry; sub(/[[:space:]].*/,"",pid)
        sub(/^[0-9]+[[:space:]]+/,"",entry)
        sub(/^.*\//,"",entry)
        entry=tolower(entry)
        if(pid~/^[0-9]+$/ && entry in known) {
            live[entry]++; current[pid]=entry
        }
    }
    close(cmd)
    m=split("dasd duetactivityscheduler nsurlsessiond installd installcoordinationd appstored storekitagent mobileassetd mobileactivationd fairplayd fairplaydeviceidentityd itunescloudd securityd commerce appstoreagent amsaccountsd",targets)
}
/^__done__$/ {done=1; next}
/^__partial__$/ {partial=1; next}
/^__failed__$/ {next}
!/"(processImagePath|processID|eventMessage)"/ {next}
{
    rows++
    path=tolower(field($0,"processImagePath"))
    sub(/^.*\//,"",path)
    if(path!="") paths++
    proc="unknown"
    if(path in known) {proc=path; viaPath++}
    else if(match($0,/"processID"[[:space:]]*:[[:space:]]*"?[0-9]+/)) {
        id=substr($0,RSTART,RLENGTH)
        sub(/^[^0-9]*/,"",id)
        ids++
        if((path=="" || path=="<private>" || path=="<unknown>") && id in current) {
            proc=current[id]; viaPid++
        }
    }
    count[proc]++
    t=substr(field($0,"timestamp"),12,8)
    if(t!~/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) t="?"
    line=tolower($0)
    page=(line~/com[.]apple[.]iwork[.]pages|(^|[^0-9])(409201541|361309726)([^0-9]|$)|pages[.]app/)
    store=(proc~/appstore|app store|storekit|storedownload|storeasset|commerce|amsaccount/ || line~/appstoreagent|appstored|app store|com[.]apple[.]appstore|storekit|applemediaservices/)
    if(!store && !page && line!~/amserrordomain|asderrordomain/) next
    if(page) pages++
    related[proc]++
    msg=line
    sub(/^.*"eventmessage"[[:space:]]*:[[:space:]]*"/,"",msg)
    sub(/",[[:space:]]*"[a-z]+":[[:space:]]*.*/,"",msg)
    what=""
    if(msg~/redownload|download/) what="download"
    else if(msg~/purchas|transaction/) what="purchase"
    else if(msg~/install/) what="install"
    else if(msg~/schedul|discretionary|background session/) what="schedule"
    else if(msg~/bag value missing/) what="bag"
    else if(msg~/authoriz|authenticat/) what="auth"
    else if(msg~/receipt/) what="receipt"
    else if(msg~/xpc|lookup/) what="IPC"
    condition=""
    if(msg~/failed lookup|no such process|could not find service/) condition="lookup-failed"
    else if(msg~/not permitted|denied|not entitled/) condition="denied"
    else if(msg~/timed out|timeout/) condition="timeout"
    else if(msg~/waiting|pending|deferred|suspended|throttl/) condition="waiting"
    else if(msg~/cancel/) condition="cancel"
    else if(msg~/failed|failure|invalidated|unavailable|could not/) condition="failure"
    else if(msg~/progress|byteswritten|bytes received/) condition="progress"
    else if(msg~/queued|enqueue|started|starting|resum/) condition="start"
    else if(msg~/succeeded|completed/) condition="completion"
    code=""
    if(match(msg,/(amserrordomain|asderrordomain|nsurlerrordomain|ixerrordomain|nscocoaerrordomain|nsposixerrordomain|nsosstatuserrordomain|miinstallererrordomain|pkinstallerrordomain)[ ,:]+code[ =:]+-?[0-9]+/)) {
        c=substr(msg,RSTART,RLENGTH)
        if(match(c,/-?[0-9]+$/) && RLENGTH<=7) code=" " c
    }
    if(condition=="lookup-failed") {
        target="?"
        if(match(msg,/name[ :=]+com[.]apple[.]/)) msg=substr(msg,RSTART)
        for(i=1;i<=m;i++) if(index(msg,"com.apple." targets[i])) {target=targets[i];break}
        condition=condition " ref=" target
    }
    if(page || condition~/lookup/ || (what!="" && condition!="") || code!="") {
        rank=page?0:((proc~/^(appstored|nsurlsessiond|installd|installcoordinationd|dasd)$/ || condition~/lookup/)?1:2)
        remember((page?"Pages ":"") proc " " what " " condition code,rank)
    }
}
END {
    print "query=" (partial?"partial":(done?"complete":"failed")), "records=" rows+0
    print "path fields=" paths+0,"matched=" viaPath+0,"PID guesses=" viaPid+0,"Pages=" pages+0
    print "Process: Store context / total ; live now"
    for(i=1;i<=n;i++) {
        q=p[i]
        if(q~/^(appstored|appstoreagent|nsurlsessiond|installd|installcoordinationd|dasd)$/)
            print q,(related[q]+0) "/" (count[q]+0),"live=" live[q]+0
    }
    print "Unknown sender, Store context:",related["unknown"]+0
    if(!viaPath && !viaPid) print "No sender attribution. Zero counts inconclusive."
    for(r=0;r<3;r++) for(i=1;i<=num;i++){
        k=list[i]
        if(priority[k]==r && shown++<22) print first[k],k,"x" totals[k]
    }
    if(shown>22 || drop) print "Some groups omitted"
}'

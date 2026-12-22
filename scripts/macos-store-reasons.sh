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
# Only print fixed vocabulary, counts and restricted numeric error codes.
BEGIN {
    np=split("appstoreagent appstored appstoredaemon amsaccountsd storekitagent commerce nsurlsessiond itunesstored storedownloadd installd akd accountsd amsengagementd itunescloudd securityd storeassetd amsuipaymentviewservice_macos",p)
    p[++np]="app store"
    split("bag value missing does not contain default register no valid invalid failed failure unable could cannot find load request response data server denied unavailable unsupported allowed required cancelled canceled expired disconnected interrupted timed out offline network connection connect hostname certificate trusted trust ssl account active authentication authenticate authorization authorize token credentials password session sign in signed user device provisioned provision activation anisette signature keychain key receipt purchase buy redownload download downloading waiting pending queue install installing installation transaction asset license payment terms agreement review storefront region country restrictions restricted permission entitlement sandbox storekit adamid id identifier product app cache cached object empty null nil private timeout retry before after already progress started finished complete completed state status error underlying unexpected internal unknown operation framework client service xpc lookup resource url http action policy sync options item config configuration profile metrics sampling analytics percentage tfo tfosamplingpercentage os required version compatible minimum platform disk space local file path notfound",w)
    for(i in w) dict[w[i]]=1
}
function note(k) {
    if(!(k in seen)) {if(n>=180){drop++;return};order[++n]=k; first[k]=t}
    last[k]=t;seen[k]++
}
function words(x,arr,len,j,out,v) {
    x=tolower(x)
    gsub(/https?:[^[:space:]]+|[^[:space:]]+@[^[:space:]]+/," ",x)
    len=split(x,arr,/[^a-z]+/)
    out=""
    for(j=1;j<=len && length(out)<96;j++) {
        v=arr[j]
        if(v in dict) out=out " " v
    }
    return out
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
    if(!page && l!~/amserrordomain|asderrordomain|amsservererrordomain|appstore|app store|storekit/) next
    src="?"
    for(i=1;i<=np;i++) if(index(substr(l,1,165),p[i])) {src=p[i];break}
    if(page) note("Pages " src words(l))
    rem=$0
    while(match(rem,/(AMSErrorDomain|ASDErrorDomain|AMSStatusErrorDomain|ASDServerErrorDomain|AMSServerErrorDomain|NSURLErrorDomain|NSOSStatusErrorDomain|NSCocoaErrorDomain|SKErrorDomain|AKAuthenticationErrorDomain|NSPOSIXErrorDomain|kCFErrorDomainCFNetwork)[ ,:]+[Cc]ode[ =:]+-?[0-9]+/)) {
        code=substr(rem,RSTART,RLENGTH)
        rem=substr(rem,RSTART+RLENGTH)
        sub(/[ ,:]+[Cc]ode[ =:]+/," Code=",code)
        if(code!~/^AMS|^ASD/ && !page && l!~/appstore|app store|storekit|amserrordomain/) continue
        if(match(code,/-?[0-9]+$/) && RLENGTH>7) continue
        # Keep nested error reasons separate.
        segment=rem
        sub(/NSUnderlyingError[ :=].*/,"",segment)
        desc=segment
        sub(/UserInfo=.*|NSUnderlyingError=.*/,"",desc)
        sub(/NSLocalizedDescription=.*/,"",desc)
        if(desc~/^[[:space:][:punct:]]*$/ && match(segment,/NSLocalizedDescription[=:][ ]*/)) {
            desc=substr(segment,RSTART+RLENGTH)
            sub(/[,}<].*/,"",desc)
        }
        reason=segment
        if(match(reason,/NSLocalizedFailureReason[=:][ ]*/)) {
            reason=substr(reason,RSTART+RLENGTH)
            sub(/[,}<].*/,"",reason)
        } else reason=""
        if(code=="AMSErrorDomain Code=204") {
            if(tolower(segment)~/tfosamplingpercentage/) reason="TFOSamplingPercentage"
            else if(tolower(segment)~/sampling|metrics|analytics/) reason="metrics"
            else if(tolower(segment)~/bag value missing/) reason="missing"
        }
        shortDesc=words(substr(desc,1,125))
        shortReason=words(reason)
        if(shortDesc=="" || shortDesc==" null") shortDesc=" [no recognized description]"
        note(src " " code shortDesc (shortReason==""?"":" /" shortReason))
    }
    if(src!="?" && l~/download|purchase|transaction/ && l~/failed|blocked|denied|waiting|cancelled|timed out/ && l!~/errordomain/) note("flow " src words(l))
}
END {
    print "query=" (timeout?"partial":(failed||!done?"failed":"complete")), "rows=" rows+0
    for(pass=0;pass<4;pass++) for(j=1;j<=n;j++) {
        k=order[j]
        rank=(k~/^Pages /?0:(k~/AMSErrorDomain|ASDErrorDomain/?1:(k~/^flow /?2:3)))
        if(rank==pass && shown++<22) print first[k],k,"x" seen[k]
    }
    if(shown>22 || drop) print "Some groups omitted"
}'

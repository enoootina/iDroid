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
  n=split("purchase redownload download payment dialog buyproduct buy-product buy.itunes.apple.com auth account anisette token keychain credential receipt signature fairplay deviceidentity activation bag storefront license sync queue promise future semaphore dispatch xpc machservice connection proxy dns network nsurlsession urlsession http response server sandbox unavailable cancel invalid denied interrupt invalidated failed",terms)
  m=split("appstoreagent appstored storekitagent amsaccountsd nsurlsessiond commerce akd accountsd",names)
  names[++m]="app store"
  split("operation request connection to the service was has is not available could be completed unable reach failed failure time out timed timeout exceeded waiting for a response from while performing processing promise result resolve resolved rejected cancelled network server account invalid internal unknown error dialog authentication authorization purchase payment data load sync device token session expired required missing credential credentials",words)
  for(i in words) safe[words[i]]=1
}
/^__timeout__$/ {timeout=1; next}
/^__done__$/ {done=1; next}
/^__failed__$/ {next}
{
  stamp=substr($0,1,19)
  if(stamp<start || stamp>stop) next
  t=substr(stamp,12,8)
  if(t!~/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) next
  rows++
  l=tolower($0)
  focus=(l~/amserrordomain[ ,:]+code[ =:]+[12]([^0-9]|$)/)
  if(!focus && !(l~/appstore|app store|storekit|applemediaservices|amsaccountsd|361309726/ && l~/timed out|timeout|purchase.*fail|nsurlerrordomain|kcferrordomaincfnetwork/)) next
  who="?"
  for(i=1;i<=m;i++) if(index(substr(l,1,200),names[i])) {who=names[i];break}
  phrase=""
  if(l~/timed[ -]?out/) phrase="timed-out"
  else if(l~/timeout/) phrase="timeout-word"
  else phrase="event"
  tags=""
  for(i=1;i<=n;i++) if(index(l,terms[i])) tags=tags " " terms[i]
  codes=""
  rest=l
  while(match(rest,/(amserrordomain|amsservererrordomain|asderrordomain|asdservererrordomain|skerrordomain|nsurlerrordomain|nsosstatuserrordomain|nscocoaerrordomain|nsposixerrordomain|kcferrordomaincfnetwork|akauthenticationerrordomain|acerrordomain|amserror|akerror|asderror)[ ,:]+code[ =:]+-?[0-9]+/)) {
    c=substr(rest,RSTART,RLENGTH)
    rest=substr(rest,RSTART+RLENGTH)
    if(match(c,/-?[0-9]+$/) && RLENGTH<=7) {
        num=substr(c,RSTART,RLENGTH)
        sub(/[ ,:].*/,"",c)
        codes=codes " " c "=" num
    }
  }
  desc=""
  if(match(l,/amserrordomain[ ,:]+code[ =:]+[12]([^0-9]|$)/)) {
    snippet=substr(l,RSTART+RLENGTH,550)
    sub(/nsunderlyingerror.*/,"",snippet)
    gsub(/https?:[^[:space:]]+|[^[:space:]]+@[^[:space:]]+/," ",snippet)
    len=split(snippet,w,/[^a-z]+/)
    for(i=1;i<=len && length(desc)<100;i++) if(w[i] in safe) desc=desc " " w[i]
  }
  key=who " " phrase codes " |" tags " |" desc
  if(!(key in hits)) {if(total>=100) next; order[++total]=key; first[key]=t; main[key]=focus}
  hits[key]++
}
END {
  print "query=" (timeout?"partial":(done?"complete":"failed")), "rows=" rows+0
  for(pass=1;pass>=0;pass--) for(i=1;i<=total;i++) {
    key=order[i]
    if(main[key]==pass && shown++<16) print first[key],key,"x" hits[key]
  }
  if(!total) print "No matching records"
  if(total>16) print "Some groups omitted"
}'

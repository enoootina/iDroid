#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only snapshots during a pending Mac App Store download.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
if [ "$(uname -s)" != Darwin ] || [ "$(id -u)" = 0 ]; then
    echo "Use macOS Terminal without sudo."
    exit 1
fi
df -k /Applications | awk 'NR==2 && $4~/^[0-9]+$/ {printf "Available: %.1f GiB\n",$4/1048576}'
snapshot() {
    ps -axo comm= | awk -F/ '$NF~/^(appstored|appstoreagent|storedownloadd|storeassetd|installd|nsurlsessiond|amsaccountsd|App Store|commerce|itunesstored)$/ {a[$NF]=1} END {printf "Visible:"; for(n in a) printf " %s",n; print ""}'
    for name in /Applications/Edits*.app /Applications/Edits*.appdownload; do
        [ -d "$name" ] || continue
        du -sk "$name" 2>/dev/null | awk '$1~/^[0-9]+$/ {print "Edits local KiB:",$1}'
    done
}
snapshot
echo "Watching 60s. Try one download now."
if command -v nettop >/dev/null 2>&1; then
    (
        nettop -P -L 13 -s 5 -x -J bytes_in,bytes_out 2>/dev/null &
        pid=$!
        for tick in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 5
        done
        kill -TERM "$pid" 2>/dev/null || :
    ) | awk -F, '
    BEGIN {n=split("App Store|appstoreagent|appstored|amsaccountsd|nsurlsessiond|storedownloadd|storeassetd|commerce|itunesstored|installd",names,/[|]/)}
    {
        for(i=1;i<=NF;i++){
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $i)
            if($i=="bytes_in") rx=i
            if($i=="bytes_out") tx=i
        }
        if(!rx || !tx || $rx!~/^[0-9]+$/ || $tx!~/^[0-9]+$/) next
        for(i=1;i<rx;i++){
            key=$i
            if(key !~ /[.][0-9]+$/) continue
            name=key
            sub(/[.][0-9]+$/, "", name)
            for(j=1;j<=n;j++) if(names[j]==name) {
                if((key in a) && $rx+0>=a[key] && $tx+0>=b[key]) {
                    down[j]+=$rx-a[key]; up[j]+=$tx-b[key]; pairs[j]++
                }
                a[key]=$rx+0; b[key]=$tx+0
            }
        }
    }
    END {
        for(j=1;j<=n;j++) {
            if(pairs[j]) printf "%s in=%.0f B out=%.0f B pairs=%d\n",names[j],down[j],up[j],pairs[j]
            else printf "%s no measurement\n",names[j]
        }
    }'
else
    echo "Traffic unavailable"
fi
snapshot
file=/private/var/log/install.log
if [ -r "$file" ]; then
    tail -n 1500 "$file" | awk '
    /appstored|storeassetd|storedownloadd|App Store|Edits|6788813980/ {
        n++
        if (/failed|[Ee]rror/) errors++
        if (match($0,/(NSURLErrorDomain|ASDErrorDomain|AMSErrorDomain|PKInstallErrorDomain|NSPOSIXErrorDomain|NSCocoaErrorDomain) Code=-?[0-9]+/)) {
            s=substr($0,RSTART,RLENGTH)
            if (length(s)<40) last=s
        }
    }
    END {printf "Recent Store log lines=%d errors=%d\n",n,errors; if(last) print last}'
else
    echo "Install log unavailable"
fi

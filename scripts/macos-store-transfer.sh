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
    ps -axo comm= | awk -F/ '$NF~/^(appstored|appstoreagent|storedownloadd|storeassetd|installd|nsurlsessiond|amsaccountsd)$/ {a[$NF]=1} END {printf "Visible:"; for(n in a) printf " %s",n; print ""}'
    for name in /Applications/Edits*.app /Applications/Edits*.appdownload; do
        [ -d "$name" ] || continue
        du -sk "$name" 2>/dev/null | awk '$1~/^[0-9]+$/ {print "Edits local KiB:",$1}'
    done
}
snapshot
echo "Checking traffic for up to 15 seconds..."
if command -v nettop >/dev/null 2>&1; then
    (
        nettop -P -L 3 -s 5 -x -J bytes_in 2>/dev/null &
        pid=$!
        for tick in 1 2 3 4 5; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 3
        done
        kill -TERM "$pid" 2>/dev/null || :
    ) | awk -F, '
    {for (i=1;i<=NF;i++) if ($i=="bytes_in") col=i}
    col && $col~/^[0-9]+$/ {
        for(i=1;i<col;i++) if($i~/^(appstored|appstoreagent|storedownloadd|storeassetd|nsurlsessiond)\.[0-9]+$/) {
            key=$i
            if (key in prev && $col+0>=prev[key]) {delta[key]+=$col-prev[key]; seen++}
            prev[key]=$col+0
        }
    }
    END {if(!seen) print "Traffic unavailable"; for(k in delta){split(k,p,/[.]/);printf "%s received %.0f KiB\n",p[1],delta[k]/1024}}'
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

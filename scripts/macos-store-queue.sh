#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Local metadata only. Never print database paths, account fields or log contents.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
if [ "$(uname -s)" != Darwin ] || [ "$(id -u)" = 0 ]; then
    echo 'Run in guest macOS Terminal without sudo.'
    exit 1
fi
cache=$(getconf DARWIN_USER_CACHE_DIR 2>/dev/null || :)
data=$(getconf DARWIN_USER_DIR 2>/dev/null || :)
candidates() {
    for base in "$HOME/Library/Caches" "$HOME/Library/Application Support" "$cache" "$data"; do
        [ -n "$base" ] || continue
        for dir in "$base"/com.apple.appstore* "$base"/com.apple.AppStore* "$base"/com.apple.storekitagent; do
            [ -d "$dir" ] || continue
            find "$dir" -maxdepth 4 -type f \( -iname '*.db' -o -iname '*.sqlite' -o -iname '*.sqlitedb' \) -print 2>/dev/null || :
        done
    done
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -b -Fn -c appstored -c appstoreagent -c storekitagent 2>/dev/null |
        awk '/^n\// && /[.](db|sqlite|sqlitedb)$/ && tolower($0)~/appstore|storekit|storedownload/ {print substr($0,2)}'
    fi
}
query() {
    sqlite3 -init /dev/null -readonly "$1" "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; $2" 2>/dev/null
}
inspect() {
    set -f
    n=0; ok=0; hits=0
    while IFS= read -r file; do
        case "$file" in /*) ;; *) continue ;; esac
        [ -f "$file" ] && [ ! -L "$file" ] || continue
        n=$((n+1))
        tables=$(query "$file" "SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE 'CREATE TABLE%' AND name NOT GLOB '*[^a-zA-Z0-9_]*' AND length(name) BETWEEN 1 AND 48 ORDER BY name;" ) || continue
        ok=$((ok+1))
        for t in $tables; do
            case "$t" in *[!A-Za-z0-9_]*) continue ;; esac
            case "$(printf '%s' "$t" | tr '[:upper:]' '[:lower:]')" in
                *download*) kind=download ;; *purchase*) kind=purchase ;;
                *transaction*) kind=transaction ;; *queue*) kind=queue ;;
                *install*) kind=install ;; *asset*) kind=asset ;; *) continue ;;
            esac
            hits=$((hits+1))
            rows=$(query "$file" "SELECT count(*) FROM (SELECT 1 FROM \"$t\" LIMIT 1001);") || rows=unknown
            case "$rows" in ''|*[!0-9]*) rows=unknown ;; 1001) rows='1000+' ;; esac
            printf 'db%s.%s %s=%s\n' "$n" "$hits" "$kind" "$rows"
        done
    done
    echo "db candidates=$n readable=$ok matching_tables=$hits"
}
snapshot() {
    date '+%H:%M:%S'
    ps -axo comm= | awk -F/ '$NF~/^(appstored|appstoreagent|storekitagent|installd|nsurlsessiond|commerce|amsaccountsd|AMSUIPaymentViewService_macOS|AKAuthorizationRemoteViewService)$/ {a[$NF]=1} END {printf "Visible:"; for(n in a) printf " %s",n; print ""}'
    launchctl print system/com.apple.mobileactivationd 2>/dev/null | awk '$1=="runs" && $2=="=" && $3~/^[0-9]+$/ {print "activation runs=" $3;found=1;exit} END {if(!found) print "activation unknown"}'
    if command -v sqlite3 >/dev/null 2>&1; then
        candidates | LC_ALL=C sort -u | inspect
    else
        echo 'sqlite3 unavailable'
    fi
    for app in /Applications/CapCut*.app* /Applications/Edits*.app*; do
        [ -d "$app" ] || continue
        du -sk "$app" 2>/dev/null | awk '$1~/^[0-9]+$/ {print ($0~/CapCut/?"CapCut":"Edits"),$1,"KiB"}'
    done
}
echo 'Baseline'
snapshot
echo 'Try one cloud download now if idle. No password. Wait 30s.'
sleep 10
snapshot
sleep 20
snapshot
echo 'Done. Counts include historical rows. Missing data is inconclusive.'

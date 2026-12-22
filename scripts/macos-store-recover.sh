#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Undo the temporary launchctl experiment only in an iDroid macOS guest.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(id -u)
if [ "$uid" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo "Use iDroid macOS Terminal without sudo." >&2
    exit 1
fi
domain="gui/$uid"
launchctl print "$domain" >/dev/null 2>&1 || exit 1
for short in fairplayd fairplaydeviceidentityd; do
    label=com.apple.$short
    target=system/$label
    plist="/System/Library/LaunchDaemons.orig/$label.plist"
    if ! report=$(launchctl print "$target" 2>/dev/null); then
        echo "$short not visible"
        continue
    fi
    if ! printf '%s\n' "$report" | awk -v file="$plist" '$1=="path" && $2=="=" && $3==file {found=1} END {exit !found}'; then
        echo "$short unexpected source, unchanged"
        continue
    fi
    if sudo launchctl bootout "$target" && ! launchctl print "$target" >/dev/null 2>&1; then
        echo "$short temporary job removed"
    else
        echo "$short rollback not confirmed"
    fi
done
unset report
for short in commerce amsengagementd; do
    label=com.apple.$short
    target="$domain/$label"
    if launchctl print "$target" >/dev/null 2>&1; then
        echo "$label already registered"
        continue
    fi
    plist="/System/Library/LaunchAgents.orig/$label.plist"
    if [ ! -f "$plist" ] || [ -L "$plist" ] ||
       [ "$(plutil -extract Label raw -o - "$plist" 2>/dev/null)" != "$label" ]; then
        echo "$label original plist missing or mismatched"
        failed=1
        continue
    fi
    if launchctl bootstrap "$domain" "$plist" && launchctl print "$target" >/dev/null 2>&1; then
        echo "$label registered"
    else
        echo "$label unavailable"
        failed=1
    fi
done
# Show only fixed labels and numeric status, not the environment or arguments.
for name in amsaccountsd appstoreagent appstored itunescloudd; do
    found=no
    for where in "$domain" "user/$uid" system; do
        if report=$(launchctl print "$where/com.apple.$name" 2>/dev/null); then
            printf '%s\n' "$report" | awk -v name="$name" '
                $1=="runs" && $2=="=" && $3~/^[0-9]+$/ {runs=$3}
                $1=="last" && $2=="exit" && $3=="code" && $5~/^-?[0-9]+$/ {code=$5}
                END {print name,"runs=" (length(runs)?runs:"?"),"exit=" (length(code)?code:"?")}'
            found=yes
            break
        fi
    done
    [ "$found" = yes ] || echo "$name not visible"
done
if security default-keychain -d user >/dev/null 2>&1; then
    echo "user default keychain configured"
else
    echo "default keychain check unavailable"
fi
# Count only known service families requested by Store clients. Do not copy raw lines.
for file in /private/var/log/com.apple.xpc.launchd/launchd.log /private/var/log/launchd.log /private/var/log/system.log; do
    [ -r "$file" ] && [ -f "$file" ] || continue
    tail -n 25000 "$file" | awk '
    /failed lookup:/ && /requestor = (App Store|AppStore|appstoreagent|appstored|amsaccountsd|storeaccountd|itunescloudd|commerce)\[/ {
        if (/name = com.apple.fairplay/) fp++
        else if (/name = com.apple.(ams|commerce|store|itunes|appstore)/) media++
        else if (/name = com.apple.(akd|accountsd|securityd|secd|authkit)/) auth++
        else other++
    }
    END {printf "lookup misses: media=%d account=%d FairPlay=%d other=%d\n",media,auth,fp,other}'
    exit 0
done
echo "No readable launchd log"

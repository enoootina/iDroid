#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# One-boot trial only. Never copy or modify a launchd plist.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
if [ "$(id -u)" = 0 ] || [ "$(uname -s)" != Darwin ] || [ ! -f /System/Library/xpc/idroid-account-check ]; then
    echo "Use iDroid macOS Terminal without sudo."
    exit 1
fi
if pgrep -u "$(id -u)" -x 'App Store' >/dev/null 2>&1; then
    echo "Quit App Store (Command-Q) first."
    exit 1
else
    [ "$?" = 1 ] || exit 1
fi
dir=/System/Library/LaunchDaemons.orig
[ -d "$dir" ] && [ ! -L "$dir" ] || { echo "Original daemon directory unavailable"; exit 1; }
trusted() {
    [ ! -L "$1" ] && stat -f '%u %Lp' "$1" 2>/dev/null |
        awk '$1=="0" && $2~/[0-7][0145][0145]$/ {safe=1} END {exit !safe}'
}
trusted "$dir" || { echo "Cannot confirm original directory ownership or permissions"; exit 1; }
getkey() {
    plutil -extract "$1" raw -o - "$2" 2>/dev/null || :
}
# Include binary plists containing ASCII names and the usual filenames.
files=$(
    { printf '%s\n' "$dir"/*[dD]asd*.plist "$dir"/*[dD]uet*.plist
      find "$dir" -maxdepth 1 -type f -name 'com.apple.*.plist' -exec grep -ailE 'com[.]apple[.]dasd|duetactivityscheduler|/dasd' {} + 2>/dev/null || :
    } | sort -u
)
chosen=
seen=0
for file in $files; do
    [ -f "$file" ] || continue
    base=${file##*/}
    case "$base" in *[!A-Za-z0-9._-]*) continue ;; com.apple.*.plist) ;; *) continue ;; esac
    [ "$file" = "$dir/$base" ] || continue
    seen=$((seen+1))
    if ! trusted "$file"; then echo "$base unsafe or unreadable, skipped"; continue; fi
    label=$(getkey Label "$file")
    program=$(getkey Program "$file")
    [ -n "$program" ] || program=$(getkey ProgramArguments.0 "$file")
    case "$label" in com.apple.dasd|com.apple.duetactivityscheduler) ;; *) echo "$base different label"; continue ;; esac
    case "$program" in
        /usr/libexec/dasd|/System/Library/PrivateFrameworks/DuetActivityScheduler.framework/Versions/A/Resources/dasd) ;;
        *) echo "$base unrecognized executable"; continue ;;
    esac
    [ -x "$program" ] || { echo "$base executable unavailable"; continue; }
    ports=$(plutil -extract MachServices xml1 -o - "$file" 2>/dev/null || :)
    if printf '%s\n' "$ports" | grep -Eiq '<key>com[.]apple[.]duetactivityscheduler([.]|</key>)'; then
        echo "$base scheduler endpoint declared"
    elif [ "$label" = com.apple.dasd ]; then
        echo "$base verified dasd, scheduler endpoint not confirmed"
    else
        echo "$base scheduler endpoint missing"; continue
    fi
    if [ -n "$chosen" ]; then echo "Multiple candidates, no changes"; exit 1; fi
    chosen=$file
    job=system/$label
done
[ "$seen" -gt 0 ] || { echo "No candidate in LaunchDaemons.orig"; exit 1; }
[ -n "$chosen" ] || { echo "No verified dasd executable, no changes"; exit 1; }
if ! launchctl print "$job" >/dev/null 2>&1; then
    echo "One-session registration: $job"
    sudo /bin/launchctl bootstrap system "$chosen" || exit 1
fi
status() {
    info=$(launchctl print "$job" 2>/dev/null) || { echo "Job registration failed"; exit 1; }
    printf '%s\n' "$info" | awk '
        $1=="runs" && $3~/^[0-9]+$/ {runs=$3}
        $1=="pid" && $3~/^[0-9]+$/ {pid=$3}
        $1=="last" && $2=="exit" && $5~/^-?[0-9]+$/ {code=$5}
        tolower($0)~/com[.]apple[.]duetactivityscheduler/ {endpoint=1}
        END {print "registered runs=" (length(runs)?runs:"?"),"pid=" (pid?pid:"-"),"last_exit=" (length(code)?code:"?"),"scheduler_mention=" endpoint+0}'
}
status
open -a 'App Store'
echo "Try Pages once if idle. No Apple password. Checking for 60s."
sleep 15
status
sleep 45
status
echo "Done"

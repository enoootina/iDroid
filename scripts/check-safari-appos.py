#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read only fixed paths and launchd labels from a disposable iPhone root."""
import pathlib
import plistlib
import sys

def check(root):
    root = root.resolve(strict=True)
    jobs = plistlib.loads((root / "System/Library/xpc/launchd.plist").read_bytes())["LaunchDaemons"]
    expected = {"AuthenticationServicesAgent", "browserkitd", "com.apple.Safari.History",
                "guidedbrowsingd", "passwordbreachd", "SafariBookmarksSyncAgent",
                "safarifetcherd", "webbookmarksd", "webinspectord", "webpushd"}
    seen = set()
    for job in jobs.values():
        command = job.get("Program") or (job.get("ProgramArguments") or [""])[0]
        if not command.startswith("/System/Cryptexes/App/usr/libexec/"):
            continue
        name = pathlib.PurePosixPath(command).name
        if name not in expected:
            continue
        entry = (root / command.lstrip("/")).resolve(strict=True)
        if entry != root / "private/preboot/Cryptexes/App/usr/libexec" / name:
            raise SystemExit("unexpected path for " + name)
        if not entry.is_file() or not (entry.stat().st_mode & 0o111) or not entry.stat().st_size:
            raise SystemExit("missing executable " + name)
        seen.add(name)
    if expected != seen:
        raise SystemExit("missing programs: " + str(sorted(expected - seen)))
    print("APPOS_LAYOUT_PASS programs=10 runtime_unverified=1")

if __name__ == "__main__":
    check(pathlib.Path(sys.argv[1]))

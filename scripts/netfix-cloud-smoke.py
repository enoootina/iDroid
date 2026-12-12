#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CI-only booted iOS smoke test. Never touches a phone or uploads firmware."""
import os
import pathlib
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import time

def host_network():
    # The same public destinations, same HEAD method, ordinary TLS validation.
    # No proxy overrides on the guest; host explicitly tests direct egress.
    # Report only numeric exit codes and HTTP status, never headers or addresses.
    results = []
    for host in ("example.com", "www.apple.com", "apps.apple.com"):
        url = "https://" + host + ("/us/" if host == "apps.apple.com" else "/")
        try:
            r = subprocess.run(["curl", "--disable", "--noproxy", "*", "--head",
                                "--location", "--max-redirs", "5", "--connect-timeout", "5",
                                "--max-time", "12", "--proto", "=https", "--proto-redir", "=https",
                                "--silent", "--output", "/dev/null", "--write-out", "%{http_code}",
                                url], capture_output=True, text=True, timeout=15)
            status = r.stdout.strip()
            if not re.fullmatch(r"[0-9]{3}", status):
                status = "000"
            line = f"NETFIX control host_https={host} curl_exit={r.returncode} status={status}"
        except (OSError, subprocess.TimeoutExpired):
            line = f"NETFIX control host_https={host} unavailable=1"
        results.append(line)
        print(line, flush=True)
    return results

def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("IDROID_TARGET") != "local":
        raise SystemExit("NETFIX: disposable GitHub ARM64 guest runner required")
    ws = pathlib.Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    work = (ws / "work/local").resolve()
    if pathlib.Path(os.environ["IDROID_LOCAL_DIR"]).resolve() != work:
        raise SystemExit("NETFIX: unexpected CI root")
    root = work / "root"
    if root.resolve() != root or not (root / "sbin/launchd").is_file():
        raise SystemExit("NETFIX: prepared CI firmware missing")
    build = ws / "build"
    kernel = build / "android/ikernel"
    cache = root / "System/Library/xpc/launchd.plist"
    report = ws / "netfix-smoke-report.txt"
    host_results = host_network()
    output = root / "private/var/tmp/netfix-smoke.log"
    if not output.resolve().is_relative_to(root):
        raise SystemExit("NETFIX: guest output path leaves CI root")
    for source, target in [
        ("netfix-dns-bridge", "usr/libexec/idroid-dns"),
        ("netfix-installer", "usr/libexec/idroid-installd"),
        ("netfix_smoke", "usr/local/bin/netfix_smoke"),
    ]:
        dest = root / target
        if not dest.resolve().is_relative_to(root):
            raise SystemExit("NETFIX: unexpected install path")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(build / "guest" / source, dest)
        dest.chmod(0o755)
    subprocess.run([str(build / "host/fwprep"), "job", "-root", str(root)], check=True)
    original = cache.read_bytes()
    doc = plistlib.loads(original)
    jobs = doc["LaunchDaemons"]
    labels = {job.get("Label") for job in jobs.values() if isinstance(job, dict)}
    required = {"dev.idroid.dns", "com.apple.configd", "com.apple.akd",
                "com.apple.appleaccountd", "com.apple.appleidsetupd",
                "com.apple.amsaccountsd", "com.apple.appstored",
                "com.apple.itunesstored", "com.apple.jetpackassetd"}
    if required - labels:
        raise SystemExit("NETFIX missing job labels: " + ",".join(sorted(required-labels)))
    # Confirm that the selected service names actually occur in the firmware's jobs.
    account_services = {
        "com.apple.akd": "com.apple.ak.auth.xpc",
        "com.apple.appleaccountd": "com.apple.aa.daemon.xpc",
        "com.apple.appleidsetupd": "com.apple.appleidsetup.xpc",
    }
    by_label = {job.get("Label"): job for job in jobs.values() if isinstance(job, dict)}
    for label, name in account_services.items():
        if name not in by_label[label].get("MachServices", {}):
            raise SystemExit("NETFIX missing firmware service: " + name)
    disabled_file = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
    disabled = plistlib.loads(disabled_file.read_bytes())
    blocked = sorted(label for label in required if disabled.get(label) is True)
    if blocked:
        raise SystemExit("NETFIX required job overrides disabled: " + ",".join(blocked))
    key = "/System/Library/LaunchDaemons/dev.netfix.smoke.plist"
    if key in jobs:
        raise SystemExit("NETFIX smoke job already present")
    # Capture the DNS bridge's own state changes on this disposable root only.
    dns_output = output.with_name("netfix-dns-service.log")
    if not dns_output.resolve().is_relative_to(root):
        raise SystemExit("NETFIX: DNS output path leaves CI root")
    dns_output.unlink(missing_ok=True)
    for job in jobs.values():
        if isinstance(job, dict) and job.get("Label") == "dev.idroid.dns":
            job["StandardOutPath"] = "/private/var/tmp/netfix-dns-service.log"
            job["StandardErrorPath"] = "/private/var/tmp/netfix-dns-service.log"
    jobs[key] = {"Label": "dev.netfix.smoke", "UserName": "mobile",
                 "RunAtLoad": True, "POSIXSpawnType": "Interactive",
                 "ProgramArguments": ["/usr/local/bin/netfix_smoke"],
                 "StandardOutPath": "/private/var/tmp/netfix-smoke.log",
                 "StandardErrorPath": "/private/var/tmp/netfix-smoke.log"}
    output.parent.mkdir(parents=True, exist_ok=True)
    activation_output = output.with_name("netfix-activation.log")
    activation_socket = output.with_name("netfix-activation.sock")
    for item in (activation_output, activation_socket):
        if not item.resolve().is_relative_to(root):
            raise SystemExit("NETFIX: activation path leaves CI root")
        item.unlink(missing_ok=True)
    activation_key = "/System/Library/LaunchDaemons/dev.netfix.activation.plist"
    if activation_key in jobs:
        raise SystemExit("NETFIX activation job already present")
    jobs[activation_key] = {
        "Label": "dev.netfix.activation",
        "UserName": "mobile",
        "ProgramArguments": ["/usr/local/bin/netfix_smoke", "activation-server"],
        "Sockets": {"Listener": {"SockPathName": "/private/var/tmp/netfix-activation.sock",
                                  "SockType": "stream", "SockPathMode": 0o600}},
        "StandardOutPath": "/private/var/tmp/netfix-activation.log",
        "StandardErrorPath": "/private/var/tmp/netfix-activation.log",
    }
    output.unlink(missing_ok=True)
    proc = None
    status = 1
    try:
        cache.write_bytes(plistlib.dumps(doc, fmt=plistlib.FMT_BINARY))
        with (work / "netfix-boot.log").open("wb") as boot:
            proc = subprocess.Popen([str(kernel), "--root", str(root),
                                     "--panel-port", "0",
                                     "--log", "missing,load",
                                     "--guest-env", "CA_DISABLE_ASYNCHRONOUS=1",
                                     "/sbin/launchd"],
                                    cwd=work, stdout=boot, stderr=subprocess.STDOUT,
                                    start_new_session=True)
            deadline = time.monotonic() + 900
            seen = 0
            next_heartbeat = time.monotonic()
            while time.monotonic() < deadline:
                if time.monotonic() >= next_heartbeat:
                    print("NETFIX heartbeat probe_output=" + str(output.is_file()), flush=True)
                    next_heartbeat = time.monotonic() + 30
                if output.is_file():
                    lines = output.read_text(errors="replace").splitlines()
                    # The last line can be partial while the guest is writing.
                    complete = [line for line in output.read_text(errors="replace").splitlines(keepends=True)
                                if line.endswith("\n") and line.startswith("NETFIX")]
                    for line in complete[seen:]:
                        print(line.rstrip(), flush=True)
                    seen = len(complete)
                    if any(line.startswith("NETFIX_RESULT ") for line in lines):
                        status = 0 if ("NETFIX_RESULT PASS" in lines and
                                       "NETFIX_WEBKIT_PROBE PASS" in lines) else 1
                        break
                if proc.poll() is not None:
                    print("NETFIX boot process exited", proc.returncode)
                    break
                time.sleep(2)
    finally:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)
        cache.write_bytes(original)
        # Only the probe's public-host status lines are kept; no raw guest logs or firmware.
        lines = output.read_text(errors="replace").splitlines() if output.is_file() else []
        results = [line for line in lines if line.startswith("NETFIX")]
        if not any(line.startswith("NETFIX_RESULT ") for line in results):
            results.append("NETFIX_RESULT INCOMPLETE (boot or probe timeout)")
        if not any(line.startswith("NETFIX_SIGNIN ") for line in results):
            results.append("NETFIX_SIGNIN NOT_RUN (no credentials or interactive 2FA)")
        if dns_output.is_file():
            # Only known, non-personal diagnostic prefixes; do not publish raw boot logs.
            allowed = ("NETFIX DNS ", "idroid-dns: no server", "idroid-dns: no configd store",
                       "idroid-dns: cannot publish", "idroid-dns: cannot make UDP")
            dns_lines = [line for line in dns_output.read_text(errors="replace").splitlines()
                         if line.startswith(allowed)]
            results.extend(dns_lines[-100:])
        else:
            results.append("NETFIX DNS service log unavailable")
        # Extract only our fixed-format resolver events, never the full boot log.
        trace = work / "netfix-boot.log"
        pattern = re.compile(r"NETFIX MDNS op=[a-z]+ fd=-?\d+ level=-?\d+ option=-?\d+ errno=-?\d+")
        fp_pattern = re.compile(r"NETFIX FILEPORT role=(?:launchd|mdns|probe) stage=[a-z]+ value=-?\d+ errno=-?\d+ kind=\d+")
        fp_events = []
        events = []
        if trace.is_file():
            with trace.open(errors="replace") as stream:
                for line in stream:
                    match = pattern.search(line)
                    if match and len(events) < 480:
                        events.append(match.group(0))
                    fp_match = fp_pattern.search(line)
                    if fp_match and len(fp_events) < 480:
                        fp_events.append(fp_match.group(0))
        # Extract only allowlisted process classes and numeric outcomes, never raw logs,
        # addresses, command arguments, process paths or account data.
        roles = {"com.apple.WebKit.WebContent": "webcontent",
                 "com.apple.WebKit.Networking": "networking",
                 "com.apple.WebKit.GPU": "gpu",
                 "WebContent": "webcontent", "Networking": "networking",
                 "GPU": "gpu", "netfix_smoke": "probe",
                 "akd": "akd", "securityd": "securityd"}
        role_path = r"([^()\s,]+)"
        rules = [
            ("exec", re.compile(r"^exec " + role_path + r": fd0 (open|closed)$")),
            ("load-error", re.compile(r"^ikernel: cannot load " + role_path + r": errno (\d+)$")),
            ("exit", re.compile(r"^ikernel: pid (\d+) \(" + role_path + r"\) exits, status (0x[0-9a-fA-F]+|0)$")),
            ("reap", re.compile(r"^ikernel: pid (\d+) \(" + role_path + r", host \d+\) ended without notice: (exit status|host signal) (\d+)$")),
            ("signal", re.compile(r"^ikernel: guest (breakpoint \(brk\)|illegal instruction|fault) \(" + role_path + r" pid (\d+)\): signal (\d+) code (-?\d+)\b")),
        ]
        proc_events = []
        if trace.is_file():
            with trace.open(errors="replace") as stream:
                for line in stream:
                    for kind, rx in rules:
                        match = rx.match(line)
                        if not match:
                            continue
                        fields = match.groups()
                        path_index = 1 if kind in ("exit", "reap", "signal") else 0
                        role = roles.get(pathlib.PurePosixPath(fields[path_index]).name)
                        if role and len(proc_events) < 400:
                            detail = ",".join(v for i,v in enumerate(fields) if i != path_index)
                            proc_events.append(f"NETFIX WEBPROC role={role} event={kind} detail={detail}")
                        break
        # Independently summarize known crash-info categories without exporting
        # assertion text, addresses, environment or other raw diagnostic data.
        categories = {
            "sandbox": r"\bsandbox\b",
            "entitlement": r"\bentitlement",
            "bootstrap": r"\bbootstrap\b",
            "mach-ipc": r"\bmach_(?:msg|port)|\bxpc\b",
            "assertion": r"\bassert(?:ion)?\b",
            "jit": r"\bJIT\b",
            "memory": r"\b(?:mmap|mprotect|vm_map|vm_allocate)\b",
            "connection": r"\bconnection\b",
            "dyld": r"\bdyld\b",
        }
        crash_info = re.compile(r"^\s+([A-Za-z0-9_.+-]+)'s (?:message(?: 2)?|signature|backtrace): (.*)$")
        libraries = {"WebKit", "JavaScriptCore", "libxpc.dylib", "libsystem_kernel.dylib",
                     "libsystem_c.dylib", "libsystem_platform.dylib", "Foundation", "UIKitCore",
                     "Security", "dyld", "libsystem_malloc.dylib", "libsystem_secinit.dylib"}
        counts = {}
        if trace.is_file():
            with trace.open(errors="replace") as stream:
                for line in stream:
                    m = crash_info.match(line)
                    if m and m[1] in libraries:
                        tags = [key for key, pattern in categories.items()
                                if re.search(pattern, m[2], re.IGNORECASE)] or ["other"]
                        for tag in tags:
                            key = (m[1], tag)
                            counts[key] = counts.get(key, 0) + 1
        for (library, tag), count in sorted(counts.items()):
            results.append(f"NETFIX CRASHINFO library={library} category={tag} count={count}")
        # The guest cache is rebased to its fixed firmware layout. Report only
        # offsets within that code mapping, not raw register values or addresses.
        cache_rx = re.compile(r"^cache base (0x[0-9a-fA-F]+) size (0x[0-9a-fA-F]+)\b|^shared cache base (0x[0-9a-fA-F]+) size (0x[0-9a-fA-F]+)\b")
        crash_rx = re.compile(r"^ikernel: guest (?:breakpoint \(brk\)|illegal instruction|fault) \(" + role_path + r" pid (\d+)\): signal (\d+) code (-?\d+) pc (0x[0-9a-fA-F]+|0) lr (0x[0-9a-fA-F]+|0)\b")
        abort_rx = re.compile(r"^ikernel: abort_with_payload \(pid (\d+) " + role_path + r"\) namespace (\d+) code (0x[0-9a-fA-F]+|0): (.*)$")
        frame_rx = re.compile(r"^\s+frame\s+(\d+) (0x[0-9a-fA-F]+|0)$")
        signatures = {
            "metal-pipeline": r"Metal failed to build render pipeline",
            "xpc-invalid": r"(?:XPC_ERROR_CONNECTION_INVALID|connection (?:is )?invalid)",
            "xpc-interrupted": r"(?:XPC_ERROR_CONNECTION_INTERRUPTED|connection (?:was )?interrupted)",
            "connection-failed": r"(?:failed to (?:establish|create|open|make) (?:a |the )?connection|connection (?:has )?failed)",
            "connection-refused": r"connection refused",
            "connection-closed": r"connection (?:closed|lost|cancelled|canceled)",
            "connection-timeout": r"(?:connection timed out|connection timeout)",
            "bootstrap-lookup": r"bootstrap[_ ]look[_ ]up",
            "mach-port": r"\bmach_port",
            "assertion": r"\bassert(?:ion)?\b",
        }
        cache_base = cache_size = 0
        active_role = None
        active_pid = None
        details = []
        def code_offset(raw):
            addr = int(raw, 16) & 0x0000007fffffffff
            if cache_size and cache_base <= addr < cache_base + cache_size:
                return hex(addr-cache_base)
            return "outside-cache"
        if trace.is_file():
            with trace.open(errors="replace") as stream:
                for line in stream:
                    m = cache_rx.match(line)
                    if m:
                        base, size = (m[1], m[2]) if m[1] else (m[3], m[4])
                        cache_base, cache_size = int(base,16), int(size,16)
                    m = crash_rx.match(line)
                    if m:
                        active_role = roles.get(pathlib.PurePosixPath(m[1]).name)
                        active_pid = m[2]
                        if active_role:
                            details.append(f"NETFIX CRASHLOC role={active_role} pid={active_pid} sig={m[3]} code={m[4]} pc_offset={code_offset(m[5])} lr_offset={code_offset(m[6])}")
                    m = abort_rx.match(line)
                    if m:
                        role = roles.get(pathlib.PurePosixPath(m[2]).name)
                        if role:
                            tags = [key for key,rx in signatures.items() if re.search(rx,m[5],re.I)] or ["other"]
                            details.append(f"NETFIX ABORT role={role} pid={m[1]} namespace={m[3]} code={m[4]} category={','.join(tags)}")
                    m = frame_rx.match(line)
                    if m and active_role and int(m[1]) < 12:
                        details.append(f"NETFIX CRASHFRAME role={active_role} pid={active_pid} index={m[1]} offset={code_offset(m[2])} attribution=best-effort")
                    m = crash_info.match(line)
                    if m and active_role and m[1] in libraries:
                        tags = [key for key,rx in signatures.items() if re.search(rx,m[2],re.I)] or ["other"]
                        details.append(f"NETFIX CRASHSIGNATURE role={active_role} pid={active_pid} library={m[1]} category={','.join(tags)} attribution=best-effort")
                    if line.startswith("ikernel: guest process ends on signal "):
                        active_role = active_pid = None
        results.extend(details[:160])
        results.append("NETFIX WEBPROC captured_events=" + str(len(proc_events)))
        results.extend(proc_events)
        results.append("NETFIX MDNS captured_events=" + str(len(events)))
        results.extend(events)
        results.append("NETFIX FILEPORT captured_events=" + str(len(fp_events)))
        results.extend(fp_events)
        if activation_output.is_file():
            activation_lines = [line for line in activation_output.read_text(errors="replace").splitlines()
                                if line.startswith("NETFIX activation server ")]
            results.extend(activation_lines[-30:])
        else:
            results.append("NETFIX activation server log unavailable")
        results.append("NETFIX_WEBKIT_GATE " + ("PASS" if "NETFIX_WEBKIT_PROBE PASS" in results else "FAIL"))
        report.write_text("\n".join(host_results + results) + "\n")
        print(report.read_text(), end="")
    return status

if __name__ == "__main__":
    sys.exit(main())

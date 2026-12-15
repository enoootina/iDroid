#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CI-only booted iOS smoke test. Never touches a phone or uploads firmware."""
from collections import deque
import os
import pathlib
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import time

def complete_lines(text):
    """Keep only newline-terminated records from a possibly growing log."""
    return text.split("\n")[:-1]


def terminal_pass(lines, marker):
    """Require one unambiguous verdict; a late PASS cannot erase a timeout."""
    verdicts = [line for line in lines if line.startswith(marker + " ")]
    return verdicts == [marker + " PASS"]


def smoke_passed(lines):
    # Keep these independent checks even when the guest's aggregate passes.
    # A previous probe omitted Keychain and WebKit from its aggregate result.
    return all(terminal_pass(lines, marker) for marker in (
        "NETFIX_RESULT", "NETFIX_WEBKIT_PROBE", "NETFIX_KEYCHAIN"))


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

def cache_code_locations(root, offsets, assert_args=(), media_addresses=()):
    """Resolve firmware code locations, using only the disposable local cache."""
    import bisect
    import struct
    import tempfile
    directories = (
        "System/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
        "System/Cryptexes/OS/System/Library/dyld",
        "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
        "System/Library/Caches/com.apple.dyld",
    )
    for d in directories:
        main = root / d / "dyld_shared_cache_arm64e"
        if main.resolve().is_relative_to(root) and main.is_file():
            break
    else:
        return ["NETFIX CACHEMAP unavailable=main-file"]
    def read_at(f, at, n):
        if at < 0 or n < 0 or n > 2**20:
            raise ValueError("invalid bounded cache read")
        f.seek(at)
        data = f.read(n)
        if len(data) != n:
            raise ValueError("short cache read")
        return data
    try:
        mappings = []
        for p in sorted(main.parent.glob(main.name+"*")):
            if not p.resolve().is_relative_to(root) or not p.is_file():
                continue
            with p.open("rb") as f:
                h = f.read(0x200)
                if len(h) != 0x200 or not h.startswith(b"dyld_v1"):
                    continue
                moff, count = struct.unpack_from("<II",h,0x10)
                if not 0 < count <= 1024:
                    continue
                raw = read_at(f,moff,count*32)
                for addr,size,off,maxprot,initprot in struct.iter_unpack("<QQQII",raw):
                    if size and initprot & 1 and not initprot & 2:
                        mappings.append((addr,addr+size,p,off))
        with main.open("rb") as f:
            h=read_at(f,0,0x200)
            moff,count=struct.unpack_from("<II",h,0x10)
            if not 0 < count <= 1024:
                raise ValueError("invalid main mappings")
            base=min(m[0] for m in struct.iter_unpack("<QQQII",read_at(f,moff,count*32)))
            ioff,icount=struct.unpack_from("<II",h,0x1c0)
            if not 0 < icount <= 20000:
                raise ValueError("invalid image table")
            images=[]
            for addr,_,_,poff,_ in struct.iter_unpack("<QQQII",read_at(f,ioff,icount*32)):
                if not addr:
                    continue
                f.seek(poff)
                name=pathlib.PurePosixPath(f.read(1024).split(b"\0",1)[0].decode("utf-8","replace")).name
                if re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}",name):
                    images.append((addr,name))
        images.sort()
        starts=[a for a,_ in images]
        def vmread(addr,n):
            for lo,hi,p,off in mappings:
                if lo <= addr and addr+n <= hi:
                    with p.open("rb") as f:
                        return read_at(f,off+addr-lo,n)
            return None
        result=[]
        if media_addresses:
            # These are fixed code addresses from the three sampled guest PCs/LRs,
            # not memory contents from a user's device. This is best effort until
            # the phone's cache UUID is independently confirmed.
            build = "unknown"
            version_path = root / "System/Library/CoreServices/SystemVersion.plist"
            try:
                if version_path.resolve().is_relative_to(root):
                    with version_path.open("rb") as f:
                        ver = plistlib.load(f)
                    candidate = str(ver.get("ProductBuildVersion", ""))
                    if re.fullmatch(r"[A-Za-z0-9]{1,32}", candidate):
                        build = candidate
            except (OSError, ValueError, plistlib.InvalidFileException):
                pass
            result.append(f"NETFIX MEDIA_CACHE build={build} uuid={h[0x58:0x68].hex()} base={base:#x} attribution=ci-firmware-only")
            offsets = {a-base for a in media_addresses if a >= base}
        for off in sorted(offsets)[:48]:
            addr=base+off
            idx=bisect.bisect_right(starts,addr)-1
            if idx<0:
                continue
            start,name=images[idx]
            hdr=vmread(start,32)
            if not hdr or struct.unpack_from("<I",hdr)[0]!=0xfeedfacf:
                continue
            ncmds,sz=struct.unpack_from("<II",hdr,16)
            if ncmds>4096 or sz>2**20:
                continue
            cmds=vmread(start+32,sz)
            if not cmds:
                continue
            pos=0
            segment=None
            for _ in range(ncmds):
                if pos+8>len(cmds):
                    break
                cmd,size=struct.unpack_from("<II",cmds,pos)
                if size<8 or pos+size>len(cmds):
                    break
                if cmd==0x19 and size>=72:
                    seg,vmaddr,vmsize,_,_,_,prot=struct.unpack_from("<16sQQQQII",cmds,pos+8)
                    if prot & 4 and vmaddr<=addr<vmaddr+vmsize:
                        segment=seg.split(b"\0",1)[0].decode("ascii","replace")
                        segment_lo, segment_hi = vmaddr, vmaddr+vmsize
                        break
                pos+=size
            if not segment or not re.fullmatch(r"[A-Za-z0-9_]{1,16}",segment):
                result.append(f"NETFIX CACHEMAP offset={off:#x} image=unverified")
                continue
            insn=vmread(addr,4)
            word=struct.unpack("<I",insn)[0] if insn else None
            kind="other"
            if word is None:
                kind="unavailable"
            elif word & 0xffe0001f == 0xd4200000:
                kind=f"brk-{(word>>5)&0xffff:#x}"
            result.append(f"NETFIX CACHEMAP offset={off:#x} image={name} segment={segment} image_offset={addr-start:#x} instruction={kind}")
            if media_addresses:
                # Decode a small, validated executable window locally. Do not
                # upload a cache, binary, raw instruction bytes or guest memory.
                lo=max(segment_lo,addr-64)
                hi=min(segment_hi,addr+68)
                code=vmread(lo,hi-lo)
                if not code:
                    result.append(f"NETFIX MEDIA_DISASM offset={off:#x} status=unmapped")
                    continue
                try:
                    with tempfile.TemporaryDirectory(prefix="netfix-media-") as tmp:
                        binary=pathlib.Path(tmp)/"code.bin"
                        binary.write_bytes(code)
                        d=subprocess.run(["objdump","-D","-b","binary","-m","aarch64",
                                          "--no-show-raw-insn",f"--adjust-vma={lo:#x}",str(binary)],
                                         capture_output=True,text=True,timeout=10)
                    if d.returncode:
                        result.append(f"NETFIX MEDIA_DISASM offset={off:#x} status=decoder-error")
                        continue
                    count=0
                    for line in d.stdout.splitlines():
                        m=re.fullmatch(r"\s*([0-9a-fA-F]+):\s+([A-Za-z.][A-Za-z0-9_.]*)\s*([A-Za-z0-9_., #+\-\[\]!:<>$()]*)(?:\s*)",line)
                        if not m:
                            continue
                        location=int(m[1],16)
                        if not lo<=location<hi or count>=36:
                            continue
                        count+=1
                        result.append(f"NETFIX MEDIA_INSN sample={off:#x} code_offset={location-base:#x} op={m[2]} operands={m[3].strip()[:160]}")
                    result.append(f"NETFIX MEDIA_DISASM offset={off:#x} count={count}")
                except (OSError,subprocess.TimeoutExpired):
                    result.append(f"NETFIX MEDIA_DISASM offset={off:#x} status=decoder-unavailable")
        # WTF's fatal assertion helper may put source line and file in x0/x1.
        # Decode only a validated source filename in a read-only firmware mapping.
        # No register values, arbitrary strings, or private paths are published.
        for pid, pc_off, line_no, source_ptr in assert_args[:12]:
            word = vmread(base+pc_off,4)
            if not word or struct.unpack("<I",word)[0] != (0xd4200000 | (0xbb08<<5)):
                continue
            if not 0 < line_no <= 100000:
                result.append(f"NETFIX WTF_ASSERT_DECODE pid={pid} status=invalid-line")
                continue
            source_ptr &= 0x0000007fffffffff
            raw=vmread(source_ptr,256)
            if not raw or b"\0" not in raw:
                result.append(f"NETFIX WTF_ASSERT_DECODE pid={pid} status=no-cache-string")
                continue
            source=raw.split(b"\0",1)[0].decode("ascii","replace")
            match=re.search(r"(?:^|/)(?:JavaScriptCore|WTF|WebKit|bmalloc)/(?:[A-Za-z0-9_.+-]+/)*([A-Za-z0-9_+-]+\.(?:cpp|h|c|mm))$",source)
            if not match:
                match=re.fullmatch(r"([A-Za-z0-9_+-]{1,100}\.(?:cpp|h|c|mm))",source)
            if match:
                result.append(f"NETFIX WTF_ASSERT_SOURCE pid={pid} file={match[1]} line={line_no} attribution=best-effort")
            else:
                result.append(f"NETFIX WTF_ASSERT_DECODE pid={pid} status=unrecognized-source")
        return result or ["NETFIX CACHEMAP unavailable=no-resolved-offsets"]
    except (OSError,ValueError,struct.error):
        return ["NETFIX CACHEMAP unavailable=invalid-layout"]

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
    # Read-only diagnostics from the disposable Linux CI host.
    try:
        mode = pathlib.Path("/proc/sys/vm/overcommit_memory").read_text().strip()
        if mode in ("0", "1", "2"):
            host_results.append(f"NETFIX HOST_VM overcommit={mode}")
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            match = re.fullmatch(r"(MemTotal|SwapTotal|CommitLimit|Committed_AS):\s+(\d+)\s+kB", line)
            if match:
                host_results.append(f"NETFIX HOST_VM {match[1]}_kib={match[2]}")
    except OSError:
        host_results.append("NETFIX HOST_VM unavailable=1")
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
    # Only for a throwaway boot. Do not edit the installed phone or infer a user sign-in.
    appos_start = os.environ.get("SAFARI_APPOS_START") == "1"
    if appos_start:
        for name in ("AuthenticationServicesAgent", "browserkitd"):
            path = "/System/Cryptexes/App/usr/libexec/" + name
            matches = [j for j in jobs.values() if isinstance(j, dict) and j.get("Program") == path]
            if len(matches) != 1:
                raise SystemExit("unexpected AppOS program count for " + name)
            matches[0]["RunAtLoad"] = True
        print("NETFIX_APPOS_EXPERIMENT disposable_run_at_load=1", flush=True)
    labels = {job.get("Label") for job in jobs.values() if isinstance(job, dict)}
    original_jobs = plistlib.loads(cache.with_name("launchd.plist.orig").read_bytes())["LaunchDaemons"]
    # A launchd Label is not a Mach service name. The phone's previous build
    # kept a similarly named job while the requested service remained pruned.
    index_service = "com.apple.spotlight.IndexAgent"
    index_owners = [(key, job) for key, job in original_jobs.items()
                    if isinstance(job, dict) and isinstance(job.get("MachServices"), dict)
                    and index_service in job["MachServices"]]
    if len(index_owners) != 1:
        raise SystemExit("NETFIX missing or ambiguous original IndexAgent owner")
    index_key, index_original = index_owners[0]
    index_owner = index_original.get("Label")
    if not isinstance(index_owner, str) or not re.fullmatch(r"com\.apple\.[A-Za-z0-9._-]{1,150}", index_owner):
        raise SystemExit("NETFIX invalid original IndexAgent owner")
    required = {"dev.idroid.dns", "com.apple.configd", "com.apple.akd",
                "com.apple.appleaccountd", "com.apple.appleidsetupd",
                "com.apple.amsaccountsd", "com.apple.appstored",
                "com.apple.itunesstored", "com.apple.jetpackassetd", "com.apple.apsd", "com.apple.cdpd", "com.apple.adid",
                "com.apple.ctkd", "com.apple.identityservicesd", "com.apple.followupd",
                "com.apple.cloudd", "com.apple.amsengagementd",
                "com.apple.transparencyd", "com.apple.familycircled", "com.apple.networkserviceproxy", "com.apple.syncdefaultsd",
                "com.apple.biomed", "com.apple.StatusKitAgent", index_owner}
    if required - labels:
        raise SystemExit("NETFIX missing job labels: " + ",".join(sorted(required-labels)))
    # Confirm that the selected service names actually occur in the firmware's jobs.
    account_services = {
        "com.apple.akd": "com.apple.ak.auth.xpc",
        "com.apple.appleaccountd": "com.apple.aa.daemon.xpc",
        "com.apple.appleidsetupd": "com.apple.appleidsetup.xpc",
        "com.apple.apsd": "com.apple.apsd",
        "com.apple.adid": "com.apple.adid",
        "com.apple.ctkd": "com.apple.ctkd.token-client",
        "com.apple.identityservicesd": "com.apple.identityservicesd.embedded.auth",
        "com.apple.followupd": "com.apple.corefollowup.agent",
        "com.apple.cloudd": "com.apple.cloudd",
        "com.apple.amsengagementd": "com.apple.xpc.amsengagementd",
        "com.apple.transparencyd": "com.apple.transparencyd",
        "com.apple.familycircled": "com.apple.familycircle.agent",
        "com.apple.networkserviceproxy": "com.apple.networkserviceproxy.fetch-token",
        "com.apple.syncdefaultsd": "com.apple.kvsd",
        "com.apple.biomed": "com.apple.biome.access.user",
        "com.apple.StatusKitAgent": "com.apple.StatusKit.publish",
    }
    by_label = {job.get("Label"): job for job in jobs.values() if isinstance(job, dict)}
    for label, name in account_services.items():
        if name not in by_label[label].get("MachServices", {}):
            raise SystemExit("NETFIX missing firmware service: " + name)
    expected_index = {k: v for k, v in index_original.items()
                      if k not in ("RunAtLoad", "KeepAlive", "LaunchEvents")}
    if jobs.get(index_key) != expected_index:
        raise SystemExit("NETFIX IndexAgent owner differs from on-demand original")
    print(f"NETFIX_INDEX_SERVICE_CONFIG PASS owner={index_owner}", flush=True)
    account_service_names = set(account_services.values()) | {index_service}
    catalog = dict(line.split("\t", 1) for line in
                   (root.parent / "netfix-auth-services.tsv").read_text().splitlines())
    if not all(catalog.get(n) == "configured" for n in account_service_names):
        raise SystemExit("NETFIX diagnostic catalog missing actual account services")
    # Check the restored real job against the original firmware. A fabricated
    # service or an eagerly relaunched job would not validate the hypothesis.
    original_push = [j for j in original_jobs.values()
                     if isinstance(j, dict) and j.get("Label") == "com.apple.apsd"]
    if len(original_push) != 1:
        raise SystemExit("NETFIX original Push job unavailable")
    expected_push = {k: v for k, v in original_push[0].items()
                     if k not in ("RunAtLoad", "KeepAlive", "LaunchEvents")}
    if by_label["com.apple.apsd"] != expected_push:
        raise SystemExit("NETFIX Push job differs from on-demand original")
    print("NETFIX_PUSH_CONFIG PASS", flush=True)
    # Derive the probe's public bootstrap service names from this actual
    # firmware, rather than assuming a private service name from another OS.
    original_cdp = [j for j in original_jobs.values()
                    if isinstance(j, dict) and j.get("Label") == "com.apple.cdpd"]
    if len(original_cdp) != 1:
        raise SystemExit("NETFIX original CDP job unavailable")
    expected_cdp = {k: v for k, v in original_cdp[0].items()
                    if k not in ("RunAtLoad", "KeepAlive", "LaunchEvents")}
    if by_label["com.apple.cdpd"] != expected_cdp:
        raise SystemExit("NETFIX CDP job differs from on-demand original")
    mach = expected_cdp.get("MachServices", {})
    if not isinstance(mach, dict):
        raise SystemExit("NETFIX CDP MachServices invalid")
    cdp_services = sorted(k for k in mach
                          if isinstance(k, str) and re.fullmatch(r"com\.apple\.cdp[A-Za-z0-9._-]{0,112}", k))
    if not cdp_services or len(cdp_services) > 32:
        raise SystemExit("NETFIX CDP service names unavailable or unexpected")
    print(f"NETFIX_CDP_CONFIG PASS services={len(cdp_services)}", flush=True)
    original_adid = [j for j in original_jobs.values()
                     if isinstance(j, dict) and j.get("Label") == "com.apple.adid"]
    if len(original_adid) != 1:
        raise SystemExit("NETFIX original ADID job unavailable")
    expected_adid = {k: v for k, v in original_adid[0].items()
                     if k not in ("RunAtLoad", "KeepAlive", "LaunchEvents")}
    if by_label["com.apple.adid"] != expected_adid:
        raise SystemExit("NETFIX ADID job differs from on-demand original")
    print("NETFIX_ADID_CONFIG PASS", flush=True)
    for label in ("com.apple.ctkd", "com.apple.identityservicesd", "com.apple.followupd",
                  "com.apple.cloudd", "com.apple.amsengagementd",
                  "com.apple.transparencyd", "com.apple.familycircled", "com.apple.networkserviceproxy", "com.apple.syncdefaultsd",
                  "com.apple.biomed", "com.apple.StatusKitAgent"):
        originals = [j for j in original_jobs.values()
                     if isinstance(j, dict) and j.get("Label") == label]
        if len(originals) != 1:
            raise SystemExit("NETFIX original account dependency unavailable: " + label)
        expected = {k: v for k, v in originals[0].items()
                    if k not in ("RunAtLoad", "KeepAlive", "LaunchEvents")}
        if by_label[label] != expected:
            raise SystemExit("NETFIX account dependency differs from on-demand original: " + label)
    print("NETFIX_ACCOUNT_DEPENDENCIES_CONFIG PASS", flush=True)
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
                 "ProgramArguments": ["/usr/local/bin/netfix_smoke", "cdp-probe", *cdp_services],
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
    jsc_output=output.with_name("netfix-jsc-control.log")
    if not jsc_output.resolve().is_relative_to(root):
        raise SystemExit("NETFIX: JSC output path leaves CI root")
    jsc_output.unlink(missing_ok=True)
    jsc_key="/System/Library/LaunchDaemons/dev.netfix.jsc-control.plist"
    if jsc_key in jobs:
        raise SystemExit("NETFIX JSC control already present")
    jobs[jsc_key]={"Label":"dev.netfix.jsc-control","UserName":"mobile",
                   "RunAtLoad":True,"POSIXSpawnType":"Interactive",
                   "ProgramArguments":["/usr/local/bin/netfix_smoke","jsc-control"],
                   "StandardOutPath":"/private/var/tmp/netfix-jsc-control.log",
                   "StandardErrorPath":"/private/var/tmp/netfix-jsc-control.log"}
    output.unlink(missing_ok=True)
    proc = None
    status = 1
    try:
        cache.write_bytes(plistlib.dumps(doc, fmt=plistlib.FMT_BINARY))
        with (work / "netfix-boot.log").open("wb") as boot:
            proc = subprocess.Popen([str(kernel), "--root", str(root),
                                     "--panel-port", "0",
                                     "--log", "missing,load,vm",
                                     "--only", "com.apple.WebKit.WebContent,WebContent,netfix_smoke",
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
                # Sample exit before reading: once exit is observed, include the
                # records already written instead of stopping on an older snapshot.
                exit_code = proc.poll()
                if output.is_file():
                    lines = complete_lines(output.read_text(errors="replace"))
                    complete = [line for line in lines if line.startswith("NETFIX")]
                    for line in complete[seen:]:
                        print(line, flush=True)
                    seen = len(complete)
                    if any(line.startswith("NETFIX_RESULT ") for line in lines):
                        status = 0 if smoke_passed(lines) else 1
                        break
                if exit_code is not None:
                    print("NETFIX boot process exited", exit_code)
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
        lines = complete_lines(output.read_text(errors="replace")) if output.is_file() else []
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
        vm_pattern = re.compile(r"NETFIX VM_MAP pid=\d+ size=\d+ mask=\d+ flags=\d+ prot=-?\d+ result=\d+ reason=(?:empty|range_limit|no_space|bad_address|outside|occupied|host_mmap|ok)")
        vm_events = []
        vm_count = 0
        vm_extra_pattern = re.compile(r"NETFIX (?:VM_BSD pid=(\d+) size=\d+ flags=\d+ prot=-?\d+ result=\d+|VM_PROTECT pid=(\d+) api=(?:bsd|mach) size=\d+ prot=-?\d+ result=\d+|VM_BSD_ALLOC_FAIL pid=(\d+) size=\d+ stage=(?:guest_allocator|host_mmap)|VM_BSD_RETRY pid=(\d+) size=\d+ noreserve=1 errno=\d+)")
        vm_extra = {}
        vm_extra_count = 0
        fp_events = []
        events = []
        auth_trace_events = deque(maxlen=400)
        auth_lookup_events = deque(maxlen=160)
        auth_rcv_events = deque(maxlen=160)
        protect_failures = deque(maxlen=120)
        logd_crash_pids = set()
        logd_protect_crashes = 0
        auth_lookup_roles = set()
        probe_lookup_requests = set()
        probe_lookup_replies = set()
        probe_account_events = deque(maxlen=32)
        runtime_catalog_count = 0
        auth_trace_pattern = re.compile(
            r"NETFIX AUTH_TRACE role=(?:settings|akd|appleaccountd|appleidsetupd|accountsd|amsaccountsd|appstore|appstored|itunesstored|securityd|trustd|nsurlsessiond|cdpd|apsd|cloudd|adid|followupd|devicecheckd|identityservicesd|transparencyd|familycircled|networkserviceproxy|amsengagementd|syncdefaultsd|bluetoothd|safari|auth-services|browserkit|webkit-content|webkit-enhanced|webkit-captive|webkit-gpu|webkit-networking|dns|probe) "
            r"pid=-?\d+ host=\d+ ms=\d+ stage=(?:start|exit|bootstrap|peer|ipc-error|ipc-probe|connect|socket-error|necp|signature-error) code=\d+ status=\d+ detail=-?\d+ "
            r"target=(?:none|other|kv-sync|setsockopt|getsockopt|transparency|family|networkproxy|engagement|authkit|appleaccount|appleidsetup|amsaccount|accounts|cdp|push|followup|devicecheck|identityservices|cloud|security|trust|urlsession|settings|akd|appleaccountd|appleidsetupd|accountsd|amsaccountsd|appstore|appstored|itunesstored|securityd|trustd|nsurlsessiond|cdpd|apsd|cloudd|adid|followupd|devicecheckd|identityservicesd|transparencyd|familycircled|networkserviceproxy|amsengagementd|syncdefaultsd|bluetoothd|safari|auth-services|browserkit|webkit-content|webkit-enhanced|webkit-captive|webkit-gpu|webkit-networking|dns|probe) capped=[01]")
        appos_events = {name: [] for name in ("auth-services", "browserkit")}
        auth_trace_probe_stages = set()
        push_pids = set()
        push_peers = set()
        push_exits = set()
        push_events = deque(maxlen=80)
        cdp_pids = set()
        cdp_exits = set()
        cdp_peers = set()
        cdp_events = deque(maxlen=100)
        adid_events = deque(maxlen=80)
        adid_pids = set()
        adid_peer_pids = set()
        adid_exits = set()
        adid_abnormal_exits = set()
        adid_probe_reply = False
        adid_null_failures = 0
        if trace.is_file():
            with trace.open(errors="replace") as stream:
                for line in stream:
                    safe_line = line.strip()
                    if re.fullmatch(r"NETFIX AUTH_RCV_FAIL role=[a-z-]+ pid=\d+ status=\d+ reason=(?:null-name|dead-sentinel|missing-name|dead-name|no-receive-right|port-died-during-wait|receive-right-lost|receive-right-moved|port-died|large-queued|large-discarded) capacity=\d+ message_size=\d+ trailer=\d+ large=[01](?: kind=(?:none|timer|kobject|port) message_id=\d+ sender_pid=-?\d+ via_set=[01])?", safe_line):
                        auth_rcv_events.append(safe_line)
                    if re.fullmatch(r"NETFIX MPROTECT_FAIL pid=\d+ size=\d+ prot=-?\d+ host_errno=\d+ guest_errno=\d+ mappings=-?\d+ limit=-?\d+", safe_line):
                        protect_failures.append(safe_line)
                    logd_crash = re.match(r"^ikernel: guest (?:breakpoint \(brk\)|illegal instruction|fault) \(/usr/libexec/logd pid (\d+)\):", safe_line)
                    if logd_crash:
                        logd_crash_pids.add(logd_crash[1])
                    if re.match(r"^libsystem_malloc\.dylib's message: logd\(\d+,", safe_line) and "can't mvm_protect" in safe_line:
                        logd_protect_crashes += 1
                    catalog_match = re.fullmatch(r"NETFIX AUTH_CATALOG_RUNTIME count=(\d+)", safe_line)
                    if catalog_match:
                        runtime_catalog_count = int(catalog_match[1])
                    # Fixed metadata only; names must be from the firmware catalog.
                    if re.fullmatch(r"NETFIX AUTH_LOOKUP role=[a-z-]+ pid=\d+ stage=(?:request|reply) id=\d+(?: request=\d+)? service=(?:com\.apple\.[A-Za-z0-9._-]{1,150}|unresolved) state=(?:configured|pruned|unknown) method=(?:typed-field|catalog-token|unresolved)(?: error_known=[01] error=-?\d+ descriptors=\d+)?",safe_line):
                        fields = dict(v.split("=", 1) for v in safe_line.split()[2:])
                        service = fields["service"]
                        if service == "unresolved" or catalog.get(service) == fields["state"]:
                            auth_lookup_events.append(safe_line)
                            if fields["stage"] == "request" and fields["state"] == "configured":
                                auth_lookup_roles.add(fields["role"])
                            if fields["role"] == "probe" and fields["state"] == "configured":
                                if service in account_service_names:
                                    probe_account_events.append(safe_line)
                                if fields["stage"] == "request":
                                    probe_lookup_requests.add(service)
                                else:
                                    probe_lookup_replies.add(service)
                                    if service == "com.apple.adid" and int(fields.get("descriptors", "0")) > 0:
                                        adid_probe_reply = True
                            if service == "com.apple.adid":
                                adid_events.append(safe_line)
                    elif re.fullmatch(r"NETFIX AUTH_PORT_FAIL role=[a-z-]+ pid=\d+ id=\d+ reason=(?:null|dead-sentinel|missing-name|dead-name|no-rights|disposition-or-stale|stale-generation|missing-send-right|missing-send-once-right|missing-receive-right|invalid-disposition) previous_service=(?:com\.apple\.[A-Za-z0-9._-]{1,150}|unresolved)",safe_line):
                        prior = safe_line.rsplit("=",1)[1]
                        if prior == "unresolved" or prior in catalog:
                            auth_lookup_events.append(safe_line)
                        if prior == "com.apple.adid":
                            adid_events.append(safe_line)
                            if "role=akd " in safe_line and "id=1200 reason=null " in safe_line:
                                adid_null_failures += 1
                    auth_match = auth_trace_pattern.fullmatch(safe_line)
                    if auth_match:
                        entry = auth_match.group(0)
                        auth_trace_events.append(entry)
                        fields = dict(item.split("=", 1) for item in entry.split()[2:])
                        role, stage, target = fields["role"], fields["stage"], fields["target"]
                        if role in appos_events and stage in ("start", "exit", "peer", "bootstrap", "signature-error"):
                            appos_events[role].append((stage, fields["pid"], fields["status"]))
                        if role == "apsd" and stage == "start":
                            push_pids.add(fields["pid"])
                        if role == "apsd" and stage == "exit":
                            push_exits.add(fields["pid"])
                        account_roles = {"akd", "appleaccountd", "appleidsetupd", "amsaccountsd", "accountsd"}
                        if stage == "peer" and role in account_roles and target == "apsd":
                            push_peers.add(fields["detail"])
                        if stage == "peer" and role == "apsd" and target in account_roles:
                            push_peers.add(fields["pid"])
                        if role == "apsd" or target in ("apsd", "push"):
                            push_events.append(entry)
                        if role == "cdpd" and stage == "start":
                            cdp_pids.add(fields["pid"])
                        if role == "cdpd" and stage == "exit":
                            cdp_exits.add(fields["pid"])
                        if stage == "peer" and role in account_roles and target == "cdpd":
                            cdp_peers.add(fields["detail"])
                        if stage == "peer" and role == "cdpd" and target in account_roles:
                            cdp_peers.add(fields["pid"])
                        if role == "cdpd" or target in ("cdpd", "cdp"):
                            cdp_events.append(entry)
                        if role == "adid":
                            if stage == "start":
                                adid_pids.add(fields["pid"])
                            elif stage == "exit":
                                adid_exits.add(fields["pid"])
                                if int(fields["status"]) != 0:
                                    adid_abnormal_exits.add(fields["pid"])
                        if stage == "peer" and role in account_roles and target == "adid":
                            adid_peer_pids.add(fields["detail"])
                        if stage == "peer" and role == "adid" and target in account_roles:
                            adid_peer_pids.add(fields["pid"])
                        if role == "adid" or target == "adid":
                            adid_events.append(entry)
                        if "role=probe " in entry:
                            auth_trace_probe_stages.add(entry.split("stage=",1)[1].split(" ",1)[0])
                    match = pattern.search(line)
                    if match and len(events) < 480:
                        events.append(match.group(0))
                    vm_match = vm_pattern.fullmatch(line.strip())
                    if vm_match:
                        vm_count += 1
                        vm_events.append(vm_match.group(0))
                        if len(vm_events) > 240:
                            del vm_events[0]
                    extra = vm_extra_pattern.fullmatch(line.strip())
                    if extra:
                        vm_extra_count += 1
                        pid = int(extra[1] or extra[2] or extra[3] or extra[4])
                        if pid in vm_extra or len(vm_extra) < 16:
                            vm_extra.setdefault(pid, deque(maxlen=120)).append(extra.group(0))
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
        assert_args = []
        pending_assert = None
        arg_rx = re.compile(r"^\s+x0\s+([0-9a-fA-F]+)\s+x1\s+([0-9a-fA-F]+)\s+x2\s+[0-9a-fA-F]+\b")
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
                    if pending_assert:
                        a=arg_rx.match(line)
                        if a:
                            assert_args.append((*pending_assert,int(a[1],16),int(a[2],16)))
                        pending_assert=None
                    m = crash_rx.match(line)
                    if m:
                        active_role = roles.get(pathlib.PurePosixPath(m[1]).name)
                        active_pid = m[2]
                        pc_off=code_offset(m[5])
                        if active_role in ("webcontent","probe") and m[3]=="5" and pc_off.startswith("0x"):
                            pending_assert=(active_pid,int(pc_off,16))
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
        crash_offsets = {int(m, 16) for line in details for m in re.findall(r"(?:pc_offset|lr_offset|offset)=(0x[0-9a-fA-F]+)", line)}
        if crash_offsets:
            results.append(f"NETFIX WTF_ASSERT candidates={len(assert_args)}")
            results.extend(cache_code_locations(root, crash_offsets, assert_args))
        # Resolve sampled media code in the CI firmware independently of the
        # WebKit verdict. No firmware or device log archive is uploaded.
        results.extend(cache_code_locations(root, set(), media_addresses=(
            0x180549144, 0x1805494b4, 0x1805494e4, 0x19729f748, 0x19729f7ac)))
        results.append(f"NETFIX_AUTH_TRACE_GATE {'PASS' if {'start','connect'} <= auth_trace_probe_stages else 'FAIL'}")
        if not {'start','connect'} <= auth_trace_probe_stages:
            status = 1
        if appos_start:
            for role, records in appos_events.items():
                started = {pid for stage, pid, _ in records if stage == "start"}
                active = {pid for stage, pid, _ in records if stage in ("bootstrap", "peer")}
                exits = [code for stage, _, code in records if stage == "exit"]
                failures = sum(stage == "signature-error" for stage, _, _ in records)
                results.append(f"NETFIX_APPOS_RUNTIME role={role} starts={len(started)} "
                               f"ipc_pids={len(started & active)} exits={len(exits)} "
                               f"nonzero_exits={sum(code != '0' for code in exits)} signature_errors={failures}")
                if not (started & active) or failures:
                    status = 1
        results.extend(auth_trace_events)
        results.extend(auth_lookup_events)
        results.extend(auth_rcv_events)
        results.extend(protect_failures)
        guard_ok = any(re.fullmatch(r"NETFIX_GUARD_PROBE PASS page=16384 errno=0 operations=4096", x) for x in results)
        results.append(f"NETFIX_GUARD_GATE {'PASS' if guard_ok else 'FAIL'}")
        results.append(f"NETFIX_LOGD_CRASHES count={len(logd_crash_pids)} protect_crashes={logd_protect_crashes}")
        # A short credential-free probe cannot prove long-term logd stability.
        # Keep readback independently visible, never substitute it for sign-in.
        if not any(x.startswith("NETFIX_LOG_STORE ") for x in results):
            results.append("NETFIX_LOG_STORE NOT_OBSERVED")
        if not guard_ok or logd_crash_pids or logd_protect_crashes:
            status = 1
        # Keep the actual known-service probe evidence even if the global
        # tail has been filled by other daemons.
        results.extend(probe_account_events)
        live_lookups = probe_lookup_requests & probe_lookup_replies & account_service_names
        lookup_ok = bool(live_lookups) and runtime_catalog_count == len(catalog)
        results.append(f"NETFIX_AUTH_LOOKUP_GATE {'PASS' if lookup_ok else 'FAIL'} roles={len(auth_lookup_roles)} records={len(auth_lookup_events)} probe_matches={len(live_lookups)} catalog={runtime_catalog_count}/{len(catalog)}")
        if not lookup_ok:
            status = 1
        # Keep Push-specific evidence independently of the general trace tail.
        results.extend(push_events)
        push_active = bool((push_pids & push_peers) - push_exits)
        results.append(f"NETFIX_PUSH_RUNTIME {'PASS' if push_active else 'FAIL'} starts={len(push_pids)} peers={len(push_peers)} exits={len(push_exits)}")
        if not push_active:
            status = 1
        # A bootstrap lookup is not a successful authentication. Require
        # evidence of the original daemon starting and surviving the smoke.
        # Report account IPC separately: the credential-free probe may not
        # exercise the account-dependent operations on every boot.
        results.extend(cdp_events)
        cdp_live = cdp_pids - cdp_exits
        cdp_lookup = any(line.startswith("NETFIX_CDP_LOOKUP PASS ") for line in results)
        cdp_ok = bool(cdp_live) and cdp_lookup
        results.append(f"NETFIX_CDP_RUNTIME {'PASS' if cdp_ok else 'FAIL'} starts={len(cdp_pids)} peers={len(cdp_peers)} exits={len(cdp_exits)}")
        results.append(f"NETFIX_CDP_ACCOUNT_IPC {'OBSERVED' if cdp_live & cdp_peers else 'NOT_OBSERVED'}")
        if not cdp_ok:
            status = 1
        # The exact failure seen on the phone was a null Mach destination.
        # Require the original service lookup to return a real port and its
        # matching trace. No authentication or device trust request is made.
        results.extend(adid_events)
        adid_lookup_ok = ("NETFIX_ADID_LOOKUP PASS" in results and adid_probe_reply
                          and "com.apple.adid" in live_lookups)
        results.append(f"NETFIX_ADID_GATE {'PASS' if adid_lookup_ok and not adid_null_failures and not adid_abnormal_exits else 'FAIL'} null_failures={adid_null_failures} abnormal_exits={len(adid_abnormal_exits)}")
        results.append(f"NETFIX_ADID_RUNTIME {'OBSERVED' if adid_pids else 'NOT_OBSERVED'} starts={len(adid_pids)} peers={len(adid_peer_pids)} exits={len(adid_exits)}")
        if not adid_lookup_ok or adid_null_failures or adid_abnormal_exits:
            status = 1
        results.append("NETFIX WEBPROC captured_events=" + str(len(proc_events)))
        results.extend(proc_events)
        results.append("NETFIX MDNS captured_events=" + str(len(events)))
        results.extend(events)
        results.append("NETFIX FILEPORT captured_events=" + str(len(fp_events)))
        results.extend(fp_events)
        results.append(f"NETFIX VM_MAP captured_events={len(vm_events)} total={vm_count}")
        results.extend(vm_events)
        results.append(f"NETFIX VM_EXTRA captured_events={sum(map(len,vm_extra.values()))} total={vm_extra_count}")
        for pid in sorted(vm_extra):
            results.extend(vm_extra[pid])
        if activation_output.is_file():
            activation_lines = [line for line in activation_output.read_text(errors="replace").splitlines()
                                if line.startswith("NETFIX activation server ")]
            results.extend(activation_lines[-30:])
        else:
            results.append("NETFIX activation server log unavailable")
        if jsc_output.is_file():
            jsc_lines=[line for line in jsc_output.read_text(errors="replace").splitlines()
                       if re.fullmatch(r"NETFIX JSC_CONTROL stage=(load|context|eval)|NETFIX_JSC_CONTROL (?:PASS|FAIL(?: \((?:load|symbols|context|script)\))?)",line)]
            results.extend(jsc_lines)
            if not any(line.startswith("NETFIX_JSC_CONTROL ") for line in jsc_lines):
                results.append("NETFIX_JSC_CONTROL INCOMPLETE (crash or timeout)")
        else:
            results.append("NETFIX_JSC_CONTROL INCOMPLETE (no output)")
        webkit_ok = terminal_pass(results, "NETFIX_WEBKIT_PROBE")
        keychain_ok = terminal_pass(results, "NETFIX_KEYCHAIN")
        results.append("NETFIX_WEBKIT_GATE " + ("PASS" if webkit_ok else "FAIL"))
        results.append("NETFIX_KEYCHAIN_GATE " + ("PASS" if keychain_ok else "FAIL"))
        if not smoke_passed(results):
            status = 1
        report.write_text("\n".join(host_results + results) + "\n")
        print(report.read_text(), end="")
    return status

if __name__ == "__main__":
    sys.exit(main())

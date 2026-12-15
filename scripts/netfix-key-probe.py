#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare transient keys in a disposable guest without a user session."""

import importlib.util
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time


spec = importlib.util.spec_from_file_location("netfix_boot", Path(__file__).with_name("netfix-runtime-probe.py"))
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)

MODES = ("software_default", "software_acl", "enclave_default", "enclave_acl", "software_after")
RESULT = re.compile(
    rb"NETFIX_KEY RESULT mode=((?:software|enclave)_(?:default|acl)|software_after) "
    rb"stage=(access|create|attributes|public|sign|verify|negative|ok|exception) "
    rb"domain=(none|osstatus|ctk|other) code=(-?[0-9]{1,19}) token=(yes|no|unknown)")
READY = b"NETFIX_KEY READY"
DONE = b"NETFIX_KEY DONE"
PORT = 27042


def cause_records(data):
    # C probe only. All fields are fixed enums and signed numeric codes.
    lines = [x for x in data.splitlines() if x.startswith(b"NETFIX_CAUSE")]
    if len(lines) != len(MODES):
        raise ValueError("wrong number of cause records")
    result = []
    for mode, line in zip(MODES, lines):
        m = re.fullmatch(rb"NETFIX_CAUSE mode=([a-z_]+) domain=(osstatus|posix|mach|cocoa|ctk|la|url|other|none) "
                         rb"code=(-?[0-9]{1,19})", line)
        if not m or mode != m[1].decode():
            raise ValueError("invalid cause record")
        domain, code = m[2].decode(), int(m[3])
        if not -(2**63) <= code < 2**63 or (domain == "none" and code):
            raise ValueError("invalid cause code")
        result.append((mode, domain, code))
    return result


def readiness(data, timing):
    allowed = rb"(osstatus|posix|mach|cocoa|ctk|la|url|other|none)"
    lines = [x for x in data.splitlines() if x.startswith(b"NETFIX_POLICY")]
    if len(lines) != 1 or timing not in ("early", "late"):
        raise ValueError("invalid policy result count")
    match = re.fullmatch(rb"NETFIX_POLICY timing=(early|late) stage=(framework|runtime|context|policy) "
                         rb"available=([01]) domain=" + allowed + rb" code=(-?[0-9]{1,19})", lines[0])
    if not match or timing != match[1].decode():
        raise ValueError("invalid policy record")
    stage, ok, domain, code = match[2].decode(), int(match[3]), match[4].decode(), int(match[5])
    if not -(2**63) <= code < 2**63 or (domain == "none" and code) or (
            ok and (stage, domain, code) != ("policy", "none", 0)):
        raise ValueError("inconsistent policy result")
    return stage, ok, domain, code


def details(data):
    observed = {mode: (0 if domain == "none" else 1) for mode, domain, _ in cause_records(data)}
    for line in data.splitlines():
        if not line.startswith(b"NETFIX_DETAIL"):
            continue
        match = re.fullmatch(rb"NETFIX_DETAIL mode=([a-z_]+) level=([23]) "
                             rb"domain=(osstatus|posix|mach|cocoa|ctk|la|url|other) code=(-?[0-9]{1,19})", line)
        if not match:
            raise ValueError("invalid nested result")
        mode, level, domain, code = match[1].decode(), int(match[2]), match[3].decode(), int(match[4])
        if observed.get(mode, 0) + 1 != level or not -(2**63) <= code < 2**63:
            raise ValueError("inconsistent nested result")
        observed[mode] = level
        yield mode, level, domain, code


def scenario(name):
    if name not in ("app", "lab", "lab-read"):
        raise ValueError("unreviewed comparison")
    extra = ["--lab-account-io", "read-only"] if name == "lab-read" else []
    mask = "missing,load,trap" + (",auth-origin" if name != "app" else "")
    return extra, mask


def acm_flags(mode):
    if mode == "normal":
        return []
    if mode == "empty-context":
        return ["--experimental-acm-context"]
    raise ValueError("unreviewed mode")


def parse(data):
    """Emit only complete, strictly typed fields. Never return arbitrary guest text."""
    lines = [line for line in data.splitlines() if line.startswith(b'NETFIX_KEY')]
    if not lines or DONE not in lines:
        return None
    if len(lines) != 2 + 2 * len(MODES) or lines[0] != READY or lines[-1] != DONE:
        raise ValueError("invalid guest message framing")
    results = []
    for i, mode in enumerate(MODES):
        if lines[1 + 2*i] != ("NETFIX_KEY BEGIN mode=" + mode).encode():
            raise ValueError("wrong order")
        m = RESULT.fullmatch(lines[2 + 2*i])
        if not m or m[1].decode() != mode:
            raise ValueError("invalid guest result")
        stage, domain, code, token = m[2].decode(), m[3].decode(), int(m[4]), m[5].decode()
        if not -(2**63) <= code < 2**63:
            raise ValueError("code outside signed range")
        if stage == "ok" and (domain, code, token) != ("none", 0, "yes" if mode.startswith("enclave_") else "no"):
            raise ValueError("inconsistent success")
        results.append((mode, stage, domain, code, token))
    return results


def read_status(path):
    # Guest markers can disappear between polls and home-ready is published by
    # rename. Only a missing file is transient. Reject links and malformed data.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return b""
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError("invalid control file")
        return f.read(65536)


def gate(trigger, mode):
    if mode not in MODES:
        raise ValueError("unknown case")
    return trigger.with_name(trigger.name + "." + mode)


def register(root, probe, digest, timing="late"):
    if timing not in ("early", "late"):
        raise ValueError("invalid readiness timing")
    if (probe.is_symlink() or not probe.is_file() or probe.stat().st_size > 4*1024*1024
            or not re.fullmatch(r"[a-f0-9]{64}", digest) or boot.sha256(probe) != digest):
        raise ValueError("probe digest")
    with probe.open("rb") as f:
        if f.read(8) != b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01":
            raise ValueError("expected ARM64 Mach-O")
    program = "/usr/libexec/netfix_key_probe"
    target = root / program[1:]
    cache = root / "System/Library/xpc/launchd.plist"
    # First boot can clear /var/tmp after host setup. Use the same guest
    # directory as idroid-installd's home-ready marker for both signals.
    control = root / "private/var/idroid"
    if any(p.resolve() != p for p in (target, cache, control)) or target.exists():
        raise ValueError("invalid guest layout")
    control.mkdir(mode=0o755, exist_ok=True)
    status = control / "netfix-key-probe.log"
    trigger = control / "netfix-key-probe.go"
    if any(gate(trigger, m).is_symlink() or gate(trigger, m).exists() for m in MODES):
        raise ValueError("stale trigger")
    with status.open("xb"):
        pass
    status.chmod(0o666)
    shutil.copyfile(probe, target)
    target.chmod(0o755)
    blob = plistlib.loads(cache.read_bytes())
    jobs = blob["LaunchDaemons"]
    name = "/System/Library/LaunchDaemons/dev.netfix.keyprobe.plist"
    if name in jobs:
        raise ValueError("duplicate job")
    jobs[name] = {"Label": "dev.netfix.keyprobe", "ProgramArguments": [program, timing],
                  "UserName": "mobile", "RunAtLoad": True, "POSIXSpawnType": "Interactive",
                  "StandardOutPath": "/private/var/idroid/netfix-key-probe.log"}
    cache.write_bytes(plistlib.dumps(blob, fmt=plistlib.FMT_BINARY, sort_keys=False))
    return status, trigger


# Only these numeric error conditions are counted, without recording free text.
CHECKS = {
    "key_decode": (b"SecKeyCreateRandomKey", b"-26275"),
    "key_context": (b"SecKeyCreateRandomKey", b"-26276"),
    "acm_creation_failed": (b"ACMContextCreate failed",),
    "context_export_failed": (b"LAContext.externalizedContext failed",),
    "reference": (b"Failed to create reference key",),
    "adi": (b"ADIProvisioningEnd", b"-43004"),
    "anisette": (b"AKAnisetteError", b"-8004"),
    "auth_mode_failed": (b"AKAuthenticationError", b"-7010"),
    "service_absent": (b"com_apple_driver_FairPlayIOKit", b"-> 0"),
    "acm_absent": (b"IOKit match ", b"AppleCredentialManager", b"-> 0"),
    "missing_chip": (b"Failed to get ChipID",),
    "ctk_invalid_type": (b"Unexpected aks_key_type",),
    "hsa_lookup": (b"AUTH_TRACE role=", b"target=hsa "),
    "service_item": (b"NETFIX AUTH_ORIGIN role=adid ", b" event=iter_item "),
    "service_open": (b"NETFIX AUTH_ORIGIN role=adid ", b" event=fp_open "),
    "service_denied": (b"NETFIX AUTH_ORIGIN role=adid ", b" event=fp_method_denied "),
    "adi_ok": (b"ADIProvisioningEnd succeeded",),
}


def blocking_error(counts):
    return any(counts[k] for k in ("adi", "anisette", "reference", "key_context", "key_decode",
                                    "auth_mode_failed", "acm_creation_failed", "context_export_failed"))


ACCOUNT_LABELS = frozenset("com.apple." + label for label in (
    "akd", "appleaccountd", "appleidsetupd", "apsd", "cdpd", "adid", "ctkd",
    "identityservicesd", "followupd", "cloudd", "syncdefaultsd",
    "findmy.findmylocated", "icloud.findmydeviced", "icloud.searchpartyd",
))


def account_job_counts(stock, prepared, disabled):
    """Compare every job by original path and label. Reject extra owners."""
    def select(jobs, label):
        return [(p, v) for p, v in jobs.items() if isinstance(v, dict) and v.get("Label") == label]

    defined = retained = matching = masked = 0
    for label in ACCOUNT_LABELS:
        before, after = select(stock, label), select(prepared, label)
        defined += len(before) == 1
        retained += len(after) == 1
        masked += bool(disabled.get(label))
        if len(before) == 1:
            path, job = before[0]
            expected = {k: v for k, v in job.items() if k not in ("RunAtLoad", "KeepAlive", "LaunchEvents")}
            matching += after == [(path, expected)]
    return defined, retained, matching, masked


def account_jobs_installed(root):
    cache = root / "System/Library/xpc/launchd.plist"
    disabled = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
    counts = account_job_counts(
        plistlib.loads(cache.with_name("launchd.plist.orig").read_bytes())["LaunchDaemons"],
        plistlib.loads(cache.read_bytes())["LaunchDaemons"],
        plistlib.loads(disabled.read_bytes()))
    print("NETFIX_ACCOUNT_SET defined=%d retained=%d on_demand=%d overrides=%d" % counts)
    return counts == (14, 14, 14, 0)


def service_installed(root):
    cache = root / "System/Library/xpc/launchd.plist"
    disabled = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
    name, label = "com.apple.hsa-authentication-server", "com.apple.imagent"
    def owners(path):
        jobs = plistlib.loads(path.read_bytes())["LaunchDaemons"]
        return [v for v in jobs.values() if isinstance(v, dict) and isinstance(v.get("MachServices"), dict)
                and name in v["MachServices"]]
    original, configured = owners(cache.with_name("launchd.plist.orig")), owners(cache)
    retained = False
    if len(original) == len(configured) == 1 and original[0].get("Label") == label:
        reference = dict(original[0])
        for k in ("RunAtLoad", "KeepAlive", "LaunchEvents"):
            reference.pop(k, None)
        retained = configured == [reference] and not plistlib.loads(disabled.read_bytes()).get(label)
    print(f"NETFIX_HSA original_owners={len(original)} retained_owners={len(configured)} "
          f"unchanged_on_demand={int(retained)}")
    return retained


def auxiliary(data):
    patterns = {
        "LOCKS": rb"NETFIX_LOCKS RESULT status=(ok|failed) stage=(ok|create|write|first|second|single|both|preserve|release|exclusive|truncate|unlink|close) code=(-?[0-9]{1,10})",
        "HSA": rb"NETFIX_HSA RESULT status=(ok|failed) stage=(ok|symbols|bootstrap|lookup) code=(-?[0-9]{1,10})",
    }
    valid = data.splitlines().count(b"NETFIX_AUX DONE") == 1
    stages = [m[1].decode() for line in data.splitlines()
              if (m := re.fullmatch(rb"NETFIX_STEP (symbols|bootstrap|lookup|release)", line))]
    print(f"NETFIX_HSA last_step={stages[-1] if stages else 'none'} finished={int(valid)}")
    for name, pattern in patterns.items():
        lines = [line for line in data.splitlines() if line.startswith(("NETFIX_" + name).encode())]
        match = re.fullmatch(pattern, lines[0]) if len(lines) == 1 else None
        if not match:
            print(f"NETFIX_{name} incomplete=1")
            valid = False
            continue
        status, stage, code = match[1].decode(), match[2].decode(), int(match[3])
        print(f"NETFIX_{name} status={status} stage={stage} code={code}")
        valid = valid and (status, stage, code) == ("ok", "ok", 0)
    return valid


class Counters(threading.Thread):
    """Discard raw boot output. Counts cover all callers and cannot prove causality."""
    def __init__(self, stream):
        super().__init__(daemon=True)
        self.stream = stream
        self.unsupported = self.shape132 = self.probe_seen = self.dyld_error = 0
        self.errors = dict.fromkeys(CHECKS, 0)

    def run(self):
        while line := self.stream.readline(65536):
            for key, words in CHECKS.items():
                if words[0] in line and all(w in line for w in words[1:]):
                    self.errors[key] += 1
            if b"netfix_key_probe" in line:
                self.probe_seen = 1
            if any(k in line for k in (b"Symbol not found:", b"Library not loaded:", b"missing symbol called")):
                self.dyld_error = 1
            if (b"AUTH_IOKIT method host_pid=" in line and
                    b"dispatch=AppleKeyStore type=0 async=0 selector=43 " in line and
                    b"handler=unsupported status=0xe00002c7" in line):
                self.unsupported += 1
                if b"scalar_in=1 inline_in=132 ool_in=0 " in line:
                    self.shape132 += 1


def prepare(root, source):
    if root.resolve() != root or not all((root / p).is_file() for p in
            (".system-volume", "private/var/.data-volume", "sbin/launchd")):
        raise ValueError("prepared root required")
    for src, name in (("netfix-dns-bridge", "idroid-dns"), ("netfix-installer", "idroid-installd")):
        dest = root / "usr/libexec" / name
        if dest.resolve() != dest:
            raise ValueError("invalid guest path")
        shutil.copyfile(source / "build/guest" / src, dest)
        dest.chmod(0o755)
    subprocess.run([str(source / "build/host/fwprep"), "job", "-root", str(root)],
                   env=boot.child_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=180)
    home = root / "private/var/idroid/home-ready"
    if home.resolve() != home:
        raise ValueError("invalid home path")
    home.unlink(missing_ok=True)
    return home


def compare(proc, kernel, home, status, trigger, counters, trace_aks=False):
    started = time.monotonic()
    report_at = 0
    ready_at = None
    while (elapsed := time.monotonic() - started) < 310:
        if proc.poll() is not None:
            raise RuntimeError("boot exited")
        names = set(boot.kernel_processes(kernel).values())
        service = "securityd" in names
        desktop = read_status(home) == b"1\n"
        loaded = READY in read_status(status).splitlines()
        if elapsed >= report_at:
            print(f"NETFIX_KEY boot={int(elapsed)} home={int(desktop)} securityd={int(service)} "
                  f"command={int(loaded)} ctkd={int('ctkd' in names)} probe_live={int('netfix_key_prob' in names)} "
                  f"load_seen={counters.probe_seen} dyld_error_any={counters.dyld_error}")
            report_at += 30
        if loaded and desktop and "launchd" in names:
            if ready_at is None:
                ready_at = elapsed
            elif elapsed - ready_at >= (5 if service else 45):
                break
        else:
            ready_at = None
        time.sleep(0.5)
    else:
        raise TimeoutError("guest readiness")
    print(f"NETFIX_KEY HOME_READY securityd={int(service)} command=1 boot_seconds={int(elapsed)}")
    print("NETFIX_SETTINGS before_probes", *(f"{k}={v}" for k, v in counters.errors.copy().items()))
    if not trace_aks:
        print("NETFIX_KEY AKS43_UNSUPPORTED trace=disabled")
    # Leave all five cases in one process. Separating the release windows
    # prevents one call from being counted in two cases. Other services can
    # still be active, so the counts are temporal and not caller attribution.
    deadline = time.monotonic() + 90
    results = None
    for i, mode in enumerate(MODES):
        quiet = counters.unsupported
        time.sleep(1.0)
        before, initial132 = counters.unsupported, counters.shape132
        start = counters.errors.copy()
        with gate(trigger, mode).open("xb") as f:
            f.write(b"1\n")
        while time.monotonic() < deadline:
            data = read_status(status)
            if proc.poll() is not None:
                raise RuntimeError("guest exited")
            if i + 1 == len(MODES):
                results = parse(data)
                if results is not None:
                    break
            else:
                complete = [m[1].decode() for line in data.splitlines() if (m := RESULT.fullmatch(line))]
                if complete == list(MODES[:i+1]):
                    break
            time.sleep(.1)
        else:
            print(f"NETFIX_KEY INCOMPLETE mode={mode}")
            raise TimeoutError("incomplete command")
        time.sleep(.5)
        print(f"NETFIX_WINDOW mode={mode}", *(f"{k}={counters.errors[k] - start[k]}" for k in (
            "service_absent", "service_item", "service_open", "service_denied", "adi", "adi_ok")))
        if trace_aks:
            print(f"NETFIX_KEY AKS43_UNSUPPORTED mode={mode} idle={before-quiet} "
                  f"interval={counters.unsupported-before} input132_interval={counters.shape132-initial132}")
    if results is None:
        raise RuntimeError("missing final result")
    for mode, stage, domain, code, token in results:
        print(f"NETFIX_KEY RESULT mode={mode} stage={stage} domain={domain} code={code} token={token}")
    if os.environ.get("KEY_COMPARISON") is not None:
        for mode, domain, code in cause_records(read_status(status)):
            print(f"NETFIX_CAUSE mode={mode} domain={domain} code={code}")
        for mode, level, domain, code in details(read_status(status)):
            print(f"NETFIX_DETAIL mode={mode} level={level} domain={domain} code={code}")
    return all(r[1] == "ok" for r in results)


def main():
    flags = acm_flags(os.environ["SETTINGS_ACM_MODE"])
    case = os.environ.get("KEY_COMPARISON", "lab")
    extra, mask = scenario(case)
    if "KEY_COMPARISON" in os.environ and flags:
        raise ValueError("only standard activation is allowed")
    print(f"NETFIX_COMPARISON case={case} manual_submit=0")
    print(f"NETFIX_SETTINGS experimental_acm={int(bool(flags))}")
    ws = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    work, source = ws / "work/runtime", ws / ("app-source" if case == "app" else "source")
    if work.resolve() != work or source.resolve() != source:
        raise ValueError("expected disposable workspace")
    root = work / "root"
    print("NETFIX_KEY SIGNIN NOT_RUN")
    import netfix_settings_ui as ui
    home = prepare(root, source)
    retained = service_installed(root)
    profile_ok = account_jobs_installed(root)
    timing = os.environ.get("POLICY_TIMING", "late")
    status, trigger = register(root, ws / "probe/netfix_key_probe", os.environ["NETFIX_PROBE_SHA256"], timing)
    with tempfile.TemporaryDirectory(dir=work) as private:
        kernel = Path(private) / "ikernel"
        shutil.copyfile(source / "build/android/ikernel", kernel)
        kernel.chmod(0o700)
        digest = os.environ["APP_KERNEL_SHA256" if case == "app" else "ACM_KERNEL_SHA256"]
        if boot.sha256(kernel) != digest:
            raise ValueError("kernel digest")
        panel = ui.settings_panel(boot, PORT)
        proc = subprocess.Popen([str(kernel), "--root", str(root), "--scratch", private, "--panel-port", str(PORT),
                                 "--log", mask, "--only", "akd,adid,ctkd,mobileactivationd",
                                 "--guest-env", "OS_ACTIVITY_DT_MODE=1",
                                 *flags, *extra, "/sbin/launchd"],
                                cwd=work, env=boot.child_environment(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            counters = Counters(proc.stdout)
            counters.start()
            panel.start()
            keys_ok = compare(proc, kernel, home, status, trigger, counters, trace_aks=bool(flags))
            deadline = time.monotonic() + 18
            while b"NETFIX_AUX DONE" not in read_status(status).splitlines() and time.monotonic() < deadline:
                time.sleep(.25)
            early_status = read_status(status)
            policy_stage, possible, domain, code = readiness(early_status, timing)
            print(f"NETFIX_POLICY timing={timing} stage={policy_stage} available={possible} domain={domain} code={code}")
            if b"NETFIX_AUX DONE" not in early_status.splitlines():
                print("NETFIX_HSA pending=1 probe_live=" +
                      str(int("netfix_key_prob" in boot.kernel_processes(kernel).values())))
            # Keep key testing separate from the Settings action.
            time.sleep(45)
            before = counters.errors.copy()
            before_aks = counters.unsupported
            print("NETFIX_SETTINGS preflight", *(f"{k}={v}" for k, v in before.items()))
            manual = []
            def at_tap(name):
                if name == "manual_form":
                    manual.append(counters.errors.copy())
            form = ui.reach_form(boot, panel, kernel, work, before_tap=at_tap)
            time.sleep(90)
            if proc.poll() is not None or not counters.is_alive():
                raise RuntimeError("guest or event reader stopped")
            after = counters.errors.copy()
            if len(manual) == 1 and form:
                print("NETFIX_SETTINGS manual", *(f"{k}={after[k] - manual[0][k]}" for k in CHECKS))
            else:
                print("NETFIX_SETTINGS manual=NOT_OBSERVED")
            active = set(boot.kernel_processes(kernel).values())
            print(f"NETFIX_LIVE coreauthd={int('coreauthd' in active)} ctkd={int('ctkd' in active)} "
                  f"securityd={int('securityd' in active)}")
            services_ok = auxiliary(read_status(status))
            delta = {k: after[k] - before[k] for k in CHECKS}
            print("NETFIX_SETTINGS during_ui", *(f"{k}={v}" for k, v in delta.items()),
                  f"aks43={counters.unsupported-before_aks if flags else 'disabled'}")
            print(f"NETFIX_SETTINGS form={int(form)} provider={int(retained)} checks={int(services_ok)} "
                  f"keys={int(keys_ok)} ctkd={int('ctkd' in active)} imagent={int('imagent' in active)} "
                  "signin=NOT_RUN")
            # Report component checks independently. A visible form can coexist
            # with a failed provisioning attempt. Do not mask that failure.
            blockers = blocking_error(after)
            print(f"NETFIX_SETTINGS components_ok={int(retained and services_ok)} form_reached={int(form)} "
                  f"all_keys_ok={int(keys_ok)} observed_errors_during_ui={int(blocking_error(delta))} "
                  f"observed_errors_total={int(blockers)}")
            passed = (profile_ok and keys_ok and retained and services_ok and form and len(manual) == 1
                      and after["adi_ok"] > manual[0]["adi_ok"] and not blockers)
        finally:
            panel.stop_event.set()
            remaining = boot.stop_kernel(kernel, proc, immediate=True)
            print(f"NETFIX_KEY CLEANUP remaining={remaining}")
            if remaining:
                raise RuntimeError("cleanup failed")
            proc.stdout.close()
        return 0 if passed else 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, boot.interrupt)
    try:
        rc = main()
    except Exception as exc:
        # Only the exception class and our own source line may appear in public CI.
        trace = exc.__traceback__
        while trace.tb_next and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        print(f"NETFIX_KEY INFRA_ERROR type={type(exc).__name__} line={trace.tb_lineno}")
        rc = 2
    raise SystemExit(rc)

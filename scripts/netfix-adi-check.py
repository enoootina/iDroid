#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the unmodified account form or an idle control on a disposable volume."""

import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time

import netfix_settings_ui as ui
import netfix_panel_sample
from netfix_adi_events import Events, SETTINGS_SERVICES
from netfix_origin import OriginEvents

spec = importlib.util.spec_from_file_location("netfix_key_host", Path(__file__).with_name("netfix-key-probe.py"))
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
boot = host.boot
FIELDS = tuple(sorted(Events().snapshot() | OriginEvents().snapshot()))
SCREEN_SECONDS = 135
ACCOUNT_JOBS = {
    "akd": "com.apple.ak.auth.xpc",
    "appleaccountd": "com.apple.aa.daemon.xpc",
    "appleidsetupd": "com.apple.appleidsetup.xpc",
}
ACTIVATION = ("RunAtLoad", "KeepAlive", "LaunchEvents")
REQUIRED = {"start_http_200", "start_ok", "end_failed", "end_ok", "anisette", "key_context",
            "key_decode", "reference", "storage_events", "storage_capped", "paired_failures",
            "paired_successes"}
SWAPS = re.compile(rb"frames: ([0-9]{1,9}) swaps in [0-9]{1,12} ms; behind others ")


class Observations:
    """Keep the text counters as a coverage check, never as writer records."""
    def __init__(self):
        self._legacy = Events()
        self._origin = OriginEvents()
        self._lock = threading.Lock()

    def feed(self, line):
        with self._lock:
            if line.startswith(b"NETFIX AUTH_ORIGIN "):
                self._origin.feed(line)
            else:
                if line.startswith(b"NETFIX AUTH_TRACE "):
                    self._origin.peer(line)
                self._legacy.feed(line)

    def mark(self, *, report_calls=False):
        with self._lock:
            data = self._legacy.snapshot() | self._origin.snapshot()
            if report_calls:
                for (number, outcome, during), count in sorted(self._legacy.unsupported().items()):
                    print(f"NETFIX_BSD number={number} outcome={outcome} during_text_pair={during} count={count}")
            return checked_snapshot(data), self._origin.pending()

    def snapshot(self, boundary=False):
        with self._lock:
            data = self._legacy.snapshot() | self._origin.snapshot()
            if boundary:
                self._origin.boundary()
            return data


class Reader(threading.Thread):
    """Drain into fixed counters only. A partial or interrupted read is not a clean result."""
    def __init__(self, stream):
        super().__init__(daemon=True)
        self.stream = stream
        self.events = Observations()
        self.failed = False
        self.skipped = 0
        self.reported_swaps = 0
        self.bad_surfaces = 0

    def run(self):
        partial = False
        try:
            while line := self.stream.readline(65536):
                if partial or not line.endswith(b"\n"):
                    if not partial:
                        self.skipped += 1
                    partial = not line.endswith(b"\n")
                    continue
                if m := SWAPS.match(line):
                    # The kernel emits this summary only on a subsequent swap.
                    # This is a lower bound, independent of panel deduplication.
                    self.reported_swaps += int(m[1])
                elif line.startswith(b"framebuffer: swap ") and (
                        b"which does not exist" in line or b"invalid layout" in line):
                    self.bad_surfaces += 1
                else:
                    self.events.feed(line)
        except Exception:
            self.failed = True


def checked_snapshot(data):
    if (not REQUIRED.issubset(data) or tuple(sorted(data)) != FIELDS
            or not all(re.fullmatch(r"[a-z][a-z0-9_]{0,62}", k) and type(v) is int
                       and 0 <= v < 2**53 for k, v in data.items())):
        raise ValueError("invalid counters")
    return data


def metrics(label, phase, data):
    checked_snapshot(data)
    for i in range(0, len(FIELDS), 8):
        print(f"NETFIX_ADI {label} {phase}", *(f"{k}={data[k]}" for k in FIELDS[i:i+8]))


def data_id(root):
    data = root / "private/var"
    if data.resolve() != data or not data.is_dir():
        raise ValueError("data root changed")
    info = data.stat()
    return info.st_dev, info.st_ino


def disk_id(root):
    image = root.parent / "disks/disk0s1"
    if image.resolve() != image:
        raise ValueError("unexpected disk path")
    info = image.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
        raise ValueError("existing disk required")
    return info.st_dev, info.st_ino, info.st_size


def prepare_restart(root, source, identity, disk):
    # Match the computer boot scripts' preparation of an existing Data volume.
    # Never invoke 'data' if its disk has disappeared or would be formatted.
    binary = source / "build/android/ikernel"
    if binary.resolve() != binary or boot.sha256(binary) != os.environ["ACM_KERNEL_SHA256"]:
        raise ValueError("unverified kernel")
    if data_id(root) != identity or disk_id(root) != disk:
        raise RuntimeError("volume changed")
    subprocess.run([str(source / "build/host/fwprep"), "data", "-root", str(root), "-ikernel", str(binary)],
                   env=boot.child_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=100)
    if data_id(root) != identity or disk_id(root) != disk:
        raise RuntimeError("volume replaced by data preparation")
    print("NETFIX_ADI restart data_prepared=1 same_disk=1")


def account_profile(root, source, policy):
    """Check all semantic differences from the default, before booting."""
    if policy not in ("original", "demand"):
        raise ValueError("unrecognized account policy")
    cache = root / "System/Library/xpc/launchd.plist"
    original = cache.with_suffix(".plist.orig")
    overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
    if any(p.resolve() != p for p in (cache, original, overrides)):
        raise ValueError("invalid job files")
    pristine = original.read_bytes()
    prior = plistlib.loads(pristine)["LaunchDaemons"]
    disabled = plistlib.loads(overrides.read_bytes())
    expected = plistlib.loads(cache.read_bytes())
    jobs = expected["LaunchDaemons"]
    changed = 0
    for role, endpoint in ACCOUNT_JOBS.items():
        name = "com.apple." + role
        owners = [k for k, v in prior.items() if isinstance(v, dict) and v.get("Label") == name]
        declared = [k for k, v in prior.items() if isinstance(v, dict)
                    and isinstance(v.get("MachServices"), dict) and endpoint in v["MachServices"]]
        if (len(owners) != 1 or owners != declared or jobs.get(owners[0]) != prior[owners[0]]
                or name in disabled):
            raise ValueError("unexpected account activation baseline")
        key = owners[0]
        service = prior[key]["MachServices"][endpoint]
        if service is not True and not isinstance(service, dict):
            raise ValueError("inactive account service")
        fields = [int(field in prior[key]) for field in ACTIVATION]
        changed += int(any(fields))
        print(f"NETFIX_ADI activation role={role} load={fields[0]} keep={fields[1]} events={fields[2]}")
        if policy == "demand":
            for field in ACTIVATION:
                jobs[key].pop(field, None)
    if not changed:
        raise ValueError("identical account activation policies")
    # Both samples repeat fwprep job. No hand editing of guest files.
    args = [str(source / "build/host/fwprep"), "job", "-root", str(root)]
    if policy == "demand":
        args.append("-account-on-demand")
    subprocess.run(args, env=boot.child_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=180)
    if (original.read_bytes() != pristine or plistlib.loads(cache.read_bytes()) != expected
            or plistlib.loads(overrides.read_bytes()) != disabled):
        raise ValueError("unexpected activation differences")
    print(f"NETFIX_ADI activation demand={int(policy == 'demand')} configurable={changed} verified=1")


STARTUP_GROUPS = {"control": (), "push": ("apsd",), "push-media": ("apsd",),
                  "providers": ("adid", "ctkd")}


def startup_profile(root, source, profile):
    """Compare exact job definitions and reject unrelated override changes."""
    if profile not in STARTUP_GROUPS:
        raise ValueError("unrecognized startup profile")
    cache = root / "System/Library/xpc/launchd.plist"
    original = cache.with_suffix(".plist.orig")
    overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
    if any(p.resolve() != p for p in (cache, original, overrides)):
        raise ValueError("invalid job files")
    pristine = original.read_bytes()
    prior = plistlib.loads(pristine)["LaunchDaemons"]
    disabled = plistlib.loads(overrides.read_bytes())
    expected = plistlib.loads(cache.read_bytes())
    jobs = expected["LaunchDaemons"]
    changed = 0
    media = "com.apple.fairplayd.H2"
    owners = [k for k, v in prior.items() if isinstance(v, dict) and v.get("Label") == media]
    media_current = any(isinstance(v, dict) and v.get("Label") == media for v in jobs.values())
    print(f"NETFIX_MEDIA owners={len(owners)} pruned={int(not media_current)} "
          f"disabled_override={int(disabled.get(media) is True)}")
    if profile == "push-media":
        if len(owners) != 1 or media_current or owners[0] in jobs or disabled.get(media) is not True:
            raise ValueError("unexpected media baseline")
        key = owners[0]
        media_job = prior[key]
        endpoints = media_job.get("MachServices")
        if media_job.get("Disabled") is True or not isinstance(endpoints, dict) or not endpoints:
            raise ValueError("no enabled stock job")
        jobs[key] = {k: v for k, v in media_job.items() if k not in ACTIVATION}
        del disabled[media]
    for role in ("apsd", "adid", "ctkd"):
        label = "com.apple." + role
        owners = [k for k, v in prior.items() if isinstance(v, dict) and v.get("Label") == label]
        active = [k for k, v in jobs.items() if isinstance(v, dict) and v.get("Label") == label]
        if len(owners) != 1 or active != owners or label in disabled:
            raise ValueError("unexpected startup ownership")
        key = owners[0]
        stock = prior[key]
        fields = {k: stock[k] for k in ACTIVATION if k in stock}
        if jobs[key] != {k: v for k, v in stock.items() if k not in ACTIVATION}:
            raise ValueError("altered startup baseline")
        selected = role in STARTUP_GROUPS[profile]
        if selected:
            jobs[key].update(fields)
            changed += int(bool(fields))
        print(f"NETFIX_STARTUP role={role} selected={int(selected)} "
              f"load={int('RunAtLoad' in fields)} keep={int('KeepAlive' in fields)} "
              f"events={int('LaunchEvents' in fields)}")
    args = [str(source / "build/host/fwprep"), "job", "-root", str(root)]
    if profile != "control":
        args += ["-settings-startup", profile]
    subprocess.run(args, env=boot.child_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=180)
    if (original.read_bytes() != pristine or plistlib.loads(cache.read_bytes()) != expected
            or plistlib.loads(overrides.read_bytes()) != disabled):
        raise ValueError("unexpected startup differences")
    print(f"NETFIX_STARTUP profile={profile} changed={changed} verified=1")
    if profile == "push-media":
        print("NETFIX_MEDIA retained=1 on_demand=1 stock_services=1 forced_launch=0")


def check_clean(root):
    if root.resolve() != root:
        raise ValueError("invalid root")
    cache = root / "System/Library/xpc/launchd.plist"
    control = root / "private/var/idroid"
    exe = root / "usr/libexec/netfix_key_probe"
    if any(p.resolve() != p for p in (cache, control, exe)) or exe.exists() or exe.is_symlink():
        raise ValueError("unexpected guest program")
    if any(control.glob("netfix-key-probe*")):
        raise ValueError("stale marker")
    jobs = plistlib.loads(cache.read_bytes())["LaunchDaemons"]
    if any("dev.netfix.keyprobe" in key or isinstance(v, dict) and v.get("Label") == "dev.netfix.keyprobe"
           for key, v in jobs.items()):
        raise ValueError("unexpected guest job")


def reset_fifo(work):
    fifo = work / "quick-actions.fifo"
    try:
        info = fifo.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("invalid stale fifo")
    fifo.unlink()


def home_marker(root):
    """Track a real guest write across teardown without adding a marker."""
    path = root / "private/var/idroid/home-ready"
    if path.resolve() != path:
        raise ValueError("unexpected marker path")
    if host.read_status(path) != b"1\n":
        return None
    info = path.lstat()
    return info.st_dev, info.st_ino, info.st_size


def verify_marker(root, marker, stage):
    if marker is not None and home_marker(root) != marker:
        raise RuntimeError("guest marker changed")
    print(f"NETFIX_ADI restart stage={stage} guest_write_retained={int(marker is not None)}")


def check_providers(root, label, profile):
    """Compare the original declarations and actual on-disk jobs, separately from IPC replies."""
    cache = root / "System/Library/xpc/launchd.plist"
    overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
    original = cache.with_suffix(".plist.orig")
    if profile not in ("control", "restored") or any(p.resolve() != p for p in (cache, overrides, original)):
        raise ValueError("unexpected settings profile")
    jobs = plistlib.loads(cache.read_bytes())["LaunchDaemons"]
    prior = plistlib.loads(original.read_bytes())["LaunchDaemons"]
    disabled = plistlib.loads(overrides.read_bytes())
    valid = True
    for alias, (expected, endpoint) in SETTINGS_SERVICES.items():
        sources = [k for k, v in prior.items() if isinstance(v, dict)
                   and isinstance(v.get("MachServices"), dict) and endpoint in v["MachServices"]]
        if alias == "search":
            # Do not assume the Mach service is also the job's Label.
            allowed = {endpoint: "knowledge", "com.apple.corespotlightservice": "core",
                       "com.apple.searchd": "searchd", endpoint + ".updater": "updater"}
            owners = [prior[k].get("Label") for k in sources]
            approved = len(owners) == 1 and owners[0] in allowed
            print(f"NETFIX_ADI {label} search_declarations={len(sources)}",
                  *(f"{name}={owners.count(job)}" for job, name in allowed.items()))
            if approved:
                expected = owners[0]
        selected = [k for k, v in prior.items() if isinstance(v, dict) and v.get("Label") == expected]
        unique = len(sources) == 1 and sources == selected
        active = [k for k, v in jobs.items() if isinstance(v, dict) and (
            v.get("Label") == expected or isinstance(v.get("MachServices"), dict) and endpoint in v["MachServices"])]
        exact = False
        if unique:
            k = sources[0]
            reference = dict(prior[k])
            declaration = reference["MachServices"][endpoint]
            for attr in ("RunAtLoad", "KeepAlive", "LaunchEvents"):
                reference.pop(attr, None)
            exact = (active == [k] and jobs[k] == reference and expected not in disabled
                     and (declaration is True or isinstance(declaration, dict)))
        pruned = unique and not active and disabled.get(expected) is True
        verified = exact if profile == "restored" else pruned
        valid &= verified
        print(f"NETFIX_ADI {label} provider_check={alias} unique={int(unique)} on_demand={int(exact)} "
              f"pruned={int(pruned)} verified={int(verified)}")
    return valid


def cpu_samples(processes):
    """Cumulative CPU ticks of selected live guest processes. Never export PIDs or names from procfs."""
    for role in ("SpringBoard", "backboardd", "launchd", "idroid-installd"):
        ticks = []
        for pid, name in processes.items():
            if name != role:
                continue
            try:
                fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
                ticks.append(int(fields[11]) + int(fields[12]))  # fields 14 and 15, after state
            except (OSError, ValueError, IndexError):
                continue
        yield f"{role}_ticks={sum(ticks) if ticks else -1}"


def wait_home(label, home, kernel, proc, panel, reader):
    start = time.monotonic()
    stable = None
    connected_since = None
    connection = 0
    first_frame = None
    traffic = sampled = False
    observed = {name: set() for name in ("SpringBoard", "backboardd", "idroid-installd", "notifyd", "PosterBoard")}
    next_report = 0
    while (now := time.monotonic()) - start < 400:
        if proc.poll() is not None or reader.failed:
            raise RuntimeError("guest or event reader stopped")
        processes = boot.kernel_processes(kernel)
        names = set(processes.values())
        for pid, name in processes.items():
            if name in observed:
                observed[name].add(pid)
        frame, on, connected, count, connections, error = panel.snapshot()
        if error or "netfix_key_prob" in names:
            raise RuntimeError("unexpected panel or guest state")
        desktop = host.read_status(home) == b"1\n"
        if not connected or connection != connections:
            connected_since = now if connected else None
            stable = None
            connection = connections
            first_frame = None
            traffic = False
        if connected and frame:
            if first_frame is None:
                first_frame = count
            traffic |= count > first_frame
            # A second frame may have arrived before we polled the first link.
            if connections == 1 and count > 1:
                traffic = True
        age = 0 if connected_since is None else now - connected_since
        # PanelView.java can display a phone after 120 seconds of an intact
        # connection without the notification. Here that only allows one W
        # request. Require a new frame and recognized UI to prove progress.
        fallback = age >= 120 and traffic
        live = bool(on and connected and frame and
                    {"launchd", "backboardd", "SpringBoard", "idroid-installd"}.issubset(names))
        ready = live and (desktop or fallback)
        if label == "restart" and live and not ready and not sampled and age >= 120:
            sampled = True
            netfix_panel_sample.sample(boot, panel)
            continue
        elapsed = int(now - start)
        if elapsed >= next_report:
            print(f"NETFIX_ADI {label} boot_seconds={elapsed} home={int(desktop)} ready={int(ready)} "
                  f"adid={int('adid' in names)} akd={int('akd' in names)} "
                  f"connected={int(connected)} on={int(bool(on))} frames={count} links={connections} "
                  f"swaps_reported={reader.reported_swaps} traffic={int(traffic)} "
                  f"bad_surfaces={reader.bad_surfaces} partial={int(home.with_suffix('.part').is_file())}",
                  *cpu_samples(processes),
                  *(f"{name}={int(name in names)}/{len(seen)}" for name, seen in observed.items()))
            next_report += 45
        # A panel can suppress repeated identical images. After a long static
        # restart send one supported W request, with no readiness claim. Only a
        # new frame with Preferences and the recognized UI can establish progress.
        if label == "restart" and live and not ready and age >= 180:
            print(f"NETFIX_ADI restart static_probe_at={elapsed} ready=0 frames={count}")
            return False
        if not ready:
            stable = None
        elif stable is None:
            stable = now
        elif now - stable >= 15:
            print(f"NETFIX_ADI {label} ready_at={elapsed} marker={int(desktop)} frames={count} "
                  f"securityd={int('securityd' in names)}")
            return True
        time.sleep(0.5)
    metrics(label, "timeout", reader.events.snapshot())
    raise TimeoutError("home readiness")


def evaluate(data, form, retained, skipped):
    # A quiet service, an HTTP start or a visible form cannot pass this gate.
    if not form or not retained or skipped or not data["storage_events"] or data["storage_capped"]:
        return False
    if not 0 < data["paired_successes"] == data["start_ok"] == data["end_ok"]:
        return False
    return not any(data[k] for k in ("key_context", "key_decode", "reference", "end_failed",
                                     "end_other", "anisette"))


def verified_phase(data):
    # A clean background transaction cannot certify a later screen. Each
    # positive pair must have both writer records within this phase.
    if not (0 < data["origin_akd_pairs_ok"] == data["origin_start_akd"]
            == data["origin_paired_successes"] == data["origin_start"] == data["origin_end_ok"]
            == data["paired_successes"] == data["start_ok"] == data["end_ok"]):
        return False
    return not any(data["origin_" + key] for key in (
        "crossing", "ambiguous", "unpaired_end", "capped", "incomplete", "ref_prefix", "start_fail", "end_fail", "end_other",
        "key_context", "key_decode", "reference", "anisette"))


STAGE_KEYS = (
    "start_http_200", "origin_start_akd", "origin_akd_pairs_failed", "origin_akd_pairs_ok",
    "origin_key_context", "origin_key_decode", "origin_ref_prefix", "origin_service_absent",
    "origin_read_missing", "origin_anisette", "origin_ambiguous", "origin_unpaired_end",
    "match_requests", "match_service", "match_not_found", "match_empty_iterator", "match_found",
    "match_capped", "match_invalid", "match_other",
    "origin_fp_open", "origin_fp_open_denied", "origin_fp_read", "origin_fp_close",
    "origin_fp_method_denied", "origin_fp_trap_denied", "origin_fp_other_denied",
    "origin_fp_exhausted", "origin_fp_stale",
    "origin_iter_end", "origin_iter_item", "origin_iter_valid", "origin_iter_reset",
    "origin_failure_iter_after_match", "origin_failure_peer_after_iter",
    "origin_capped", "origin_incomplete", "lookup_typed", "lookup_pruned", "lookup_pruned_error",
)


class Stages:
    """Tap-to-tap windows, including rendering time. Never reset a boot pair at a tap."""
    def __init__(self, events, baseline, start):
        self.events = events
        self.previous = baseline
        self.pending = 0  # action_baseline closed any pre-UI interval
        self.start = start
        self.name = "entry"

    def advance(self, following):
        if following not in (*ui.STOPS, "stop"):
            raise ValueError("unreviewed phase")
        data, pending = self.events.mark(report_calls=following == "stop")
        now = time.monotonic()
        delta = {k: data[k] - self.previous[k] for k in FIELDS}
        valid = not (self.pending or pending)
        ok = valid and verified_phase(delta)
        print(f"NETFIX_STAGE phase={self.name} seconds={now-self.start:.2f} "
              f"pending_in={self.pending} pending_out={pending} akd_clean={int(ok)}",
              *(f"{k}={delta[k]}" for k in STAGE_KEYS))
        self.start, self.previous, self.pending, self.name = now, data, pending, following
        return data, ok


def observe_screen(label, first_screen, panel, kernel, work, *, stages=None, target="manual_form"):
    if first_screen not in ("home", "settings"):
        raise ValueError("unexpected first screen")
    if label == "first" and first_screen == "home":
        print("NETFIX_SETTINGS home_control=1 request=none")
        time.sleep(SCREEN_SECONDS)
        return None
    deadline = time.monotonic() + SCREEN_SECONDS
    form = ui.reach_form(boot, panel, kernel, work, stop_at=target,
                         before_tap=stages.advance if stages else None) is True
    time.sleep(max(18, deadline - time.monotonic()))
    return form


def route_prefix():
    # Read the runner's selected local route without transmitting packets.
    # Only the quality class is a fixture. Never print the local addresses.
    def ip(*args):
        return json.loads(subprocess.check_output(["ip", "-j", "-4", *args], timeout=5,
                                                  stderr=subprocess.DEVNULL))
    route, = ip("route", "get", "192.0.2.1")
    source = ipaddress.IPv4Address(route["prefsrc"])
    interface, = ip("address", "show", "dev", route["dev"])
    prefix, = [a["prefixlen"] for a in interface["addr_info"] if a.get("local") == str(source)]
    mask = ipaddress.IPv4Network((source, prefix), strict=False).netmask
    return source.packed + mask.packed + ipaddress.IPv4Address(route.get("gateway", "0.0.0.0")).packed


def link_fixture(work):
    dest = work / "network-v4"
    if dest.exists() or dest.is_symlink():
        raise ValueError("panel already present")
    prefix = route_prefix()
    def publish(metric):
        if metric not in (100, 50, 20) or prefix != route_prefix():
            raise ValueError("changed route or unsupported fixture")
        with tempfile.NamedTemporaryFile(dir=work, delete=False) as tmp:
            tmp.write(prefix + (0x4c510000 | metric).to_bytes(4, "big"))
        os.replace(tmp.name, dest)
        print(f"NETFIX_WIFI simulated_metric={metric}")
    publish(100)
    return publish


def action_baseline(events, delay, publish=None):
    if delay not in ("0", "90"):
        raise ValueError("unreviewed home delay")
    at_home = checked_snapshot(events.snapshot(boundary=True))
    if delay == "0":
        return at_home, at_home
    if publish is None:
        time.sleep(90)
    else:
        start = time.monotonic()
        for offset, metric in ((15, 50), (30, 50), (45, 20), (60, 100)):
            time.sleep(max(0, start + offset - time.monotonic()))
            publish(metric)
        time.sleep(max(0, start + 90 - time.monotonic()))
    return at_home, checked_snapshot(events.snapshot(boundary=True))


def provider_flags(mode, flags, label, env):
    if mode == "control":
        return []
    if (mode not in ("registry", "read-only") or label != "first" or flags
            or env.get("SETTINGS_STARTUP") != "control" or env.get("SETTINGS_SCOPE") != "first"
            or env.get("SETTINGS_ACM_MODE") != "normal" or env.get("SETTINGS_TARGET") != "manual_form"
            or env.get("SETTINGS_ACTIVATION", "original") != "original"):
        raise ValueError("unreviewed registry experiment")
    return ["--lab-account-io", mode]


def run_guest(label, root, work, source, flags, identity):
    mode = os.environ.get("SETTINGS_IO_PROVIDER", "control")
    lab = provider_flags(mode, flags, label, os.environ)
    print(f"NETFIX_PROVIDER profile={mode} protected_ops=0 signin=NOT_RUN")
    stop_mode = os.environ.get("SETTINGS_STOP_MODE", "term-first")
    if stop_mode not in ("term-first", "immediate"):
        raise ValueError("unknown stop policy")
    immediate = label == "first" and stop_mode == "immediate"
    if data_id(root) != identity:
        raise RuntimeError("new data volume")
    check_clean(root)
    reset_fifo(work)
    home = host.prepare(root, source)
    if "SETTINGS_ACTIVATION" in os.environ:
        account_profile(root, source, os.environ["SETTINGS_ACTIVATION"])
    if "SETTINGS_STARTUP" in os.environ:
        if flags or os.environ.get("SETTINGS_ACTIVATION", "original") != "original":
            raise ValueError("startup test must keep the original account jobs and default ACM")
        startup_profile(root, source, os.environ["SETTINGS_STARTUP"])
    check_clean(root)
    if data_id(root) != identity or home.exists() or home.is_symlink():
        raise ValueError("unexpected state before boot")
    retained = host.service_installed(root)
    verified = check_providers(root, label, os.environ["SETTINGS_PROFILE"])
    signal_profile = os.environ.get("SETTINGS_WIFI", "steady")
    if signal_profile not in ("steady", "cycle") or signal_profile == "cycle" and (
            os.environ.get("SETTINGS_SCOPE") != "first" or label != "first" or
            os.environ.get("SETTINGS_HOME_DELAY") != "90" or mode != "control" or flags):
        raise ValueError("isolated wireless comparison required")
    publish = link_fixture(work) if signal_profile == "cycle" else None
    print(f"NETFIX_ADI {label} same_data=1 key_probe=absent signin=NOT_RUN experimental_acm={int(bool(flags))}")
    port = host.PORT if label == "first" else host.PORT + 2
    with socket.socket() as check:
        check.bind(("127.0.0.1", port))
    with tempfile.TemporaryDirectory(dir=work) as private:
        # --scratch isolates only shared memory. The disks and FIFO are relative
        # to root's parent. Both boots use one root, never two concurrent boots.
        kernel = Path(private) / "ikernel"
        shutil.copyfile(source / "build/android/ikernel", kernel)
        kernel.chmod(0o700)
        if boot.sha256(kernel) != os.environ["ACM_KERNEL_SHA256"]:
            raise ValueError("kernel digest")
        panel = ui.settings_panel(boot, port)
        args = [str(kernel), "--root", str(root), "--scratch", private, "--panel-port", str(port),
                "--log", "missing,load,trap,auth-storage,auth-origin,frames,link-status", "--only", "akd,adid,ctkd,mobileactivationd",
                "--guest-env", "OS_ACTIVITY_DT_MODE=1", *flags, *lab, "/sbin/launchd"]
        proc = subprocess.Popen(args, cwd=work, env=boot.child_environment(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        reader = Reader(proc.stdout)
        try:
            reader.start()
            panel.start()
            ready = wait_home(label, home, kernel, proc, panel, reader)
            delay = os.environ.get("SETTINGS_HOME_DELAY", "0") if label == "first" else "0"
            at_home, baseline = action_baseline(reader.events, delay, publish)
            if publish:
                delivered = [baseline["transition_" + k] - at_home["transition_" + k]
                             for k in ("poor", "minimal", "good", "off")]
                print("NETFIX_WIFI idle", *(f"{k}={v}" for k, v in zip(
                    ("poor", "minimal", "good", "off"), delivered)))
            if proc.poll() is not None or reader.failed or not reader.is_alive():
                raise RuntimeError("observation stopped before navigation")
            observed_at = time.monotonic()
            first_screen = os.environ.get("SETTINGS_FIRST_SCREEN", "settings")
            target = os.environ.get("SETTINGS_TARGET", "manual_form")
            if target not in ui.STOPS or (first_screen == "home" and target != "manual_form"):
                raise ValueError("unexpected Settings control")
            stages = Stages(reader.events, baseline, observed_at)
            reached = observe_screen(label, first_screen, panel, kernel, work, stages=stages, target=target)
            form = reached if target == "manual_form" else None
            if proc.poll() is not None or reader.failed or not reader.is_alive():
                raise RuntimeError("incomplete monitoring")
            last_phase = stages.name
            final, last_clean = stages.advance("stop")
            print(f"NETFIX_STAGE target={target} reached={int(bool(reached))} "
                  f"last_phase={last_phase} last_akd_clean={int(last_clean)} signin=NOT_RUN")
            change = {k: final[k] - baseline[k] for k in FIELDS}
            elapsed = time.monotonic() - observed_at
            matched = abs(elapsed - SCREEN_SECONDS) <= 2
            print(f"NETFIX_ADI {label} screen_seconds={elapsed:.2f} matched_window={int(matched)}")
            print(f"NETFIX_ADI {label} home_delay={delay}")
            metrics(label, "at_home", at_home)
            metrics(label, "idle", {k: baseline[k] - at_home[k] for k in FIELDS})
            metrics(label, "before", baseline)
            metrics(label, "ui", change)
            metrics(label, "total", final)
            marker = home_marker(root)
            if form is None:
                # Neither a stop before manual sign-in nor an idle control proves access.
                passed = (verified and retained and matched and marker is not None and not reader.skipped
                          and (reached is True or (first_screen == "home" and label == "first")))
                gate = "NOT_RUN"
            else:
                passed = (verified and matched and last_phase == "manual_form" and last_clean
                          and evaluate(final, form, retained, reader.skipped)
                          and verified_phase(final) and verified_phase(change))
                gate = str(int(passed))
            print(f"NETFIX_ADI {label} form={int(bool(form))} provider={int(retained)} skips={reader.skipped} "
                  f"ready_before_action={int(ready)} home_after_action={int(marker is not None)} "
                  f"swaps_reported={reader.reported_swaps} registration_gate={gate} signin=NOT_RUN")
        finally:
            panel.stop_event.set()
            remaining = boot.stop_kernel(kernel, proc, immediate=immediate)
            if not remaining:
                proc.wait(timeout=5)
                for thread in (reader, panel):
                    if thread.ident is not None:
                        thread.join(timeout=5)
                proc.stdout.close()
            clean = remaining == 0 and not reader.is_alive() and not panel.is_alive() and not reader.failed
            print(f"NETFIX_ADI {label} remaining={remaining} clean={int(clean)} immediate={int(immediate)}")
            if not clean:
                raise RuntimeError("cannot safely restart")
        if label == "first":
            verify_marker(root, marker, "after_stop")
        return passed


def main():
    ws = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    work, source = ws / "work/runtime", ws / "source"
    root = work / "root"
    if any(p.resolve() != p for p in (work, source, root)):
        raise ValueError("invalid workspace")
    scope = os.environ.get("SETTINGS_SCOPE", "both")
    if scope not in ("first", "both"):
        raise ValueError("unreviewed boot scope")
    flags = host.acm_flags(os.environ["SETTINGS_ACM_MODE"])
    identity = data_id(root)
    disk = disk_id(root)
    # A registration failure must not suppress the second observation. An
    # infrastructure exception or incomplete teardown must prevent a restart.
    first = run_guest("first", root, work, source, flags, identity)
    if scope == "first":
        print(f"NETFIX_ADI complete=1 first_conditions={int(first)} restart_gate=NOT_RUN signin=NOT_RUN")
        return 0 if first else 1
    marker = home_marker(root)
    prepare_restart(root, source, identity, disk)
    verify_marker(root, marker, "after_prepare")
    second = run_guest("restart", root, work, source, flags, identity)
    print(f"NETFIX_ADI complete=1 first_conditions={int(first)} restart_gate={int(second)} signin=NOT_RUN")
    return 0 if first and second else 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, boot.interrupt)
    try:
        rc = main()
    except (Exception, KeyboardInterrupt) as exc:
        trace = exc.__traceback__
        while trace.tb_next and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        print(f"NETFIX_ADI INFRA_ERROR type={type(exc).__name__} line={trace.tb_lineno}")
        rc = 2
    raise SystemExit(rc)

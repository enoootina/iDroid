#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Capture a disposable full iDroid boot on Linux ARM64 CI.

The workflow prepares a fresh firmware root and verified guest artifacts. Only
capture-*.png and runtime-report.{json,txt} are public outputs. Raw output stays
in a private, bounded log under --work. A frame or a running Preferences process
does not certify what the UI displays, and this probe never evaluates sign-in.
With --hold, a separate authenticated controller may drive the private panel;
its captures and logs must remain private and be transferred only encrypted.
"""

import argparse
import collections
import datetime
import errno
import hashlib
import ipaddress
import json
import os
import pathlib
import platform
import re
import resource
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
import zlib


FRAME, POWER, SENSOR_RATE = 0x42464449, 0x57504449, 0x52534449
MAX_PIXELS, MAX_CAPTURES, LOG_LIMIT = 8 * 1024 * 1024, 32, 8 * 1024 * 1024
PROCESS_NAMES = ("launchd", "backboardd", "SpringBoard", "Preferences",
                 "idroid-installd", "idroid-dns", "akd", "accountsd", "securityd")

# Retain early, finite audit metadata even if a boot loop evicts the ordinary tail.
# Only the kernel probe's fixed field grammar is eligible; no arbitrary log text.
_NUM = rb"[0-9]{1,20}"
ACM_METADATA = re.compile(
    rb"ACM_AUDIT (?:open host_pid=" + _NUM + rb" (?:type=" + _NUM + rb" mode=unsupported|shape=malformed)"
    rb"|trap host_pid=" + _NUM + rb" index=" + _NUM + rb" status=unsupported"
    rb"|request host_pid=" + _NUM + rb" mig=" + _NUM + rb" bytes=" + _NUM +
    rb" shape=(?:malformed|unparsed) status=unsupported"
    rb"|method host_pid=" + _NUM + rb" type=" + _NUM + rb" async=[01] selector=" + _NUM +
    rb" scalar_in=" + _NUM + rb" inline_in=" + _NUM + rb" ool_in=" + _NUM +
    rb" scalar_out=" + _NUM + rb" inline_out=" + _NUM + rb" ool_out=" + _NUM +
    rb" refs=" + _NUM + rb" candidate_command=(?:unknown|0x[0-9a-f]{2}) status=unsupported)")
# The experiment logs only the fixed result codes emitted by its empty-context
# bridge. No arbitrary hex value, header byte, handle, or extra field is retained.
_ACM_FAILURE = rb"0xe00002(?:bc|be|c1|c2|c7|f0)"
ACM_CONTEXT_METADATA = re.compile(
    rb"ACM_CONTEXT_EXPERIMENT (?:open host_pid=" + _NUM +
    rb" (?:type=" + _NUM + rb" mode=empty-context-experiment|shape=malformed)"
    rb"|trap host_pid=" + _NUM + rb" index=" + _NUM + rb" status=unsupported"
    rb"|request host_pid=" + _NUM + rb" mig=" + _NUM + rb" bytes=" + _NUM +
    rb" shape=(?:malformed|unparsed) status=rejected result=" + _ACM_FAILURE +
    rb"|method host_pid=" + _NUM + rb" type=" + _NUM + rb" async=[01] selector=" + _NUM +
    rb" scalar_in=" + _NUM + rb" inline_in=" + _NUM + rb" ool_in=" + _NUM +
    rb" scalar_out=" + _NUM + rb" inline_out=" + _NUM + rb" ool_out=" + _NUM +
    rb" refs=" + _NUM + rb" candidate_command=(?:unknown|0x[0-9a-f]{2}) "
    rb"(?:status=empty-context-only result=0|status=rejected result=" + _ACM_FAILURE + rb"))")
_IO_STATUS = rb"(?:0|0xe00002(?:c2|c7|db))"
_IO_UINT = rb"[0-9]{1,10}"
AUTH_IOKIT_METADATA = re.compile(
    rb"AUTH_IOKIT (?:method host_pid=" + _IO_UINT +
    rb" (?:shape=malformed|dispatch=(?:AppleKeyStore|AppleSEPManager) type=" + _IO_UINT +
    rb" async=[01] selector=" + _IO_UINT +
    rb" scalar_in=" + _IO_UINT + rb" inline_in=" + _IO_UINT + rb" ool_in=" + _NUM +
    rb" scalar_out=" + _IO_UINT + rb" inline_out=" + _IO_UINT + rb" ool_out=" + _NUM +
    rb" handler=(?:implemented|accepting-zero-fallback|unsupported|other-handler)) status=" + _IO_STATUS +
    rb"|trap host_pid=" + _IO_UINT + rb" dispatch=unknown index=" + _NUM +
    rb" handler=(?:unsupported status=0xe00002c7|unresolved status=0xe00002c2))")
_IO_OBSERVED = (b"dispatch=AppleKeyStore type=0 async=0 selector=43 scalar_in=1 inline_in=132 "
                b"ool_in=0 scalar_out=0 inline_out=0 ool_out=32768 ")
IO_BEGIN = b"NETFIX_RETAINED_AUTH_IOKIT_METADATA_BEGIN\n"
IO_END = b"NETFIX_RETAINED_AUTH_IOKIT_METADATA_END\n"
ACM_BEGIN = b"NETFIX_RETAINED_ACM_METADATA_BEGIN\n"
ACM_END = b"NETFIX_RETAINED_ACM_METADATA_END\n"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def child_environment():
    # Keep only non-secret host settings; no Actions tokens enter guest processes.
    env = {"PATH": os.defpath, "LANG": "C.UTF-8"}
    if "RUNNER_TRACKING_ID" in os.environ:
        env["RUNNER_TRACKING_ID"] = os.environ["RUNNER_TRACKING_ID"]
    return env


class BoundedLog(threading.Thread):
    """Drain stdout continuously; retain at most LOG_LIMIT bytes, never print it."""

    def __init__(self, stream, path, limit=LOG_LIMIT):
        super().__init__(daemon=True)
        self.stream, self.path, self.limit = stream, path, limit
        self.stop_event = threading.Event()
        self.total = self.kept = 0
        self.parts = collections.deque()
        self.failed = False
        self.audit_records = []
        self.audit_bytes = 0
        self.audit_pending = b""
        self.audit_drop = False
        # Separate byte and record quotas keep a busy service from starving the other.
        budget = min(65536, self.limit // 4)
        io_budget = min(budget // 2, 32 * 513 + len(IO_BEGIN) + len(IO_END))
        self.audit_limit = max(0, budget - io_budget - len(ACM_BEGIN) - len(ACM_END))
        self.io_limit = max(0, io_budget - len(IO_BEGIN) - len(IO_END))
        self.io_records = {}
        self.io_bytes = 0

    def _retain_io(self, line):
        # Deduplicate across host PIDs. Keep the first observed AKS 43 shape
        # even if 32 different methods filled the quota before it arrived.
        key = line.split(b" ", 3)[3]
        if key in self.io_records or len(line) + 1 > self.io_limit:
            return
        priority = key.startswith(_IO_OBSERVED) and not any(
            k.startswith(_IO_OBSERVED) for k in self.io_records)
        while len(self.io_records) >= 32 or self.io_bytes + len(line) + 1 > self.io_limit:
            if not priority:
                return
            self.io_bytes -= len(self.io_records.popitem()[1])
        self.io_records[key] = line + b"\n"
        self.io_bytes += len(line) + 1

    def retain_audit(self, data):
        lines = (self.audit_pending + data).split(b"\n")
        for line in lines[:-1]:
            if self.audit_drop:
                self.audit_drop = False
                continue
            if len(line) > 512:
                continue
            if AUTH_IOKIT_METADATA.fullmatch(line):
                self._retain_io(line)
            elif (len(self.audit_records) < 128 and self.audit_bytes + len(line) + 1 <= self.audit_limit and
                  (ACM_METADATA.fullmatch(line) or ACM_CONTEXT_METADATA.fullmatch(line))):
                self.audit_records.append(line + b"\n")
                self.audit_bytes += len(line) + 1
        self.audit_pending = lines[-1]
        if len(self.audit_pending) > 512:
            self.audit_pending = b""
            self.audit_drop = True

    def flush_private(self):
        # A concurrent controller can collect an atomic bounded tail without
        # seeing a partial write. The containing directory is owner-only.
        temporary = self.path.with_suffix(".tmp")
        prefix = (ACM_BEGIN + b"".join(self.audit_records) + ACM_END) if self.audit_records else b""
        if self.io_records:
            prefix += IO_BEGIN + b"".join(self.io_records.values()) + IO_END
        discard = max(0, self.kept + len(prefix) - self.limit)
        with temporary.open("wb") as stream:
            stream.write(prefix)
            for part in self.parts:
                skip = min(discard, len(part))
                discard -= skip
                stream.write(part[skip:])
        temporary.chmod(0o600)
        temporary.replace(self.path)

    def run(self):
        try:
            fd = self.stream.fileno()
            os.set_blocking(fd, False)
            flushed = 0
            next_flush = time.monotonic() + 5
            while not self.stop_event.is_set():
                if select.select([fd], [], [], 0.25)[0]:
                    data = os.read(fd, 65536)
                    if not data:
                        break
                    self.retain_audit(data)
                    self.total += len(data)
                    self.kept += len(data)
                    self.parts.append(data)
                    while self.kept > self.limit:
                        first = self.parts.popleft()
                        discard = min(len(first), self.kept - self.limit)
                        self.kept -= discard
                        if discard < len(first):
                            self.parts.appendleft(first[discard:])
                if self.total != flushed and time.monotonic() >= next_flush:
                    self.flush_private()
                    flushed = self.total
                    next_flush = time.monotonic() + 5
        except OSError:
            self.failed = True
        finally:
            try:
                self.flush_private()
            except OSError:
                self.failed = True


class Panel(threading.Thread):
    """Read the documented hostlink protocol, retaining one bounded real frame."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.port = port
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.last = None
        self.count = self.connections = 0
        self.on = None
        self.connected = False
        self.error = None

    def receive(self, sock, size, idle=False):
        data = bytearray()
        started = time.monotonic()
        while len(data) < size and not self.stop_event.is_set():
            try:
                part = sock.recv(min(size - len(data), 1 << 20))
            except socket.timeout:
                if (data or not idle) and time.monotonic() - started > 15:
                    raise TimeoutError("panel-partial-message")
                continue
            if not part:
                raise EOFError
            if not data:
                started = time.monotonic()
            data.extend(part)
        if len(data) != size:
            raise EOFError
        return bytes(data)

    def run(self):
        while not self.stop_event.is_set():
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=1) as sock:
                    with self.lock:
                        self.connected, self.last, self.on = True, None, None
                        self.connections += 1
                    while not self.stop_event.is_set():
                        magic, a, b, c = struct.unpack("<4I", self.receive(sock, 16, idle=True))
                        if magic == SENSOR_RATE:
                            continue
                        if magic == POWER:
                            with self.lock:
                                self.on = bool(a)
                            continue
                        if magic != FRAME or not (0 < a <= 4096 and 0 < b <= 4096 and a * b <= MAX_PIXELS):
                            with self.lock:
                                self.error = "invalid-panel-header"
                            return
                        rgba = self.receive(sock, a * b * 4)
                        with self.lock:
                            self.count += 1
                            self.last = (a, b, c, rgba, time.monotonic(), self.count)
            except (OSError, EOFError):
                pass  # backboardd may not yet be listening, or may restart.
            finally:
                with self.lock:
                    self.connected = False
            self.stop_event.wait(1)

    def snapshot(self):
        with self.lock:
            return self.last, self.on, self.connected, self.count, self.connections, self.error


def write_png(path, width, height, rgba):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    rows = b"".join(b"\0" + rgba[y * width * 4:(y + 1) * width * 4] for y in range(height))
    path.write_bytes(b"\x89PNG\r\n\x1a\n" +
                     chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)) +
                     chunk(b"IDAT", zlib.compress(rows, 3)) + chunk(b"IEND", b""))


def kernel_processes(kernel):
    """The unique executable copy scopes both observation and cleanup to this boot."""
    found = {}
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if entry.stat().st_uid == os.getuid() and os.readlink(entry / "exe") == str(kernel):
                found[int(entry.name)] = (entry / "comm").read_text().strip()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass
    return found


def stop_kernel(kernel, proc, *, immediate=False):
    # Daemons can create other sessions: killing only launchd's process group leaks them.
    # Android stops its guest processes immediately. Only the disposable
    # restart comparison opts into that policy. Retain the same pidfd checks.
    for sig, duration in ((signal.SIGTERM, 2), (signal.SIGKILL, 5)):
        if immediate and sig == signal.SIGTERM:
            continue
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            proc.poll()
            found = kernel_processes(kernel)
            if not found:
                return 0
            for pid in found:
                try:
                    # A pidfd plus rechecking the executable excludes PID reuse races.
                    fd = os.pidfd_open(pid)
                    try:
                        if os.readlink(f"/proc/{pid}/exe") == str(kernel):
                            signal.pidfd_send_signal(fd, sig)
                    finally:
                        os.close(fd)
                except OSError:
                    pass
            time.sleep(0.1)
    proc.poll()
    return len(kernel_processes(kernel))


def open_wifi_settings(fifo):
    """The installer's supported W command; no guessed touches or arbitrary URLs."""
    try:
        info = fifo.lstat()
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return "INVALID_FIFO"
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISFIFO(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                return "INVALID_FIFO"
            return "REQUEST_SENT" if os.write(fd, b"W") == 1 else "WRITE_FAILED"
        finally:
            os.close(fd)
    except OSError as error:
        return "WAITING_FOR_READER" if error.errno in (errno.ENOENT, errno.ENXIO, errno.EPIPE) else "WRITE_FAILED"


def host_network():
    selected = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))  # Route lookup only; sends no packet.
            selected = sock.getsockname()[0] != "0.0.0.0"
    except OSError:
        pass
    resolvers = 0
    try:
        for line in pathlib.Path("/etc/resolv.conf").read_text()[:16384].splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    ipaddress.ip_address(fields[1].split("%", 1)[0])
                    resolvers += 1
                except ValueError:
                    pass
    except OSError:
        pass
    return {"ipv4_source_available": selected, "host_resolver_count": resolvers,
            "internet_reachability": "NOT_TESTED", "guest_dns": "NOT_TESTED"}


def publish(output, report):
    path = output / "runtime-report.json"
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)
    lines = [f"NETFIX_RUNTIME_{key} {value}" for key, value in report["verdicts"].items()]
    lines += ["UI images require human review; this capture probe does not evaluate authentication.",
              "Boot output is private and is excluded from this artifact."]
    (output / "runtime-report.txt").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "work", "output"):
        parser.add_argument("--" + name, required=True, type=pathlib.Path)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--min-runtime", type=int, default=300)
    parser.add_argument("--panel-port", type=int, default=27042)
    parser.add_argument("--open-wifi-settings", action="store_true")
    parser.add_argument("--hold", action="store_true",
                        help="keep this private runtime alive until WORK/runtime-stop or the deadline")
    parser.add_argument("--trace-auth", action="store_true",
                        help="retain AuthKit dependency stderr only in the private bounded log")
    acm_mode = parser.add_mutually_exclusive_group()
    acm_mode.add_argument("--audit-acm", action="store_true",
                          help="enable the pinned diagnostic kernel's rejecting ACM interface")
    acm_mode.add_argument("--experimental-acm-context", action="store_true",
                          help="test the pinned empty-context hypothesis without credentials")
    args = parser.parse_args()
    if not (60 <= args.timeout <= 3600 and 0 <= args.min_runtime <= args.timeout and 1024 <= args.panel_port < 65535):
        parser.error("invalid runtime bound or panel port")
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("IDROID_TARGET") != "local":
        parser.error("this probe requires disposable local-target GitHub Actions CI")
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "arm64"):
        parser.error("the pinned kernel requires Linux ARM64")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        parser.error("pidfd process cleanup is required")
    source, work, output = (getattr(args, name).resolve() for name in ("source", "work", "output"))
    workspace = pathlib.Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    if any(not p.is_relative_to(workspace) or p == workspace for p in (source, work, output)):
        parser.error("all paths must be dedicated directories inside the CI workspace")
    if output.is_relative_to(work) or work.is_relative_to(output) or output.is_relative_to(source):
        parser.error("the public output must be separate from source and firmware work directories")
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(output.glob("capture-*.png")) or (output / "runtime-report.json").exists():
        parser.error("use a fresh report directory")
    report = {"schema": 1, "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "mode": "full-launchd-cpu", "captures": [], "network": host_network(),
              "acm_audit_only": args.audit_acm,
              "acm_empty_context_experiment": args.experimental_acm_context,
              "verdicts": {"BOOT": "NOT_STARTED", "PANEL": "NOT_CAPTURED", "HOME_SIGNAL": "NOT_OBSERVED",
                           "SETTINGS_REQUEST": "NOT_RUN", "SETTINGS_PROCESS": "NOT_OBSERVED",
                           "UI_VISUAL": "NOT_VERIFIED", "SIGNIN": "NOT_RUN", "CLEANUP": "NOT_NEEDED"}}
    if args.hold:
        report["verdicts"]["SIGNIN"] = "EXTERNAL_CONTROL_NOT_VERIFIED"
    proc = panel = boot_log = kernel = None
    started = time.monotonic()
    status = 1
    try:
        root = work / "root"
        if root.resolve() != root or not all((root / p).is_file() for p in
                (".system-volume", "private/var/.data-volume", "sbin/launchd")):
            raise RuntimeError("prepared-root-required")
        private = pathlib.Path(tempfile.mkdtemp(prefix="runtime-private-", dir=work))
        kernel = private / "ikernel"
        shutil.copyfile(source / "build/android/ikernel", kernel)
        kernel.chmod(0o700)
        report["kernel_sha256"] = sha256(kernel)
        report["source_commit"] = subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], env=child_environment(), timeout=10).decode().strip()
        if len(report["source_commit"]) != 40 or any(c not in "0123456789abcdef" for c in report["source_commit"]):
            raise RuntimeError("invalid-source-commit")
        report["guest_sha256"] = {}
        for original, name in (("netfix-dns-bridge", "idroid-dns"), ("netfix-installer", "idroid-installd")):
            dest = root / "usr/libexec" / name
            if not dest.resolve().is_relative_to(root):
                raise RuntimeError("guest-path-outside-root")
            shutil.copyfile(source / "build/guest" / original, dest)
            dest.chmod(0o755)
            report["guest_sha256"][name] = sha256(dest)
        subprocess.run([str(source / "build/host/fwprep"), "job", "-root", str(root)],
                       env=child_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=180)
        home = root / "private/var/idroid/home-ready"
        if not home.resolve().is_relative_to(root):
            raise RuntimeError("home-signal-outside-root")
        home.unlink(missing_ok=True)  # The Android host resets the same marker before boot.
        with socket.socket() as check:
            check.bind(("127.0.0.1", args.panel_port))
        resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))
        options = ["--log", "missing,load"]
        if args.trace_auth:
            options = ["--log", "missing,load,trap", "--only",
                       "akd,adid,ctkd,securityd,mobileactivationd",
                       "--guest-env", "OS_ACTIVITY_DT_MODE=1"]
        if args.audit_acm:
            options.append("--audit-acm")
        if args.experimental_acm_context:
            options.append("--experimental-acm-context")
        proc = subprocess.Popen([str(kernel), "--root", str(root), "--panel-port", str(args.panel_port),
                                 *options, "/sbin/launchd"], cwd=work,
                                env=child_environment(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True, bufsize=0)
        started = time.monotonic()
        boot_log = BoundedLog(proc.stdout, private / "boot.log")
        boot_log.start()
        panel = Panel(args.panel_port)
        panel.start()
        report["verdicts"]["BOOT"] = "PROCESS_STARTED"
        (private / "session.json").write_text(json.dumps({"pid": proc.pid, "panel_port": args.panel_port,
                                                        "root": str(root), "kernel": str(kernel)}))
        home_at = action_at = None
        next_capture = next_heartbeat = 0
        last_captured_count = -1
        settings_capture = False

        def capture(frame, on, phase):
            nonlocal last_captured_count
            if frame is None or len(report["captures"]) >= MAX_CAPTURES:
                return
            width, height, seq, rgba, at, count = frame
            path = output / f"capture-{len(report['captures']):02d}-{phase}.png"
            write_png(path, width, height, rgba)
            report["captures"].append({"file": path.name, "phase": phase, "width": width, "height": height,
                "sequence": seq, "received_index": count, "frame_age_seconds": round(time.monotonic() - at, 3),
                "elapsed_seconds": round(time.monotonic() - started, 3), "panel_on": on, "sha256": sha256(path)})
            last_captured_count = count
            report["verdicts"]["PANEL"] = "CAPTURED"

        while time.monotonic() - started < args.timeout:
            now = time.monotonic()
            if args.hold and (work / "runtime-stop").exists():
                report["stop_reason"] = "controller-stop"
                break
            found = kernel_processes(kernel)
            counts = {name: sum(value == name for value in found.values()) for name in PROCESS_NAMES}
            report["processes"] = counts
            frame, on, connected, count, connections, error = panel.snapshot()
            report["panel"] = {"connected": connected, "on": on, "frames_received": count,
                               "connections": connections, "protocol_error": error}
            if proc.poll() is not None:
                report["verdicts"]["BOOT"] = "PROCESS_EXITED"
                report["boot_exit_code"] = proc.returncode
                break
            if error or boot_log.failed:
                report["error"] = error or "private-log-failed"
                break
            if home_at is None and home.is_file() and home.stat().st_size == 2 and home.read_bytes() == b"1\n":
                home_at = now
                report["verdicts"]["HOME_SIGNAL"] = "OBSERVED"
                report["home_signal_seconds"] = round(now - started, 3)
            ready = home_at is not None and counts["launchd"] and counts["SpringBoard"] and counts["backboardd"]
            if connected and frame and now >= next_capture and frame[5] != last_captured_count and len(report["captures"]) < MAX_CAPTURES - 3:
                capture(frame, on, "progress")
                next_capture = now + 30
            if args.open_wifi_settings and action_at is None and ready and counts["idroid-installd"] and connected and frame and on and now - home_at >= 5:
                # Save the real screen before issuing the existing foreground action.
                if not any(item["phase"] == "before-settings" for item in report["captures"]):
                    capture(frame, on, "before-settings")
                result = open_wifi_settings(work / "quick-actions.fifo")
                report["verdicts"]["SETTINGS_REQUEST"] = result
                if result == "REQUEST_SENT":
                    action_at = now
                    report["settings_request_seconds"] = round(now - started, 3)
                elif result in ("INVALID_FIFO", "WRITE_FAILED"):
                    report["error"] = "settings-control-failed"
                    break
            if action_at is not None and counts["Preferences"]:
                report["verdicts"]["SETTINGS_PROCESS"] = "OBSERVED"
                if connected and frame and frame[4] > action_at and now - action_at >= 10 and not settings_capture:
                    capture(frame, on, "after-settings")
                    settings_capture = True
            if now >= next_heartbeat:
                print(f"NETFIX_RUNTIME heartbeat seconds={int(now - started)} frames={count} home={int(home_at is not None)} settings={counts['Preferences']}", flush=True)
                publish(output, report)
                next_heartbeat = now + 30
            if not args.hold and ready and connected and frame and on and now - started >= args.min_runtime:
                if not args.open_wifi_settings or (settings_capture and counts["Preferences"]):
                    report["stop_reason"] = "capture-checkpoint"
                    break
            time.sleep(1)
        else:
            report["stop_reason"] = "runtime-ceiling"
        frame, on, connected, count, connections, error = panel.snapshot()
        found = kernel_processes(kernel)
        report["processes"] = {name: sum(value == name for value in found.values()) for name in PROCESS_NAMES}
        report["panel"] = {"connected": connected, "on": on, "frames_received": count,
                           "connections": connections, "protocol_error": error}
        ready = all(report["processes"][name] for name in ("launchd", "SpringBoard", "backboardd"))
        capture(frame, on, "final")
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        settings_ok = not args.open_wifi_settings or (settings_capture and report["processes"]["Preferences"] > 0)
        status = 0 if (proc.poll() is None and ready and connected and frame is not None and on and
                       report["verdicts"]["HOME_SIGNAL"] == "OBSERVED" and settings_ok and
                       not error and not report.get("error")) else 1
    except KeyboardInterrupt:
        report["error"] = "interrupted"
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        # Exception text can include private paths or process output. Publish only its class.
        report["error"] = type(error).__name__
    finally:
        if panel:
            panel.stop_event.set()
            panel.join(timeout=2)
        if proc:
            remaining = stop_kernel(kernel, proc)
            report["verdicts"]["CLEANUP"] = "PASS" if remaining == 0 else "FAIL"
            report["remaining_kernel_processes"] = remaining
            if remaining:
                status = 1
        if boot_log:
            boot_log.join(timeout=2)
            boot_log.stop_event.set()
            boot_log.join(timeout=2)
            report["private_log"] = {"total_bytes": boot_log.total, "retained_bytes": boot_log.kept,
                                     "truncated": boot_log.total > boot_log.kept, "failed": boot_log.failed}
            if boot_log.failed or boot_log.is_alive():
                status = 1
            proc.stdout.close()
        report["verdicts"]["PROBE"] = "CAPTURE_CHECKS_PASSED" if status == 0 else "INCOMPLETE"
        publish(output, report)
        for key, value in report["verdicts"].items():
            print(f"NETFIX_RUNTIME_{key} {value}", flush=True)
    return status


def interrupt(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    raise SystemExit(main())

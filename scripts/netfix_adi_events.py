# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot-wide ADI counters. Only fixed labels and aggregate counts survive feed()."""
import re
from threading import Lock


_TRACE = re.compile(
    rb"NETFIX AUTH_TRACE role=adid pid=\d+ host=\d+ ms=\d+ "
    rb"stage=(storage|socket-error|exit) code=\d+ status=(\d+) detail=-?\d+ "
    rb"target=([a-z-]+) capped=([01])$"
)
_LOOKUP = re.compile(
    rb"NETFIX AUTH_LOOKUP role=akd pid=\d+ stage=reply id=\d+ request=\d+ "
    rb"service=com\.apple\.adid state=(?:configured|pruned|unknown) "
    rb"method=(?:typed-field|catalog-token|unresolved) "
    rb"error_known=([01]) error=(-?\d+) descriptors=(\d+)$"
)
_HTTP = re.compile(rb"\bstart provisioning response code:\s*(\d{3})\b", re.I)
_URL_FAILURE = re.compile(rb"\bNSURLErrorDomain\s+Code=-([1-9]\d*)\b")
_URL_CODES = {
    str(code).encode(): f"url_error_{code}"
    for code in (999, 1001, 1003, 1004, 1005, 1006, 1009, *range(1200, 1207))
}
_END_ERROR = re.compile(rb"-43004\b")
_CHECKS = {
    "panel_listen_error": (b"ikernel: panel link: cannot listen",),
    "poster_error": (b"descriptors must have descriptorIdentifiers",
                     b"com.apple.ClockPoster.ClockPosterExtension", b"/PRPosterRoleAmbient/"),
    "service_absent": (b"com_apple_driver_FairPlayIOKit", b"-> 0"),
    "anisette": (b"AKAnisetteError", b"-8004"),
    "key_context": (b"SecKeyCreateRandomKey", b"-26276"),
    "key_decode": (b"SecKeyCreateRandomKey", b"-26275"),
    "reference": (b"Failed to create reference key",),
}
_TARGETS = {
    name.replace("_", "-").encode(): name for name in (
        "open_read", "open_write", "open_create", "stat", "mkdir", "rename",
        "unlink", "fileport_makefd", "fileport_makeport", "sync", "recvmsg",
        "sendmsg", "read", "write", "parent_present", "parent_missing", "parent_unknown",
    )
}
_ERRORS = {b"2": "missing", b"13": "denied", b"1": "denied", b"35": "busy"}
_TRACK_ERRORS = ("open_write", "open_create", "write", "fileport_makefd", "fileport_makeport")
_WINDOW = (
    "url_error", "key_context", "key_decode", "reference", "adid_socket_error",
    "lookup_descriptor", "lookup_errors",
    "service_absent", "open_read", "read", "mkdir", "rename", "unlink", "sync",
    "storage_events", "storage_capped", "open_read_missing", "stat", "stat_missing",
    "parent_present", "parent_missing", "parent_unknown", "open_write", "open_create",
    "write", "fileport_makefd", "fileport_makeport", "sendmsg", "recvmsg",
    "storage_errors", "storage_denied", "storage_busy", "storage_other",
    *(name + "_errors" for name in _TRACK_ERRORS),
)
_FIELDS = frozenset((
    "start_http_200", "start_http_other", "start_ok", "start_without_http_200",
    "end_ok", "end_failed", "end_other", "paired_failures",
    "lookup_replies", "lookup_descriptor", "lookup_known", "lookup_errors",
    "adid_socket_error", "adid_exit", "url_error", "url_error_other", *_URL_CODES.values(), *_CHECKS,
    *_TARGETS.values(), "storage_missing", *_WINDOW,
    *("paired_" + name for name in _WINDOW),
))


class Events:
    """One writer, concurrent snapshots. Each feed must include the final LF."""

    def __init__(self):
        self._lock = Lock()
        self._counts = dict.fromkeys(_FIELDS, 0)
        self._baseline = None
        self._http_ok = False

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return self._counts.copy()

    def feed(self, line: bytes) -> None:
        if not line.endswith(b"\n") or line.count(b"\n") != 1:
            return
        with self._lock:
            self._consume(line.removesuffix(b"\n").removesuffix(b"\r"))

    def _consume(self, line):
        counts = self._counts
        if b"NETFIX AUTH_TRACE" in line:
            if match := _TRACE.search(line):
                stage, status, target, capped = match.groups()
                if stage == b"storage":
                    self._storage(status, target, capped)
                elif stage == b"socket-error":
                    counts["adid_socket_error"] += status != b"0"
                else:
                    counts["adid_exit"] += 1
            return
        if b"NETFIX AUTH_LOOKUP" in line:
            if match := _LOOKUP.search(line):
                known, error, descriptors = match.groups()
                counts["lookup_replies"] += 1
                counts["lookup_descriptor"] += descriptors != b"0"
                if known == b"1":
                    counts["lookup_known"] += 1
                    counts["lookup_errors"] += error != b"0"
            return

        for name, markers in _CHECKS.items():
            if all(marker in line for marker in markers):
                counts[name] += 1
        # Count once per line, classifying only the first matching negative code.
        if failure := _URL_FAILURE.search(line):
            counts["url_error"] += 1
            counts[_URL_CODES.get(failure[1], "url_error_other")] += 1
        if response := _HTTP.search(line):
            self._http_ok = response[1] == b"200"
            counts["start_http_200" if self._http_ok else "start_http_other"] += 1
        if b"ADIProvisioningStart succeeded" in line:
            counts["start_ok"] += 1
            counts["start_without_http_200"] += not self._http_ok
            self._http_ok = False
            # A second start supersedes the first. Never commit partial windows.
            self._baseline = {name: counts[name] for name in _WINDOW}
        elif b"ADIProvisioningStart failed" in line:
            self._baseline = None
            self._http_ok = False
        if b"ADIProvisioningEnd" in line:
            if _END_ERROR.search(line):
                counts["end_failed"] += 1
                if self._baseline is not None:
                    counts["paired_failures"] += 1
                    for name, before in self._baseline.items():
                        counts["paired_" + name] += counts[name] - before
            elif b"ADIProvisioningEnd succeeded" in line:
                counts["end_ok"] += 1
            else:
                counts["end_other"] += 1
            self._baseline = None
            self._http_ok = False

    def _storage(self, status, target, capped):
        name = _TARGETS.get(target)
        if name is None:
            return
        counts = self._counts
        counts["storage_events"] += 1
        counts["storage_capped"] += capped == b"1"
        counts[name] += 1
        # Parent probes annotate the same ENOENT reported by open.
        if name.startswith("parent_") or status == b"0":
            return
        counts["storage_errors"] += 1
        counts["storage_" + _ERRORS.get(status, "other")] += 1
        if name in _TRACK_ERRORS:
            counts[name + "_errors"] += 1
        if status == b"2" and name in ("open_read", "stat"):
            counts[name + "_missing"] += 1

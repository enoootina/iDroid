# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot-wide ADI counters. Only fixed counters and bounded numeric window state survive feed()."""
import re
from threading import Lock


_TRACE = re.compile(
    rb"NETFIX AUTH_TRACE role=adid pid=\d+ host=\d+ ms=\d+ "
    rb"stage=(storage|socket-error|exit) code=\d+ status=(\d+) detail=-?\d+ "
    rb"target=([a-z-]+) capped=([01])$"
)
SETTINGS_SERVICES = {
    "policy": ("com.apple.dmd", "com.apple.dmd.policy"),
    "screen_time": ("com.apple.ScreenTimeAgent", "com.apple.ScreenTimeAgent.private"),
    "search": ("com.apple.spotlightknowledged", "com.apple.spotlightknowledged"),
}
_SETTINGS_NAMES = {service.encode(): alias for alias, (_, service) in SETTINGS_SERVICES.items()}
_LOOKUP = re.compile(
    rb"NETFIX AUTH_LOOKUP role=(akd|settings) pid=\d+ stage=reply id=\d+ request=\d+ "
    rb"service=([a-zA-Z0-9._-]{1,160}) state=(configured|pruned|unknown) "
    rb"method=(?:typed-field|catalog-token|unresolved) "
    rb"error_known=([01]) error=(-?\d+) descriptors=(\d+)$"
)
_HTTP = re.compile(rb"\bstart provisioning response code:\s*(\d{3})\b", re.I)
_URL_FAILURE = re.compile(rb"\bNSURLErrorDomain\s+Code=-([1-9]\d*)\b")
_URL_CODES = {
    str(code).encode(): f"url_error_{code}"
    for code in (999, 1001, 1003, 1004, 1005, 1006, 1009, *range(1200, 1207))
}
_END_ERROR = re.compile(rb"(?<![\w-])-43004\b")
_START_OK = re.compile(rb"\bADIProvisioningStart succeeded\b")
_END_OK = re.compile(rb"\bADIProvisioningEnd succeeded\b")
_KEY_CONTEXT = re.compile(rb"(?<![\w-])-26276\b")
_KEY_DECODE = re.compile(rb"(?<![\w-])-26275\b")
_ANISETTE = re.compile(rb"(?<![\w-])-8004\b")
_ZERO = re.compile(rb"->\s*0\s*$")
# Guest stderr wrapper (kernel/bsd.cpp) or a leading process[pid:thread]
# header, optionally timestamped. Never infer identity from adjacent traces.
_WRAPPER = re.compile(rb"\[pid ([1-9]\d{0,9}) fd \d{1,10}\]\s*")
_PROCESS = re.compile(
    rb"(?:\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d{4})?\s+)?"
    rb"[A-Za-z_][\w.-]{0,127}\[([1-9]\d{0,9})(?::\d+)?\](?=[:\s])"
)


def _pid(line):
    wrapper = _WRAPPER.match(line)
    header = _PROCESS.match(line, wrapper.end() if wrapper else 0)
    if wrapper and header and wrapper[1] != header[1]:
        return 0
    match = wrapper or header
    return int(match[1]) if match else 0


def _relation(first, second):
    if not first or not second:
        return "unknown"
    return "same" if first == second else "different"


# Compare only fixed status categories with public device report tiann/iDroid#1627.
# A matching line establishes neither a shared caller nor the cause of an ADI failure.
_DEVICE_ERRORS = {
    "routing_failed": (b"ADIGetIDMSRouting failed", re.compile(rb"(?<![\w-])-45059\b")),
    "anisette_8025": (b"AKAnisetteError", re.compile(rb"(?<![\w-])-8025\b")),
    "type_unknown": (b"Failed to determine FairPlay device type", re.compile(rb"\b655\b")),
}
_CHECKS = {
    "context_export_failed": (b"LAContext.externalizedContext failed",),
    "stable_id_failed": (b"Failed to generate stableId",),
    "chip_unavailable": (b"Failed to get ChipID (0) or ECID (0)",),
    "attestation_failed": (b"Error getting attestations data",),
    "bag_fetched": (b"URL Bag Fetched!",),
    "panel_listen_error": (b"ikernel: panel link: cannot listen",),
    "poster_error": (b"descriptors must have descriptorIdentifiers",
                     b"com.apple.ClockPoster.ClockPosterExtension", b"/PRPosterRoleAmbient/"),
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
_OUTCOMES = (
    "keys_0", "keys_1", "keys_2plus", "service_absent", "no_service_absent",
    "open_read_missing", "no_open_read_missing", "key_before_service",
    "key_after_service", "key_service_same_line",
    *(pair + "_pid_" + relation for pair in ("key_end", "start_end")
      for relation in ("same", "different", "unknown")),
)
_FIELDS = frozenset((
    *(prefix + phase for prefix in ("failure_", "success_")
      for phase in ("crossed_into_ui", "within_ui")),
    *("settings_" + alias + "_" + suffix for alias in SETTINGS_SERVICES
      for suffix in ("configured", "pruned", "unknown", "descriptor", "known", "errors")),
    "paired_successes", "anisette", "key_context", "key_decode",
    *(prefix + name for prefix in ("failure_", "success_") for name in _OUTCOMES),
    "start_http_200", "start_http_other", "start_ok", "start_without_http_200",
    "end_ok", "end_failed", "end_other", "paired_failures",
    "lookup_replies", "lookup_descriptor", "lookup_known", "lookup_errors",
    "adid_socket_error", "adid_exit", "url_error", "url_error_other", *_URL_CODES.values(), *_CHECKS, *_DEVICE_ERRORS,
    *_TARGETS.values(), "storage_missing", *_WINDOW,
    *("paired_" + name for name in _WINDOW),
))


class Events:
    """One writer, concurrent snapshots. Each feed must include the final LF."""

    def __init__(self):
        self._lock = Lock()
        self._counts = dict.fromkeys(_FIELDS, 0)
        self._in_ui = False
        self._reset()

    def begin_ui(self):
        """Mark the observation boundary under the same lock as feed().

        A time interval does not establish that the UI caused a registration.
        """
        with self._lock:
            if self._in_ui:
                raise RuntimeError("UI boundary already set")
            self._in_ui = True
            return self._counts.copy()

    def _reset(self):
        self._baseline = None
        self._started_in_ui = False
        self._http_ok = False
        self._start_pid = self._key_pid = self._key_lines = 0
        self._service_seen = self._key_before_service = self._same_line = False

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
                role, service, state, known, error, descriptors = match.groups()
                if role == b"akd" and service == b"com.apple.adid":
                    prefix = "lookup_"
                    counts["lookup_replies"] += 1
                elif role == b"settings" and service in _SETTINGS_NAMES:
                    prefix = "settings_" + _SETTINGS_NAMES[service] + "_"
                    counts[prefix + state.decode("ascii")] += 1
                else:
                    return
                counts[prefix + "descriptor"] += descriptors != b"0"
                if known == b"1":
                    counts[prefix + "known"] += 1
                    counts[prefix + "errors"] += error != b"0"
            return

        for name, (marker, pattern) in _DEVICE_ERRORS.items():
            if marker in line and pattern.search(line):
                counts[name] += 1
        for name, markers in _CHECKS.items():
            if all(marker in line for marker in markers):
                counts[name] += 1
        if b"AKAnisetteError" in line and _ANISETTE.search(line):
            counts["anisette"] += 1
        absent = b"com_apple_driver_FairPlayIOKit" in line and _ZERO.search(line)
        if absent:
            counts["service_absent"] += 1
        key = False
        if b"SecKeyCreateRandomKey" in line:
            context = bool(_KEY_CONTEXT.search(line))
            decode = bool(_KEY_DECODE.search(line))
            counts["key_context"] += context
            counts["key_decode"] += decode
            key = context or decode
        if self._baseline is not None:
            # First observations only. A single line may contain both key codes.
            if absent and not self._service_seen:
                self._service_seen = True
                self._key_before_service = bool(self._key_lines)
                self._same_line = key and not self._key_lines
            if key:
                if not self._key_lines:
                    self._key_pid = _pid(line)
                self._key_lines = min(2, self._key_lines + 1)
        # Count once per line, classifying only the first matching negative code.
        if failure := _URL_FAILURE.search(line):
            counts["url_error"] += 1
            counts[_URL_CODES.get(failure[1], "url_error_other")] += 1
        if response := _HTTP.search(line):
            self._http_ok = response[1] == b"200"
            counts["start_http_200" if self._http_ok else "start_http_other"] += 1
        if b"ADIProvisioningStart" in line and _START_OK.search(line):
            counts["start_ok"] += 1
            counts["start_without_http_200"] += not self._http_ok
            self._reset()
            self._started_in_ui = self._in_ui
            self._start_pid = _pid(line)
            # A second start supersedes the first. Never commit partial windows.
            self._baseline = {name: counts[name] for name in _WINDOW}
        elif b"ADIProvisioningStart failed" in line:
            self._reset()
        if b"ADIProvisioningEnd" in line:
            if _END_ERROR.search(line):
                counts["end_failed"] += 1
                if self._baseline is not None:
                    counts["paired_failures"] += 1
                    self._outcome("failure_", _pid(line))
                    for name, before in self._baseline.items():
                        counts["paired_" + name] += counts[name] - before
            elif _END_OK.search(line):
                counts["end_ok"] += 1
                if self._baseline is not None:
                    counts["paired_successes"] += 1
                    self._outcome("success_", _pid(line))
            else:
                counts["end_other"] += 1
            self._reset()

    def _outcome(self, prefix, end_pid):
        counts = self._counts
        if self._in_ui:
            phase = "within_ui" if self._started_in_ui else "crossed_into_ui"
            counts[prefix + phase] += 1
        counts[prefix + ("keys_0", "keys_1", "keys_2plus")[self._key_lines]] += 1
        for field in ("service_absent", "open_read_missing"):
            missing = counts[field] > self._baseline[field]
            counts[prefix + ("" if missing else "no_") + field] += 1
        counts[prefix + "start_end_pid_" + _relation(self._start_pid, end_pid)] += 1
        if self._key_lines:
            counts[prefix + "key_end_pid_" + _relation(self._key_pid, end_pid)] += 1
            if self._service_seen:
                order = ("key_service_same_line" if self._same_line else
                         "key_before_service" if self._key_before_service else "key_after_service")
                counts[prefix + order] += 1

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

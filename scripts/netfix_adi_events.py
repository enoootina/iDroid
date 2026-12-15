# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot-wide ADI counters. Only fixed counters and bounded numeric window state survive feed()."""
import re
from threading import Lock
from pathlib import Path


# Read-only state queries only. Count calls, never arguments or return data.
_STATE_READ = re.compile(rb"IOConnectCall AppleKeyStore type [0-9]{1,10} selector (7|17|35) "
                         rb"\(in [0-9]+/[0-9]+, out [0-9]+/[0-9]+/[0-9]+\)")
_LINK = re.compile(
    rb"NETFIX_LINK query=(quality|state) result=(good|poor|minimal|off|fault|unhandled) "
    rb"role=(push|account|other) capped=([01])"
)
_LIFECYCLE = re.compile(
    rb"NETFIX AUTH_TRACE role=(akd|appleaccountd|appleidsetupd|adid|ctkd|mobileactivationd|apsd|media) "
    rb"pid=[1-9]\d{0,9} host=[1-9]\d{0,9} ms=\d{1,20} stage=(start|exit) code=\d+ "
    rb"status=\d+ detail=-?\d+ target=[a-z-]+ capped=[01]$"
)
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
# --only restricts BSD trap results to the four observed processes.
# IOKit kMissing is global and must not be attributed to an individual caller.
_BSD_OUTCOME = re.compile(rb"\[[1-9]\d{0,9}\] ([a-z0-9_]{1,60})\(.{0,96}\) = (?:errno (0x4e|0x2d|0x66|0x9)|(?:0|0x[0-9a-f]{1,16}))")
_OPERATIONS = ("open_extended", "openat", "getattrlist", "getattrlistbulk", "getattrlistat",
               "fgetattrlist", "fsgetpath", "getfsstat64", "statfs64", "statfs", "getxattr",
               "fgetxattr", "renameatx_np", "fcntl", "kqueue", "kevent",
               "kevent64", "kevent_qos", "kevent_id", "kqueue_workloop_ctl", "sem_wait",
               "sem_trywait", "sem_post", "sem_open", "shm_open", "fileport_makefd",
               "fileport_makeport", "clonefileat", "fsctl", "ffsctl")
# Only the fixed suffix of the attribute request is used. It describes the
# requested mask, not whether the operation completed or returned an ID.
_ATTR_VOLUME = re.compile(rb" common (?:0|0x[0-9a-f]{1,8}) vol (0|0x[0-9a-f]{1,8}) "
                          rb"dir (?:0|0x[0-9a-f]{1,16}) file (?:0|0x[0-9a-f]{1,8}) "
                          rb"fork (?:0|0x[0-9a-f]{1,8}) opts (?:0|0x[0-9a-f]{1,16}) size [0-9]{1,20}$")
_VOLUME_PROPERTY = re.compile(rb"IOKit property UUID of (?:System|Data|Preboot): (found|not found)")


def _bsd_numbers():
    # Allow only the checked-in syscall table. Never retain unknown names or arguments.
    header = Path(__file__).resolve().parents[1] / "kernel/gen/trap_names.inc"
    rows = header.read_bytes().split(b"kBsd[558] = {\n", 1)[1].split(b"};", 1)[0].splitlines()
    if len(rows) != 558:
        raise ValueError("BSD table changed")
    return {match[1]: i for i, row in enumerate(rows)
            if (match := re.fullmatch(rb'  \{"([a-z0-9_]{1,60})", [0-9]+\},', row))}


_BSD_NUMBERS = _bsd_numbers()
# Records only come from the opt-in adid trace for the exact driver family.
_ADID_LOOKUP = re.compile(
    rb"NETFIX_IO_MATCH role=adid method=(2873|2880|2804|2881) "
    rb"field=(IOProviderClass|IOClass|IONameMatch) service=([01]) tree=([01]) "
    rb"result=(not-found|empty-iterator|found|other) capped=([01])"
)
_ADID_KIND = {b"IOProviderClass": "provider", b"IOClass": "class", b"IONameMatch": "name"}
_IO_MATCH = re.compile(rb"IOKit match <dict>(.{0,300})</dict> -> ([0-9]{1,8})")
_IO_CLASS = re.compile(rb"<key>(?:IOProviderClass|IOClass|IONameMatch)</key><string>"
                       rb"(AppleKeyStore|AppleCredentialManager|AppleSEPManager|com_apple_driver_FairPlayIOKit|AppleAPFSVolume)</string>")
_IO_TYPES = {b"AppleKeyStore": "store", b"AppleCredentialManager": "acm", b"AppleSEPManager": "sep",
             b"com_apple_driver_FairPlayIOKit": "fairplay", b"AppleAPFSVolume": "apfs"}
_SEMAPHORE = re.compile(rb"NETFIX AUTH_SEM role=(akd|adid) op=(wait|post)")
_FAMILIES = {
    b"com.apple.devicecheck": "devicecheck", b"com.apple.findmy": "findmy",
    b"com.apple.fmip": "findmy", b"com.apple.fmf": "findmy",
    b"com.apple.fairplay": "fairplay", b"com.apple.authkit": "authkit",
    b"com.apple.ak.": "authkit", b"com.apple.aps": "push",
    b"com.apple.hsa-": "hsa", b"com.apple.ctkd": "ctkd",
    b"com.apple.securityd": "security", b"com.apple.coreauth": "coreauth",
    b"com.apple.identityservices": "ids", b"com.apple.mobileactivation": "activation",
}
_LOOKUP = re.compile(
    rb"NETFIX AUTH_LOOKUP role=(akd|settings|adid|ctkd|coreauthd|securityd|appleaccountd|appleidsetupd) pid=\d+ stage=reply id=\d+ request=\d+ "
    rb"service=([a-zA-Z0-9._-]{1,160}) state=(configured|pruned|unknown) "
    rb"method=(?:typed-field|catalog-token|unresolved) "
    rb"error_known=([01]) error=(-?\d+) descriptors=(\d+)$"
)
_HTTP = re.compile(rb"\bstart provisioning response code:\s*(\d{3})\b", re.I)
_HTTP_OTHER = {str(n).encode(): f"start_status_{n}" for n in
               (201, 202, 204, 301, 302, 307, 308, 400, 401, 403, 404, 408, 409, 422, 429, 500, 502, 503, 504)}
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


def _source(line):
    if line.startswith(b"  writev fd "):
        return "writev"
    if line.startswith(b"  write fd "):
        return "write"
    if _WRAPPER.match(line):
        return "wrapper"
    if _PROCESS.match(line):
        return "process"
    return "other"


def _relation(first, second):
    if not first or not second:
        return "unknown"
    return "same" if first == second else "different"


_CHECKS = {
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
    *("bsd_" + op + "_" + outcome for op in (*_OPERATIONS, "other")
      for outcome in ("enosys", "notsup", "badfd")),
    "attr_requests", "attr_volume_requests", "attr_volume_uuid_requests",
    "io_global_volume_uuid_found", "io_global_volume_uuid_missing",
    "bsd_open_extended_ok", "bsd_traps_observed",
    *("io_global_" + name + "_" + outcome for name in _IO_TYPES.values()
      for outcome in ("empty", "found")),
    "sem_akd_wait", "sem_akd_post", "sem_adid_wait", "sem_adid_post",
    "catalog_replies", "catalog_pruned", "catalog_pruned_no_port",
    *("catalog_pruned_" + name for name in (*_FAMILIES.values(), "other")),
    "match_requests", "match_provider", "match_class", "match_name", "match_service",
    "match_tree", "match_not_found", "match_empty_iterator", "match_found", "match_other",
    "match_2873", "match_2880", "match_2804", "match_2881", "match_capped", "match_invalid",
    "lookup_typed", "lookup_pruned", "lookup_pruned_error", "lookup_pruned_no_port",
    *("pruned_" + name for name in (*_FAMILIES.values(), "other")),
    *("pruned_caller_" + name for name in ("akd", "adid", "ctkd", "coreauthd", "securityd",
                                           "appleaccountd", "appleidsetupd")),
    "link_capped", "link_invalid",
    *(prefix + quality for prefix in ("subscriber_", "transition_")
      for quality in ("good", "poor", "minimal", "off")),
    "state_read_7", "state_read_17", "state_read_35",
    *("link_" + role + "_" + outcome for role in ("push", "account", "other")
      for outcome in ("good", "poor", "minimal", "off", "fault", "unhandled")),
    *("settings_" + alias + "_" + suffix for alias in SETTINGS_SERVICES
      for suffix in ("configured", "pruned", "unknown", "descriptor", "known", "errors")),
    *("lifecycle_" + role + "_" + stage
      for role in ("akd", "appleaccountd", "appleidsetupd", "adid", "ctkd", "mobileactivationd", "apsd", "media")
      for stage in ("start", "exit")),
    *("source_" + marker + "_" + family for marker in ("start", "end", "key")
      for family in ("writev", "write", "wrapper", "process", "other")),
    "paired_successes", "anisette", "key_context", "key_decode",
    *(prefix + name for prefix in ("failure_", "success_") for name in _OUTCOMES),
    *_HTTP_OTHER.values(), "start_status_other", "start_200_after_503",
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
        self._unsupported = {}
        self._previous_503 = False
        self._reset()

    def _reset(self):
        self._baseline = None
        self._http_ok = False
        self._start_pid = self._key_pid = self._key_lines = 0
        self._service_seen = self._key_before_service = self._same_line = False

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return self._counts.copy()

    def unsupported(self):
        with self._lock:
            return self._unsupported.copy()

    def feed(self, line: bytes) -> None:
        if not line.endswith(b"\n") or line.count(b"\n") != 1:
            return
        with self._lock:
            self._consume(line.removesuffix(b"\n").removesuffix(b"\r"))

    def _consume(self, line):
        counts = self._counts
        if line.startswith(b"  getattrlist ") and (match := _ATTR_VOLUME.search(line)):
            requested = int(match[1], 0)
            counts["attr_requests"] += 1
            counts["attr_volume_requests"] += requested != 0
            counts["attr_volume_uuid_requests"] += bool(requested & 0x40000)
            return
        if match := _VOLUME_PROPERTY.fullmatch(line):
            counts["io_global_volume_uuid_" + ("found" if match[1] == b"found" else "missing")] += 1
            return
        if line.startswith(b"[") and (match := _BSD_OUTCOME.fullmatch(line)):
            # Discard all arguments. Only allow fixed operation and error groups.
            counts["bsd_traps_observed"] += 1
            if match[2]:
                name = match[1].decode("ascii")
                name = name if name in _OPERATIONS else "other"
                error = {b"0x4e": "enosys", b"0x9": "badfd"}.get(match[2], "notsup")
                counts["bsd_" + name + "_" + error] += 1
                code = _BSD_NUMBERS.get(match[1], -1)
                key = (code, error, int(self._baseline is not None))
                self._unsupported[key] = self._unsupported.get(key, 0) + 1
            elif match[1] == b"open_extended":
                counts["bsd_open_extended_ok"] += 1
            return
        if line.startswith(b"NETFIX_IO_MATCH "):
            if match := _ADID_LOOKUP.fullmatch(line):
                method, field, service, tree, result, capped = match.groups()
                single = method in (b"2873", b"2880")
                if (single and result == b"empty-iterator") or (not single and result == b"not-found"):
                    counts["match_invalid"] += 1
                    return
                counts["match_requests"] += 1
                counts["match_" + _ADID_KIND[field]] += 1
                counts["match_" + method.decode("ascii")] += 1
                counts["match_" + result.decode("ascii").replace("-", "_")] += 1
                counts["match_service"] += service == b"1"
                counts["match_tree"] += tree == b"1"
                counts["match_capped"] += capped == b"1"
            else:
                counts["match_invalid"] += 1
            return
        if line.startswith(b"IOKit match ") and (match := _IO_MATCH.fullmatch(line)):
            if service := _IO_CLASS.search(match[1]):
                suffix = "empty" if match[2] == b"0" else "found"
                counts["io_global_" + _IO_TYPES[service[1]] + "_" + suffix] += 1
            # Keep the existing independent empty-service marker below.
        if line.startswith(b"NETFIX AUTH_SEM "):
            if m := _SEMAPHORE.fullmatch(line):
                counts["sem_" + m[1].decode("ascii") + "_" + m[2].decode("ascii")] += 1
            return
        if line.startswith(b"NETFIX_EVENT "):
            if m := re.fullmatch(rb"NETFIX_EVENT (subscribed=1 initial|transition)=(good|poor|minimal|off)", line):
                prefix = "transition_" if m[1] == b"transition" else "subscriber_"
                counts[prefix + m[2].decode("ascii")] += 1
            else:
                counts["link_invalid"] += 1
            return
        if line.startswith(b"IOConnectCall AppleKeyStore "):
            if read := _STATE_READ.fullmatch(line):
                counts["state_read_" + read[1].decode("ascii")] += 1
            return
        if line.startswith(b"NETFIX_LINK "):
            m = _LINK.fullmatch(line)
            if not m or (m[1] == b"quality" and m[2] == b"unhandled"):
                counts["link_invalid"] += 1
            else:
                counts["link_" + m[3].decode("ascii") + "_" + m[2].decode("ascii")] += 1
                counts["link_capped"] += m[4] == b"1"
            return
        if b"NETFIX AUTH_TRACE" in line:
            if match := _LIFECYCLE.fullmatch(line):
                counts["lifecycle_" + match[1].decode("ascii") + "_" + match[2].decode("ascii")] += 1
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
                # A bounded catalog token is weaker evidence than a typed request.
                if (role != b"settings" and match.start() == 0
                        and b" method=catalog-token " in line and service.startswith(b"com.apple.")):
                    counts["catalog_replies"] += 1
                    if state == b"pruned":
                        counts["catalog_pruned"] += 1
                        counts["catalog_pruned_no_port"] += descriptors == b"0"
                        family = next((name for prefix, name in _FAMILIES.items()
                                       if service.lower().startswith(prefix)), "other")
                        counts["catalog_pruned_" + family] += 1
                if (role != b"settings" and match.start() == 0
                        and b" method=typed-field " in line and service.startswith(b"com.apple.")):
                    counts["lookup_typed"] += 1
                    if state == b"pruned":
                        counts["lookup_pruned"] += 1
                        counts["lookup_pruned_error"] += known == b"1" and error != b"0"
                        counts["lookup_pruned_no_port"] += descriptors == b"0"
                        counts["pruned_caller_" + role.decode("ascii")] += 1
                        family = next((name for prefix, name in _FAMILIES.items()
                                       if service.lower().startswith(prefix)), "other")
                        counts["pruned_" + family] += 1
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
            if key:
                counts["source_key_" + _source(line)] += 1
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
            # Adjacent start-response codes in log order only. This does
            # not imply a retry or the same HTTP transaction.
            counts["start_200_after_503"] += self._http_ok and self._previous_503
            self._previous_503 = response[1] == b"503"
            if not self._http_ok:
                counts[_HTTP_OTHER.get(response[1], "start_status_other")] += 1
            counts["start_http_200" if self._http_ok else "start_http_other"] += 1
        if b"ADIProvisioningStart" in line and _START_OK.search(line):
            counts["start_ok"] += 1
            counts["source_start_" + _source(line)] += 1
            counts["start_without_http_200"] += not self._http_ok
            self._reset()
            self._start_pid = _pid(line)
            # A second start supersedes the first. Never commit partial windows.
            self._baseline = {name: counts[name] for name in _WINDOW}
        elif b"ADIProvisioningStart failed" in line:
            self._reset()
        if b"ADIProvisioningEnd" in line:
            counts["source_end_" + _source(line)] += 1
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

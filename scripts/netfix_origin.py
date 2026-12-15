# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded counters for whole AUTH_ORIGIN records, independent of guest text."""
import re
from threading import Lock


_ROLES = ("akd", "adid", "ctkd", "mobileactivationd")
_MESSAGES = ("start", "start_fail", "end_fail", "end_ok", "end_other",
             "key_context", "key_decode", "reference", "anisette")
_SERVICES = ("service_absent", "acm_absent")
_CHANNELS = {
    **{channel: _MESSAGES for channel in ("write", "writev", "fallback", "other")},
    "match": _SERVICES, "notify": _SERVICES, "open": ("read_missing",),
}
_RECORD = re.compile(
    rb"NETFIX AUTH_ORIGIN role=([a-z]{1,20}) pid=([1-9]\d{0,9}) tid=([1-9]\d{0,19}) "
    rb"ms=\d{1,20} channel=([a-z]{1,8}) event=([a-z_]{1,16}) capped=([01])\n"
)
_MARKERS = ("key", "service_absent", "read_missing", "acm_absent")
_FIELDS = (
    *(f"channel_{channel}" for channel in _CHANNELS),
    *_MESSAGES, *_SERVICES, "read_missing", "capped", "crossing", "ambiguous",
    "unpaired_end", "paired_failures", "paired_successes",
    *(f"{event}_{role}" for event in ("start", "end_fail", "key", "service_absent")
      for role in _ROLES),
    *(f"{scope}_{name}" for scope in ("inside", "outside") for name in _MARKERS),
    *(f"failure_{name}_{role}" for name in ("key", "service_absent") for role in _ROLES),
    *(f"failure_{name}" for name in _MARKERS),
    *(f"failure_{pair}_same_{unit}" for pair in ("key_end", "service_end", "key_service", "all")
      for unit in ("pid", "tid")),
    *(f"failure_{order}{suffix}" for order in ("key_before_service", "service_before_key")
      for suffix in ("", "_same_pid", "_same_tid")),
    *(f"failure_{name}_{relation}" for name in ("read_missing", "acm_absent")
      for relation in ("same_pid_as_end", "same_tid_as_end", "before_key", "before_service")),
)


class OriginEvents:
    """Only unambiguous failed pairs contribute to failure_* window counts.

    Inside/outside counts are records, including repeats. Failure authors and
    comparisons use the first occurrence of each marker in input order.
    Millisecond timestamps may tie. A thread match also requires a process match.
    """

    def __init__(self):
        self._lock = Lock()
        self._counts = dict.fromkeys(_FIELDS, 0)
        self._depth = 0
        self._owner = None
        self._first = {}

    def snapshot(self):
        with self._lock:
            return {"origin_" + name: count for name, count in self._counts.items()}

    def boundary(self):
        with self._lock:
            self._counts["crossing"] += self._depth
            self._depth = 0
            self._owner = None
            self._first.clear()

    def feed(self, line: bytes):
        with self._lock:
            match = _RECORD.fullmatch(line)
            if not match:
                return
            role, pid, tid, channel, event, capped = (field.decode("ascii") for field in match.groups())
            if role not in _ROLES or event not in _CHANNELS.get(channel, ()):
                return
            counts = self._counts
            counts["capped"] += capped == "1"
            counts[event] += 1
            counts[f"channel_{channel}"] += 1
            name = "key" if event in ("key_context", "key_decode") else event
            if name in ("start", "end_fail", "key", "service_absent"):
                counts[f"{name}_{role}"] += 1
            actor = (role, pid, tid)
            if event == "start":
                self._depth += 1
                self._first.clear()
                # Without a request ID, quarantine overlaps until all ends arrive.
                self._owner = actor[:2] if self._depth == 1 else None
                counts["ambiguous"] += self._depth > 1
            elif event == "start_fail":
                if self._depth:
                    counts["ambiguous"] += 1
                    self._owner = None
            elif event.startswith("end_"):
                if not self._depth:
                    counts["unpaired_end"] += 1
                    return
                self._depth -= 1
                if self._owner != actor[:2]:
                    counts["ambiguous"] += self._owner is not None
                    counts["unpaired_end"] += 1
                elif event == "end_fail":
                    counts["paired_failures"] += 1
                    self._failure(actor)
                elif event == "end_ok":
                    counts["paired_successes"] += 1
                self._first.clear()
                self._owner = None
            elif name in _MARKERS:
                scope = "inside" if self._depth else "outside"
                counts[f"{scope}_{name}"] += 1
                if self._owner:
                    self._first.setdefault(name, actor)

    def _failure(self, end):
        counts = self._counts
        first = self._first
        order = list(first)
        key = first.get("key")
        service = first.get("service_absent")
        for name, actor in first.items():
            counts["failure_" + name] += 1
            if name in ("key", "service_absent"):
                counts[f"failure_{name}_{actor[0]}"] += 1
            else:
                counts[f"failure_{name}_same_pid_as_end"] += actor[:2] == end[:2]
                counts[f"failure_{name}_same_tid_as_end"] += actor == end
                for other, label in (("key", "key"), ("service_absent", "service")):
                    if other in first and order.index(name) < order.index(other):
                        counts[f"failure_{name}_before_{label}"] += 1
        for unit, size in (("pid", 2), ("tid", 3)):
            if key:
                counts[f"failure_key_end_same_{unit}"] += key[:size] == end[:size]
            if service:
                counts[f"failure_service_end_same_{unit}"] += service[:size] == end[:size]
            if key and service:
                counts[f"failure_key_service_same_{unit}"] += key[:size] == service[:size]
                if key[:size] == service[:size] == end[:size]:
                    counts[f"failure_all_same_{unit}"] += 1
        if key and service:
            direction = ("key_before_service" if order.index("key") < order.index("service_absent")
                         else "service_before_key")
            counts["failure_" + direction] += 1
            counts[f"failure_{direction}_same_pid"] += key[:2] == service[:2] == end[:2]
            counts[f"failure_{direction}_same_tid"] += key == service == end

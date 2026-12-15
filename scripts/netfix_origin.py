# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded counters for whole AUTH_ORIGIN records, independent of guest text."""
import re
from threading import Lock


_ROLES = ("akd", "adid", "ctkd", "mobileactivationd")
_MESSAGES = ("start", "start_fail", "end_fail", "end_ok", "end_other",
             "key_context", "key_decode", "reference", "anisette", "incomplete", "ref_prefix")
_SERVICES = ("service_absent", "acm_absent")
_ITERATORS = ("iter_end", "iter_item", "iter_reset", "iter_valid")
_ADAPTER = ("fp_publish", "fp_open", "fp_open_denied", "fp_close", "fp_get_service",
            "fp_method_denied", "fp_trap_denied", "fp_other_denied", "fp_stale", "fp_exhausted", "fp_read")
_CHANNELS = {
    "adapter": _ADAPTER,
    "iterator": _ITERATORS,
    **{channel: _MESSAGES for channel in ("write", "writev", "fallback", "other")},
    "match": _SERVICES, "notify": _SERVICES, "open": ("read_missing",),
}
_PEER = re.compile(
    rb"NETFIX AUTH_TRACE role=(akd|adid) pid=([1-9]\d{0,9}) host=[1-9]\d{0,9} "
    rb"ms=\d{1,20} stage=peer code=\d{1,10} status=0 detail=([1-9]\d{0,9}) "
    rb"target=(akd|adid) capped=([01])\n"
)
_RECORD = re.compile(
    rb"NETFIX AUTH_ORIGIN role=([a-z]{1,20}) pid=([1-9]\d{0,9}) tid=([1-9]\d{0,19}) "
    rb"ms=\d{1,20} channel=([a-z]{1,8}) event=([a-z_]{1,16}) capped=([01])\n"
)
_MARKERS = ("key", "service_absent", "read_missing", "acm_absent", "reference",
            "service_match", "service_notify", *_ITERATORS, *_ADAPTER)
_AUTHORS = ("start", "end_fail", "key", "service_absent", "reference")
_FIRST_AUTHORS = ("key", "service_absent", "read_missing", "acm_absent", "reference")
_FIELDS = (
    *(f"channel_{channel}" for channel in _CHANNELS),
    *_MESSAGES, *_SERVICES, *_ITERATORS, *_ADAPTER, "read_missing", "capped", "crossing", "ambiguous",
    "unpaired_end", "paired_failures", "paired_successes",
    "akd_pairs_ok", "akd_pairs_failed",
    *(f"{event}_{role}" for event in _AUTHORS
      for role in _ROLES),
    *(f"{scope}_{name}" for scope in ("inside", "outside") for name in _MARKERS),
    *(f"failure_{name}_{role}" for name in _FIRST_AUTHORS for role in _ROLES),
    *(f"failure_{name}" for name in _MARKERS),
    "peer_to_adid", "peer_to_akd", "peer_capped", "failure_peer_before_match",
    "failure_open_after_item", "failure_method_after_open", "failure_close_after_method",
    "failure_open_denied_after_item", "failure_key_before_item",
    "failure_iter_after_match", "failure_iter_same_thread", "failure_peer_after_iter",
    "failure_peer_after_match", "failure_peer_both", "failure_peer_both_single_key",
    "failure_start_end_same_tid", "failure_start_key_match_end_same_tid",
    *(f"failure_{order}{suffix}" for order in ("key_before_match", "match_before_key")
      for suffix in ("", "_same_tid")),
    *(f"failure_reference_{when}_{other}" for when in ("before", "after")
      for other in ("key", "match")),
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
        self._forward = None
        self._back = self._after_iter = False
        self._key_count = 0

    def snapshot(self):
        with self._lock:
            return {"origin_" + name: count for name, count in self._counts.items()}

    def pending(self):
        with self._lock:
            return self._depth

    def boundary(self):
        with self._lock:
            self._counts["crossing"] += self._depth
            self._depth = 0
            self._owner = None
            self._first.clear()

    def peer(self, line: bytes):
        # The kernel emits this record after enqueue. This is a process
        # relationship, never a request ID or evidence of reply contents.
        if (match := _PEER.fullmatch(line)) is None or match[1] == match[4]:
            return
        sender, pid, receiver_pid, receiver, capped = (part.decode("ascii") for part in match.groups())
        with self._lock:
            self._counts["peer_to_" + receiver] += 1
            self._counts["peer_capped"] += capped == "1"
            key = self._first.get("key")
            if not self._owner or self._owner[0] != "akd" or not key or key[:2] != self._owner[:2]:
                return
            service = self._first.get("service_match")
            if sender == "akd" and pid == self._owner[1] and service is None:
                if self._forward is None:
                    self._forward = receiver_pid
                elif self._forward != receiver_pid:
                    self._forward = ""  # Ambiguous receiver.
            elif (sender == "adid" and receiver_pid == self._owner[1] and service
                  and service[:2] == (sender, pid)):
                self._back = True
                cursor = self._first.get("iter_end")
                if cursor and cursor[:2] == service[:2]:
                    self._after_iter = True

    def feed(self, line: bytes):
        with self._lock:
            match = _RECORD.fullmatch(line)
            if not match:
                return
            role, pid, tid, channel, event, capped = (field.decode("ascii") for field in match.groups())
            if channel in ("iterator", "adapter") and role != "adid":
                return
            if role not in _ROLES or event not in _CHANNELS.get(channel, ()):
                return
            counts = self._counts
            counts["capped"] += capped == "1"
            counts[event] += 1
            counts[f"channel_{channel}"] += 1
            name = "key" if event in ("key_context", "key_decode") else event
            # A complete reference-error phrase in a cut description is
            # auxiliary only. It cannot certify any start or end result.
            if name == "ref_prefix":
                name = "reference"
            if name in _AUTHORS:
                counts[f"{name}_{role}"] += 1
            actor = (role, pid, tid)
            if event == "start":
                self._depth += 1
                self._forward = None
                self._back = self._after_iter = False
                self._key_count = 0
                self._first.clear()
                # Without a request ID, quarantine overlaps until all ends arrive.
                self._owner = actor if self._depth == 1 else None
                counts["ambiguous"] += self._depth > 1
            elif event == "incomplete":
                self._owner = None
                self._first.clear()
            elif event == "start_fail":
                if self._depth:
                    counts["ambiguous"] += 1
                    self._owner = None
            elif event.startswith("end_"):
                if not self._depth:
                    counts["unpaired_end"] += 1
                    return
                self._depth -= 1
                if not self._owner or self._owner[:2] != actor[:2]:
                    counts["ambiguous"] += self._owner is not None
                    counts["unpaired_end"] += 1
                elif event == "end_fail":
                    counts["paired_failures"] += 1
                    counts["akd_pairs_failed"] += role == "akd"
                    self._failure(actor)
                elif event == "end_ok":
                    counts["paired_successes"] += 1
                    counts["akd_pairs_ok"] += role == "akd"
                self._first.clear()
                self._owner = None
            elif name in _MARKERS:
                if name == "key" and self._owner:
                    self._key_count = min(2, self._key_count + 1)
                scope = "inside" if self._depth else "outside"
                markers = (name, "service_" + channel) if name == "service_absent" else (name,)
                for marker in markers:
                    counts[f"{scope}_{marker}"] += 1
                    if self._owner:
                        self._first.setdefault(marker, actor)

    def _failure(self, end):
        counts = self._counts
        first = self._first
        order = list(first)
        key = first.get("key")
        service = first.get("service_absent")
        for name, actor in first.items():
            counts["failure_" + name] += 1
            if name in _FIRST_AUTHORS:
                counts[f"failure_{name}_{actor[0]}"] += 1
            if name in ("read_missing", "acm_absent"):
                counts[f"failure_{name}_same_pid_as_end"] += actor[:2] == end[:2]
                counts[f"failure_{name}_same_tid_as_end"] += actor == end
                for other, label in (("key", "key"), ("service_absent", "service")):
                    if other in first and order.index(name) < order.index(other):
                        counts[f"failure_{name}_before_{label}"] += 1
        counts["failure_start_end_same_tid"] += self._owner == end
        # Ordering of the first observation per category in a full akd interval.
        # These are process observations, not proof of an individual request ID.
        for marker, previous, following in (
                ("failure_open_after_item", "iter_item", "fp_open"),
                ("failure_open_denied_after_item", "iter_item", "fp_open_denied"),
                ("failure_method_after_open", "fp_open", "fp_method_denied"),
                ("failure_close_after_method", "fp_method_denied", "fp_close")):
            if (previous in first and following in first and first[previous][:2] == first[following][:2]
                    and order.index(previous) < order.index(following)):
                counts[marker] += 1
        if key and "iter_item" in first and order.index("key") < order.index("iter_item"):
            counts["failure_key_before_item"] += 1
        direct = first.get("service_match")
        cursor = first.get("iter_end")
        if (direct and cursor and direct[:2] == cursor[:2]
                and order.index("service_match") < order.index("iter_end")):
            counts["failure_iter_after_match"] += 1
            counts["failure_iter_same_thread"] += direct == cursor
            counts["failure_peer_after_iter"] += self._after_iter
        if key and direct:
            forward = direct[:2] == ("adid", self._forward)
            counts["failure_peer_before_match"] += forward
            counts["failure_peer_after_match"] += self._back
            counts["failure_peer_both"] += forward and self._back
            counts["failure_peer_both_single_key"] += forward and self._back and self._key_count == 1
            direction = ("key_before_match" if order.index("key") < order.index("service_match")
                         else "match_before_key")
            counts["failure_" + direction] += 1
            counts[f"failure_{direction}_same_tid"] += key == direct == end
            counts["failure_start_key_match_end_same_tid"] += self._owner == key == direct == end
        if "reference" in first:
            for marker, label in (("key", "key"), ("service_match", "match")):
                if marker in first:
                    when = "before" if order.index("reference") < order.index(marker) else "after"
                    counts[f"failure_reference_{when}_{label}"] += 1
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

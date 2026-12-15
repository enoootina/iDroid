# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic kernel origin records only."""
import importlib.util
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


script = Path(__file__).resolve().parents[2] / "scripts/netfix_origin.py"
spec = importlib.util.spec_from_file_location("netfix_origin", script)
origin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(origin)


def record(event, channel="write", role="adid", pid=28, tid=312, capped=0):
    return (f"NETFIX AUTH_ORIGIN role={role} pid={pid} tid={tid} ms=3333 "
            f"channel={channel} event={event} capped={capped}\n").encode()


class OriginTest(unittest.TestCase):
    def setUp(self):
        self.events = origin.OriginEvents()

    def feed(self, *lines):
        for line in lines:
            self.events.feed(record(line) if isinstance(line, str) else line)

    def check(self, **expected):
        counts = self.events.snapshot()
        for name, value in expected.items():
            self.assertEqual(counts["origin_" + name], value, name)

    def test_peer_brackets_for_matching_processes_only(self):
        def peer(role, pid, other, receiver):
            self.events.peer((f"NETFIX AUTH_TRACE role={role} pid={pid} host=3 ms=2 stage=peer code=5 "
                              f"status=0 detail={receiver} target={other} capped=0\n").encode())
        def akd(event):
            return record(event, "writev", "akd", pid=42)
        for sender, receiver, response in ((42, 28, 42), (99, 28, 42), (42, 99, 42), (42, 28, 66)):
            self.feed(akd("start"), akd("key_context"))
            peer("akd", sender, "adid", receiver)
            self.feed(record("service_absent", "match", "adid", pid=28))
            peer("adid", 28, "akd", response)
            self.feed(akd("end_fail"))
        self.check(peer_to_adid=4, peer_to_akd=4, failure_peer_before_match=2,
                   failure_peer_after_match=3, failure_peer_both=1, failure_peer_both_single_key=1)
        self.feed(akd("start"), akd("key_context"))
        peer("akd", 42, "adid", 28)
        peer("akd", 42, "adid", 29)
        self.feed(record("service_absent", "match", "adid", pid=28))
        peer("adid", 28, "akd", 42)
        self.feed(akd("end_fail"))
        self.check(failure_peer_both=1, failure_peer_before_match=2)

    def test_complete_phrase_in_truncated_description(self):
        self.feed("start", "key_context", "ref_prefix", "ref_prefix",
                  record("service_absent", "match"), "end_fail")
        self.check(ref_prefix=2, reference=0, inside_reference=2, failure_reference=1,
                   failure_reference_after_key=1, failure_reference_before_match=1,
                   reference_adid=2, paired_failures=1, incomplete=0)
        self.feed("start", "incomplete", "end_fail")
        self.check(incomplete=1, unpaired_end=1, paired_failures=1)

    def test_iterator_progress_and_later_message_are_distinct(self):
        def akd(event):
            return record(event, role="akd", pid=42)
        reply = (b"NETFIX AUTH_TRACE role=adid pid=28 host=3 ms=2 stage=peer code=5 "
                 b"status=0 detail=42 target=akd capped=0\n")
        for after in (True, False):
            self.feed(akd("start"), akd("key_context"), record("service_absent", "match"))
            if not after:
                self.events.peer(reply)
            self.feed(record("iter_end", "iterator"), record("iter_end", "iterator"))
            if after:
                self.events.peer(reply)
            self.feed(akd("end_fail"))
        self.check(iter_end=4, inside_iter_end=4, failure_iter_end=2, failure_iter_after_match=2,
                   failure_iter_same_thread=2, failure_peer_after_match=2, failure_peer_after_iter=1)

    def test_wrong_role_order_or_pid_cannot_prove_progress(self):
        self.feed(record("iter_end", "iterator", role="akd"), record("iter_end", "write"),
                  record("iter_valid", "iterator"), record("iter_reset", "iterator"),
                  "start", record("iter_end", "iterator"), record("service_absent", "match"),
                  "end_fail", "start", record("service_absent", "match"),
                  record("iter_end", "iterator", pid=29), "end_fail")
        self.check(iter_end=2, iter_valid=1, iter_reset=1, failure_iter_after_match=0,
                   failure_iter_same_thread=0, failure_peer_after_iter=0)

    def test_lab_events_are_ordered_and_restricted_to_adid(self):
        def ak(event):
            return record(event, role="akd", pid=42)
        def lab(event, pid=28):
            return record(event, "adapter", pid=pid)
        self.feed(lab("fp_publish"), ak("start"), ak("key_context"), record("iter_item", "iterator"),
                  lab("fp_open"), lab("fp_method_denied"), lab("fp_close"), ak("end_fail"))
        self.feed(ak("start"), lab("fp_open_denied"), record("iter_item", "iterator"),
                  lab("fp_open", pid=29), lab("fp_method_denied"), ak("end_fail"))
        self.feed(record("fp_open", "adapter", "akd"), record("fp_method_denied", "write"),
                  lab("unknown"), lab("fp_other_denied"))
        self.check(fp_publish=1, outside_fp_publish=1, fp_open=2, fp_method_denied=2,
                   fp_close=1, failure_open_after_item=1, failure_open_denied_after_item=0,
                   failure_key_before_item=1, failure_method_after_open=1, failure_close_after_method=1,
                   inside_fp_method_denied=2, outside_fp_other_denied=1, paired_successes=0)

    def test_incomplete_lab_window_never_creates_a_result(self):
        self.feed("start", record("iter_item", "iterator"), record("fp_open_denied", "adapter"))
        self.events.boundary()
        self.feed("end_fail")
        self.check(fp_open_denied=1, failure_open_denied_after_item=0, paired_failures=0)

    def test_strict_records(self):
        start = record("start")
        self.feed(start[:-1], start[:-1] + b"\r\n", start + start, b"guest " + start,
                  b"ADIProvisioningEnd failed -43004\n", record("start", "open"),
                  record("start", pid=0), record("end_ok", tid=-1), record("start", capped=2),
                  record("start", role="settings"), record("key_context", "notify"),
                  record("read_missing", "match"), record("service_absent"), record("unknown"))
        self.assertFalse(any(self.events.snapshot().values()))

    def test_first_marker_and_repeats(self):
        self.feed("key_decode", record("service_absent", "notify"), "start",
                  record("read_missing", "open"), record("key_context", "fallback"),
                  record("key_decode", "writev", "akd", pid=88),
                  record("acm_absent", "notify"), record("service_absent", "match"),
                  record("service_absent", "notify", "ctkd"), "end_fail", "end_fail")
        self.check(outside_key=1, outside_service_absent=1, inside_key=2, inside_service_absent=2,
                   key_adid=2, key_akd=1, service_absent_ctkd=1, start_adid=1, end_fail_adid=2,
                   paired_failures=1, unpaired_end=1, failure_key_adid=1, failure_key_akd=0,
                   failure_service_absent_adid=1, failure_service_absent_ctkd=0,
                   failure_key_before_service_same_tid=1, failure_all_same_pid=1,
                   failure_all_same_tid=1, failure_read_missing_before_key=1,
                   failure_acm_absent_before_key=0, failure_acm_absent_before_service=1,
                   failure_read_missing_same_tid_as_end=1)

    def test_thread_and_process_identity(self):
        self.feed("start", record("service_absent", "notify", tid=2), "key_context", "end_fail",
                  "start", record("key_decode", "other", "mobileactivationd", pid=57),
                  record("service_absent", "match", "akd", pid=58), "end_fail")
        self.check(paired_failures=2, failure_service_before_key_same_pid=1,
                   failure_service_before_key_same_tid=0, failure_key_before_service=1,
                   failure_key_before_service_same_pid=0, failure_key_end_same_tid=1,
                   failure_key_service_same_tid=0, failure_service_end_same_tid=0,
                   failure_key_mobileactivationd=1, failure_service_absent_akd=1)

    def test_direct_match_independent_of_notification(self):
        self.feed("start", record("service_absent", "notify", tid=2), "key_context",
                  record("service_absent", "match"), record("service_absent", "match", tid=3),
                  "end_fail", record("start", tid=8), record("service_absent", "match"),
                  "key_decode", "end_fail", "start", record("service_absent", "notify"),
                  "key_decode", "end_fail")
        self.check(inside_service_match=3, inside_service_notify=2, failure_service_match=2,
                   failure_service_notify=2, failure_start_end_same_tid=2,
                   failure_start_key_match_end_same_tid=1, failure_key_before_match_same_tid=1,
                   failure_match_before_key_same_tid=1, failure_service_before_key=3,
                   failure_service_before_key_same_tid=2, channel_notify=2, channel_match=3)

    def test_reference_order_and_authors(self):
        self.feed("reference", "start", record("service_absent", "notify"), "key_context",
                  record("reference", role="ctkd"), record("service_absent", "match"),
                  "reference", record("read_missing", "open"), record("acm_absent", "match", "akd"),
                  record("acm_absent", "notify"), "end_fail", "start",
                  record("service_absent", "match"), "reference", "key_decode", "end_fail",
                  "start", record("service_absent", "notify"), "reference", "end_fail")
        self.check(reference_adid=4, reference_ctkd=1, inside_reference=4, outside_reference=1,
                   failure_reference=3, failure_reference_ctkd=1, failure_reference_adid=2,
                   failure_reference_before_key=1, failure_reference_after_key=1,
                   failure_reference_before_match=1, failure_reference_after_match=1,
                   failure_read_missing_adid=1, failure_acm_absent_akd=1, failure_acm_absent_adid=0)

    def test_incomplete_invalidates_only_open_attempts(self):
        for channel in ("match", "notify", "open"):
            self.feed(record("incomplete", channel))
        self.check(incomplete=0)
        for channel in ("write", "writev", "other", "fallback"):
            self.feed("start", "key_context", record("incomplete", channel), "end_fail",
                      "start", record("incomplete", channel), "end_ok")
        self.check(incomplete=8, paired_successes=0, paired_failures=0, failure_key=0,
                   unpaired_end=8, ambiguous=0)
        self.feed("incomplete", "start", "end_ok")
        self.check(incomplete=9, paired_successes=1)

    def test_ambiguity_and_recovery(self):
        self.feed("start", "start", "end_ok", "end_fail", "start", record("end_ok", pid=29),
                  "start", record("end_ok", role="akd"), "start", "start_fail", "end_ok",
                  "start", "end_other")
        self.check(ambiguous=4, paired_successes=0, paired_failures=0, unpaired_end=5)
        self.feed("start", record("end_ok", tid=9))
        self.check(paired_successes=1)

    def test_boundary_discards_open_windows(self):
        self.feed("start", "key_context")
        self.events.boundary()
        self.events.boundary()
        self.feed("end_ok", "start", "end_fail", "start", "start")
        self.events.boundary()
        self.feed("end_fail", "end_ok", record("start", capped=1), "end_ok")
        self.check(crossing=3, unpaired_end=3, paired_successes=1, paired_failures=1,
                   failure_key=0, capped=1)

    def test_counters_only(self):
        before = self.events.snapshot()
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: self.feed("reference", "anisette"), range(100)))
        after = self.events.snapshot()
        self.assertEqual(before.keys(), after.keys())
        self.assertFalse(any(before.values()))
        self.assertTrue(all(k.startswith("origin_") and len(k) < 63 and type(v) is int
                            for k, v in after.items()))
        self.check(reference=100, anisette=100)


if __name__ == "__main__":
    unittest.main()

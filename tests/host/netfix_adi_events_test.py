# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic tests for the aggregate-only ADI event reader."""
import importlib.util
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


script = Path(__file__).resolve().parents[2] / "scripts/netfix_adi_events.py"
spec = importlib.util.spec_from_file_location("netfix_adi_events", script)
events = importlib.util.module_from_spec(spec)
spec.loader.exec_module(events)

HTTP = b"Start provisioning response code: 200\r\n"
START = b"ADIProvisioningStart succeeded\n"
FAIL = b"ADIProvisioningEnd failed error=-43004\n"
LOOKUP = (b"NETFIX AUTH_LOOKUP role=akd pid=2 stage=reply id=1 request=3 "
          b"service=com.apple.adid state=configured method=typed-field ")


def trace(target="none", status=0, capped=0, stage="storage", role="adid"):
    return (f"prefix NETFIX AUTH_TRACE role={role} pid=2 host=3 ms=4 stage={stage} "
            f"code=0 status={status} detail=0 target={target} capped={capped}\n").encode()


class EventsTest(unittest.TestCase):
    def setUp(self):
        self.events = events.Events()

    def check(self, *lines, **expected):
        for line in lines:
            self.events.feed(line)
        result = self.events.snapshot()
        self.assertEqual({k: v for k, v in result.items() if v}, expected)
        self.assertTrue(all(type(v) is int for v in result.values()))

    def test_allowlist_and_frames(self):
        initial = self.events.snapshot()
        for key in initial:
            self.assertRegex(key, r"^[a-z0-9_]+$")
        self.check(START[:-1], HTTP + START, trace("unknown"), trace("write", role="akd"),
                   trace("stat").rstrip() + b" unexpected\n", trace("write")[:-1])
        initial["unexpected"] = 1
        self.assertNotIn("unexpected", self.events.snapshot())
        self.check(HTTP, START, FAIL, start_http_200=1, start_ok=1, end_failed=1, paired_failures=1)
        self.assertEqual(initial["start_ok"], 0)

    def test_nearest_start_and_one_use_http(self):
        self.check(trace("stat"), HTTP, START, trace("write"), START, trace("stat", 2),
                   FAIL, FAIL, HTTP, HTTP.replace(b"200", b"500"), START, trace("write"),
                   FAIL, start_http_200=2, start_http_other=1, start_ok=3,
                   start_without_http_200=2, end_failed=3, paired_failures=2,
                   storage_events=4, stat=2, write=2, storage_missing=1, storage_errors=1,
                   stat_missing=1, paired_storage_events=2, paired_stat=1, paired_write=1,
                   paired_stat_missing=1, paired_storage_errors=1)

    def test_failed_start_discards_window(self):
        absent = b"com_apple_driver_FairPlayIOKit -> 0\n"
        self.check(HTTP, START, absent, b"ADIProvisioningStart failed\n", FAIL,
                   HTTP, START, absent, FAIL, start_http_200=2, start_ok=2, end_failed=2,
                   paired_failures=1, service_absent=2, paired_service_absent=1)

    def test_additional_targets(self):
        self.events.feed(START)
        names = ("open_read", "read", "mkdir", "rename", "unlink", "sync", "sendmsg",
                 "recvmsg", "parent_unknown", "parent_missing")
        for name in names:
            self.events.feed(trace(name.replace("_", "-")))
        self.events.feed(FAIL)
        snapshot = self.events.snapshot()
        for name in names:
            self.assertEqual(snapshot[name], 1)
            self.assertEqual(snapshot["paired_" + name], 1)

    def test_end_classification(self):
        self.check(HTTP, START, b"ADIProvisioningEnd succeeded\n", FAIL,
                   HTTP, START, b"ADIProvisioningEnd failed -430040\n", FAIL,
                   b"ADIProvisioningEnd unknown\n", start_http_200=2, start_ok=2,
                   end_ok=1, end_other=2, end_failed=2)

    def test_storage_and_annotations(self):
        self.check(HTTP, START, trace("open-read", 2), trace("parent-present", 2),
                   trace("open-write", 13), trace("open-create", 1), trace("write", 35),
                   trace("fileport-makefd", 99), trace("fileport-makeport", 0, 1),
                   storage_events=7, storage_capped=1, storage_errors=5, storage_missing=1,
                   storage_denied=2, storage_busy=1, storage_other=1, open_read=1,
                   open_read_missing=1, parent_present=1, open_write=1, open_write_errors=1,
                   open_create=1, open_create_errors=1, write=1, write_errors=1,
                   fileport_makefd=1, fileport_makefd_errors=1, fileport_makeport=1,
                   start_http_200=1, start_ok=1)
        self.events.feed(FAIL)
        snapshot = self.events.snapshot()
        for key in events._WINDOW:
            self.assertEqual(snapshot["paired_" + key], snapshot[key], key)

    def test_lookup_and_network(self):
        reply = LOOKUP + b"error_known=0 error=0 descriptors=1\n"
        self.check(reply, reply.replace(b"adid", b"other"), reply.replace(b"akd", b"other"),
                   LOOKUP + b"error_known=0 error=-1 descriptors=2\n",
                   LOOKUP + b"error_known=1 error=-1 descriptors=0\n",
                   LOOKUP + b"error_known=1 error=0 descriptors=0\n",
                   trace(stage="socket-error"), trace(stage="socket-error", status=61),
                   trace(stage="exit"), trace(stage="exit", role="akd"),
                   b"NSURLErrorDomain Code=-1001\n", b"NSURLErrorDomain Code=0\n",
                   lookup_replies=4, lookup_descriptor=2, lookup_known=2, lookup_errors=1,
                   adid_socket_error=1, adid_exit=1, url_error=1, url_error_1001=1)

    def test_url_codes_are_fixed(self):
        codes = (999, 1001, 1003, 1004, 1005, 1006, 1009, 1200, 1201, 1202,
                 1203, 1204, 1205, 1206)
        before = self.events.snapshot()
        for code in codes:
            self.events.feed(f"NSURLErrorDomain Code=-{code}\n".encode())
        self.events.feed(b"NSURLErrorDomain Code=-10010 NSURLErrorDomain Code=-999\n")
        self.events.feed(b"NSURLErrorDomain Code=-1207\n")
        self.events.feed(b"NSURLErrorDomain Code=1001\n")
        self.events.feed(b"OtherDomain Code=-1001\n")
        after = self.events.snapshot()
        self.assertEqual(before.keys(), after.keys())
        self.assertEqual(after["url_error"], len(codes) + 2)
        self.assertEqual(after["url_error_other"], 2)
        for code in codes:
            self.assertEqual(after[f"url_error_{code}"], 1)

    def test_paired_network_and_key_markers(self):
        markers = (b"NSURLErrorDomain Code=-999\n", b"SecKeyCreateRandomKey -26276\n",
                   b"SecKeyCreateRandomKey -26275\n", b"Failed to create reference key\n",
                   trace(stage="socket-error", status=61),
                   LOOKUP + b"error_known=1 error=-1 descriptors=1\n",
                   b"com_apple_driver_FairPlayIOKit -> 0\n")
        for line in (*markers, START, *markers, FAIL, *markers):
            self.events.feed(line)
        snap = self.events.snapshot()
        for name in ("url_error", "key_context", "key_decode", "reference",
                     "adid_socket_error", "lookup_descriptor", "lookup_errors",
                     "service_absent"):
            self.assertEqual(snap[name], 3, name)
            self.assertEqual(snap["paired_" + name], 1, name)

    def test_independent_markers(self):
        self.check(b"AKAnisetteError -8004 -43004\n", b"SecKeyCreateRandomKey -26275\n",
                   b"Failed to create reference key\n", b"SecKeyCreateRandomKey -26276\n",
                   anisette=1, key_decode=1, key_context=1, reference=1)

    def test_concurrent_snapshots(self):
        def write():
            for _ in range(500):
                self.events.feed(trace("write", 1))
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(write)
            for _ in range(500):
                snap = self.events.snapshot()
                self.assertEqual(snap["storage_events"], snap["write_errors"])
            future.result()
        self.assertEqual(self.events.snapshot()["storage_denied"], 500)


if __name__ == "__main__":
    unittest.main()

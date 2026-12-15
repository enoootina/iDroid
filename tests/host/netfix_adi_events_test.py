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
KEY = b"SecKeyCreateRandomKey -26276\n"
ABSENT = b"com_apple_driver_FairPlayIOKit -> 0\n"
SUCCESS = b"ADIProvisioningEnd succeeded\n"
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

    def test_observed_next_response(self):
        unavailable = HTTP.replace(b"200", b"503")
        self.check(unavailable, HTTP, HTTP, unavailable, HTTP.replace(b"200", b"403"), HTTP,
                   start_status_503=2, start_status_403=1, start_http_other=3, start_http_200=3,
                   start_200_after_503=1)

    def test_allowlist_and_frames(self):
        initial = self.events.snapshot()
        for key in initial:
            self.assertRegex(key, r"^[a-z0-9_]+$")
        self.check(START[:-1], HTTP + START, trace("unknown"), trace("write", role="akd"),
                   trace("stat").rstrip() + b" unexpected\n", trace("write")[:-1])
        initial["unexpected"] = 1
        self.assertNotIn("unexpected", self.events.snapshot())
        self.check(HTTP, START, FAIL, start_http_200=1, start_ok=1, end_failed=1, paired_failures=1,
                   source_start_other=1, source_end_other=1,
                   failure_keys_0=1, failure_start_end_pid_unknown=1,
                   failure_no_service_absent=1, failure_no_open_read_missing=1)
        self.assertEqual(initial["start_ok"], 0)

    def test_nearest_start_and_one_use_http(self):
        self.check(trace("stat"), HTTP, START, trace("write"), START, trace("stat", 2),
                   FAIL, FAIL, HTTP, HTTP.replace(b"200", b"500"), START, trace("write"),
                   FAIL, start_http_200=2, start_http_other=1, start_status_500=1, start_ok=3,
                   source_start_other=3, source_end_other=3,
                   start_without_http_200=2, end_failed=3, paired_failures=2,
                   storage_events=4, stat=2, write=2, storage_missing=1, storage_errors=1,
                   stat_missing=1, paired_storage_events=2, paired_stat=1, paired_write=1,
                   paired_stat_missing=1, paired_storage_errors=1,
                   failure_keys_0=2, failure_start_end_pid_unknown=2,
                   failure_no_service_absent=2, failure_no_open_read_missing=2)

    def test_failed_start_discards_window(self):
        absent = b"com_apple_driver_FairPlayIOKit -> 0\n"
        self.check(HTTP, START, absent, b"ADIProvisioningStart failed\n", FAIL,
                   HTTP, START, absent, FAIL, start_http_200=2, start_ok=2, end_failed=2,
                   source_start_other=2, source_end_other=2,
                   paired_failures=1, service_absent=2, paired_service_absent=1,
                   failure_keys_0=1, failure_start_end_pid_unknown=1,
                   failure_service_absent=1, failure_no_open_read_missing=1)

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
                   end_ok=1, end_other=2, end_failed=2, paired_successes=1,
                   source_start_other=2, source_end_other=5,
                   success_keys_0=1, success_start_end_pid_unknown=1,
                   success_no_service_absent=1, success_no_open_read_missing=1)

    def test_storage_and_annotations(self):
        self.check(HTTP, START, trace("open-read", 2), trace("parent-present", 2),
                   trace("open-write", 13), trace("open-create", 1), trace("write", 35),
                   trace("fileport-makefd", 99), trace("fileport-makeport", 0, 1),
                   storage_events=7, storage_capped=1, storage_errors=5, storage_missing=1,
                   storage_denied=2, storage_busy=1, storage_other=1, open_read=1,
                   open_read_missing=1, parent_present=1, open_write=1, open_write_errors=1,
                   open_create=1, open_create_errors=1, write=1, write_errors=1,
                   fileport_makefd=1, fileport_makefd_errors=1, fileport_makeport=1,
                   start_http_200=1, start_ok=1, source_start_other=1)
        self.events.feed(FAIL)
        snapshot = self.events.snapshot()
        for key in events._WINDOW:
            self.assertEqual(snapshot["paired_" + key], snapshot[key], key)

    def test_only_volume_requests_and_global_outcomes(self):
        line = b"  getattrlist PRIVATE common 0x80000000 vol 0x80040000 dir 0 file 0 fork 0 opts 0 size 512\n"
        self.check(line, line.replace(b"0x80040000", b"0x80000000"), line.replace(b"0x80040000", b"0"),
                   line.replace(b"0x80040000", b"invalid"), line.replace(b"getattrlist", b"unknown"),
                   b"IOKit property UUID of Data: found\n", b"IOKit property UUID of Other: found\n",
                   b"IOKit property UUID of System: not found\n", attr_requests=3, attr_volume_requests=2,
                   attr_volume_uuid_requests=1, io_global_volume_uuid_found=1, io_global_volume_uuid_missing=1)
        self.assertNotIn("PRIVATE", str(self.events.snapshot()))

    def test_global_iokit_and_restricted_bsd_results(self):
        self.check(b"IOKit match <dict><key>IOProviderClass</key><string>AppleKeyStore</string></dict> -> 1\n",
                   b"IOKit match <dict><key>IOClass</key><string>AppleCredentialManager</string></dict> -> 0\n",
                   b"IOKit match <dict><key>unrelated</key><string>AppleKeyStore</string></dict> -> 0\n",
                   b"[123] open_extended(0, 0, 0, 0) = errno 0x4e\n",
                   b"[123] open_extended(0, 0, 0, 0) = 0x4e\n",
                   b"[1] kevent_qos(0, 0, 0, 0) = errno 0x9\n",
                   b"[1] unrelated(0, 0, 0, 0) = errno 0x66\n",
                   b"[1] kevent(0, 0, 0, 0) = errno 0x90\n",
                   io_global_store_found=1, io_global_acm_empty=1, bsd_open_extended_enosys=1,
                   bsd_open_extended_ok=1, bsd_kevent_qos_badfd=1, bsd_other_notsup=1, bsd_traps_observed=4)

    def test_io_match_result_is_distinct_from_provider_existence(self):
        one = (b"NETFIX_IO_MATCH role=adid method=2880 field=IOProviderClass "
               b"service=0 tree=0 result=not-found capped=0\n")
        many = one.replace(b"2880", b"2881").replace(b"not-found", b"empty-iterator")
        self.check(one, many, one.replace(b"service=0", b"service=1").replace(b"not-found", b"found"),
                   one.replace(b"IOProviderClass", b"IONameMatch").replace(b"tree=0", b"tree=1"),
                   match_requests=4, match_2880=3, match_2881=1, match_provider=3, match_name=1,
                   match_service=1, match_tree=1, match_not_found=2, match_empty_iterator=1,
                   match_found=1)

    def test_untrusted_or_contradictory_lookup_is_not_counted(self):
        base = (b"NETFIX_IO_MATCH role=adid method=2873 field=IOClass "
                b"service=0 tree=0 result=not-found capped=1\n")
        self.check(base.replace(b"2873", b"2804"), base.replace(b"not-found", b"empty-iterator"),
                   base.replace(b"IOClass", b"PRIVATE"), base.replace(b"adid", b"akd"),
                   b"message " + base, base, match_invalid=4, match_requests=1, match_2873=1,
                   match_class=1, match_not_found=1, match_capped=1)

    def test_restricted_syscall_numbers(self):
        self.events.feed(b"[9] open_extended(0, 0, 0, 0) = errno 0x4e\n")
        self.events.feed(START)
        self.events.feed(b"[9] private_string(0, 0, 0, 0) = errno 0x2d\n")
        self.events.feed(FAIL)
        self.assertEqual(self.events.unsupported(), {(277, "enosys", 0): 1, (-1, "notsup", 1): 1})
        copy = self.events.unsupported()
        copy.clear()
        self.assertEqual(len(self.events.unsupported()), 2)

    def test_untyped_lookup_is_separate(self):
        line = LOOKUP.replace(b"typed-field", b"catalog-token").replace(b"adid", b"devicecheckd")
        line = line.replace(b"configured", b"pruned")
        self.check(line + b"error_known=0 error=0 descriptors=0\n", catalog_replies=1,
                   catalog_pruned=1, catalog_pruned_no_port=1, catalog_pruned_devicecheck=1)

    def test_named_semaphore_roles(self):
        self.check(b"NETFIX AUTH_SEM role=akd op=post\n", b"NETFIX AUTH_SEM role=adid op=wait\n",
                   b"NETFIX AUTH_SEM role=other op=post\n", b"NETFIX AUTH_SEM role=akd op=wait other\n",
                   b"user NETFIX AUTH_SEM role=akd op=wait\n", sem_akd_post=1, sem_adid_wait=1)

    def test_lookup_and_network(self):
        reply = LOOKUP + b"error_known=0 error=0 descriptors=1\n"
        self.check(reply, reply.replace(b"adid", b"other"), reply.replace(b"akd", b"other"),
                   LOOKUP + b"error_known=0 error=-1 descriptors=2\n",
                   LOOKUP + b"error_known=1 error=-1 descriptors=0\n",
                   LOOKUP + b"error_known=1 error=0 descriptors=0\n",
                   trace(stage="socket-error"), trace(stage="socket-error", status=61),
                   trace(stage="exit"), trace(stage="exit", role="akd"),
                   b"NSURLErrorDomain Code=-1001\n", b"NSURLErrorDomain Code=0\n",
                   lookup_typed=5, lookup_replies=4, lookup_descriptor=2, lookup_known=2, lookup_errors=1,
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

    def test_only_settings_reply_for_known_provider(self):
        prefix = LOOKUP.replace(b"role=akd", b"role=settings")
        tail = b"error_known=0 error=0 descriptors=1\n"
        policy = prefix.replace(b"com.apple.adid", b"com.apple.dmd.policy")
        missing = prefix.replace(b"com.apple.adid", b"com.apple.spotlightknowledged").replace(
            b"configured", b"pruned")
        screen = prefix.replace(b"com.apple.adid", b"com.apple.ScreenTimeAgent.private")
        self.check(prefix + tail, policy + tail, screen + tail, missing + b"error_known=1 error=3 descriptors=0\n",
                   missing.replace(b"role=settings", b"role=akd") + tail,
                   policy.replace(b"policy", b"policy.extra") + tail, screen.replace(b"reply", b"request") + tail,
                   lookup_typed=1, lookup_pruned=1, pruned_caller_akd=1, pruned_other=1,
                   settings_policy_configured=1, settings_policy_descriptor=1,
                   settings_screen_time_configured=1, settings_screen_time_descriptor=1,
                   settings_search_pruned=1, settings_search_known=1, settings_search_errors=1)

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
                   anisette=1, key_decode=1, key_context=1, reference=1, source_key_other=2)

    def test_exact_markers(self):
        self.check(b"AKAnisetteError -80040\n", b"SecKeyCreateRandomKey -262750 -262760\n",
                   b"SecKeyCreateRandomKey 1-26276 -26275x\n", ABSENT[:-1] + b"1\n",
                   ABSENT[:-1] + b"x0\n", b"ADIProvisioningStart succeededLater\n",
                   b"ADIProvisioningEnd succeededLater\n", end_other=1, source_end_other=1)

    def test_distribution_and_order(self):
        previous = self.events.snapshot()
        for line in (START, KEY, KEY, ABSENT, ABSENT, trace("open-read", 2), FAIL,
                     START, FAIL, START, ABSENT, KEY, ABSENT, FAIL,
                     START, KEY[:-1] + b" -26275 " + ABSENT, FAIL, START, KEY):
            self.events.feed(line)
            snap = self.events.snapshot()
            self.assertTrue(all(snap[k] >= v for k, v in previous.items()))
            previous = snap
        self.assertEqual(snap["paired_failures"], 4)
        for name, count in dict(keys_0=1, keys_1=2, keys_2plus=1, service_absent=3,
                                no_service_absent=1, open_read_missing=1, no_open_read_missing=3,
                                key_before_service=1, key_after_service=1, key_service_same_line=1,
                                key_end_pid_unknown=3, start_end_pid_unknown=4).items():
            self.assertEqual(snap["failure_" + name], count, name)

    def test_explicit_pid_only(self):
        wrapper = b"[pid 42 fd 2] "
        process = b"2026-12-15 01:02:03.456789+0000 akd[42:17] "
        for line in (wrapper + START, process + KEY, wrapper + FAIL,
                     b"adid[99]: " + START, b"akd[99:7] " + KEY, wrapper + FAIL,
                     START, trace("read"), b"text pid=42 " + KEY, wrapper + FAIL,
                     START, wrapper + b"akd[99:7] " + KEY, wrapper + FAIL,
                     START, KEY, wrapper + KEY, wrapper + FAIL):
            self.events.feed(line)
        snap = self.events.snapshot()
        for pair in ("key_end", "start_end"):
            for relation, n in (("same", 1), ("different", 1), ("unknown", 3)):
                self.assertEqual(snap[f"failure_{pair}_pid_{relation}"], n)

    def test_success_is_paired_once(self):
        for line in (SUCCESS, START, KEY, START, ABSENT, KEY, SUCCESS, SUCCESS,
                     START, KEY, b"ADIProvisioningStart failed\n", SUCCESS):
            self.events.feed(line)
        snap = self.events.snapshot()
        self.assertEqual(snap["end_ok"], 4)
        self.assertEqual(snap["paired_successes"], 1)
        self.assertEqual(snap["success_keys_1"], 1)
        self.assertEqual(snap["success_key_after_service"], 1)
        self.assertEqual(snap["paired_key_context"], 0)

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

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private native-runtime log retention: bounds and eligible metadata only."""
import collections
import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("runtime_probe", ROOT / "scripts/netfix-runtime-probe.py")
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)
METHOD = (b"ACM_AUDIT method host_pid=123 type=0 async=0 selector=0 scalar_in=0 inline_in=8 "
          b"ool_in=0 scalar_out=0 inline_out=21 ool_out=0 refs=0 "
          b"candidate_command=0x34 status=unsupported")
OPEN = b"ACM_AUDIT open host_pid=123 type=0 mode=unsupported"


AKS = (b"AUTH_IOKIT method host_pid=123 dispatch=AppleKeyStore type=0 async=0 selector=43 "
       b"scalar_in=1 inline_in=132 ool_in=0 scalar_out=0 inline_out=0 ool_out=32768 "
       b"handler=unsupported status=0xe00002c7")
TRAP = b"AUTH_IOKIT trap host_pid=123 dispatch=unknown index=3 handler=unresolved status=0xe00002c2"


class PrivateLogTest(unittest.TestCase):
    def test_auth_io_fixed_grammar_and_pid_deduplication(self):
        log = PROBE.BoundedLog(None, pathlib.Path("unused"))
        records = [AKS, TRAP, TRAP.replace(b"unresolved status=0xe00002c2", b"unsupported status=0xe00002c7"),
                   b"AUTH_IOKIT method host_pid=123 shape=malformed status=0xe00002c2",
                   AKS.replace(b"unsupported status=0xe00002c7", b"accepting-zero-fallback status=0"),
                   AKS.replace(b"AppleKeyStore", b"AppleSEPManager").replace(b"async=0", b"async=1").replace(
                       b"unsupported status=0xe00002c7", b"other-handler status=0"),
                   AKS.replace(b"unsupported status=0xe00002c7", b"implemented status=0xe00002db")]
        for line in records:
            log.retain_audit(line[:24])
            log.retain_audit(line[24:] + b"\n")
            log.retain_audit(line.replace(b"pid=123", b"pid=987") + b"\n")
        self.assertEqual(list(log.io_records.values()), [r + b"\n" for r in records])

    def test_auth_io_rejects_noncanonical_fields(self):
        log = PROBE.BoundedLog(None, pathlib.Path("unused"))
        for line in (AKS + b" handle=123", AKS + b" raw=PRIVATE_SENTINEL", b"prefix " + AKS,
                     AKS.replace(b"AppleKeyStore", b"PRIVATE_SENTINEL"), AKS.replace(b"type=0 ", b""),
                     AKS.replace(b"async=0", b"async=2"), AKS.replace(b"unsupported", b"PRIVATE_SENTINEL"),
                     AKS.replace(b"0xe00002c7", b"0x12345678"), AKS.replace(b"ool_in=0", b"ool_in=0x100"),
                     AKS.replace(b"132", b"1" * 21), TRAP.replace(b"unknown", b"AppleKeyStore"),
                     TRAP.replace(b"0xe00002c2", b"0xe00002c7"), TRAP + b" address=0xdead",
                     b"AUTH_IOKIT method host_pid=1 shape=malformed selector=43 status=0"):
            log.retain_audit(line + b"\n")
        log.retain_audit(b"X" * 513)
        log.retain_audit(AKS + b"\n")
        self.assertFalse(log.io_records)
        self.assertFalse(log.audit_records)

    def test_auth_io_survives_independent_quota_and_tail_eviction(self):
        with tempfile.TemporaryDirectory() as directory:
            for limit in (32, 4096, PROBE.LOG_LIMIT):
                with self.subTest(limit=limit):
                    log = PROBE.BoundedLog(None, pathlib.Path(directory) / "boot.log", limit=limit)
                    log.retain_audit((OPEN + b"\n") * 180)
                    for i in range(100, 300):
                        if i == 200:
                            log.retain_audit(AKS + b"\n")
                        log.retain_audit(AKS.replace(b"selector=43", b"selector=%d" % i) + b"\n")
                    log.parts = collections.deque([b"N" * limit])
                    log.kept = limit
                    log.flush_private()
                    data = log.path.read_bytes()
                    self.assertEqual(len(data), limit)
                    self.assertLessEqual(len(data.rstrip(b"N")), min(65536, limit // 4))
                    if limit == 32:
                        self.assertEqual(data, b"N" * limit)
                        continue
                    self.assertIn(AKS + b"\n", data)
                    self.assertIn(OPEN + b"\n", data)
                    self.assertEqual(log.io_bytes, sum(map(len, log.io_records.values())))
                    if limit == PROBE.LOG_LIMIT:
                        self.assertEqual(len(log.audit_records), 128)
                        self.assertEqual(len(log.io_records), 32)

    def test_experiment_retains_only_fixed_results_without_handles(self):
        method = METHOD.replace(b"ACM_AUDIT", b"ACM_CONTEXT_EXPERIMENT").replace(
            b"candidate_command=0x34 status=unsupported",
            b"candidate_command=0x24 status=empty-context-only result=0")
        rejected = method.replace(b"status=empty-context-only result=0",
                                  b"status=rejected result=0xe00002c7")
        records = [method, rejected,
                   b"ACM_CONTEXT_EXPERIMENT open host_pid=123 type=0 mode=empty-context-experiment",
                   b"ACM_CONTEXT_EXPERIMENT open host_pid=123 shape=malformed",
                   b"ACM_CONTEXT_EXPERIMENT trap host_pid=123 index=0 status=unsupported",
                   b"ACM_CONTEXT_EXPERIMENT request host_pid=123 mig=2865 bytes=1 shape=malformed status=rejected result=0xe00002c2"]
        log = PROBE.BoundedLog(None, pathlib.Path("unused"), limit=16384)
        for record in records:
            log.retain_audit(record + b"\n")
        for invalid in (method + b" handle=PRIVATE_SENTINEL",
                        rejected.replace(b"0xe00002c7", b"0x12345678"),
                        rejected.replace(b"status=rejected", b"status=empty-context-only"),
                        method.replace(b"result=0", b"result=0x0")):
            log.retain_audit(invalid + b"\n")
        self.assertEqual(log.audit_records, [record + b"\n" for record in records])

    def test_fragmented_record_and_ineligible_input(self):
        log = PROBE.BoundedLog(None, pathlib.Path("unused"), limit=4096)
        log.retain_audit(METHOD[:30])
        log.retain_audit(METHOD[30:] + b"\n")
        log.retain_audit(OPEN + b" PRIVATE_SENTINEL\n")
        log.retain_audit(b"X" * 600)
        log.retain_audit(METHOD + b"\n")
        self.assertEqual(log.audit_records, [METHOD + b"\n"])
        self.assertLessEqual(len(log.audit_pending), 512)

    def test_early_metadata_survives_tail_eviction_without_growing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "boot.log"
            log = PROBE.BoundedLog(None, path, limit=4096)
            log.retain_audit(METHOD + b"\n")
            log.parts = collections.deque([b"N" * 4096])
            log.kept = 4096
            log.flush_private()
            data = path.read_bytes()
            self.assertEqual(len(data), 4096)
            self.assertIn(METHOD, data)
            self.assertTrue(data.endswith(b"N" * 100))
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_record_count_and_small_limit_bounds(self):
        large = PROBE.BoundedLog(None, pathlib.Path("unused"), limit=1024 * 1024)
        for _ in range(256):
            large.retain_audit(OPEN + b"\n")
        self.assertEqual(len(large.audit_records), 128)
        self.assertLessEqual(large.audit_bytes, 65536)
        with tempfile.TemporaryDirectory() as directory:
            tiny = PROBE.BoundedLog(None, pathlib.Path(directory) / "boot.log", limit=32)
            tiny.retain_audit(METHOD + b"\n")
            self.assertEqual(tiny.audit_records, [])
            tiny.parts = collections.deque([b"T" * 32])
            tiny.kept = 32
            tiny.flush_private()
            self.assertEqual(tiny.path.stat().st_size, 32)


if __name__ == "__main__":
    unittest.main()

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


class PrivateLogTest(unittest.TestCase):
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

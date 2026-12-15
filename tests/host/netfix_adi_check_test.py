#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host checks for isolation between boot observations."""

import importlib.util
import io
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

scripts = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(scripts))
spec = importlib.util.spec_from_file_location("adi_host", scripts / "netfix-adi-check.py")
adi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adi)


class BootIsolation(unittest.TestCase):
    def test_guest_probe_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            control = root / "private/var/idroid"
            cache = root / "System/Library/xpc/launchd.plist"
            program = root / "usr/libexec/netfix_key_probe"
            for d in (control, cache.parent, program.parent):
                d.mkdir(parents=True)
            cache.write_bytes(plistlib.dumps({"LaunchDaemons": {}}))
            adi.check_clean(root)
            for item in (program, control / "netfix-key-probe.go.software_acl", control / "netfix-key-probe.log"):
                item.touch()
                with self.assertRaises(ValueError):
                    adi.check_clean(root)
                item.unlink()
            cache.write_bytes(plistlib.dumps({"LaunchDaemons": {"job": {"Label": "dev.netfix.keyprobe"}}}))
            with self.assertRaises(ValueError):
                adi.check_clean(root)

    def test_fifo_rejects_regular_file_and_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            pipe = work / "quick-actions.fifo"
            adi.reset_fifo(work)
            pipe.touch()
            with self.assertRaises(ValueError):
                adi.reset_fifo(work)
            self.assertTrue(pipe.exists())
            pipe.unlink()
            pipe.symlink_to(work / "missing")
            with self.assertRaises(ValueError):
                adi.reset_fifo(work)
            pipe.unlink()
            os.mkfifo(pipe, 0o600)
            adi.reset_fifo(work)
            self.assertFalse(pipe.exists())

    def test_restart_after_failed_registration(self):
        with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()),
              patch.dict(os.environ, GITHUB_WORKSPACE=tmp, SETTINGS_ACM_MODE="normal"),
              patch.object(adi, "disk_id", return_value=(1, 2, 3)),
              patch.object(adi, "prepare_restart") as prepare):
            (Path(tmp) / "work/runtime/root/private/var").mkdir(parents=True)
            with patch.object(adi, "run_guest", side_effect=[False, True]) as run:
                self.assertEqual(adi.main(), 1)
                self.assertEqual([x.args[0] for x in run.call_args_list], ["first", "restart"])
                self.assertEqual(run.call_args_list[0].args[1:], run.call_args_list[1].args[1:])
                prepare.assert_called_once()
            with patch.object(adi, "run_guest", side_effect=RuntimeError) as run:
                with self.assertRaises(RuntimeError):
                    adi.main()
                self.assertEqual(run.call_count, 1)
                prepare.assert_called_once()

    def test_existing_disk_required_for_refresh(self):
        with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()),
              patch.object(adi.subprocess, "run") as call):
            root = Path(tmp).resolve() / "root"
            source = root.parent / "source"
            kernel = source / "build/android/ikernel"
            disk = root.parent / "disks/disk0s1"
            for d in (root / "private/var", kernel.parent, disk.parent):
                d.mkdir(parents=True)
            kernel.write_bytes(b"synthetic test")
            disk.write_bytes(b"temporary")
            identity, original = adi.data_id(root), adi.disk_id(root)
            with patch.dict(os.environ, ACM_KERNEL_SHA256=adi.boot.sha256(kernel)):
                adi.prepare_restart(root, source, identity, original)
                self.assertEqual(call.call_args.args[0][1], "data")
                disk.write_bytes(b"")
                with self.assertRaises(ValueError):
                    adi.prepare_restart(root, source, identity, original)
                disk.unlink()
                disk.symlink_to(kernel)
                with self.assertRaises(ValueError):
                    adi.prepare_restart(root, source, identity, original)
                call.assert_called_once()

    def test_notification_fallback_requires_traffic(self):
        processes = dict(enumerate(("launchd", "backboardd", "SpringBoard", "idroid-installd")))
        for frames, minimum in ((1, 400), (2, 135)):
            clock = [0.]
            def advance(delay):
                clock[0] += delay
            proc, panel = Mock(), Mock()
            proc.poll.return_value = None
            panel.snapshot.return_value = ((True,), True, True, frames, 1, None)
            reader = adi.Reader(io.BytesIO())
            with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()),
                  patch.object(adi.time, "monotonic", lambda: clock[0]),
                  patch.object(adi.time, "sleep", advance),
                  patch.object(adi.boot, "kernel_processes", return_value=processes)):
                args = ("restart", Path(tmp) / "home-ready", None, proc, panel, reader)
                if frames == 1:
                    with self.assertRaises(TimeoutError):
                        adi.wait_home(*args)
                else:
                    adi.wait_home(*args)
                self.assertEqual(clock[0], minimum)

    def test_no_pass_from_missing_evidence(self):
        d = adi.Events().snapshot()
        self.assertFalse(adi.evaluate(d, True, True, 0))
        d.update(start_http_200=1, start_ok=1, storage_events=3)
        self.assertFalse(adi.evaluate(d, True, True, 0))
        d["end_ok"] = 1
        self.assertTrue(adi.evaluate(d, True, True, 0))
        self.assertFalse(adi.evaluate(d, True, True, 1))
        self.assertFalse(adi.evaluate(d, False, True, 0))
        for key in ("end_failed", "end_other", "storage_capped", "key_context", "key_decode", "anisette"):
            self.assertFalse(adi.evaluate(dict(d, **{key: 1}), True, True, 0))

    def test_bounded_output(self):
        r = adi.Reader(io.BytesIO(b"x" * 80000 + b"ADIProvisioningEnd -43004\n"
                                  b"not-for-output\nADIProvisioningStart succeeded\n"
                                  b"ADIProvisioningEnd -43004\n"))
        r.run()
        self.assertEqual(r.skipped, 1)
        self.assertEqual(r.events.snapshot()["end_failed"], 1)
        self.assertFalse(r.failed)
        with redirect_stdout(io.StringIO()) as out:
            adi.metrics("first", "total", r.events.snapshot())
            with self.assertRaises(ValueError):
                adi.metrics("first", "total", dict(r.events.snapshot(), unreviewed=1))
        self.assertNotIn("not-for-output", out.getvalue())
        self.assertNotIn("unreviewed", out.getvalue())
        self.assertIn("paired_failures=1", out.getvalue())


if __name__ == "__main__":
    unittest.main()

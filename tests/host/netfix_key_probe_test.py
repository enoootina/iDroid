#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit checks for the disposable native key probe."""

import importlib.util
import io
from pathlib import Path
import plistlib
import tempfile
import unittest

script = Path(__file__).resolve().parents[2] / "scripts/netfix-key-probe.py"
spec = importlib.util.spec_from_file_location("netfix_key", script)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

OK = b"""NETFIX_KEY READY
NETFIX_KEY BEGIN mode=software
NETFIX_KEY RESULT mode=software stage=ok domain=none code=0 token=no
NETFIX_KEY BEGIN mode=enclave
NETFIX_KEY RESULT mode=enclave stage=ok domain=none code=0 token=yes
NETFIX_KEY DONE
"""


class Comparison(unittest.TestCase):
    def test_complete(self):
        results = probe.parse(b"ignored\n"+OK)
        self.assertEqual(results, [("software", "ok", "none", 0, "no"), ("enclave", "ok", "none", 0, "yes")])

    def test_refused(self):
        failed = OK.replace(b"stage=ok domain=none code=0 token=yes",
                            b"stage=create domain=osstatus code=-26275 token=unknown")
        self.assertEqual(probe.parse(failed)[1], ("enclave", "create", "osstatus", -26275, "unknown"))

    def test_incomplete(self):
        self.assertIsNone(probe.parse(OK[:-8]))

    def test_malformed(self):
        for bad in (OK + OK, OK.replace(b"token=yes", b"token=no"), OK.replace(b"domain=none", b"domain=invalid"),
                    OK.replace(b"code=0", b"code=1"), OK.replace(b"mode=enclave", b"mode=software"),
                    OK.replace(b"stage=ok", b"stage=wrong"), OK.replace(b"READY", b"READY extra")):
            with self.assertRaises(ValueError):
                probe.parse(bad)

    def test_metadata(self):
        row = (b"AUTH_IOKIT method host_pid=13 dispatch=AppleKeyStore type=0 async=0 selector=43 "
               b"scalar_in=1 inline_in=132 ool_in=0 scalar_out=0 inline_out=0 ool_out=32768 "
               b"handler=unsupported status=0xe00002c7\n")
        c = probe.Counters(io.BytesIO(row + row.replace(b"132", b"100") + row.replace(b"43 ", b"42 ")))
        c.run()
        self.assertEqual((c.unsupported, c.shape132), (2, 1))

    def test_recreated_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "ready"
            self.assertEqual(probe.read_status(marker), b"")
            marker.write_bytes(b"1\n")
            self.assertEqual(probe.read_status(marker), b"1\n")
            marker.unlink()
            self.assertEqual(probe.read_status(marker), b"")
            marker.symlink_to("missing")
            with self.assertRaises(OSError):
                probe.read_status(marker)
            marker.unlink()
            marker.write_bytes(b"x" * 65537)
            with self.assertRaises(ValueError):
                probe.read_status(marker)

    def test_guest_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for name in ("usr/libexec", "System/Library/xpc", "private/var"):
                (root / name).mkdir(parents=True)
            cache = root / "System/Library/xpc/launchd.plist"
            cache.write_bytes(plistlib.dumps({"LaunchDaemons": {"existing": {"Label": "existing"}}}))
            exe = root / "test.bin"
            exe.write_bytes(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01")
            with self.assertRaises(ValueError):
                probe.register(root, exe, '0'*64)
            status, trigger = probe.register(root, exe, probe.boot.sha256(exe))
            self.assertEqual(trigger.parent, root / "private/var/idroid")
            self.assertEqual(status.parent, trigger.parent)
            self.assertFalse(trigger.exists())
            self.assertEqual(probe.read_status(status), b"")
            jobs = plistlib.loads(cache.read_bytes())["LaunchDaemons"]
            self.assertTrue("existing" in jobs and len(jobs) == 2)
            self.assertEqual(jobs["/System/Library/LaunchDaemons/dev.netfix.keyprobe.plist"]["UserName"], "mobile")
            with self.assertRaises(ValueError):
                probe.register(root, exe, probe.boot.sha256(exe))


if __name__ == "__main__":
    unittest.main()

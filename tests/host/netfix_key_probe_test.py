#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit checks for the disposable native key probe."""

import importlib.util
import io
from pathlib import Path
import plistlib
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

script = Path(__file__).resolve().parents[2] / "scripts/netfix-key-probe.py"
spec = importlib.util.spec_from_file_location("netfix_key", script)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
ui_spec = importlib.util.spec_from_file_location("netfix_ui", script.with_name("netfix_settings_ui.py"))
ui = importlib.util.module_from_spec(ui_spec)
ui_spec.loader.exec_module(ui)

OK = b"""NETFIX_KEY READY
NETFIX_KEY BEGIN mode=software_default
NETFIX_KEY RESULT mode=software_default stage=ok domain=none code=0 token=no
NETFIX_KEY BEGIN mode=software_acl
NETFIX_KEY RESULT mode=software_acl stage=ok domain=none code=0 token=no
NETFIX_KEY BEGIN mode=enclave_default
NETFIX_KEY RESULT mode=enclave_default stage=ok domain=none code=0 token=yes
NETFIX_KEY BEGIN mode=enclave_acl
NETFIX_KEY RESULT mode=enclave_acl stage=ok domain=none code=0 token=yes
NETFIX_KEY BEGIN mode=software_after
NETFIX_KEY RESULT mode=software_after stage=ok domain=none code=0 token=no
NETFIX_KEY DONE
"""


class Comparison(unittest.TestCase):
    def test_mobile_profile(self):
        labels = sorted(probe.ACCOUNT_LABELS)
        self.assertEqual(len(labels), 14)
        stock = {label: {"Label": label, "MachServices": {label + ".test": True},
                         "RunAtLoad": True, "KeepAlive": True, "LaunchEvents": {"test": True}}
                 for label in labels}
        prepared = {label: {"Label": label, "MachServices": {label + ".test": True}}
                    for label in labels}
        self.assertEqual(probe.account_job_counts(stock, prepared, {}), (14, 14, 14, 0))
        prepared[labels[0]]["RunAtLoad"] = True
        del prepared[labels[1]]["MachServices"]
        prepared["duplicate"] = prepared[labels[2]]
        del prepared[labels[3]]
        self.assertEqual(probe.account_job_counts(stock, prepared, {labels[4]: True}), (14, 12, 10, 1))

    def test_explicit_mode(self):
        self.assertEqual(probe.acm_flags("normal"), [])
        self.assertEqual(probe.acm_flags("empty-context"), ["--experimental-acm-context"])
        for invalid in ("", "off", "--experimental-acm-context"):
            with self.assertRaises(ValueError):
                probe.acm_flags(invalid)

    def test_ui_order(self):
        for first in (["wifi"], []):
            step = "entry"
            for screen in first + ["settings", "account_options", "manual_form"]:
                self.assertIsNone(ui.transition(step, "unknown"))
                step = ui.transition(step, screen)
                self.assertIsNotNone(step)
                self.assertIsNone(ui.transition(step, screen))
            self.assertEqual(step, "done")
        for screen in ("account_options", "manual_form"):
            self.assertIsNone(ui.transition("entry", screen))
        self.assertIsNone(ui.transition("account_options", "manual_form"))

    def assert_path(self, path, taps, counts=None):
        targets = {"settings": (500, 530), "account_options": (610, 1900), "wifi": (109, 208)}
        screens = [(name, targets.get(name)) for name in path]
        now = [0.]
        def sleep(delay):
            now[0] += delay
        with tempfile.TemporaryDirectory() as work, redirect_stdout(io.StringIO()):
            boot = Mock()
            boot.open_wifi_settings.return_value = "REQUEST_SENT"
            boot.kernel_processes.return_value = {1: "Preferences"}
            boot.write_png.side_effect = lambda path, *args: path.touch()
            panel = Mock()
            frame = (1170, 2532, 0, b"", now[0], 0)
            stale = (1170, 2532, 0, b"", now[0] - 1, 0)
            panel.snapshot.side_effect = [(stale, True, True, 0, 1, None)] + [
                (frame, True, True, i, 1, None) for i in (counts or range(len(path)))]
            with (patch.object(ui, "recognize", side_effect=screens),
                  patch.object(ui.time, "monotonic", lambda: now[0]),
                  patch.object(ui.time, "sleep", sleep)):
                self.assertTrue(ui.reach_form(boot, panel, None, Path(work)))
            self.assertEqual(panel.snapshot.call_count, len(path) + 1)
            self.assertEqual([call.args for call in panel.tap.call_args_list],
                             [(targets[name], 1) for name in taps])

    def test_direct_entry_no_refresh(self):
        self.assert_path(["unknown"] + ["settings"] * 4 + ["account_options", "manual_form"],
                         ["settings", "account_options"], [1, 2, 2, 2, 3, 4, 5])

    def test_wifi_entry(self):
        for prefix in ([], ["settings"], ["settings", "settings"]):
            self.assert_path(prefix + ["wifi", "settings", "account_options", "manual_form"],
                             ["wifi", "settings", "account_options"])

    def test_delayed_wifi_after_account_tap(self):
        self.assert_path(["settings"] * 3 + ["wifi", "wifi", "settings", "account_options", "manual_form"],
                         ["settings", "wifi", "settings", "account_options"])

    def test_complete(self):
        results = probe.parse(b"ignored\n"+OK)
        self.assertEqual([r[0] for r in results], list(probe.MODES))
        self.assertEqual([r[4] for r in results], ["no", "no", "yes", "yes", "no"])
        self.assertTrue(all(r[1:4] == ("ok", "none", 0) for r in results))

    def test_components_are_not_authentication(self):
        c = probe.Counters(io.BytesIO(b"AUTH_TRACE role=akd target=hsa capped=0\n"))
        c.run()
        self.assertEqual(c.errors["hsa_lookup"], 1)
        self.assertFalse(probe.blocking_error(c.errors))
        for line in (b"SecKeyCreateRandomKey -26276", b"SecKeyCreateRandomKey -26275",
                     b"LAContext.externalizedContext failed", b"ADIProvisioningEnd -43004",
                     b"AKAnisetteError -8004", b"AKAuthenticationError -7010"):
            c = probe.Counters(io.BytesIO(line))
            c.run()
            self.assertTrue(probe.blocking_error(c.errors))

    def test_refused(self):
        failed = OK.replace(b"stage=ok domain=none code=0 token=yes",
                            b"stage=create domain=osstatus code=-26275 token=unknown")
        self.assertEqual(probe.parse(failed)[2], ("enclave_default", "create", "osstatus", -26275, "unknown"))
        self.assertEqual(probe.parse(failed)[3], ("enclave_acl", "create", "osstatus", -26275, "unknown"))

    def test_auxiliary(self):
        combined = (b"NETFIX_LOCKS RESULT status=ok stage=ok code=0\n"
                    b"NETFIX_HSA RESULT status=ok stage=ok code=0\nNETFIX_AUX DONE\n")
        with redirect_stdout(io.StringIO()) as out:
            self.assertTrue(probe.auxiliary(combined))
            for invalid in (combined + combined, combined.replace(b"code=0", b"code=1"),
                            combined.replace(b"stage=ok", b"stage=untrusted"), b""):
                self.assertFalse(probe.auxiliary(invalid))
        self.assertNotIn("untrusted", out.getvalue())

    def test_original_service(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp)
            cache = root / "System/Library/xpc/launchd.plist"
            disabled = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
            cache.parent.mkdir(parents=True)
            disabled.parent.mkdir(parents=True)
            disabled.write_bytes(plistlib.dumps({}))
            job = {"Label": "com.apple.imagent", "MachServices": {"com.apple.hsa-authentication-server": True}}
            doc = {"LaunchDaemons": {"owner": job}}
            cache.write_bytes(plistlib.dumps(doc))
            job["RunAtLoad"] = True
            cache.with_name("launchd.plist.orig").write_bytes(plistlib.dumps(doc))
            self.assertTrue(probe.service_installed(root))
            disabled.write_bytes(plistlib.dumps({"com.apple.imagent": True}))
            self.assertFalse(probe.service_installed(root))
            disabled.write_bytes(plistlib.dumps({}))
            job["Program"] = "changed"
            cache.write_bytes(plistlib.dumps(doc))
            self.assertFalse(probe.service_installed(root))

    def test_control_signals(self):
        names = [probe.gate(Path("netfix-key-probe.go"), mode).name for mode in probe.MODES]
        self.assertEqual(len(set(names)), 5)
        for file in ("netfix_key_probe.c", "netfix_key_probe.m"):
            source = (script.parents[1] / "tests/probes" / file).read_text()
            for name in names:
                self.assertIn('"/private/var/idroid/' + name + '"', source)
        with self.assertRaises(ValueError):
            probe.gate(Path("trigger"), "other")

    def test_incomplete(self):
        self.assertIsNone(probe.parse(OK[:-8]))

    def test_runs_last_case_even_if_first_enclave_request_fails(self):
        guest = OK.replace(b"stage=ok domain=none code=0 token=yes",
                           b"stage=create domain=osstatus code=-26275 token=unknown", 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, status, go = root / "home", root / "status", root / "go"
            home.write_bytes(b"1\n")
            lines = guest.splitlines(keepends=True)
            status.write_bytes(lines[0])
            now = [0.0]
            def advance(delay):
                now[0] += delay
                released = sum(probe.gate(go, m).exists() for m in probe.MODES)
                end = len(lines) if released == len(probe.MODES) else 1 + 2 * released
                sample = bytearray()
                for line in lines[:end]:
                    if line.startswith(b"NETFIX_KEY RESULT "):
                        sample += b"NETFIX_CAUSE " + line.split()[2] + b" domain=none code=0\n"
                    sample += line
                status.write_bytes(sample)
            proc = Mock()
            proc.poll.return_value = None
            counters = probe.Counters(io.BytesIO())
            output = io.StringIO()
            with (patch.object(probe.time, "sleep", advance),
                  patch.object(probe.time, "monotonic", lambda: now[0]),
                  patch.object(probe.boot, "kernel_processes", return_value={1:"launchd", 2:"securityd"}),
                  patch.dict(probe.os.environ, KEY_COMPARISON="app"),
                  redirect_stdout(output)):
                self.assertFalse(probe.compare(proc, None, home, status, go, counters))
            self.assertEqual(output.getvalue().count("NETFIX_KEY RESULT"), 5)
            self.assertEqual(output.getvalue().count("NETFIX_CAUSE mode="), 5)
            self.assertIn("mode=enclave_acl stage=ok", output.getvalue())
            self.assertIn("mode=software_after stage=ok", output.getvalue())

    def test_cause_metadata_only(self):
        msgs = [f"NETFIX_CAUSE mode={mode} domain=none code=0\n".encode() for mode in probe.MODES]
        msgs[2] = msgs[2].replace(b"none code=0", b"posix code=22")
        data = b"".join(msgs)
        self.assertEqual(probe.cause_records(data)[2], ("enclave_default", "posix", 22))
        for invalid in [data + data, data[:-6], b"".join(reversed(msgs)),
                        data.replace(b"none", b"untrusted"), data.replace(b"code=0", b"code=99"),
                        data.replace(b"22", b"100000000000000000000"), data.replace(b"22", b"22 raw")]:
            with self.assertRaises(ValueError):
                probe.cause_records(invalid)

    def test_comparison_modes(self):
        self.assertEqual(probe.scenario("app"), ([], "missing,load,trap"))
        self.assertEqual(probe.scenario("lab")[0], [])
        self.assertEqual(probe.scenario("lab-read")[0], ["--lab-account-io", "read-only"])
        with self.assertRaises(ValueError):
            probe.scenario("other")

    def test_bounded_error_domains(self):
        msgs = [f"NETFIX_CAUSE mode={mode} domain=none code=0\n".encode() for mode in probe.MODES]
        msgs[2] = msgs[2].replace(b"none code=0", b"ctk code=-2")
        base = b"".join(msgs)
        row = b"NETFIX_DETAIL mode=enclave_default level=2 domain=la code=-5\n"
        self.assertEqual(list(probe.details(base + row)), [("enclave_default", 2, "la", -5)])
        for wrong in (row + row, row.replace(b"level=2", b"level=3"), row.replace(b"la ", b"raw "),
                      row.replace(b"enclave_default", b"software_after"), row.replace(b"-5", b"-5 description")):
            with self.assertRaises(ValueError):
                list(probe.details(base + wrong))

    def test_policy_is_only_readiness(self):
        line = b"NETFIX_POLICY timing=early stage=policy available=0 domain=la code=-5\n"
        self.assertEqual(probe.readiness(line, "early"), ("policy", 0, "la", -5))
        for wrong in (line + line, line.replace(b"early", b"late"), line.replace(b"available=0", b"available=1"),
                      line.replace(b"la ", b"unknown "), line.replace(b"-5", b"-5 text")):
            with self.assertRaises(ValueError):
                probe.readiness(wrong, "early")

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

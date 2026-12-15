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
    def test_activation_verified_against_preserved_source(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp).resolve()
            original = root / "System/Library/xpc/launchd.plist.orig"
            cache = original.with_suffix("")
            overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
            original.parent.mkdir(parents=True)
            overrides.parent.mkdir(parents=True)
            overrides.write_bytes(plistlib.dumps({"example.unrelated": True}))
            jobs = {role: {"Label": "com.apple." + role, "MachServices": {endpoint: True},
                           "KeepAlive": True, "LaunchEvents": {"test": {}}, "RunAtLoad": True}
                    for role, endpoint in adi.ACCOUNT_JOBS.items()}
            base = plistlib.dumps({"LaunchDaemons": jobs, "other": 1})
            original.write_bytes(base)
            cache.write_bytes(base)
            def simulate(args, **kw):
                if "-account-on-demand" in args:
                    doc = plistlib.loads(base)
                    for job in doc["LaunchDaemons"].values():
                        for attr in adi.ACTIVATION:
                            del job[attr]
                    cache.write_bytes(plistlib.dumps(doc))
            with patch.object(adi.subprocess, "run", side_effect=simulate) as run:
                adi.account_profile(root, root, "original")
                self.assertNotIn("-account-on-demand", run.call_args.args[0])
                adi.account_profile(root, root, "demand")
                self.assertIn("-account-on-demand", run.call_args.args[0])
                self.assertEqual(original.read_bytes(), base)
                with self.assertRaises(ValueError):
                    adi.account_profile(root, root, "demand")
                with self.assertRaises(ValueError):
                    adi.account_profile(root, root, "unexpected")
                self.assertEqual(run.call_count, 2)
            cache.write_bytes(base)
            def change_other(*args, **kw):
                cache.write_bytes(plistlib.dumps({"LaunchDaemons": jobs, "other": 0}))
            with patch.object(adi.subprocess, "run", side_effect=change_other), self.assertRaises(ValueError):
                adi.account_profile(root, root, "original")
            cache.write_bytes(base)
            overrides.write_bytes(plistlib.dumps({"com.apple.akd": True}))
            with patch.object(adi.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    adi.account_profile(root, root, "demand")
                run.assert_not_called()

    def test_link_counters_and_push_lifecycle(self):
        events = adi.Observations()
        events.feed(b"NETFIX AUTH_TRACE role=apsd pid=27 host=202 ms=8 stage=start code=0 status=0 detail=0 target=none capped=0\n")
        events.feed(b"NETFIX_LINK query=quality result=good role=other capped=0\n")
        events.feed(b"NETFIX_LINK query=quality result=off role=account capped=1\n")
        events.feed(b"NETFIX_LINK query=state result=unhandled role=push capped=0\n")
        events.feed(b"NETFIX_LINK query=state result=good role=push capped=0\n")
        events.feed(b"NETFIX_LINK query=quality result=poor role=other capped=0\n")
        events.feed(b"NETFIX_LINK query=state result=minimal role=other capped=0\n")
        events.feed(b"NETFIX_LINK query=quality result=unhandled role=other capped=0\n")
        events.feed(b"NETFIX_LINK query=quality result=good role=push capped=0 extra\n")
        self.assertEqual({k: v for k, v in events.snapshot().items() if v},
                         {"lifecycle_apsd_start": 1, "link_other_good": 1, "link_account_off": 1,
                          "link_push_unhandled": 1, "link_push_good": 1, "link_other_poor": 1,
                          "link_other_minimal": 1, "link_capped": 1, "link_invalid": 2})

    def test_quality_events(self):
        events = adi.Observations()
        for value in (b"good", b"poor", b"minimal", b"off", b"poor extra"):
            events.feed(b"NETFIX_EVENT transition=" + value + b"\n")
        self.assertEqual({k: v for k, v in events.snapshot().items() if v},
                         {"transition_good": 1, "transition_poor": 1, "transition_minimal": 1,
                          "transition_off": 1, "link_invalid": 1})

    def test_panel_fixture_does_not_replace_an_existing_route(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            work = Path(tmp)
            route = work / "network-v4"
            prefix = bytes(range(12))
            with patch.object(adi, "route_prefix", return_value=prefix):
                publish = adi.link_fixture(work)
                self.assertEqual(route.read_bytes(), prefix + b"LQ\x00\x64")
                with self.assertRaises(ValueError):
                    adi.link_fixture(work)
                publish(50)
                self.assertEqual(route.read_bytes(), prefix + b"LQ\x00\x32")
                with self.assertRaises(ValueError):
                    publish(10)
            with patch.object(adi, "route_prefix", return_value=bytes(12)), self.assertRaises(ValueError):
                publish(20)
            self.assertEqual(route.read_bytes(), prefix + b"LQ\x00\x32")

    def test_real_route_uses_prefix_and_direct_gateway(self):
        with patch.object(adi.subprocess, "check_output", side_effect=[
                b'[{"prefsrc":"192.0.2.3","dev":"lo"}]',
                b'[{"addr_info":[{"local":"192.0.2.3","prefixlen":24}]}]']):
            self.assertEqual(adi.route_prefix(), bytes([192, 0, 2, 3, 255, 255, 255, 0, 0, 0, 0, 0]))

    def test_event_and_read_categories(self):
        events = adi.Observations()
        for state in (b"good", b"off", b"unexpected"):
            events.feed(b"NETFIX_EVENT subscribed=1 initial=" + state + b"\n")
        for selector in (7, 17, 35, 100):
            line = f"IOConnectCall AppleKeyStore type 0 selector {selector} (in 0/0, out 0/0/0)".encode()
            events.feed(line + b"\n")
            events.feed(line + b" extra\n")
        self.assertEqual({k: v for k, v in events.snapshot().items() if v},
                         {"subscriber_good": 1, "subscriber_off": 1, "link_invalid": 1,
                          "state_read_7": 1, "state_read_17": 1, "state_read_35": 1})

    def test_startup_isolation(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp).resolve()
            original = root / "System/Library/xpc/launchd.plist.orig"
            cache = original.with_suffix("")
            overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
            original.parent.mkdir(parents=True)
            overrides.parent.mkdir(parents=True)
            overrides.write_bytes(plistlib.dumps({"example.unrelated": True}))
            jobs = {k: {"Label": "com.apple." + k, "MachServices": {"test." + k: True}}
                    for k in ("apsd", "ctkd", "adid", "other")}
            baseline = plistlib.dumps({"LaunchDaemons": jobs})
            stock = {k: dict(v, KeepAlive=True, LaunchEvents={"event": {}}) for k, v in jobs.items()}
            original.write_bytes(plistlib.dumps({"LaunchDaemons": stock}))
            for name, roles in [("control", ()), ("push", ("apsd",)), ("providers", ("adid", "ctkd"))]:
                cache.write_bytes(baseline)
                def simulate(args, **kw):
                    if name == "control":
                        self.assertNotIn("-settings-startup", args)
                    else:
                        self.assertEqual(args[-2:], ["-settings-startup", name])
                    doc = plistlib.loads(baseline)
                    for role in roles:
                        doc["LaunchDaemons"][role] = stock[role]
                    cache.write_bytes(plistlib.dumps(doc))
                with patch.object(adi.subprocess, "run", side_effect=simulate):
                    adi.startup_profile(root, root, name)
            cache.write_bytes(baseline)
            with patch.object(adi.subprocess, "run") as action:
                with self.assertRaises(ValueError):
                    adi.startup_profile(root, root, "unknown")
                action.assert_not_called()
                with self.assertRaises(ValueError):
                    adi.startup_profile(root, root, "push")  # missing restoration
                action.side_effect = lambda *a, **k: cache.write_bytes(original.read_bytes())
                with self.assertRaises(ValueError):
                    adi.startup_profile(root, root, "providers")  # unrelated changes

    def test_native_media_is_only_restored_on_demand(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp).resolve()
            original = root / "System/Library/xpc/launchd.plist.orig"
            cache = original.with_suffix("")
            overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
            original.parent.mkdir(parents=True)
            overrides.parent.mkdir(parents=True)
            label = "com.apple.fairplayd.H2"
            jobs = {k: {"Label": "com.apple." + k, "MachServices": {"test." + k: True}}
                    for k in ("apsd", "ctkd", "adid")}
            cache.write_bytes(plistlib.dumps({"LaunchDaemons": jobs}))
            overrides.write_bytes(plistlib.dumps({"example.other": True, label: True}))
            stock = dict(jobs, media={"Label": label, "MachServices": {"test.media": True},
                                      "Program": "/system/test", "KeepAlive": True})
            original.write_bytes(plistlib.dumps({"LaunchDaemons": stock}))
            with patch.object(adi.subprocess, "run"), self.assertRaises(ValueError):
                adi.startup_profile(root, root, "push-media")
            def deferred(args, **kw):
                self.assertEqual(args[-2:], ["-settings-startup", "push-media"])
                stock["media"].pop("KeepAlive")
                overrides.write_bytes(plistlib.dumps({"example.other": True}))
                cache.write_bytes(plistlib.dumps({"LaunchDaemons": stock}))
            with patch.object(adi.subprocess, "run", side_effect=deferred):
                adi.startup_profile(root, root, "push-media")

    def test_role_activation_traces_use_fixed_names(self):
        events = adi.Observations()
        line = b"NETFIX AUTH_TRACE role=akd pid=27 host=202 ms=8 stage=start code=0 status=0 detail=0 target=none capped=0\n"
        events.feed(line)
        events.feed(line.replace(b"start", b"exit"))
        events.feed(line.replace(b"akd", b"appleaccountd"))
        events.feed(line.replace(b"akd", b"media"))
        events.feed(b"untrusted " + line)
        events.feed(line.replace(b"akd", b"not-a-role"))
        result = {k: v for k, v in events.snapshot().items() if v}
        self.assertEqual(result, {"lifecycle_akd_start": 1, "lifecycle_akd_exit": 1,
                                  "lifecycle_appleaccountd_start": 1, "lifecycle_media_start": 1})

    def test_idle_delay_excludes_background_from_action(self):
        events = adi.Observations()
        def message(event):
            events.feed(f"NETFIX AUTH_ORIGIN role=akd pid=17 tid=88 ms=12 channel=writev event={event} capped=0\n".encode())
        def during_idle(seconds):
            self.assertEqual(seconds, 90)
            message("start")
            message("end_fail")
            message("start")
        with patch.object(adi.time, "sleep", side_effect=during_idle) as sleep:
            zero, same = adi.action_baseline(events, "0")
            self.assertEqual(zero, same)
            sleep.assert_not_called()
            with self.assertRaises(ValueError):
                adi.action_baseline(events, "10")
            at_home, before = adi.action_baseline(events, "90")
            sleep.assert_called_once_with(90)
        self.assertEqual(at_home["origin_start"], 0)
        self.assertEqual(before["origin_start"], 2)
        self.assertEqual(before["origin_paired_failures"], 1)
        message("end_fail")
        after = events.snapshot()
        self.assertEqual(after["origin_paired_failures"], 1)
        self.assertEqual(after["origin_crossing"], 1)
        self.assertEqual(after["origin_unpaired_end"], 1)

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
              patch.dict(os.environ, GITHUB_WORKSPACE=tmp, SETTINGS_ACM_MODE="normal", SETTINGS_SCOPE="both"),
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

    def test_first_boot_failure_is_preserved(self):
        with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out,
              patch.dict(os.environ, GITHUB_WORKSPACE=tmp, SETTINGS_ACM_MODE="normal", SETTINGS_SCOPE="first"),
              patch.object(adi, "disk_id", return_value=(1, 2, 3)),
              patch.object(adi, "prepare_restart") as prepare,
              patch.object(adi, "run_guest", return_value=False) as run):
            (Path(tmp) / "work/runtime/root/private/var").mkdir(parents=True)
            self.assertEqual(adi.main(), 1)
            self.assertIn("restart_gate=NOT_RUN signin=NOT_RUN", out.getvalue())
            self.assertEqual(run.call_count, 1)
            prepare.assert_not_called()
            os.environ["SETTINGS_SCOPE"] = "invalid"
            with self.assertRaises(ValueError):
                adi.main()
            self.assertEqual(run.call_count, 1)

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

    def test_marker_verifies_guest_write_and_rejects_replacement(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp).resolve()
            marker = root / "private/var/idroid/home-ready"
            marker.parent.mkdir(parents=True)
            self.assertIsNone(adi.home_marker(root))
            marker.write_bytes(b"1\n")
            saved = adi.home_marker(root)
            self.assertIsNotNone(saved)
            adi.verify_marker(root, saved, "after_stop")
            backup = marker.with_suffix(".old")
            marker.rename(backup)
            marker.write_bytes(b"1\n")
            with self.assertRaises(RuntimeError):
                adi.verify_marker(root, saved, "after_prepare")
            marker.unlink()
            marker.symlink_to(backup)
            with self.assertRaises(ValueError):
                adi.home_marker(root)

    def test_compare_providers_with_original_definitions(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp).resolve()
            cache = root / "System/Library/xpc/launchd.plist"
            original = cache.with_suffix(".plist.orig")
            overrides = root / "private/var/db/com.apple.xpc.launchd/disabled.plist"
            for d in (cache.parent, overrides.parent):
                d.mkdir(parents=True)

            def put(path, jobs):
                path.write_bytes(plistlib.dumps({"LaunchDaemons": jobs}))

            jobs = {k: {"Label": owner, "MachServices": {endpoint: {"ResetAtClose": True}},
                        "ProgramArguments": ["test"]} for k, (owner, endpoint) in adi.SETTINGS_SERVICES.items()}
            put(original, {k: dict(v, KeepAlive=True, RunAtLoad=True, LaunchEvents={}) for k, v in jobs.items()})
            put(cache, {})
            overrides.write_bytes(plistlib.dumps({v["Label"]: True for v in jobs.values()}))
            self.assertTrue(adi.check_providers(root, "first", "control"))
            self.assertFalse(adi.check_providers(root, "first", "restored"))
            put(cache, jobs)
            self.assertFalse(adi.check_providers(root, "first", "restored"))
            overrides.write_bytes(plistlib.dumps({}))
            self.assertTrue(adi.check_providers(root, "restart", "restored"))
            self.assertFalse(adi.check_providers(root, "restart", "control"))
            for field in ({"KeepAlive": True}, {"ProgramArguments": ["changed"]}, {"MachServices": {}}):
                put(cache, dict(jobs, policy=dict(jobs["policy"], **field)))
                self.assertFalse(adi.check_providers(root, "restart", "restored"))
            put(cache, dict(jobs, duplicate=jobs["policy"]))
            self.assertFalse(adi.check_providers(root, "first", "restored"))
            put(cache, jobs)
            put(original, dict(jobs, extra=jobs["search"]))
            self.assertFalse(adi.check_providers(root, "first", "restored"))
            for name in ("com.apple.corespotlightservice", "com.apple.searchd",
                         "com.apple.spotlightknowledged.updater", "com.apple.bookassetd"):
                providers = dict(jobs, search=dict(jobs["search"], Label=name))
                put(original, providers)
                put(cache, providers)
                self.assertEqual(adi.check_providers(root, "first", "restored"), name != "com.apple.bookassetd")

    def test_idle_control_cannot_skip_restart_or_certify_a_form(self):
        with (patch.object(adi.ui, "reach_form") as reach, patch.object(adi.time, "sleep") as sleep,
              redirect_stdout(io.StringIO())):
            self.assertIsNone(adi.observe_screen("first", "home", None, None, None))
            reach.assert_not_called()
            sleep.assert_called_once_with(adi.SCREEN_SECONDS)
            reach.return_value = None
            self.assertIs(adi.observe_screen("restart", "home", None, None, None), False)
            reach.assert_called_once()
            reach.return_value = True
            self.assertIs(adi.observe_screen("first", "settings", None, None, None), True)
            self.assertIs(adi.observe_screen("restart", "settings", None, None, None), True)
            self.assertEqual(reach.call_count, 3)
            with self.assertRaises(ValueError):
                adi.observe_screen("first", "other", None, None, None)

    def test_stop_policy_retains_pidfd_and_rechecks_executable(self):
        kernel = Path("/synthetic/ikernel")
        for immediate, signal in ((False, adi.signal.SIGTERM), (True, adi.signal.SIGKILL)):
            with (patch.object(adi.boot, "kernel_processes", side_effect=[{456: "a", 457: "b"}, {}]),
                  patch.object(adi.os, "readlink", side_effect=[str(kernel), "/other"]),
                  patch.object(adi.os, "pidfd_open", side_effect=[11, 12]),
                  patch.object(adi.os, "close") as close,
                  patch.object(adi.time, "sleep"),
                  patch.object(adi.signal, "pidfd_send_signal") as send):
                self.assertEqual(adi.boot.stop_kernel(kernel, Mock(), immediate=immediate), 0)
                send.assert_called_once_with(11, signal)
                self.assertEqual(close.call_count, 2)

    def test_notification_fallback_requires_traffic_on_one_connection(self):
        processes = dict(enumerate(("launchd", "backboardd", "SpringBoard", "idroid-installd")))
        for label, frames, links, minimum, ready in (("first", 1, 1, 400, None), ("restart", 1, 1, 180, False),
                                                    ("restart", 2, 2, 180, False), ("restart", 2, 1, 135, True)):
            clock = [0.]
            def advance(delay):
                clock[0] += delay
            proc, panel = Mock(), Mock()
            proc.poll.return_value = None
            panel.snapshot.return_value = ((True,), True, True, frames, links, None)
            reader = adi.Reader(io.BytesIO())
            with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()),
                  patch.object(adi.time, "monotonic", lambda: clock[0]),
                  patch.object(adi.time, "sleep", advance),
                  patch.object(adi.netfix_panel_sample, "sample") as sample,
                  patch.object(adi.boot, "kernel_processes", return_value=processes)):
                args = (label, Path(tmp) / "home-ready", None, proc, panel, reader)
                if ready is None:
                    with self.assertRaises(TimeoutError):
                        adi.wait_home(*args)
                else:
                    self.assertIs(adi.wait_home(*args), ready)
                self.assertEqual(sample.call_count, int(ready is False))
                self.assertEqual(clock[0], minimum)

    def test_swap_summary_excludes_decoys(self):
        line = b"frames: 13 swaps in 1234 ms; behind others 1 ms, for the picture 2 ms each (longest 7);\n"
        bad = b"framebuffer: swap 1 surface 2 invalid layout\n"
        reader = adi.Reader(io.BytesIO(line + b"decoy " + line + line + bad))
        reader.run()
        self.assertFalse(reader.failed)
        self.assertEqual(reader.reported_swaps, 26)
        self.assertEqual(reader.bad_surfaces, 1)

    def test_cpu_sample_excludes_names_and_pids(self):
        private = b"100 (private) data) S " + b"0 " * 10 + b"43 29 0"
        with patch.object(Path, "read_bytes", return_value=private) as read:
            samples = list(adi.cpu_samples({100: "SpringBoard", 123: "private"}))
        read.assert_called_once()
        self.assertEqual(samples, ["SpringBoard_ticks=72", "backboardd_ticks=-1",
                                   "launchd_ticks=-1", "idroid-installd_ticks=-1"])

    def test_no_pass_from_missing_evidence(self):
        d = adi.Events().snapshot()
        self.assertFalse(adi.evaluate(d, True, True, 0))
        d.update(start_http_200=1, start_ok=1, storage_events=3)
        self.assertFalse(adi.evaluate(d, True, True, 0))
        d["end_ok"] = 1
        self.assertFalse(adi.evaluate(d, True, True, 0))
        d["paired_successes"] = 1
        self.assertTrue(adi.evaluate(d, True, True, 0))
        for key in ("paired_successes", "start_ok", "end_ok"):
            self.assertFalse(adi.evaluate(dict(d, **{key: 2}), True, True, 0))
        self.assertFalse(adi.evaluate(d, True, True, 1))
        self.assertFalse(adi.evaluate(d, False, True, 0))
        for key in ("end_failed", "end_other", "storage_capped", "key_context", "key_decode", "anisette"):
            self.assertFalse(adi.evaluate(dict(d, **{key: 1}), True, True, 0))

    def test_background_and_crossing_cannot_certify_screen(self):
        events = adi.Observations()
        def message(event, shadow):
            events.feed(f"NETFIX AUTH_ORIGIN role=akd pid=17 tid=88 ms=12 channel=writev event={event} capped=0\n".encode())
            events.feed(shadow)
        def start():
            message("start", b"ADIProvisioningStart succeeded\n")
        def stop():
            message("end_ok", b"ADIProvisioningEnd succeeded\n")
        def delta(before):
            return {k: v - before[k] for k, v in events.snapshot().items()}
        start()
        stop()
        before = events.snapshot(boundary=True)
        self.assertTrue(adi.verified_phase(before))
        self.assertFalse(adi.verified_phase(delta(before)))
        start()
        before = events.snapshot(boundary=True)
        stop()
        self.assertFalse(adi.verified_phase(delta(before)))
        self.assertEqual(delta(before)["origin_crossing"], 1)
        self.assertEqual(delta(before)["origin_unpaired_end"], 1)
        before = events.snapshot(boundary=True)
        start()
        stop()
        self.assertTrue(adi.verified_phase(delta(before)))
        self.assertFalse(adi.verified_phase(events.snapshot()))
        for key in ("origin_capped", "origin_ambiguous", "origin_incomplete", "origin_ref_prefix", "origin_key_context", "origin_start_fail"):
            self.assertFalse(adi.verified_phase(dict(delta(before), **{key: 1})))
        events.feed(b"ADIProvisioningEnd succeeded\n")
        self.assertFalse(adi.verified_phase(delta(before)))

    def test_wrong_service_cannot_certify_account_registration(self):
        for role in ("adid", "ctkd", "mobileactivationd", "akd"):
            events = adi.Observations()
            for name, line in (("start", "ADIProvisioningStart"), ("end_ok", "ADIProvisioningEnd")):
                events.feed((f"NETFIX AUTH_ORIGIN role={role} pid=3 tid=5 ms=42 "
                             f"channel=write event={name} capped=0\n").encode())
                events.feed(f"{line} succeeded\n".encode())
            self.assertEqual(adi.verified_phase(events.snapshot()), role == "akd")

    def test_phase_crossing_is_retained_but_never_certifies_tap(self):
        events = adi.Observations()
        stages = adi.Stages(events, events.snapshot(), adi.time.monotonic())
        def push(name, line):
            events.feed((f"NETFIX AUTH_ORIGIN role=akd pid=3 tid=5 ms=42 "
                         f"channel=write event={name} capped=0\n").encode())
            events.feed(f"{line} succeeded\n".encode())
        with redirect_stdout(io.StringIO()) as out:
            push("start", "ADIProvisioningStart")
            self.assertFalse(stages.advance("account_options")[1])
            push("end_ok", "ADIProvisioningEnd")
            self.assertFalse(stages.advance("manual_form")[1])
            push("start", "ADIProvisioningStart")
            push("end_ok", "ADIProvisioningEnd")
            final, passed = stages.advance("stop")
            self.assertTrue(passed)
            self.assertEqual(final["origin_akd_pairs_ok"], 2)
            self.assertIn("pending_in=1 pending_out=0 akd_clean=0", out.getvalue())
            self.assertNotIn("pid=", out.getvalue())
            with self.assertRaises(ValueError):
                stages.advance("unreviewed")

    def test_ui_stop_has_no_extra_tap(self):
        with tempfile.TemporaryDirectory() as work:
            for n, target in enumerate(adi.ui.STOPS, 1):
                boot, panel = Mock(), Mock()
                boot.open_wifi_settings.return_value = "REQUEST_SENT"
                boot.kernel_processes.return_value = {1: "Preferences"}
                boot.write_png.side_effect = lambda path, *args: path.touch()
                frame = (1170, 2532, 0, None, float("inf"), None)
                panel.snapshot.side_effect = [(frame, True, True, i, 1, None) for i in range(4)]
                marks = []
                frames = [(name, (1, 1)) for name in ("wifi", *adi.ui.STOPS)]
                with (patch.object(adi.ui, "recognize", side_effect=frames),
                      patch.object(adi.ui.time, "sleep"), redirect_stdout(io.StringIO())):
                    self.assertTrue(adi.ui.reach_form(boot, panel, None, Path(work), stop_at=target,
                                                     before_tap=marks.append))
                self.assertEqual(marks, list(adi.ui.STOPS[:n]))
                self.assertEqual(panel.tap.call_count, n)
            with self.assertRaises(ValueError):
                adi.ui.reach_form(None, None, None, None, stop_at="unknown")

    def test_typed_missing_services_only_use_fixed_buckets(self):
        events = adi.Observations()
        line = (b"NETFIX AUTH_LOOKUP role=adid pid=2 stage=reply id=1 request=3 "
                b"service=com.apple.devicecheckd state=pruned method=typed-field "
                b"error_known=1 error=3 descriptors=0\n")
        events.feed(line)
        events.feed(line.replace(b"typed-field", b"catalog-token"))
        events.feed(line.replace(b"adid", b"other"))
        events.feed(line.replace(b"devicecheckd", b"PRIVATE"))
        counts = events.snapshot()
        self.assertEqual(counts["lookup_typed"], 2)
        self.assertEqual(counts["lookup_pruned_no_port"], 2)
        self.assertEqual(counts["pruned_caller_adid"], 2)
        self.assertEqual(counts["pruned_devicecheck"], 1)
        self.assertEqual(counts["pruned_other"], 1)
        self.assertNotIn("PRIVATE", str(counts))

    def test_observation_period_includes_navigation(self):
        with (patch.object(adi.ui, "reach_form", return_value=True),
              patch.object(adi.time, "monotonic", side_effect=[100, 145, 300, 450]),
              patch.object(adi.time, "sleep") as sleep):
            self.assertTrue(adi.observe_screen("first", "settings", None, None, None))
            sleep.assert_called_with(adi.SCREEN_SECONDS - 45)
            self.assertTrue(adi.observe_screen("first", "settings", None, None, None))
            sleep.assert_called_with(18)

    def test_unattributed_sources_stay_separate(self):
        reader = adi.Reader(io.BytesIO(
            b"  writev fd 2: ADIProvisioningStart succeeded\n"
            b"  write fd 7: SecKeyCreateRandomKey -26276\n"
            b"unknown writer ADIProvisioningEnd -43004\n"))
        reader.run()
        data = reader.events.snapshot()
        self.assertEqual(data["source_start_writev"], 1)
        self.assertEqual(data["source_key_write"], 1)
        self.assertEqual(data["source_end_other"], 1)
        self.assertEqual(data["paired_failures"], 1)
        self.assertEqual(data["origin_paired_failures"], 0)

    def test_provider_mode_is_separate_from_authentication(self):
        env = dict(SETTINGS_STARTUP="control", SETTINGS_SCOPE="first", SETTINGS_ACM_MODE="normal",
                   SETTINGS_TARGET="manual_form")
        self.assertEqual(adi.provider_flags("control", [], "first", {}), [])
        for mode in ("registry", "read-only"):
            self.assertEqual(adi.provider_flags(mode, [], "first", env), ["--lab-account-io", mode])
            for args in ((mode, ["other"], "first", env), (mode, [], "restart", env),
                         (mode, [], "first", {}), (mode, [], "first", dict(env, SETTINGS_ACM_MODE="other")),
                         ("unknown", [], "first", env)):
                with self.assertRaises(ValueError):
                    adi.provider_flags(*args)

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

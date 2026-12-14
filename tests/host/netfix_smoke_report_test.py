#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regressions for contradictory, missing and timed-out guest verdicts."""
import importlib.util
import pathlib
import unittest

source = pathlib.Path(__file__).resolve().parents[2] / "scripts/netfix-cloud-smoke.py"
spec = importlib.util.spec_from_file_location("netfix_cloud_smoke", source)
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class SmokeVerdictTests(unittest.TestCase):
    def setUp(self):
        self.good = ["NETFIX_KEYCHAIN PASS", "NETFIX_WEBKIT_PROBE PASS",
                     "NETFIX_SIGNIN NOT_RUN (no credentials or interactive 2FA)",
                     "NETFIX_RESULT PASS"]

    def test_complete_prerequisites_pass_without_claiming_signin(self):
        self.assertTrue(smoke.smoke_passed(self.good))
        self.assertFalse(smoke.terminal_pass(self.good, "NETFIX_SIGNIN"))

    def test_old_aggregate_cannot_hide_keychain_failure(self):
        for verdict in ("FAIL", "FAIL (own-group entitlement rejected)",
                        "UNVERIFIED (timeout)"):
            with self.subTest(verdict=verdict):
                lines = ["NETFIX_KEYCHAIN " + verdict] + self.good[1:]
                self.assertFalse(smoke.smoke_passed(lines))

    def test_missing_or_failed_required_stage_blocks_pass(self):
        for marker in ("NETFIX_RESULT", "NETFIX_WEBKIT_PROBE", "NETFIX_KEYCHAIN"):
            with self.subTest(marker=marker):
                lines = [line for line in self.good if not line.startswith(marker + " ")]
                self.assertFalse(smoke.smoke_passed(lines))
                self.assertFalse(smoke.smoke_passed(lines + [marker + " FAIL"]))

    def test_late_pass_cannot_replace_timeout_in_either_order(self):
        timeout = "NETFIX_KEYCHAIN UNVERIFIED (timeout)"
        self.assertFalse(smoke.smoke_passed([timeout] + self.good))
        self.assertFalse(smoke.smoke_passed(self.good + [timeout]))

    def test_duplicate_terminal_record_is_ambiguous(self):
        self.assertFalse(smoke.smoke_passed(self.good + ["NETFIX_RESULT PASS"]))

    def test_similar_marker_is_not_a_verdict(self):
        lines = ["NETFIX_KEYCHAIN_GATE PASS"] + self.good[1:]
        self.assertFalse(smoke.smoke_passed(lines))
        self.assertFalse(smoke.terminal_pass(["NETFIX_KEYCHAIN PASS extra"], "NETFIX_KEYCHAIN"))

    def test_partial_terminal_record_waits_for_newline(self):
        prefix = "\n".join(self.good[:-1]) + "\n"
        for tail in ("", "NETFIX_RESULT ", "NETFIX_RESULT PASS"):
            with self.subTest(tail=tail):
                lines = smoke.complete_lines(prefix + tail)
                self.assertEqual(lines, self.good[:-1])
                self.assertFalse(any(line.startswith("NETFIX_RESULT ") for line in lines))
                self.assertFalse(smoke.smoke_passed(lines))
        lines = smoke.complete_lines(prefix + "NETFIX_RESULT PASS\n")
        self.assertEqual(lines, self.good)
        self.assertTrue(smoke.smoke_passed(lines))

    def test_complete_records_survive_a_partial_tail(self):
        text = "\n".join(self.good) + "\nNETFIX diagnostic still writing"
        lines = smoke.complete_lines(text)
        self.assertEqual(lines, self.good)
        self.assertTrue(smoke.smoke_passed(lines))
        self.assertEqual(smoke.complete_lines(""), [])
        self.assertEqual(smoke.complete_lines("NETFIX_RESULT PASS"), [])


if __name__ == "__main__":
    unittest.main()

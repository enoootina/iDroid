# SPDX-License-Identifier: GPL-3.0-or-later
"""Ensure About remains observation-only, using synthetic panel frames."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import netfix_about_run as run
from netfix_about_vision import Evidence


class AboutRun(unittest.TestCase):
    def test_only_settings_pages(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td)/'pipe'
            os.mkfifo(fifo, 0o600)
            fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            try:
                for screen in ('settings', 'general', 'about'):
                    self.assertTrue(run.request(fifo, screen))
                with self.assertRaises(KeyError):
                    run.request(fifo, 'other')
                alias = Path(td)/'alias'
                alias.symlink_to(fifo)
                with self.assertRaises(RuntimeError):
                    run.request(alias, 'about')
                self.assertEqual(os.read(fd, 10), b'PGO')
            finally:
                os.close(fd)

    @patch('netfix_about_run.time.sleep')
    def test_only_unchanged_navigation_targets(self, _sleep):
        panel = run.Panel(1000)
        panel.connected = True
        panel.connections = 2
        panel.current = Mock()
        frame = panel.last = (100, 100, 1, bytes(40000))
        for page in ('home', 'unknown', 'wifi', 'about'):
            self.assertFalse(panel.follow(frame, 2, Evidence(page, target=(.2, .4))))
        target = Evidence('general', target=(.2, .2))
        self.assertFalse(panel.follow(frame, 3, target))
        panel.last = (100, 100, 2, bytes(8050)+b'x'+bytes(31949))
        self.assertFalse(panel.follow(frame, 2, target))
        panel.current.sendall.assert_not_called()
        panel.last = frame
        self.assertTrue(panel.follow(frame, 2, target))
        self.assertEqual(panel.current.sendall.call_count, 2)

    @patch('netfix_about_run.socket.if_nameindex', return_value=[(1, 'lo'), (2, 'eth0')])
    @patch('netfix_about_run.os.getuid', return_value=1234)
    @patch('netfix_about_run.platform.machine', return_value='aarch64')
    @patch('netfix_about_run.platform.system', return_value='Linux')
    def test_refuse_nonisolated_guest(self, *_):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            work = base/'work/local'
            (work/'root/sbin').mkdir(parents=True)
            (work/'root/sbin/launchd').touch()
            with patch.dict(os.environ, GITHUB_ACTIONS='true', GITHUB_WORKSPACE=str(base),
                            IDROID_LOCAL_DIR=str(work)):
                with self.assertRaisesRegex(RuntimeError, 'loopback-only'):
                    run.main()


if __name__ == '__main__':
    unittest.main()

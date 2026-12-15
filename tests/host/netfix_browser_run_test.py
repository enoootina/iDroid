#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the browser CI safeguards without firmware or external requests."""
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import netfix_browser_run as probe


class BrowserRun(unittest.TestCase):
    def test_fifo(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td)/'pipe'
            self.assertFalse(probe.navigate(fifo, 'control'))
            os.mkfifo(fifo, 0o600)
            self.assertFalse(probe.navigate(fifo, 'account'))
            with self.assertRaises(KeyError):
                probe.navigate(fifo, 'other')
            fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            try:
                for page in ('control', 'icloud', 'account'):
                    self.assertTrue(probe.navigate(fifo, page))
                self.assertEqual(probe.open_settings(fifo), 'REQUEST_SENT')
                self.assertEqual(os.read(fd, 10), b'YSBP')
                unsafe = Path(td)/'link'
                unsafe.symlink_to(fifo)
                with self.assertRaises(RuntimeError):
                    probe.navigate(unsafe, 'control')
            finally:
                os.close(fd)

    def test_touch_requires_unchanged_content_and_connection(self):
        panel = probe.Panel(1000)
        panel.connected = True
        panel.connections = 4
        panel.current = Mock()
        frame = (10, 10, 1, bytes(400))
        panel.last = (10, 10, 2, bytes(180)+b'1'+bytes(219))
        self.assertFalse(panel.tap(frame, 4, (.5, .45)))
        # A new frame with animation elsewhere must still permit the same target.
        panel.last = (10, 10, 3, bytes(80)+b'1'+bytes(319))
        self.assertFalse(panel.tap(frame, 3, (.5, .45)))
        self.assertFalse(panel.tap(frame, 4, (.1, .95)))
        panel.current.sendall.assert_not_called()
        self.assertTrue(panel.tap(frame, 4, (.5, .45)))
        self.assertEqual(panel.current.sendall.call_count, 2)

    @patch('netfix_browser_run.subprocess.run')
    def test_reject_foreign_image(self, tool):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            with zipfile.ZipFile(work / 'fw.ipsw', 'w') as archive:
                archive.writestr(probe.APP_IMAGE, b'unexpected')
            with self.assertRaisesRegex(RuntimeError, 'member'):
                probe.install_appos(work, 'tool', work/'App')
            with patch.object(probe, 'APP_SIZE', 10), self.assertRaisesRegex(RuntimeError, 'digest'):
                probe.install_appos(work, 'tool', work/'App')
            tool.assert_not_called()

    def test_settings_tap_uses_only_identified_navigation(self):
        panel = Mock()
        adapter = probe.SettingsNavigation(panel)
        frame = (1170, 2532, 1, None)
        self.assertFalse(adapter.tap((109, 208), 3))
        panel.snapshot.return_value = (frame, True, True, 1, 3, None)
        adapter.snapshot()
        self.assertFalse(adapter.tap((580, 1200), 3))
        panel.tap_unchanged.assert_not_called()
        adapter.tap((109, 208), 3)
        panel.tap_unchanged.assert_called_once_with(frame, 3, 109/1170, 208/2532)

    def test_direct_settings_requires_manual_form(self):
        ui = probe.netfix_settings_ui
        boot, panel, launch = Mock(), Mock(), Mock(return_value='REQUEST_SENT')
        boot.kernel_processes.return_value = {1: 'Preferences'}
        boot.write_png.side_effect = lambda path, *_: path.touch()
        frame = (1170, 2532, 0, b'', 11, 0)
        panel.snapshot.side_effect = [(frame, True, True, i, 3, None) for i in range(4)]
        panel.tap.side_effect = [False, True, True]
        screens = [('unknown', None), ('settings', (320, 500)),
                   ('settings', (320, 500)), ('account_options', (600, 1810)),
                   ('manual_form', None)]
        with tempfile.TemporaryDirectory() as work, patch('builtins.print'), patch.object(ui.time, 'sleep'), \
                patch.object(ui.time, 'monotonic', return_value=10), \
                patch.object(ui, 'recognize', side_effect=screens):
            self.assertTrue(ui.reach_form(boot, panel, None, Path(work), open_settings=launch))
        launch.assert_called_once()
        boot.open_wifi_settings.assert_not_called()
        self.assertEqual([call.args for call in panel.tap.call_args_list],
                         [((320, 500), 3), ((320, 500), 3), ((600, 1810), 3)])

    def test_overlay_requires_expected_drawing_fix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache = root/'private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld'
            cache.mkdir(parents=True)
            overlay = cache/'idroid-cpu'
            overlay.write_bytes(b'uuid '+b'0'*32+b'\nend\n')
            with self.assertRaisesRegex(RuntimeError, 'WebCore'):
                probe.verify_overlay(root)
            overlay.write_bytes(b'uuid '+b'0'*32+b'\n1a0687ac4 52800020\nend\n')
            probe.verify_overlay(root)


if __name__ == '__main__':
    unittest.main()

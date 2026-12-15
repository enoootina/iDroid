#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic browser panels, entirely in memory."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
from netfix_browser_vision import Evidence, inspect_frame


class BrowserVision(unittest.TestCase):
    def test_bands(self):
        white = b'\xff'*400
        green = bytes((38, 181, 156, 255))*100
        gold = bytes((255, 211, 66, 255))*100
        rows = white*20 + green*20 + gold*20 + white*40
        self.assertEqual(inspect_frame((100, 100, 1, rows)), Evidence(control=True))
        rows = green*15 + white*70 + gold*15
        self.assertEqual(inspect_frame((100, 100, 2, rows, 0)), Evidence(blank=True))

    def panel(self, *rows):
        try:
            from PIL import Image, ImageDraw, ImageFont
            font = ImageFont.truetype('DejaVuSans.ttf', 42)
        except (ImportError, OSError):
            self.skipTest('synthetic text requires Pillow and DejaVu Sans')
        image = Image.new('RGBA', (720, 1400), 'white')
        draw = ImageDraw.Draw(image)
        for y, label in rows:
            draw.text((360, y), label, font=font, anchor='mm', fill='black')
        return inspect_frame((720, 1400, 7, image.tobytes()))

    def test_toolbar(self):
        self.assertEqual(self.panel((80, 'iCloud'), (1300, 'Email or Phone Number')),
                         Evidence(blank=True))
        self.assertEqual(self.panel((90, 'Apple Account'), (680, 'Email or Phone Number')),
                         Evidence(placeholder=True))

    def test_landing(self):
        state = self.panel((420, 'iCloud'), (840, 'Sign In'))
        self.assertTrue(state.icloud)
        self.assertFalse(state.field)
        x, y = state.button
        self.assertAlmostEqual(x, .5, delta=.05)
        self.assertAlmostEqual(y, .6, delta=.02)

    def test_error_or_partial_form_forbids_navigation(self):
        state = self.panel((420, 'iCloud'), (600, 'Error'), (840, 'Sign In'))
        self.assertTrue(state.problem)
        self.assertIsNone(state.button)
        self.assertFalse(state.field)
        state = self.panel((420, 'Email or Phone Number'), (840, 'Sign In'))
        self.assertTrue(state.placeholder)
        self.assertFalse(state.field)
        self.assertIsNone(state.button)

    def test_help_link_is_not_a_placeholder(self):
        state = self.panel((420, 'iCloud'), (600, 'Update email and phone settings'))
        self.assertTrue(state.icloud)
        self.assertFalse(state.placeholder)
        self.assertFalse(state.field)

    def test_labels(self):
        self.assertEqual(self.panel((380, 'Apple Account'), (630, 'Email or Phone Number'),
                                    (820, 'Sign In')), Evidence(account=True, field=True, placeholder=True))
        self.assertEqual(self.panel((400, 'LOCAL TEST'), (700, 'RENDER READY')),
                         Evidence(control=True))


if __name__ == '__main__':
    unittest.main()

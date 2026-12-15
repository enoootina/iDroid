# SPDX-License-Identifier: GPL-3.0-or-later
"""Only synthetic text in memory. No device or account needed."""
from pathlib import Path
import sys
import unittest

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
from netfix_about_vision import Evidence, inspect_frame


class AboutVision(unittest.TestCase):
    def panel(self, *rows):
        image = Image.new('RGBA', (780, 1688), 'white')
        draw = ImageDraw.Draw(image)
        font = ImageFont.truetype('DejaVuSans.ttf', 31)
        for x, y, label in rows:
            draw.text((x, y), label, font=font, anchor='lm', fill='black')
        return inspect_frame((780, 1688, 1, image.tobytes(), 0))

    def about(self, value, label='Serial Number', title='About'):
        return self.panel((345, 135, title), (60, 270, 'Name'), (60, 360, 'Model Name'),
                          (60, 450, 'Model Number'), (520, 450, 'Example'),
                          (60, 540, label), (475, 540, value),
                          (60, 630, 'Songs'), (520, 630, 'Music'))

    def test_presence(self):
        self.assertEqual(self.about('Example'), Evidence('about', 'present'))
        for value in ('Not Available', 'Unknown', 'Unavailable'):
            self.assertEqual(self.about(value), Evidence('about', 'unavailable'))
        self.assertEqual(self.about(''), Evidence('about'))
        self.assertEqual(self.about('Example', label='Other'), Evidence('about'))
        self.assertEqual(self.about('Example', title='Other'), Evidence())

    def test_wrapped_label(self):
        self.assertEqual(self.panel((345, 135, 'About'), (60, 360, 'Model Name'),
                                    (60, 485, 'Serial'), (60, 525, 'Number'),
                                    (480, 505, 'Example')), Evidence('about', 'present'))

    def test_navigation(self):
        for screen, rows, expected in (
                ('home', [(80, 460, 'Camera'), (320, 460, 'Maps'), (540, 460, 'Clock'),
                          (80, 720, 'Settings')], (145, 720)),
                ('settings', [(60, 190, 'Settings'), (145, 540, 'Bluetooth'),
                              (145, 930, 'General')], (205, 930)),
                ('general', [(325, 135, 'General'), (75, 310, 'About'),
                             (75, 410, 'Software Update')], (120, 310)),
                ('wifi', [(350, 135, 'Wi-Fi'), (75, 540, 'Networks')], (73, 139))):
            with self.subTest(screen=screen):
                result = self.panel(*rows)
                self.assertEqual(result.screen, screen)
                self.assertEqual(result.state, 'unknown')
                x, y = result.target
                self.assertAlmostEqual(x, expected[0]/780, delta=.025)
                self.assertAlmostEqual(y, expected[1]/1688, delta=.01)

    def test_partial(self):
        self.assertEqual(self.panel((80, 720, 'Settings')), Evidence())
        self.assertEqual(self.panel((60, 540, 'Serial Number'), (500, 540, 'Example')), Evidence())
        with self.assertRaises(ValueError):
            inspect_frame((780, 1688, 1, b''))


if __name__ == '__main__':
    unittest.main()

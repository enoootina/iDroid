# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only English Settings hints for the fresh phone panel. No file I/O."""
from dataclasses import dataclass
from io import BytesIO
import re
import subprocess
from typing import Optional, Tuple

from PIL import Image, ImageOps


@dataclass(frozen=True)
class Evidence:
    screen: str = 'unknown'
    state: str = 'unknown'
    target: Optional[Tuple[float, float]] = None


_LABELS = set(b'about serial number serialnumber model name version general settings '
              b'software update airdrop storage airplane bluetooth cellular wifi networks '
              b'photos clock camera calendar maps weather notes reminders health wallet '
              b'facetime files app store mail podcasts calculator'.split())


def _scan(image, mode, value=False):
    # Never expose arbitrary OCR text, including through subprocess exceptions.
    buf = BytesIO()
    image.save(buf, format='PPM')
    try:
        result = subprocess.run(
            ['tesseract', 'stdin', 'stdout', '-l', 'eng', '--psm', str(mode), 'tsv'],
            input=buf.getvalue(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=18)
    except (OSError, subprocess.SubprocessError):
        return 'unknown' if value else []
    labels = []
    plausible = False
    for line in result.stdout.splitlines():
        fields = line.split(b'\t', 11)
        if len(fields) != 12 or fields[0] != b'5':
            continue
        token = re.sub(rb'[^a-z0-9]', b'', fields[11].lower())
        confidence = float(fields[10])
        x, y, w, h = map(int, fields[6:10])
        if value:
            if token in (b'not', b'available', b'notavailable', b'unavailable',
                         b'unknown', b'none', b'na', b'null', b'loading'):
                return 'unavailable'
            if confidence >= 30 and len(token) >= 4 and h >= .18*image.height:
                plausible = True
        elif token in _LABELS and confidence >= 35:
            labels.append((token, (x+w/2)/image.width, (y+h/2)/image.height))
    if value:
        return 'present' if plausible else 'unknown'
    return labels


def _classify(image, labels):
    def one(name, left, right, top, bottom):
        matches = [(x, y) for key, x, y in labels
                   if key == name and left < x < right and top < y < bottom]
        return matches[0] if len(matches) == 1 else None

    def title(name):
        return one(name, .08, .68, .035, .20)

    menu = {key for key, x, y in labels if x < .55 and .12 < y < .94}
    if title(b'about') and b'model' in menu:
        serial = one(b'serial', .03, .32, .16, .78)
        row = one(b'serialnumber', .05, .40, .16, .78)
        if serial:
            x, y = serial
            number = one(b'number', .03, .46, y-.009, y+.034)
            if number and (number[0] > x or number[1] > y+.009):
                row = (x, (y+number[1])/2)
        if not row:
            return Evidence('about')
        # Restrict recognition to the value column within a single standard row.
        mid = round(row[1]*image.height)
        half = round(.047*image.width)
        crop = image.crop((round(.47*image.width), mid-half, round(.96*image.width), mid+half))
        if crop.getextrema()[1] - crop.getextrema()[0] < 15:
            return Evidence('about')
        crop = ImageOps.expand(ImageOps.autocontrast(crop), 10, fill=255)
        return Evidence('about', _scan(crop, 6, value=True))

    if title(b'general') and menu.intersection({b'software', b'update', b'airdrop', b'storage'}):
        return Evidence('general', target=one(b'about', .04, .45, .12, .46))
    if title(b'settings') and menu.intersection({b'airplane', b'bluetooth', b'cellular'}):
        return Evidence('settings', target=one(b'general', .07, .47, .32, .94))
    if title(b'wifi') and b'networks' in menu:
        # Back button center on the pinned 1170 x 2532 phone layout.
        return Evidence('wifi', target=(109/1170, 208/2532))
    apps = {b'photos', b'clock', b'camera', b'calendar', b'maps', b'weather', b'notes',
            b'reminders', b'health', b'wallet', b'facetime', b'files', b'mail', b'podcasts',
            b'calculator'}
    target = one(b'settings', .03, .97, .21, .85)
    if target and len({key for key, x, y in labels if key in apps and .1 < y < .85}) >= 3:
        return Evidence('home', target=target)
    return Evidence()


def inspect_frame(frame):
    """Return screen, presence hint and optional normalized navigation point only."""
    w, h, _, pixels = frame[:4]
    if w < 1 or h < 1 or w*h > 12_000_000 or len(pixels) != 4*w*h:
        raise ValueError('invalid RGBA frame')
    image = Image.frombytes('RGBA', (w, h), bytes(pixels)).convert('L')
    if image.getpixel((w//2, h//5)) < 80:
        image = ImageOps.invert(image)
    best = Evidence()
    for mode in (11, 6):
        result = _classify(image, _scan(image, mode))
        if result.state != 'unknown' or (result.target and best.screen != 'about'):
            return result
        if result.screen == 'about' or best.screen == 'unknown':
            best = result
    return best

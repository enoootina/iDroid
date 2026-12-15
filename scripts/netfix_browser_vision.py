# SPDX-License-Identifier: GPL-3.0-or-later
"""Visual hints for fresh, empty browser fixtures. Pixels cannot attest an origin."""
from dataclasses import dataclass
import re
import subprocess
from typing import Optional, Tuple


@dataclass(frozen=True)
class Evidence:
    icloud: bool = False
    account: bool = False
    field: bool = False
    blank: bool = False
    control: bool = False
    placeholder: bool = False
    problem: bool = False
    button: Optional[Tuple[float, float]] = None


def _bands(rgb, width, height):
    # Require two broad horizontal bands in the expected order.
    upper = False
    for y in range(0, height, max(1, height // 100)):
        row = [rgb[i:i+3] for i in
               (3 * (y * width + k * width // 20) for k in range(3, 18))]
        target = (255, 211, 66) if upper else (38, 181, 156)
        if sum(all(abs(a-b) <= 16 for a, b in zip(pixel, target)) for pixel in row) >= 9:
            if upper:
                return True
            upper = True
    return False


def _lines(ppm, mode, width, height, top):
    result = subprocess.run(
        ['tesseract', 'stdin', 'stdout', '-l', 'eng', '--psm', str(mode), 'tsv'],
        input=ppm, capture_output=True, check=True, timeout=22)
    lines = {}
    for raw in result.stdout.splitlines()[1:]:
        cols = raw.split(b'\t', 11)
        if len(cols) != 12 or cols[0] != b'5' or float(cols[10]) < 40:
            continue
        x, y, w, h = map(int, cols[6:10])
        token = re.sub(rb'[^a-z0-9]', b'', cols[11].lower())
        if token:
            lines.setdefault(tuple(cols[1:5]), []).append(
                (token, (x + w/2)/width, (top + y + h/2)/height))
    return lines.values()


def inspect_frame(frame):
    """Return only flags and a possible landing button in full-panel coordinates."""
    w, h, _, pixels = frame[:4]
    if w < 1 or h < 4 or w*h > 12_000_000 or len(pixels) != 4*w*h:
        raise ValueError('invalid RGBA frame')
    # Exclude both possible Safari toolbar placements before any analysis.
    top, bottom = int(h*.19), int(h*.79)
    crop = pixels[4*w*top:4*w*bottom]
    rgb = bytearray(3*w*(bottom-top))
    blank = True
    for channel in range(3):
        data = crop[channel::4]
        rgb[channel::3] = data
        blank = blank and max(data) - min(data) < 14
    if blank:
        return Evidence(blank=True)
    if _bands(rgb, w, bottom-top):
        return Evidence(control=True)

    ppm = f'P6\n{w} {bottom-top}\n255\n'.encode() + rgb
    cloud = account = placeholder = blocked = problem = False
    candidate = None
    for mode in (11, 6):
        lines = _lines(ppm, mode, w, h, top)
        labels = {word for line in lines for word, _, _ in line}
        if {b'render', b'ready', b'local', b'test'} <= labels:
            return Evidence(control=True)
        cloud |= bool(labels & {b'icloud', b'icloudcom'})
        problem |= bool(labels & {b'error', b'failed', b'cannot', b'unavailable', b'unsupported'})
        blocked |= bool(labels & {b'email', b'phone', b'password', b'verification', b'continue'})
        for line in lines:
            words = [item[0] for item in line]
            account |= b'appleaccount' in words or (b'apple' in words and b'account' in words)
            # A support link mentioning both labels is not a field prompt.
            placeholder |= words in ([b'email', b'or', b'phone', b'number'],
                                    [b'email', b'or', b'phone'],
                                    [b'email', b'address', b'or', b'phone', b'number'])
            if words in ([b'sign', b'in'], [b'signin']):
                x = sum(item[1] for item in line) / len(line)
                y = sum(item[2] for item in line) / len(line)
                if abs(x-.5) < .12 and .27 < y < .79:
                    candidate = (x, y)
    return Evidence(icloud=cloud, account=account, field=placeholder and (cloud or account) and not problem,
                    placeholder=placeholder, problem=problem,
                    button=candidate if cloud and not blocked and not account and not problem else None)

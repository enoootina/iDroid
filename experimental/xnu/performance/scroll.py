# SPDX-License-Identifier: GPL-3.0-or-later
"""Two deterministic scroll workloads on fresh, unconfigured guests. No sign-in or image export."""
import math
from pathlib import Path
import re
import sys
import time

HOST = Path('experimental/xnu/host')
SESSION = Path('build/test-guest/hosted27/run/session')


def edit(path, *pairs):
    s = path.read_text()
    for before, after in pairs:
        if s.count(before) != 1:
            raise ValueError('unexpected pinned file '+path.name)
        s = s.replace(before, after)
    if path.suffix=='.py':
        compile(s,str(path),'exec')
    path.write_text(s)


def stage():
    edit(Path('build/check/src/ArmCheck.java'),
         ('boolean cover = "cover"', 'if (!cmd.contains(XnuJobs.REQUEST)) throw new IOException("unrecognized seed");\n        boolean cover = "regular"'),
         ('"width=1968"', '"width=1080"'), ('"height=2184"', '"height=2520"'),
         ('"--set","render=fast"', '"--set","render=fast","--set","display-fps=1"'),
         ('display.waitFor(525,', 'display.waitFor(680,'))
    edit(HOST/'display.c', ('f.width==1312 && f.height==1456','f.width==720 && f.height==1680'))
    # Replace the entire navigation after the main Settings screen with swipes.
    p = HOST/'interaction.py'
    s = p.read_text()
    start = s.index('            visits += 1')
    end = s.index('        elif wanted == "desktop" and state == "other":',start)
    edit(p, ('=="cover" else (1312, 1456)', '=="regular" else (720, 1680)'),
         ('range(43):', 'range(60):'),
         (s[start:end], '''            import scroll
            return scroll.run(lambda:read_frame(client), finger)
'''))


def summarize(times, start, end):
    selected = [t for t in times if start <= t < end]
    intervals = [b-a for a,b in zip(selected,selected[1:])]
    p95 = sorted(intervals)[math.ceil(.95*len(intervals))-1] if intervals else -1
    return (len(selected), round(len(selected)*1e6/(end-start),1), p95)


def run(read, finger):
    from PIL import ImageChops
    time.sleep(10)
    windows = []
    for i in range(10):
        first = read()
        w,h = first.size
        # Same relative distance, duration and direction on both panels.
        # Avoid switches and the home strip. A single warmup pair is excluded.
        y0,y1 = (71,38) if i%2==0 else (38,71)
        path = [(w*54//100,h*(y0*112+(y1-y0)*k)//11200) for k in range(113)]
        start = time.monotonic_ns()//1000
        finger.gesture(path)
        time.sleep(0.65)
        end = time.monotonic_ns()//1000
        second = read()
        diff = sum(ImageChops.difference(first,second).histogram()[26:])*1000//(w*h)
        if i>=2:
            windows.append((start,end,diff))
        time.sleep(2.2)
    # ASoftware emits frame handover timestamps once a second (CLOCK_MONOTONIC).
    times = [int(x.split(',')[0]) for x in (SESSION/'frames.csv').read_text().splitlines()
             if re.fullmatch(r'[0-9]+,[0-9]+',x)]
    total = changed = duration = 0
    for i,(start,end,diff) in enumerate(windows):
        n,rate,p95 = summarize(times,start,end)
        print('SCROLL sample=%d frames=%d rate=%.1f p95_us=%d diff_permille=%d' %
              (i+1,n,rate,p95,diff))
        total += n
        duration += end-start
        changed += diff>=15
    print('SCROLL width=%d height=%d frames=%d rate=%.1f changed=%d windows=%d' %
          (w,h,total,total*1e6/duration,changed,len(windows)))
    if not total or not changed:
        raise RuntimeError('no measured movement')


def report():
    text = Path('build/boot.out').read_text(errors='replace')
    errors = Path('build/boot.err').read_text(errors='replace')
    for s in text.splitlines()+errors.splitlines():
        if re.fullmatch(r'(?:SCROLL |XNU_BOOT |XNU_FRAME |XNU_IMAGE |XNU_UI settings_opened=)[a-z0-9 =._-]{1,140}',s):
            print(s)
    boot = SESSION.parents[1]/'boot.txt'
    data = boot.read_bytes() if boot.is_file() else b''
    print('RENDERER two_d=%d kgsl=%d fps_counter=%d panic=%d' %
          (b'gpu: 2D only:' in data,b'gpu: drm2kgsl on ' in data,
           b'display: fps: counting frames' in data, b'panic(cpu' in data))
    if 'SCROLL width=' not in text:
        print('CHECK ui_observations=%d' % text.count('XNU_UI state='))
        for code in ('TimeoutExpired','FileNotFoundError','RuntimeError','IOException','AssertionError'):
            if code in errors:
                print('CHECK',code)
        raise SystemExit('measurement incomplete')


if __name__ == '__main__':
    {'stage':stage, 'report':report}[sys.argv[1]]()

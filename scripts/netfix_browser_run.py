#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable iDroid Safari display comparison. No typing or account access."""
import argparse
from collections import Counter
import errno
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import threading
import time
import zipfile

from netfix_browser_vision import inspect_frame
import netfix_settings_ui

spec = importlib.util.spec_from_file_location('runtime', Path(__file__).with_name('netfix-runtime-probe.py'))
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)

APP_IMAGE = '141-08824-252.dmg'
APP_SIZE = 16777216
APP_DIGEST = '9c3cb1579bd2a740191d9c0d3345319ce4f6f960be0e872614fa4cfaee4de011'
COMMANDS = {'control': b'Y', 'icloud': b'S', 'account': b'B', 'settings': b'P'}
PANEL_PORT = 27042
PAGE = b"""<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<style>*{margin:0}body{cursor:pointer;font: bold 28px sans-serif;text-align:center}
div{height:50vh;line-height:50vh;background:#26b59c}div+div{background:#ffd342}</style>
<div>LOCAL TEST</div><div>RENDER READY</div>
<script>
const eventAt = p => fetch('/' + p,{cache:'no-store'}).catch(()=>{});
eventAt('js');
if(!document.hidden)eventAt('visible');
document.addEventListener('visibilitychange',()=>{if(!document.hidden)eventAt('visible')});
setTimeout(()=>eventAt('timer'),700);
document.body.addEventListener('pointerup',()=>eventAt('tap'),{once:true});
</script>"""


def record(phase, **flags):
    print('BROWSER', phase, *(f'{name}={value}' for name, value in flags.items()), flush=True)


class Control(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path not in ('/', '/js', '/visible', '/timer', '/tap'):
            self.send_response_only(404)
            self.end_headers()
            return
        with self.server.lock:
            self.server.events[self.path[1:] or 'html'] += 1
        data = PAGE if self.path == '/' else b'ok'
        self.send_response_only(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8' if data is PAGE else 'text/plain')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)


class Panel(runtime.Panel):
    current = None

    def receive(self, sock, size, idle=False):
        if idle:
            with self.lock:
                self.current = sock
        return super().receive(sock, size, idle)

    def tap(self, frame, connection, point):
        # iCloud animates illustrations independently of the button. On the
        # same connection require exact pixels in and around the recognized
        # label. Reject changes under the pointer, even by a single channel.
        x, y = point
        if not (.36 < x < .64 and .25 < y < .79):
            return False
        return self.tap_unchanged(frame, connection, x, y)

    def tap_unchanged(self, frame, connection, x, y):
        with self.lock:
            if (not self.connected or self.on is False or self.connections != connection
                    or self.last is None or self.last[:2] != frame[:2] or self.current is None):
                return False
            w, h = frame[:2]
            left, right = max(0, int(w*(x-.10))), min(w, int(w*(x+.10))+1)
            top, bottom = max(0, int(h*(y-.016))), min(h, int(h*(y+.016))+1)
            current, seen = memoryview(self.last[3]), memoryview(frame[3])
            for row in range(top, bottom):
                area = slice(4*(row*w + left), 4*(row*w + right))
                if current[area] != seen[area]:
                    return False
            sock = self.current
            sock.sendall(struct.pack('<3I2f', 0x43544449, 0, 0, x, y))
        time.sleep(.09)
        sock.sendall(struct.pack('<3I2f', 0x43544449, 0, 2, x, y))
        return True


class SettingsNavigation:
    """Match the Settings classifier to the same live image and connection."""

    def __init__(self, panel):
        self.panel = panel
        self.frame = None

    def snapshot(self):
        snapshot = self.panel.snapshot()
        self.frame = snapshot[0]
        return snapshot

    def tap(self, target, connection):
        if not self.frame or self.frame[:2] != (1170, 2532):
            return False
        # The existing recognizer only calls this for Back, Apple Account,
        # and Sign In Manually. It stops before interacting with the form.
        x, y = target
        if not (0 < x < 1170 and (target == (109, 208) or 350 < y < 830 or 1460 < y < 2250)):
            return False
        return self.panel.tap_unchanged(self.frame, connection, x/1170, y/2532)


def navigate(fifo, name):
    command = COMMANDS[name]
    try:
        info = fifo.lstat()
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('invalid action pipe')
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise RuntimeError('action pipe replaced')
            return os.write(fd, command) == 1
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENXIO, errno.EPIPE):
            raise
        return False


def open_settings(fifo):
    return 'REQUEST_SENT' if navigate(fifo, 'settings') else 'WAITING_FOR_READER'


def install_appos(work, tool, dest):
    # Use the stock extractor with the exact AppOS member from the same IPSW.
    if dest.exists() or dest.is_symlink() or dest.resolve() != dest:
        raise RuntimeError('expected empty AppOS destination')
    with zipfile.ZipFile(work / 'fw.ipsw') as archive:
        members = [i for i in archive.infolist() if i.filename == APP_IMAGE]
        if len(members) != 1 or members[0].file_size != APP_SIZE:
            raise RuntimeError('unexpected AppOS member')
        data = archive.read(members[0])
    if len(data) != APP_SIZE or hashlib.sha256(data).hexdigest() != APP_DIGEST:
        raise RuntimeError('unexpected AppOS digest')
    image = work / APP_IMAGE
    with image.open('xb') as f:
        f.write(data)
    try:
        subprocess.run([tool, 'extract', image, dest], check=True, timeout=100,
                       stdout=subprocess.DEVNULL, env=runtime.child_environment())
    finally:
        image.unlink()


def verify_overlay(root):
    cache = root / 'private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld'
    overlay = cache / 'idroid-cpu'
    if overlay.resolve() != overlay or not 38 <= overlay.stat().st_size < 4095:
        raise RuntimeError('missing or invalid CPU overlay')
    content = overlay.read_bytes()
    if not content.endswith(b'end\n') or b'1a0687ac4 52800020' not in content.splitlines():
        raise RuntimeError('expected upstream WebCore software drawing fix')


def prepare(work, source, layout):
    root, tool = work / 'root', source / 'build/host/fwprep'
    app = root / 'private/preboot/Cryptexes/App'
    if layout == 'appos':
        install_appos(work, tool, app)
        if (root / 'System/Cryptexes/App').resolve(strict=True) != app:
            raise RuntimeError('wrong AppOS target')
        for name in ('AuthenticationServicesAgent', 'browserkitd', 'webbookmarksd'):
            path = app / 'usr/libexec' / name
            if path.resolve() != path or not path.is_file() or not path.stat().st_mode & 0o111:
                raise RuntimeError('missing AppOS program')
    elif (app / 'usr/libexec/browserkitd').exists():
        raise RuntimeError('stock layout already includes AppOS')
    for name in ('idroid-dns', 'idroid-installd'):
        dest = root / 'usr/libexec' / name
        if dest.resolve() != dest:
            raise RuntimeError('invalid helper path')
        shutil.copyfile(source / 'build/guest' / name, dest)
        dest.chmod(0o755)
    subprocess.run([tool, 'job', '-root', root], check=True, timeout=180, env=runtime.child_environment())
    verify_overlay(root)
    record('prepared', layout=layout, webcore_overlay=1)


def check_alive(proc, panel):
    if proc.poll() is not None:
        raise RuntimeError('guest exited')
    if panel.error:
        raise RuntimeError('panel protocol error')


def is_form(name, visual, tapped):
    if not visual.field:
        return False
    if name == 'icloud':
        return tapped or visual.icloud
    return name == 'account' and visual.account


def step(name, seconds, work, proc, panel, server):
    with server.lock:
        start_counts = server.events.copy()
    start = time.monotonic()
    while not navigate(work / 'quick-actions.fifo', name):
        check_alive(proc, panel)
        if time.monotonic() - start > 20:
            raise RuntimeError('no action reader')
        time.sleep(.3)
    sent = time.monotonic()
    seen = panel.snapshot()[3]
    tapped = painted = form = False
    last = None
    samples = blank = rejected = 0
    record('requested', page=name)
    while time.monotonic() - start < seconds:
        check_alive(proc, panel)
        time.sleep(1.2)
        frame, on, connected, count, connection, _ = panel.snapshot()
        if connected and on is not False and frame and count > seen and frame[4] > sent:
            seen = count
            visual = inspect_frame(frame)
            samples += 1
            blank += int(visual.blank)
            flags = tuple(int(k) for k in (visual.blank, visual.control, visual.icloud,
                                           visual.account, bool(visual.button), visual.field,
                                           visual.placeholder, visual.problem))
            if flags != last:
                record('content', page=name, sec=int(time.monotonic()-start), blank=flags[0],
                       bands=flags[1], cloud=flags[2], account=flags[3], button=flags[4], field=flags[5],
                       placeholder=flags[6], problem=flags[7])
                last = flags
            if name == 'control' and visual.control:
                painted = True
                if not tapped:
                    tapped = panel.tap(frame, connection, (.5, .47))
            elif name == 'icloud' and visual.button and not tapped:
                tapped = panel.tap(frame, connection, visual.button)
                if tapped:
                    record('navigation', page=name, sec=int(time.monotonic()-start), action='OPEN_FORM')
                else:
                    rejected += 1
            if is_form(name, visual, tapped):
                # Require the prompt to remain on this display, not merely
                # flash up during an animation or a transient redirect.
                time.sleep(2)
                current, power, live, _, channel, _ = panel.snapshot()
                if (current and live and power is not False and channel == connection
                        and is_form(name, inspect_frame(current), tapped)):
                    form = True
                    break
        if name == 'control':
            with server.lock:
                events = server.events - start_counts
            if tapped and all(events[k] for k in ('html', 'js', 'visible', 'timer', 'tap')):
                break
    record('result', page=name, samples=samples, blank=blank, tapped=int(tapped), rejected=rejected, field=int(form))
    if name == 'control':
        with server.lock:
            events = server.events - start_counts
        record('loopback', painted=int(painted), **{k: events[k] for k in ('html', 'js', 'visible', 'timer', 'tap')})
        return painted and tapped and all(events[k] for k in ('html', 'js', 'visible', 'timer', 'tap'))
    return form


def observe(work, source, layout):
    root = work / 'root'
    verify_overlay(root)
    marker = root / 'private/var/idroid/home-ready'
    if marker.resolve() != marker:
        raise RuntimeError('invalid Home marker')
    marker.unlink(missing_ok=True)
    private = Path(tempfile.mkdtemp(prefix='browser-', dir=work))
    kernel = private / 'ikernel'
    shutil.copyfile(source / 'build/android/ikernel', kernel)
    kernel.chmod(0o700)
    panel = Panel(PANEL_PORT)
    env = dict(runtime.child_environment(), IDROID_PANEL_BIND='127.0.0.1')
    with ThreadingHTTPServer(('127.0.0.1', 28421), Control) as server:
        server.events, server.lock = Counter(), threading.Lock()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        proc = None
        try:
            proc = subprocess.Popen([kernel, '--root', root, '--panel-port', str(PANEL_PORT),
                                     '--refresh', '30', '/sbin/launchd'], cwd=work, env=env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
            panel.start()
            start = time.monotonic()
            while time.monotonic()-start < 300:
                check_alive(proc, panel)
                frame, on, connected, *_ = panel.snapshot()
                if (frame and connected and on is not False and marker.is_file()
                        and marker.stat().st_size <= 4 and marker.read_bytes().strip() == b'1'):
                    break
                time.sleep(1)
            else:
                raise RuntimeError('no Home or panel')
            record('home', sec=int(time.monotonic()-start), layout=layout)
            time.sleep(6)
            record('requested', page='settings')
            native = netfix_settings_ui.reach_form(runtime, SettingsNavigation(panel), kernel, work,
                                                   open_settings=open_settings)
            record('result', page='settings', field=int(native))
            control = step('control', 90, work, proc, panel, server)
            cloud = step('icloud', 130, work, proc, panel, server)
            # Reopen the local control first so a preceding iCloud field
            # can never qualify as a newly loaded Apple Account page.
            direct = 'SKIPPED'
            if step('control', 50, work, proc, panel, server):
                direct = int(step('account', 115, work, proc, panel, server))
            record('summary', layout=layout, interactive=int(control), icloud_field=int(cloud),
                   account_field=direct, settings_field=int(native), signin='NOT_RUN')
            return 0 if control and cloud and direct == 1 and native else 1
        finally:
            panel.stop_event.set()
            if proc is not None:
                remaining = runtime.stop_kernel(kernel, proc, immediate=True)
                record('cleanup', remaining=remaining)
                if remaining:
                    raise RuntimeError('guest still running')
            server.shutdown()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'observe'])
    parser.add_argument('layout', choices=['stock', 'appos'])
    args = parser.parse_args()
    base = Path(os.environ['GITHUB_WORKSPACE']).resolve()
    work = base / 'work/local'
    if (os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('IDROID_TARGET') != 'local'
            or platform.system() != 'Linux' or platform.machine() != 'aarch64'
            or Path(os.environ['IDROID_LOCAL_DIR']) != work or work.resolve() != work
            or (work / 'root').resolve() != work / 'root' or not (work / 'root/sbin/launchd').is_file()):
        raise RuntimeError('disposable ARM64 CI root required')
    source = base / 'source'
    if args.mode == 'prepare':
        prepare(work, source, args.layout)
        return 0
    return observe(work, source, args.layout)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, runtime.interrupt)
    raise SystemExit(main())

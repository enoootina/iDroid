#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check only visible Settings > General > About text on two offline boots."""
import errno
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time

from netfix_about_vision import inspect_frame

spec = importlib.util.spec_from_file_location('runtime', Path(__file__).with_name('netfix-runtime-probe.py'))
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)

PORT = 27042
SHORTCUTS = {'about': b'O', 'general': b'G', 'settings': b'P'}


def record(event, **fields):
    print('ABOUT', event, *(f'{name}={value}' for name, value in fields.items()), flush=True)


class Panel(runtime.Panel):
    current = None

    def receive(self, sock, size, idle=False):
        if idle:
            with self.lock:
                self.current = sock
        return super().receive(sock, size, idle)

    def follow(self, frame, connection, result):
        # Only the two navigation labels can receive taps. In particular,
        # no input is sent to any row of the About page.
        if not result.target or result.screen not in ('settings', 'general'):
            return False
        x, y = result.target
        if not (.04 < x < .47 and .12 < y < .94):
            return False
        w, h = frame[:2]
        with self.lock:
            if (self.connections != connection or not self.connected or self.current is None
                    or self.on is False or not self.last or self.last[:2] != (w, h)):
                return False
            # OCR can take seconds. Never use a result after a page transition.
            a, b = memoryview(frame[3]), memoryview(self.last[3])
            rows = slice(4*w*int((y-.02)*h), 4*w*int((y+.02)*h))
            if a[rows] != b[rows]:
                return False
            sock = self.current
            sock.sendall(struct.pack('<3I2f', 0x43544449, 0, 0, x, y))
        time.sleep(.09)
        sock.sendall(struct.pack('<3I2f', 0x43544449, 0, 2, x, y))
        return True


def request(fifo, destination):
    command = SHORTCUTS[destination]
    try:
        info = fifo.lstat()
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('invalid action pipe')
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            actual = os.fstat(fd)
            if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
                raise RuntimeError('action pipe replaced')
            return os.write(fd, command) == 1
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENXIO, errno.EPIPE):
            raise
        return False


def check_guest(panel, proc):
    if proc.poll() is not None or panel.error:
        raise RuntimeError('guest or panel exited')


def inspect_about(panel, proc, kernel, fifo):
    start = time.monotonic()
    last_status = None
    # Prefer navigating from Settings. If General is below the fold,
    # use a fixed Settings shortcut instead of probing unknown controls.
    for destination, budget in (('settings', 24), ('about', 45), ('general', 32), ('about', 35)):
        deadline = time.monotonic() + budget
        while not request(fifo, destination):
            check_guest(panel, proc)
            if time.monotonic() >= deadline:
                raise RuntimeError('Settings shortcut unavailable')
            time.sleep(.5)
        after = time.monotonic()
        record('requested', screen=destination)
        tapped = set()
        while time.monotonic() < deadline:
            time.sleep(1.4)
            check_guest(panel, proc)
            frame, on, live, _, channel, _ = panel.snapshot()
            if (not frame or not live or on is False or frame[4] <= after
                    or 'Preferences' not in runtime.kernel_processes(kernel).values()):
                continue
            evidence = inspect_frame(frame)
            status = (evidence.screen, evidence.state)
            if last_status != status:
                record('view', screen=evidence.screen, row=evidence.state, sec=int(time.monotonic()-start))
                last_status = status
            if evidence.screen == 'about' and evidence.state != 'unknown':
                # A static page may stop sending frames. Require a second read
                # on the same live display after any opening animation.
                time.sleep(2)
                current, power, connected, _, new_channel, _ = panel.snapshot()
                if current and connected and power is not False and channel == new_channel:
                    confirm = inspect_frame(current)
                    if (confirm.screen, confirm.state) == status:
                        return evidence.state
            if evidence.screen not in tapped and panel.follow(frame, channel, evidence):
                tapped.add(evidence.screen)
                record('followed', screen=evidence.screen)
                after = time.monotonic()
    return 'unknown'


def boot_once(work, source, phase):
    root = work / 'root'
    marker = root / 'private/var/idroid/home-ready'
    if marker.resolve() != marker:
        raise RuntimeError('invalid Home marker')
    marker.unlink(missing_ok=True)
    subprocess.run([source/'build/host/fwprep', 'job', '-root', root],
                   env=runtime.child_environment(), stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=120)
    private = Path(tempfile.mkdtemp(prefix='about-', dir=work))
    kernel = private / 'ikernel'
    shutil.copyfile(source / 'build/android/ikernel', kernel)
    kernel.chmod(0o700)
    panel = Panel(PORT)
    env = dict(runtime.child_environment(), IDROID_PANEL_BIND='127.0.0.1')
    start = time.monotonic()
    proc = subprocess.Popen([kernel, '--root', root, '--panel-port', str(PORT),
                             '--refresh', '30', '/sbin/launchd'], cwd=work, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        panel.start()
        while time.monotonic()-start < 300:
            check_guest(panel, proc)
            frame, on, live, *_ = panel.snapshot()
            if (frame and live and on is not False and marker.is_file()
                    and marker.stat().st_size <= 4 and marker.read_bytes().strip() == b'1'):
                break
            time.sleep(1)
        else:
            raise RuntimeError('no Home or panel')
        record('home', phase=phase, sec=int(time.monotonic()-start))
        time.sleep(6)
        result = inspect_about(panel, proc, kernel, work / 'quick-actions.fifo')
        record('result', phase=phase, serial_row=result)
        return result
    finally:
        panel.stop_event.set()
        remaining = runtime.stop_kernel(kernel, proc, immediate=True)
        panel.join(timeout=3)
        record('cleanup', phase=phase, remaining=remaining)
        if remaining or panel.is_alive():
            raise RuntimeError('guest or panel still running')


def main():
    base = Path(os.environ['GITHUB_WORKSPACE']).resolve()
    work, source = base/'work/local', base/'source'
    root = work/'root'
    if (os.getenv('GITHUB_ACTIONS') != 'true' or os.getuid() == 0
            or platform.system() != 'Linux' or platform.machine() != 'aarch64'
            or Path(os.environ['IDROID_LOCAL_DIR']) != work or root.resolve() != root
            or not (root/'sbin/launchd').is_file()):
        raise RuntimeError('disposable unprivileged ARM64 CI root required')
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('loopback-only network required')
    for name in ('idroid-dns', 'idroid-installd'):
        dest = root / 'usr/libexec' / name
        if dest.resolve() != dest:
            raise RuntimeError('unexpected helper path')
        shutil.copyfile(source / 'build/guest' / name, dest)
        dest.chmod(0o755)
    record('environment', network='loopback', identity_changes=0, signin='NOT_RUN')
    first = boot_once(work, source, 'first')
    time.sleep(3)
    restart = boot_once(work, source, 'restart')
    record('summary', first=first, restart=restart, signin='NOT_RUN')
    return 0 if first == restart == 'present' else 1


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, runtime.interrupt)
    raise SystemExit(main())

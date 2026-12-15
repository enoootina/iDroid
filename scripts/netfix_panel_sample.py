# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare hostlink's initial picture on a separate socket with the panel's last picture."""

import socket
import struct
import time

_TIMEOUT = 5.0


def _read(sock, size, deadline):
    data = bytearray(size)
    pending = memoryview(data)
    while pending:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        n = sock.recv_into(pending)
        if not n:
            raise EOFError
        pending = pending[n:]
    return data


def sample(boot, panel):
    """Report one observation only. Never feed this connection's picture into readiness."""
    frame, _, connected, _, links, error = panel.snapshot()
    result = "unavailable"
    power = sequence = pixels = "unknown"
    if connected and frame and not error:
        deadline = time.monotonic() + _TIMEOUT
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(_TIMEOUT)
                sock.connect(("127.0.0.1", panel.port))
                while True:
                    kind, w, h, seq = struct.unpack("<4I", _read(sock, 16, deadline))
                    if kind == boot.SENSOR_RATE:
                        continue
                    if kind == boot.POWER and w in (0, 1):
                        power = "on" if w else "off"
                        continue
                    if kind != boot.FRAME or not (0 < w <= 4096 and 0 < h <= 4096 and w * h <= boot.MAX_PIXELS):
                        result = "invalid"
                        break
                    rgba = _read(sock, w * h * 4, deadline)
                    # A reconnect could mean a new server with a different sequence origin.
                    _, _, live, _, current_links, failed = panel.snapshot()
                    if not live or current_links != links or failed:
                        result = "disconnected"
                        break
                    result = "ok"
                    sequence = "same" if seq == frame[2] else "changed"
                    pixels = "same" if (w, h) == frame[:2] and rgba == frame[3] else "changed"
                    break
        except TimeoutError:
            result = "timeout"
        except EOFError:
            result = "eof"
        except OSError:
            result = "socket_error"
    print(f"NETFIX_PANEL result={result} sequence={sequence} pixels={pixels} power={power}", flush=True)

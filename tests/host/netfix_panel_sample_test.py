#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the passive hostlink sample without a guest."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import socket
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import netfix_panel_sample as probe


class Protocol:
    FRAME, POWER, SENSOR_RATE = 0x42464449, 0x57504449, 0x52534449
    MAX_PIXELS = 4


def header(tag, a=0, b=0, c=0):
    return struct.pack("<4I", tag, a, b, c)


class PassiveSample(unittest.TestCase):
    def setUp(self):
        self.panel = Mock(port=27042)
        self.initial = ((1, 1, 42, b"abcd", 0, 1), True, True, 1, 1, None)
        self.panel.snapshot.return_value = self.initial

    def observe(self, wire, expected, idle=False):
        output = io.StringIO()
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.settimeout(1)
            writer.sendall(wire)
            if not idle:
                writer.shutdown(socket.SHUT_WR)
            # Replace only the dial step. Read a real stream in short fragments.
            client = Mock()
            client.recv_into.side_effect = lambda view: reader.recv_into(view[:3])
            client.settimeout.side_effect = reader.settimeout
            with patch.object(probe.socket, "socket") as dial, patch.object(probe, "_TIMEOUT", .1):
                dial.return_value.__enter__.return_value = client
                dial.return_value.__exit__.side_effect = lambda *_: reader.close()
                with redirect_stdout(output):
                    self.assertIsNone(probe.sample(Protocol, self.panel))
                client.connect.assert_called_once_with(("127.0.0.1", self.panel.port))
                client.send.assert_not_called()
                client.sendall.assert_not_called()
                self.assertEqual(writer.recv(1), b"")
        self.assertEqual(output.getvalue(), "NETFIX_PANEL " + expected + "\n")

    def test_same_pixels(self):
        for seq, status in ((42, "same"), (43, "changed")):
            wire = header(Protocol.POWER, 1, 60) + header(Protocol.SENSOR_RATE)
            wire += header(Protocol.FRAME, 1, 1, seq) + b"abcd"
            self.observe(wire, f"result=ok sequence={status} pixels=same power=on")

    def test_changed_pixels(self):
        wire = header(Protocol.POWER) + header(Protocol.FRAME, 1, 1, 42) + b"efgh"
        self.observe(wire, "result=ok sequence=same pixels=changed power=off")

    def test_bad_messages(self):
        for wire, result in ((header(Protocol.FRAME, 3, 2), "invalid"),
                             (header(123), "invalid"),
                             (header(Protocol.FRAME, 1, 1) + b"x", "eof")):
            self.observe(wire, f"result={result} sequence=unknown pixels=unknown power=unknown")

    def test_idle_socket(self):
        self.observe(b"", "result=timeout sequence=unknown pixels=unknown power=unknown", idle=True)

    def test_fragments_share_one_deadline(self):
        client = Mock()
        client.recv_into.return_value = 1
        with patch.object(probe.time, "monotonic", side_effect=[1, 2, 5]):
            with self.assertRaises(TimeoutError):
                probe._read(client, 16, 5)
        self.assertEqual(client.recv_into.call_count, 2)

    def test_reconnect(self):
        self.panel.snapshot.side_effect = [self.initial, (*self.initial[:4], 2, None)]
        self.observe(header(Protocol.FRAME, 1, 1, 42) + b"abcd",
                     "result=disconnected sequence=unknown pixels=unknown power=unknown")


if __name__ == "__main__":
    unittest.main()

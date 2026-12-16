"""QMP and UART share QEMU's main loop but use separate sockets."""
import socket
import struct
import time
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor

from shell import GuestChannel
from run_qemu import Qmp
from transport import FrameDecoder


class GuestChannelTests(unittest.TestCase):
    def setUp(self):
        self.control, self.monitor = socket.socketpair()
        self.uart, self.writer = socket.socketpair()
        for stream in (self.control, self.monitor, self.uart, self.writer):
            self.addCleanup(stream.close)
        self.uart.setblocking(False)
        self.writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        self.writer.settimeout(2)
        self.channel = GuestChannel(self.control, self.uart)

    def test_screendump_reply_can_follow_a_full_serial_socket(self):
        payload = b'V5_OWNER a=1 b=2 c=512\n'
        def frame(seq):
            body = struct.pack('<4sBBHQQ', b'CYX1', 1, 0, len(payload), 1, seq) + payload
            return body + struct.pack('<I', zlib.crc32(body))

        serial = b''.join(frame(i) for i in range(1, 4097))

        def emulator():
            # The control reply cannot be produced until the serial write returns.
            self.writer.sendall(serial)
            self.monitor.sendall(b'{"event":"RESUME"}\n{"return":{},"id":1}\n')

        with ThreadPoolExecutor(max_workers=1) as worker:
            future = worker.submit(emulator)
            qmp = Qmp(self.channel, deadline=time.monotonic() + 2)
            self.assertEqual(qmp.execute('screendump', {'filename': 'sample.ppm'}), {})
            future.result()
        decoder = FrameDecoder()
        captured = bytearray()
        decoded = []
        while len(captured) < len(serial):
            raw = self.channel.read_uart()
            self.assertTrue(raw)
            captured.extend(raw)
            decoded.extend(decoder.feed(raw))
        self.assertEqual(captured, serial)
        self.assertEqual(decoded, [payload] * 4096)
        self.assertEqual((decoder.loss, decoder.corrupt, decoder.buffer), (0, 0, b''))
        self.assertEqual(qmp.transcript[1]['message'], {'event': 'RESUME'})

    def test_serial_data_cannot_stand_in_for_a_reply(self):
        self.writer.sendall(b'pending')
        with self.assertRaisesRegex(TimeoutError, 'QMP response timeout'):
            Qmp(self.channel).receive(time.monotonic() + .05)
        self.assertEqual(self.channel.read_uart(), b'pending')

    def test_backlog_limit_and_disconnect_are_explicit(self):
        self.channel.MAX_PENDING = 8
        self.writer.sendall(b'123456789')
        with self.assertRaisesRegex(RuntimeError, 'UART backlog'):
            Qmp(self.channel).receive(time.monotonic() + 1)
        self.writer.close()
        with self.assertRaisesRegex(RuntimeError, 'UART disconnected'):
            Qmp(self.channel).receive(time.monotonic() + 1)


if __name__ == '__main__':
    unittest.main()

import unittest

from verify_v020_signed_echo_load import FLOW, PEER, SIGNER_DEADLINE_NS, retired_flow


class RetiredFlowTests(unittest.TestCase):
    def setUp(self):
        self.row = [1, 4, 2, 4, int(PEER), 100, 120, 170, 190, 180, 200, 132, 17, 1]

    def verify(self):
        return retired_flow(FLOW.pack(*self.row), 1, 4, 2, 4, PEER)

    def test_reports_independent_pending_queue_wall_and_cpu_intervals(self):
        sample = self.verify()
        self.assertEqual(sample["pending_ns"], 80)
        self.assertEqual(sample["signer_queue_ns"], 12)
        self.assertEqual(sample["signer_wall_ns"], 50)
        self.assertEqual(sample["signer_cpu_ns"], 17)

    def test_requires_exact_connection_key_and_syn_opening(self):
        for column, different in ((0, 2), (1, 3), (2, 3), (3, 3), (4, 0), (13, 2)):
            with self.subTest(column=column):
                original = self.row[column]
                self.row[column] = different
                with self.assertRaises(ValueError):
                    self.verify()
                self.row[column] = original

    def test_preserves_deadline_and_cpu_bounds(self):
        for column, different in ((8, 170), (8, 121 + SIGNER_DEADLINE_NS), (10, 179), (12, 39)):
            with self.subTest(column=column, different=different):
                original = self.row[column]
                self.row[column] = different
                with self.assertRaises(ValueError):
                    self.verify()
                self.row[column] = original


class WireRttTests(unittest.TestCase):
    PORT = 8443
    CLIENT = 49152

    @staticmethod
    def checksum(data):
        # Independent byte-pair sum, including odd-length TCP payloads.
        total = sum((data[i] << 8) + (data[i + 1] if i + 1 < len(data) else 0)
                    for i in range(0, len(data), 2))
        while total >> 16:
            total = (total & 0xffff) + (total >> 16)
        return (~total) & 0xffff

    def frame(self, reply=False, final=False, *, options=b'', payload=b''):
        import struct
        from verify_v020_signed_echo_load import GUEST
        src, dst = (GUEST, PEER) if reply else (PEER, GUEST)
        sport, dport = (self.PORT, self.CLIENT) if reply else (self.CLIENT, self.PORT)
        seq, ack, flags = (200, 101, 0x12) if reply else ((101, 201, 0x10) if final else (100, 0, 2))
        tcp = bytearray(struct.pack('!HHIIBBHHH', sport, dport, seq, ack,
                                    (5 + len(options) // 4) << 4, flags, 4096, 0, 0)
                        + options + payload)
        pseudo = src.packed + dst.packed + struct.pack('!BBH', 0, 6, len(tcp))
        struct.pack_into('!H', tcp, 16, self.checksum(pseudo + tcp))
        ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0x4000,
                                   64, 6, 0, src.packed, dst.packed))
        struct.pack_into('!H', ip, 10, self.checksum(ip))
        return bytearray(b'\0' * 12 + b'\x08\x00' + ip + tcp)

    def capture(self, frames, snaplen=64):
        import struct
        out = bytearray(bytes.fromhex('d4c3b2a102000400') + struct.pack('<4I', 0, 0, snaplen, 1))
        for i, frame in enumerate(frames):
            cap = frame[:snaplen]
            out.extend(struct.pack('<4I', 1, 1000 * i, len(cap), len(frame)) + cap)
        return out

    def verify(self, frames, snaplen=64):
        from verify_v020_signed_echo_load import wire_rtts
        return wire_rtts(self.capture(frames, snaplen), self.PORT, 1)

    def test_valid_handshakes(self):
        self.assertEqual(self.verify([self.frame(), self.frame(reply=True), self.frame(final=True)]), [1000])

    def test_invalid_counted_packets(self):
        import struct
        cases = [('short-ip', 16, b'\x00\x13'), ('long-ip', 16, b'\xff\xff'),
                 ('nonfirst-fragment', 20, b'\x00\x01'), ('more-fragments', 20, b'\x20\x00'),
                 ('short-tcp', 46, b'\x40'), ('long-tcp', 46, b'\xf0'),
                 ('bad-ip-checksum', 24, b'\x00\x00'), ('bad-tcp-checksum', 50, b'\x00\x00')]
        for which in range(3):
            for name, off, replacement in cases:
                with self.subTest(packet=which, case=name):
                    frames = [self.frame(), self.frame(reply=True), self.frame(final=True)]
                    p = frames[which]
                    p[off:off + len(replacement)] = replacement
                    if name not in ('bad-ip-checksum', 'bad-tcp-checksum'):
                        # Recompute header checksum so structural faults are isolated.
                        p[24:26] = b'\0\0'
                        struct.pack_into('!H', p, 24, self.checksum(p[14:34]))
                        if name.startswith(('short-tcp', 'long-tcp')):
                            p[50:52] = b'\0\0'
                            pseudo = p[26:34] + struct.pack('!BBH', 0, 6, len(p)-34)
                            struct.pack_into('!H', p, 50, self.checksum(pseudo + p[34:]))
                    with self.assertRaises(ValueError):
                        self.verify(frames)

    def test_client_syn_payload_is_not_handshake_evidence(self):
        for payload in (b'x', b'hello' * 4):
            with self.subTest(payload=payload):
                frames = [self.frame(payload=payload), self.frame(reply=True), self.frame(final=True)]
                with self.assertRaisesRegex(ValueError, 'client SYN data'):
                    self.verify(frames, 65535)

    def test_truncated_handshake_is_not_checksum_evidence(self):
        frames = [self.frame(options=b'\x01' * 20), self.frame(reply=True), self.frame(final=True)]
        with self.assertRaises(ValueError):
            self.verify(frames)
        self.assertEqual(self.verify(frames, 65535), [1000])

    def test_full_capture_odd_payload_and_ethernet_padding(self):
        frames = [self.frame(), self.frame(reply=True), self.frame(final=True, payload=b'x')]
        frames[0].extend(b'\0' * 6)
        self.assertEqual(self.verify(frames, 65535), [1000])


if __name__ == "__main__":
    unittest.main()

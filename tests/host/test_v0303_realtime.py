"""Independent R1.2 trace checks. Synthetic rows never count as guest runs."""
import json
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zlib

from tools.verify_v0303_realtime import check, decode, identity, replay


def frame(seq, payload):
    buf = struct.pack('<4sBBHQQ', b'CYX1', 1, 0, len(payload), 1, seq) + payload
    return buf + struct.pack('<I', zlib.crc32(buf))


def events():
    return [
        ('RT_PROFILE', 1, 8_000_000, 300_000_000),
        ('RT_WAKE', 10, 100, 9),
        ('RT_RELEASE', 100, 101, 500_000_100),
        ('RT_LEASE', 65537, 0, 100_000_000),
        ('RT_WALL', 0, 110, 130),
        ('RT_PMU', 9, 10, 28),
        ('RT_BALANCE', 18, 100_000_000, 199_999_982),
        ('RT_LEASE', 65538, 1, 100_000_000),
        ('RT_WALL', 1, 112, 132),
        ('RT_PMU', 9, 30, 48),
        ('RT_BALANCE', 36, 0, 299_999_964),
        ('RT_LEASE', 65539, 0, 99_999_982),
        ('RT_WALL', 0, 140, 150),
        ('RT_PMU', 8, 40, 45),
        ('RT_BALANCE', 41, 99_999_982, 199_999_977),
        ('RT_LEASE', 65540, 1, 99_999_982),
        ('RT_WALL', 1, 140, 150),
        ('RT_PMU', 8, 51, 56),
        ('RT_BALANCE', 46, 0, 299_999_954),
        ('RT_LEASE', 65541, 2, 100_000_000),
        ('RT_WALL', 0, 160, 166),
        ('RT_PMU', 8, 70, 72),
        ('RT_BALANCE', 48, 0, 299_999_952),
        ('RT_SEAL', 5, 74, 170),
        ('RT_JOIN', 64_000_008_000_001, 48, 0),
        ('RT_WAKE', 170, 500_000_100, 9),
        ('RT_RELEASE', 500_000_100, 500_000_110, 1_000_000_100),
        ('RT_FENCE', 1, 2, 100_000_000),
        ('RT_CLOSE', 500_000_125, 131074, 200_000_000),
        ('RT_LEASE', 131074, 1, 100_000_000),
        ('RT_WALL', 1, 500_000_120, 500_000_145),
        ('RT_PMU', 9, 90, 111),
        ('RT_BALANCE', 21, 0, 299_999_979),
        ('RT_SEAL', 80, 95, 500_000_149),
        ('RT_STOP', 21, 0, 0),
        ('RT_WAKE', 500_000_150, 520_000_150, 9),
        ('RT_RELEASE', 520_000_150, 520_000_155, 1_020_000_150),
        ('RT_LEASE', 4295032833, 0, 300_000_000),
        ('RT_WALL', 0, 520_000_160, 520_000_180),
        ('RT_PMU', 9, 100, 115),
        ('RT_BALANCE', 15, 0, 299_999_985),
        ('RT_LEASE', 4295032834, 0, 299_999_985),
        ('RT_WALL', 0, 520_000_200, 520_000_211),
        ('RT_PMU', 8, 120, 130),
        ('RT_BALANCE', 25, 0, 299_999_975),
        ('RT_SEAL', 99, 131, 520_000_220),
        ('RT_SERIAL', 64_000_008_000_001, 25, 0),
    ]


class RealtimeTests(unittest.TestCase):
    def test_cpu_overlap_and_two_separate_grants(self):
        result = check(events())
        self.assertEqual(result["overlap_lower_ns"], 14)
        self.assertEqual(result["cpu_ns"], [48, 21, 25])
        self.assertEqual(result["response_ns"], {"dag": 70, "serial": 70})
        self.assertEqual(result["cpu0_aux_ns"], [44, 15, 7])
        self.assertEqual(result["stop_ns"], 24)
        self.assertFalse(result["formal_verdict"])

    def test_reject_stale_or_impossible_events(self):
        for index, field, value in [
            (0, 1, 0), (1, 3, 8), (2, 3, 500_000_101),
            (7, 1, 65537), (8, 1, 0), (9, 3, 99), (10, 2, 1),
            (11, 3, 100_000_000), (12, 2, 105), (13, 2, 20),
            (15, 2, 2), (20, 2, 145), (23, 1, 12), (23, 2, 71),
            (23, 3, 165), (23, 3, 500_000_101), (24, 1, 1), (24, 2, 49),
            (26, 1, 500_000_101), (27, 2, 0), (27, 3, 0), (28, 1, 500_000_150),
            (28, 3, 0), (29, 1, 65538), (31, 1, 8), (34, 2, 1),
            (37, 1, 65537), (37, 3, 100_000_000), (39, 2, 71),
            (46, 1, 0), (46, 2, 15), (46, 3, 1),
        ]:
            with self.subTest(index=index, field=field):
                rows = events()
                row = list(rows[index])
                row[field] = value
                rows[index] = tuple(row)
                with self.assertRaises(ValueError):
                    check(rows)

    def test_wall_overlap_without_cpu_evidence_and_missing_or_duplicate_rows(self):
        rows = events()
        rows[4] = ('RT_WALL', 0, 101, 131)
        rows[8] = ('RT_WALL', 1, 111, 140)
        for bad in (rows, events()[:-1], events() + events()[-1:], events()[1:]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_separate_trial_backend_is_part_of_the_capture_identity(self):
        proof = identity()
        sources = proof["capture_sources_sha256"]
        backend = "kernel/src/arch/aarch64/smp/realtime/trial.rs"
        self.assertIn("kernel/src/arch/aarch64/smp/realtime.rs", sources)
        self.assertIn(backend, sources)
        self.assertEqual(proof["execution_source"], backend)
        self.assertNotIn("kernel/src/arch/aarch64/smp/realtime/strict.rs", sources)

    def test_raw_replay_cannot_substitute_for_matching_capture_records(self):
        with TemporaryDirectory() as temp:
            path = Path(temp)
            uart = path / "uart.bin"
            raw = frame(1, b'SMP_BOOT_OK a=4 b=15 c=0\n')
            for i, (name, a, b, c) in enumerate(events(), 2):
                raw += frame(i, f"{name} a={a} b={b} c={c}\n".encode())
            uart.write_bytes(raw)
            self.assertEqual(replay(uart), check(events()))
            archived = identity()
            archived["capture_sources_sha256"].pop("kernel/src/arch/aarch64/smp/realtime/trial.rs")
            (path / 'inputs.json').write_text(json.dumps(archived))
            with self.assertRaisesRegex(ValueError, "archived trial"):
                replay(path)
            (path / 'inputs.json').write_text('{"scope":"SERIAL_V1"}')
            (path / 'result.json').write_text('{"formal_verdict":true}')
            with self.assertRaises(ValueError):
                replay(path)

    def test_framing_errors_are_fatal(self):
        head = frame(1, b'SMP_BOOT_OK a=4 b=15 c=0\n')
        body = frame(2, b'RT_PROFILE a=1 b=8000000 c=300000000\n')
        self.assertEqual(decode(head + body), events()[:1])
        for bad in (body, head + body[:-1], head + body + body, head + body + b'x',
                    head + frame(2, b'RT_PROFILE a=1 b=-1 c=0\n')):
            with self.assertRaises(ValueError):
                decode(bad)

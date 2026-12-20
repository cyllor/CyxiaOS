"""Drive the Rust store and independently check every durable transition."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools import g1_if09_recovery_replay as oracle

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = "04d3cd18adf89df14864059227591c1ad13b7345237dafda2d62a398a0f184d3"


class RecoveryReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "carrier.bin"
            subprocess.run(
                ["cargo", "test", "--locked", "--offline", "-p", "cyxia-kernel-core", "--lib",
                 "v3_durable_transitions_for_independent_replay"],
                cwd=ROOT, check=True, timeout=600,
                env=dict(os.environ, CYX_G1_V3_TEST_CAPTURE=str(path)),
            )
            cls.raw = path.read_bytes()

    def test_cold_boot_all_writers_and_ack(self):
        result = oracle.replay(self.raw)
        self.assertEqual(result["transitions"], dict(append=8, defer=16, saturate=8, ack=24, promote=16))
        self.assertEqual(result["capture_sha256"], GOLDEN)
        self.assertEqual(result["formal_status"], "NOT_RUN")

    def test_missing_or_extra_receipt(self):
        for raw in (b"", self.raw[:-1], self.raw[oracle.PAIR:], self.raw + self.raw[-oracle.PAIR:]):
            with self.assertRaises(ValueError):
                oracle.replay(raw)

    def test_resealed_inconsistent_records(self):
        # Recompute the local seal. A valid checksum cannot establish custody.
        for step, offset in ((1, 7), (8, oracle.WRITERS + 7 * 56), (9, oracle.SPILL),
                             (32, oracle.EXT + 32), (32, oracle.LAST_LOSS + 16),
                             (33, 80), (34, 112), (34, 160), (72, 146)):
            with self.subTest(step=step, offset=offset):
                data = bytearray(self.raw)
                begin = (step - 1) * oracle.PAIR + (step - 1) % 2 * oracle.PAGE
                seal = begin + oracle.PAGE - 32
                data[begin + offset] ^= 1
                data[seal:seal + 32] = hashlib.sha256(
                    b"CYX/RECOVERY-PROOF-PAGE/v3" + data[begin:seal]).digest()
                with self.assertRaisesRegex(ValueError, f"step {step} "):
                    oracle.replay(data)

    def test_non_target_page_must_be_unchanged(self):
        data = bytearray(self.raw)
        data[oracle.PAIR] ^= 1
        with self.assertRaisesRegex(ValueError, "step 2 append, page 0"):
            oracle.replay(data)

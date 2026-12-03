"""Joint I/O stopped-witness regression; does not issue native proof."""
import struct
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from v020_joint_resources import (
    BLOCK_BYTES, CHAIN_WORDS, DMA_CHAINS, HEADER_WORDS, OWNERS, OWNER_WORDS,
    QUEUE_BYTES, SECTOR, SECTORS, TRACE_WORDS, TRANSFER, WINDOW_NS, verify_joint_io,
)


class JointIoWindowTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.seed = Path(tmp.name) / "seed.raw"
        seed_size = SECTORS[-1] * SECTOR + TRANSFER
        with self.seed.open("wb") as disk:
            disk.truncate(seed_size)
            disk.seek(0)
            disk.write(b"\x7f")
        self.queue_pa = 0x100000
        self.queue = bytearray(QUEUE_BYTES)
        self.words = [0] * TRACE_WORDS
        self.start_window = 20
        self.words[:HEADER_WORDS] = [1, 2, self.ns(0), 8, 6, 2, 12, 0, 0, 1, 16,
                                     self.ns(70), 0, 0]
        with self.seed.open("rb") as disk:
            for slot, sector in enumerate(SECTORS):
                request = (3 + slot) * BLOCK_BYTES
                response = (3 + DMA_CHAINS + slot) * BLOCK_BYTES
                struct.pack_into("<QIHH", self.queue, slot * 32,
                                 self.queue_pa + request, 16, 1, slot * 2 + 1)
                struct.pack_into("<QIHH", self.queue, slot * 32 + 16,
                                 self.queue_pa + response, TRANSFER + 1, 2, 0)
                struct.pack_into("<IIQ", self.queue, request, 0, 0, sector)
                disk.seek(sector * SECTOR)
                data = disk.read(TRANSFER)
                self.queue[response:response + TRANSFER] = data
                at = HEADER_WORDS + slot * CHAIN_WORDS
                self.words[at:at + CHAIN_WORDS] = [sector, slot, 1, *struct.unpack("<4Q", sha256(data).digest())]
        self.owner("open_writes", 1, 0, 0, 1, 1, 1 << 1, 0)
        self.owner("file_fsync", 1, 1, 1, 2, 2, 1 << 2, 1 << 2)
        self.owner("audit", 1, 1, 1, 3, 3, 1 << 3, 1 << 3)

    def ns(self, offset):
        return (self.start_window + offset) * WINDOW_NS + 1

    def owner(self, name, reads, writes, flushes, first, last, active, durable):
        at = HEADER_WORDS + len(SECTORS) * CHAIN_WORDS + OWNERS.index(name) * OWNER_WORDS
        self.words[at:at + OWNER_WORDS] = [reads, writes, flushes, self.ns(first), self.ns(last), active, durable]

    def verify(self, *, global_last_delta=0):
        total = len(SECTORS)
        latest = self.words[2]
        for i in range(len(OWNERS)):
            at = HEADER_WORDS + len(SECTORS) * CHAIN_WORDS + i * OWNER_WORDS
            reads, writes, flushes = self.words[at:at + 3]
            total += 2 * (reads + writes) + flushes
            latest = max(latest, self.words[at + 4])
        self.words[11] = latest + global_last_delta
        self.words[12:14] = [total, total]
        for off in (BLOCK_BYTES + 2, 2 * BLOCK_BYTES + 2):
            struct.pack_into("<H", self.queue, off, total)
        return verify_joint_io({"trace": struct.pack(f"<{TRACE_WORDS}Q", *self.words),
                                "queue": self.queue, "pa": self.queue_pa},
                               self.seed, 2, requalified_open=True)

    def test_valid_windows_and_capacity_boundary(self):
        self.assertEqual(self.verify()["status"], "PASS")
        self.owner("other", 2, 0, 0, 63, 64, 1 << 63, 0)
        self.assertEqual(self.verify()["operations"]["other"]["windows_with_io"], [83])
        self.owner("other", 1, 0, 0, 64, 64, 0, 0)
        self.assertEqual(self.verify()["operations"]["other"]["windows_with_io"], [])

    def test_rejects_impossible_or_missing_activity_windows(self):
        cases = (
            ("open_writes", 1, 0, 0, 1, 1, 1 << 4, 0),
            ("file_fsync", 1, 1, 1, 2, 2, 1 << 1, 1 << 1),
            ("audit", 1, 1, 1, 3, 3, 1 << 6, 1 << 6),
            ("open_writes", 1, 0, 0, 1, 1, 0, 0),
            ("other", 2, 0, 0, 1, 3, 1 << 2, 0),
            ("other", 2, 0, 0, 63, 64, 0, 0),
            ("other", 1, 0, 0, 64, 64, 1 << 63, 0),
        )
        original = self.words.copy()
        for case in cases:
            with self.subTest(case=case):
                self.words[:] = original
                self.owner(*case)
                with self.assertRaisesRegex(ValueError, "protected operation windows"):
                    self.verify()


    def test_rejects_impossible_operation_kinds(self):
        cases = (
            ("other", 1, 0, 1, 5, 6, (1 << 5) | (1 << 6), 0),
            ("other", 1, 0, 2, 5, 6, (1 << 5) | (1 << 6), 0),
            ("other", 0, 0, 2, 5, 6, (1 << 5) | (1 << 6), 1 << 5),
            ("other", 1, 0, 1, 62, 64, (1 << 62) | (1 << 63), 0),
            ("other", 1, 0, 0, 63, 64, 1 << 63, 0),
        )
        original = self.words.copy()
        for case in cases:
            with self.subTest(case=case):
                self.words[:] = original
                self.owner(*case)
                with self.assertRaises(ValueError):
                    self.verify()

    def test_rejects_inconsistent_exact_endpoints(self):
        with self.subTest(case="global LAST"):
            with self.assertRaises(ValueError):
                self.verify(global_last_delta=1)
        with self.subTest(case="single operation endpoints"):
            self.owner("other", 1, 0, 0, 5, 5, 1 << 5, 0)
            at = HEADER_WORDS + len(SECTORS) * CHAIN_WORDS
            self.words[at + 4] += 1
            with self.assertRaises(ValueError):
                self.verify()

    def test_valid_kind_and_truncation_controls(self):
        cases = (
            ("other", 0, 0, 2, 5, 6, (1 << 5) | (1 << 6), (1 << 5) | (1 << 6)),
            ("other", 1, 0, 1, 63, 64, 1 << 63, 0),
            ("other", 0, 0, 1, 64, 64, 0, 0),
            ("other", 1, 0, 2, 63, 65, 1 << 63, 1 << 63),
            ("other", 0, 0, 2, 63, 64, 1 << 63, 1 << 63),
        )
        for case in cases:
            with self.subTest(case=case):
                self.owner(*case)
                self.assertEqual(self.verify()["status"], "PASS")

if __name__ == "__main__":
    unittest.main()

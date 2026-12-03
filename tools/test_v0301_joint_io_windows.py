"""Joint I/O stopped-witness regression; does not issue native proof."""
import struct
import json
import os
import zlib
from types import SimpleNamespace
from unittest.mock import patch, Mock
import verify_v020_g1_joint_budget as joint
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

class JointTransportTests(unittest.TestCase):
    @staticmethod
    def frame(seq, text):
        payload = text.encode("ascii")
        body = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(payload), 1, seq) + payload
        return body + struct.pack("<I", zlib.crc32(body))

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.elf = self.root / "kernel.elf"
        self.elf.write_bytes(b"fixture-elf")
        self.identity = {k: "fixture-" + k for k in (
            "elf_sha256", "qemu_sha256", "patch_sha256", "signed_policy_sha256")}
        (self.root / "verification.json").write_text(json.dumps(self.identity))
        self.prefix = (self.frame(1, "V020_SEC_S_TRACE_FINAL a=1 b=2 c=3")
                       + self.frame(2, "V020_SIGNED_RESIDENT_EXIT a=11 b=1 c=0"))
        self.overrun = self.frame(3, "V020_SIGNED_RESIDENT_OVERRUN a=2 b=250001 c=250000")

    def replay(self, raw, downstream):
        (self.root / "serial.bin").write_bytes(raw)
        report = dict(self.identity)
        with patch.object(joint, "verify_captured", downstream):
            joint.replay_capture(SimpleNamespace(replay=self.root, elf=self.elf), report)
        return report

    def test_replay_rejects_every_truncated_terminal_fault_and_short_tail(self):
        for suffix in [self.overrun[:n] for n in range(1, len(self.overrun))] + [b"x", b"xx", b"xxx"]:
            with self.subTest(length=len(suffix)):
                downstream = Mock()
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    self.replay(self.prefix + suffix, downstream)
                downstream.assert_not_called()

    def test_replay_preserves_complete_terminal_fault_for_semantic_validation(self):
        downstream = Mock()
        report = self.replay(self.prefix + self.overrun, downstream)
        self.assertEqual(report["transport"], dict(frames=3, lost=0, corrupt=0, pending_bytes=0))
        self.assertIn("V020_SIGNED_RESIDENT_OVERRUN a=2 b=250001 c=250000", downstream.call_args.args[3])
        downstream = Mock()
        corrupt = self.overrun[:-1] + bytes([self.overrun[-1] ^ 1])
        for suffix in (corrupt, self.frame(4, "late")):
            with self.assertRaises(ValueError):
                self.replay(self.prefix + suffix, downstream)
        downstream.assert_not_called()

    def online(self, suffix, downstream, *, stopped=True, initial_suffix=b""):
        # Real host pipe. The mock QMP stop publishes the late bytes, so they
        # cannot be observed by the initial wait-for-terminal loop.
        reader, writer = os.pipe()
        report = {}
        qmp = Mock()
        qmp.deadline = None
        def command(name):
            if name == "stop":
                if suffix:
                    os.write(writer, suffix)
            elif name == "query-status":
                return {"running": not stopped, "status": "paused" if stopped else "running"}
            return {}
        qmp.execute.side_effect = command
        qmp.receive.return_value = {"QMP": {}}
        qmp.transcript = []
        try:
            os.write(writer, self.prefix + initial_suffix)
            with os.fdopen(reader, "rb", buffering=0) as stream:
                proc = SimpleNamespace(stdout=stream)
                args = SimpleNamespace(elf=self.elf, output=self.root, timeout=2)
                with patch.object(joint, "qemu_command", return_value=([], None)), \
                     patch.object(joint.subprocess, "Popen", return_value=proc), \
                     patch.object(joint, "connect_qmp", return_value=Mock()), \
                     patch.object(joint, "Qmp", return_value=qmp), \
                     patch.object(joint, "shutdown"), \
                     patch.object(joint, "verify_guest", downstream):
                    joint.run(args, self.root / "disk.raw", report)
        finally:
            os.close(writer)
        return report

    def test_online_rejects_late_and_initial_partial_frames(self):
        for cut in range(1, len(self.overrun)):
            with self.subTest(cut=cut):
                downstream = Mock()
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    self.online(self.overrun[:cut], downstream)
                downstream.assert_not_called()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.online(b"", Mock(), initial_suffix=self.overrun[:24])

    def test_online_drains_complete_late_frames_before_semantic_validation(self):
        downstream = Mock()
        report = self.online(self.overrun, downstream)
        self.assertEqual(report["transport"]["frames"], 3)
        self.assertEqual((self.root / "serial.bin").read_bytes(), self.prefix + self.overrun)
        self.assertIn("V020_SIGNED_RESIDENT_OVERRUN a=2 b=250001 c=250000", downstream.call_args.args[2])
        # No false rejection when the terminal stream ends on a frame boundary.
        report = self.online(b"", Mock())
        self.assertEqual(report["transport"]["frames"], 2)

    def test_online_must_confirm_guest_stopped_before_accepting_capture(self):
        downstream = Mock()
        with self.assertRaisesRegex(ValueError, "not stopped"):
            self.online(b"", downstream, stopped=False)
        downstream.assert_not_called()


if __name__ == "__main__":
    unittest.main()

"""Independent checker regressions for measured diagnostic CPU0 evidence."""

import struct
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from v0199_budget_trace import (
    HEADER, MAGIC, ROW, SEC_S_ROLE_TURNS, TRACE_BYTES, WINDOW, verify_sustained, verify_trace,
)
from v020_joint_resources import (
    BLOCK_BYTES, CHAIN_WORDS, DMA_CHAINS, HEADER_WORDS, OWNERS, OWNER_WORDS,
    QUEUE_BYTES, SECTOR, SECTORS, TRACE_WORDS, TRANSFER, WINDOW_NS, verify_joint_io,
)
from verify_v020_g1_joint_budget import shared_load_overlap
from verify_v020_sec_s import loaded_role_windows, saturated_windows


class BudgetTraceTests(unittest.TestCase):
    def setUp(self):
        self.start = WINDOW - 400_000
        controller = 3 | (3 << 8) | (1 << 16) | (1 << 32)
        self.rows = [
            (WINDOW - 300_000, 1_100, 0, 0, 0, WINDOW - 300_016),
            (WINDOW - 1, 1_600, 250_000, WINDOW, controller, WINDOW - 16),
            (2 * WINDOW + 20, 2_100, 0, 0, 0, 2 * WINDOW + 4),
            (2 * WINDOW + 400, 2_200, 2_000_000, 2 * WINDOW + 50_000_020, 5, 2 * WINDOW + 384),
        ]
        self.summary = [1_200, 1_200, 1_100, 1, self.start, self.rows[-1][0], 0, 0, 500, 600, 100, 0]

    def evidence(self, version=3):
        raw = bytearray(TRACE_BYTES)
        HEADER.pack_into(raw, 0, MAGIC, version, len(self.rows), self.start, 1_000, self.start - 16)
        for index, row in enumerate(self.rows):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        return raw

    def test_boundary_stop_and_gap_crossing_debit_once(self):
        result = verify_trace(self.evidence(), self.summary, recovery_slices=(1, 100))
        self.assertEqual(result["budget_intervals_replayed"], 4)
        self.assertEqual(result["budget_grants_replayed"], 2)
        self.assertEqual(result["budget_max_window_upper_ns"], 1_100)

    def test_boot_coordination_matches_the_sealed_trace_prefix(self):
        boundary = (1, self.rows[0][0], 100)
        result = verify_trace(self.evidence(version=4), self.summary, boot_accounting=boundary)
        self.assertEqual(result["early_boot_coordination_intervals"], 1)
        self.assertEqual(result["early_boot_coordination_cpu_ns"], 100)
        with self.assertRaisesRegex(ValueError, "early boot accounting"):
            verify_trace(self.evidence(version=4), self.summary)
        with self.assertRaisesRegex(ValueError, "early boot accounting"):
            verify_trace(self.evidence(), self.summary, boot_accounting=boundary)
        with self.assertRaisesRegex(ValueError, "early boot debit differs"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(1, self.rows[0][0], 99))
        with self.assertRaisesRegex(ValueError, "role grant during early boot"):
            verify_trace(self.evidence(version=4), self.summary,
                         boot_accounting=(2, self.rows[1][0], 600))

    def test_grant_must_precede_deadline_and_have_enough_credit(self):
        end, counter, _, deadline, scope, lower = self.rows[1]
        self.rows[1] = end, counter, 310_000, deadline, scope, lower
        with self.assertRaisesRegex(ValueError, "grant expiry, window, or measured quota"):
            verify_trace(self.evidence(), self.summary)

    def test_credit_of_both_gap_endpoint_windows_is_checked(self):
        self.start = WINDOW - 50_000_000
        self.rows = [(WINDOW - 600_010, 1_601_000, 0, 0, 0, WINDOW - 600_026),
                     (WINDOW + 20, 2_101_000, 0, 0, 0, WINDOW + 4)]
        with self.assertRaisesRegex(ValueError, "EL1 coordination sublimit"):
            verify_trace(self.evidence(), self.summary)

    def test_balanced_but_forged_summary_cannot_reclassify_cpu_time(self):
        self.summary[-2] -= 50
        self.summary[-3] += 50
        with self.assertRaisesRegex(ValueError, "does not conserve"):
            verify_trace(self.evidence(), self.summary)

    def test_balanced_trace_cannot_charge_more_cpu_than_wall_brackets_allow(self):
        end, _, quota, deadline, scope, lower = self.rows[-1]
        self.rows[-1] = end, 2_600, quota, deadline, scope, lower
        self.summary[0:2] = [1_600, 1_600]
        self.summary[-2] = 500
        with self.assertRaisesRegex(ValueError, "CPU0 execution exceeds wall-clock bounds"):
            verify_trace(self.evidence(), self.summary, recovery_slices=(1, 500))

    def test_counter_rollback_and_wrong_role_class_are_rejected(self):
        end, counter, quota, deadline, scope, lower = self.rows[1]
        self.rows[1] = end, counter, quota, deadline, scope ^ (2 << 8), lower
        with self.assertRaisesRegex(ValueError, "incorrect role grant class"):
            verify_trace(self.evidence(), self.summary)
        self.rows[1] = end, 999, quota, deadline, scope, lower
        with self.assertRaisesRegex(ValueError, "regressed CPU0"):
            verify_trace(self.evidence(), self.summary)

    def test_boundary_ambiguous_sample_and_wrong_recovery_grant_are_rejected(self):
        crossing = self.rows[2]
        self.rows[2] = (*crossing[:5], 2 * WINDOW - 1)
        with self.assertRaisesRegex(ValueError, "sample straddles a window"):
            verify_trace(self.evidence(), self.summary)
        self.rows[2] = crossing
        with self.assertRaisesRegex(ValueError, "recovery slices differ"):
            verify_trace(self.evidence(), self.summary, recovery_slices=(1, 99))
        end, tick, _, deadline, scope, lower = self.rows[-1]
        self.rows[-1] = (end, tick, 8_000_000, deadline, scope, lower)
        with self.assertRaisesRegex(ValueError, "incorrect EL1 prepayment"):
            verify_trace(self.evidence(), self.summary)

    def test_sustained_window_claim_requires_all_native_role_admissions(self):
        raw = bytearray(TRACE_BYTES)
        trace = []
        windows = []
        tick = 10_000
        for window in range(2, 10):
            start = window * WINDOW + 32
            trace.append((start, tick, 0, 0, 0, start - 16))
            begin = len(trace)
            for actor in (1, 2, 2, 2, 2, 3, 4, 5, 6, 7, 8):
                start += 1_000
                tick += 100
                trace.append((start, tick, 0, 0, (2 << 32) | (actor << 8) | 4, start - 16))
            serviced = 255 ^ (1 << (2 + window % 2))
            windows.append((window, begin, len(trace), serviced, 3, 4))
        trace.append((10 * WINDOW + 32, tick, 0, 0, 0, 10 * WINDOW + 16))
        HEADER.pack_into(raw, 0, MAGIC, 4, len(trace), WINDOW + 32, 10_000, WINDOW + 16)
        for index, row in enumerate(trace):
            ROW.pack_into(raw, HEADER.size + index * ROW.size, *row)
        result = verify_sustained(raw, windows)
        self.assertEqual(result["sustained_windows"], 8)
        self.assertEqual(result["sustained_slot_refusals"], 16)
        self.assertEqual(result["sustained_role_grants"], [8, 32, 8, 8, 8, 8, 8, 8])
        self.assertEqual(result["sustained_role_calls_mask_by_window"], [251, 247] * 4)
        missing_publisher = [(window, begin, end, mask & ~(1 << 3), refused, reads)
                             for window, begin, end, mask, refused, reads in windows]
        with self.assertRaisesRegex(ValueError, "missing sustained decision or publisher syscall"):
            verify_sustained(raw, missing_publisher)
        last = windows[0][2] - 1
        struct.pack_into("<Q", raw, HEADER.size + last * ROW.size + 32, (2 << 32) | (7 << 8) | 4)
        with self.assertRaisesRegex(ValueError, "missing sustained role grant"):
            verify_sustained(raw, windows)

    def test_joint_load_requires_same_window_evidence_and_replays_recovery_gap(self):
        complete = [window for window in range(10, 29) if window != 18]
        replay = {"budget_complete_eight_role_windows": complete,
                  "budget_window_replay": [
                      {"window": window, "upper_ns": 40_000_000,
                       "role_cpu_ns": [23_000_000, 6_000_000], "role_returned_turns": SEC_S_ROLE_TURNS}
                      for window in complete
                  ]}
        audit = {"holds": [15, 16, 17, 18], "drains": [20, 21],
                 "first_read_ns": 15 * WINDOW, "first_ack_ns": 19 * WINDOW + 10}
        io = {"open_writes": {"windows_with_io": [16]},
              "file_fsync": {"windows_with_io": [17, 18, 19], "last_ns": 19 * WINDOW + 9},
              "audit": {"windows_with_flush": [20]}}
        d01 = {16, 17, 18, 19, 20, 21}
        loaded = list(loaded_role_windows(replay))
        overlap = shared_load_overlap(loaded, audit, io, d01)
        self.assertTrue(all(overlap.values()))
        self.assertEqual(overlap["fsync_with_full_audit_and_held_dma"], [17])
        self.assertEqual([row["window"] for row in saturated_windows(replay)], list(range(10, 18)))
        d01.remove(20)
        self.assertEqual(shared_load_overlap(loaded, audit, io, d01)["audit_drain_with_d01_and_held_dma"], [])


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

    def verify(self):
        total = len(SECTORS)
        for i in range(len(OWNERS)):
            at = HEADER_WORDS + len(SECTORS) * CHAIN_WORDS + i * OWNER_WORDS
            reads, writes, flushes = self.words[at:at + 3]
            total += 2 * (reads + writes) + flushes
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


if __name__ == "__main__":
    unittest.main()

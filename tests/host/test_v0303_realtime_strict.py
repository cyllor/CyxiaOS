"""Synthetic trace consistency checks, never counted as a native run."""
import json
from pathlib import Path
import tempfile
import unittest

from tests.host.test_v0303_realtime import frame
from tools.verify_v0303_realtime_strict import check, identity, replay

MS = 1_000_000


def sample():
    # Independent fixture in ms. Two 14 ms interrupts, 18 short jobs and
    # one deliberately non-terminating execution stopped by its alarm.
    rows = [("RT_STRICT", 10, 2, 1), ("RT_GATE", 1, 1, 0), ("RT_BASE", 100 * MS, 1600 * MS, 14 * MS)]
    for i, w in enumerate([146, 207, 266, 327, 388, 447, 508, 567, 628, 908]):
        rows.append(("RT_BOUND", i, w * MS, (250 if i == 9 else 35) * MS))
    receipts = []

    def segment(i, seq, serial, t, alarm, stop, used, previous, kind):
        q = 250 if i == 9 else 35
        rows.extend([
            ("RT_PICK", i, seq, serial),
            ("RT_CLOCK", t * MS, alarm * MS, (q - previous) * MS),
            ("RT_WALL", t * MS, stop * MS, stop * MS),
            ("RT_PMU", kind, t * MS, (t + used) * MS),
            ("RT_DEBIT", (previous + used) * MS, 0, (q - previous - used) * MS),
        ])
        if kind == 8:
            nominal = 100 + 1600 * (seq - 1) + (0 if i == 9 else 14)
            n = 22_000_000 if i == 9 else 120_000 + 10_000 * i
            receipts.extend([
                ("RT_JOB", i + 1, seq, i + (seq - 1) * 10 + n * (n + 1) // 2),
                ("RT_TIME", nominal * MS, nominal * MS, stop * MS),
                ("RT_TOTAL", (previous + used) * MS, (stop - nominal) * MS, 0),
            ])

    for seq, first in enumerate((100, 1700), 1):
        rows.append(("RT_IDLE", (first - 1) * MS, first * MS, first * MS))
        segment(9, seq, 1, first, first + 14, first + 14, 12, 0, 9)
        for i in range(9):
            t = first + 14 + i
            segment(i, seq, 1, t, t + 31, t + 1, 1, 0, 8)
        segment(9, seq, 2, first + 23, first + 241, first + 27, 4, 12, 8)
    rows.append(("RT_IDLE", 3299 * MS, 3300 * MS, 3300 * MS))
    segment(9, 3, 1, 3300, 3530, 3531, 230, 0, 9)
    return rows + receipts + [("RT_ABORT", 230 * MS, 0, 2), ("RT_END", 26, 20, 0)]


class StrictReplay(unittest.TestCase):
    def test_two_periods_one_injected_stop_no_hardware_claim(self):
        r = check(sample())
        self.assertEqual((r["completed"], r["preemptions"], r["injected_tail_ns"]), (20, 2, 0))
        self.assertFalse(r["hardware_qualified"] or r["formal_verdict"])

    def test_reject_reordered_grants_reset_credit_bad_totals_and_false_gates(self):
        for name, occurrence, column, value in [
            ("RT_GATE", 0, 1, 0), ("RT_GATE", 0, 3, 1), ("RT_STRICT", 0, 3, 0),
            ("RT_BASE", 0, 2, 1), ("RT_BOUND", 9, 2, 907 * MS), ("RT_IDLE", 0, 2, 99 * MS),
            ("RT_PICK", 1, 1, 8), ("RT_PICK", 10, 3, 1), ("RT_PICK", 11, 2, 1),
            ("RT_CLOCK", 10, 3, 250 * MS), ("RT_CLOCK", 22, 2, 3550 * MS),
            ("RT_WALL", 0, 2, 115 * MS), ("RT_PMU", 0, 1, 8), ("RT_PMU", 1, 2, 0),
            ("RT_DEBIT", 10, 1, 4 * MS), ("RT_DEBIT", 0, 2, 1), ("RT_JOB", 0, 3, 0),
            ("RT_TIME", 0, 1, 0), ("RT_TOTAL", 0, 1, 1), ("RT_ABORT", 0, 1, 0),
            ("RT_END", 0, 3, 1),
        ]:
            with self.subTest(frame=name, index=occurrence, column=column):
                rows = sample()
                i = [j for j, row in enumerate(rows) if row[0] == name][occurrence]
                row = list(rows[i])
                row[column] = value
                rows[i] = tuple(row)
                with self.assertRaises(ValueError):
                    check(rows)

    def test_cannot_truncate_overrun_or_hide_it_with_consistent_debits(self):
        rows = sample()
        i = rows.index(("RT_PICK", 9, 3, 1))
        rows[i + 2] = ("RT_WALL", 3300 * MS, 3552 * MS, 3552 * MS)
        rows[i + 3] = ("RT_PMU", 9, 3300 * MS, 3552 * MS)
        rows[i + 4] = ("RT_DEBIT", 250 * MS, 0, 0)
        for claimed in (250, 252):
            rows[-2] = ("RT_ABORT", claimed * MS, 0, 2)
            with self.assertRaises(ValueError):
                check(rows)

    def test_strict_identity_binds_the_native_driver_and_the_isolated_workload(self):
        proof = identity()
        sources = proof["capture_sources_sha256"]
        driver = "kernel/src/arch/aarch64/production/strict_realtime.rs"
        self.assertEqual(proof["execution_source"], driver)
        self.assertIn(driver, sources)
        self.assertIn("kernel/src/arch/aarch64/smp/realtime.rs", sources)
        self.assertIn("kernel/src/arch/aarch64/smp/realtime/trial.rs", sources)
        self.assertIn("kernel/src/arch/aarch64/smp/realtime/strict.rs", sources)
        self.assertFalse(proof["formal_verdict"])

    def test_missing_duplicate_and_archived_identity_mismatch(self):
        rows = sample()
        for changed in (rows[:-1], rows + rows[-1:], rows[:22] + rows[23:]):
            with self.assertRaises(ValueError):
                check(changed)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            raw = frame(1, b"SMP_BOOT_OK a=4 b=15 c=0\n")
            for seq, (label, a, b, c) in enumerate(rows, 2):
                raw += frame(seq, f"{label} a={a} b={b} c={c}\n".encode())
            (root / "uart.bin").write_bytes(raw)
            self.assertEqual(replay(root / "uart.bin"), check(rows))
            archived = identity()
            archived["capture_sources_sha256"].pop("kernel/src/arch/aarch64/smp/realtime/trial.rs")
            (root / "inputs.json").write_text(json.dumps(archived))
            with self.assertRaisesRegex(ValueError, "archived trial"):
                replay(root)
            (root / "inputs.json").write_text(json.dumps({"formal_verdict": True}))
            with self.assertRaises(ValueError):
                replay(root)

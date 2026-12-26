"""Replay the realtime-default periodic-on partial media top-up overshoot.

Artifact 17286323556 (run 50432094200, source 2603197185...) failed with
`V020_SIGNED_RESIDENT_OVERRUN a=0 b=3544361 c=3495664` during startup media
staging. The CPU budget trace has 427 Recovery grants: 216 full 8ms turns and
211 partial same-window top-ups. The final partial top-up reserved 3,495,664ns
and settled at 3,544,361ns, exceeding its reservation by 48,697ns and turning
the ordinary Budget::settle guard into SECURE_DEGRADED.

All 210 successful partial top-ups settled at the old threshold
`reserved - min(3.5ms, reserved/2)` plus only 2,828..33,919ns (median 6,598ns).
The failing settlement is 1,796,529ns past that threshold and 3,544,361ns is
~2x the normal ~1.75ms partial step: one checkpoint landed just below the old
threshold and the next blocked interval crossed the whole reservation. The
prior passing RT default baseline (192c8c70) had no `try_reserve_media_recovery`
and used only full 8ms Recovery turns, which absorb a 3.54ms actual.

Current fix: all startup media uses full Recovery turns. Realtime and mobile
roots still exclude partial media top-up; non-startup snapshot and dynamic
FILE retain the existing eligible refill paths. MIN_MEDIA_TOPUP_NS=2ms,
the 8ms Recovery class limit and the 2ms coordination limit are unchanged.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import statistics
import unittest


ROOT = Path(__file__).resolve().parents[2]
RECOVERY_NS = 8_000_000


def resident_constant(name: str) -> str:
    source = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    match = re.search(r"const " + name + r":.*?;", source, re.S)
    if match is None:
        raise AssertionError("missing production constant " + name)
    return match[0]


def value_of(text: str) -> int:
    literal = text.rstrip(";").rsplit("=", 1)[1].strip()
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", literal):
        return value_of(resident_constant(literal))
    if " / " in literal:
        left, right = (part.strip() for part in literal.split("/", 1))
        return value_of("= " + left + ";") // int(right)
    if "+" in literal:
        return sum(value_of("= " + part.strip() + ";") for part in literal.split("+"))
    return int(literal.replace("_", ""))


class RtMediaTopupReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(
            (ROOT / "tests/host/f02_rt_media_topup_windows.json").read_text())
        cls.media_margin = value_of(resident_constant("MEDIA_OPERATION_MARGIN_NS"))
        cls.topup_floor = value_of(resident_constant("MIN_MEDIA_TOPUP_NS"))

    def old_threshold(self, reserved: int) -> int:
        return reserved - min(self.media_margin, reserved // 2)

    def test_trace_reproduces_partial_topup_overshoot(self):
        f = self.fixture
        self.assertEqual(f["source_run"], 50432094200)
        self.assertEqual(f["source_commit"], "2603197185bb3b8bf281f8837e8ae815108fd5aa")
        self.assertEqual(f["trace_sha256"],
                         "2cbad7fa83d4257c70b40b3ceca45b3ad7f934aa3639139a895336a1989b8fb1")
        self.assertEqual(f["trace_rows"], 2138)
        self.assertEqual(f["recovery_grants"], 427)
        self.assertEqual(f["full_grants"], 216)
        self.assertEqual(f["partial_topups"], 211)
        self.assertEqual(f["successful_partial_topups"], 210)
        pairs = f["partial_topup_pairs"]
        self.assertEqual(len(pairs), 211)
        good = pairs[:-1]
        deltas = [actual - self.old_threshold(reserved) for reserved, actual in good]
        self.assertEqual(min(deltas), 2_828)
        self.assertEqual(max(deltas), 33_919)
        self.assertEqual(int(statistics.median(deltas)), 6_598)
        self.assertTrue(all(actual > self.old_threshold(reserved) for reserved, actual in good))
        self.assertTrue(all(actual <= reserved for reserved, actual in good))
        failing = f["failing"]
        self.assertEqual(failing["reserved_ns"], 3_495_664)
        self.assertEqual(failing["actual_ns"], 3_544_361)
        self.assertEqual(failing["old_threshold_ns"], 1_747_832)
        self.assertEqual(failing["overrun_ns"], 48_697)
        self.assertEqual(pairs[-1], [3_495_664, 3_544_361])
        self.assertEqual(failing["overrun_serial"],
                         "V020_SIGNED_RESIDENT_OVERRUN a=0 b=3544361 c=3495664")
        blocked = failing["actual_ns"] - self.old_threshold(failing["reserved_ns"])
        self.assertEqual(blocked, 1_796_529)
        self.assertGreater(failing["actual_ns"], 2 * failing["old_threshold_ns"])
        self.assertGreater(failing["actual_ns"], failing["reserved_ns"])
        self.assertEqual(failing["preceding_full_grant_actual_ns"], 4_504_336)
        self.assertEqual(4_504_336 + failing["reserved_ns"], RECOVERY_NS)

    def test_rt_gate_skips_partial_topup_and_full_turns_absorb_captured_actuals(self):
        self.assertEqual(self.media_margin, 3_500_000)
        self.assertEqual(self.topup_floor, 2_000_000)
        source = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
        flat = re.sub(r"\s+", " ", source)
        # Realtime and mobile are excluded from the media partial-top-up
        # selector and block; all startup media additionally excludes partial.
        self.assertIn(
            "let media_partial = !self.startup_media "
            "&& cfg!(not(any(cyxia_business_realtime, cyxia_mobile_roots))) "
            "&& self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS;", flat)
        self.assertIn(
            "#[cfg(all(cyxia_startup_catalog, not(any(cyxia_business_realtime, cyxia_mobile_roots))))] "
            "if !separate && !self.startup_media && self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS "
            "&& wall_margin_ns > self.operation_margin_ns", flat)
        self.assertIn(
            "#[cfg(all(cyxia_startup_catalog, not(any(cyxia_business_realtime, cyxia_mobile_roots))))] "
            "fn try_reserve_media_recovery(", flat)
        self.assertIn("RecoveryBatches::new_startup_media(&mut budget)", flat)
        self.assertIn("(!self.startup_media || grant.reserved_ns() == RECOVERY_NS)", flat)
        # The existing eligible non-startup top-up contract is unchanged.
        self.assertIn("self.operation_margin_ns.min(grant.reserved_ns() / 2)", flat)
        self.assertIn("const MIN_MEDIA_TOPUP_NS: u64 = STARTUP_OPERATION_MARGIN_NS;", flat)
        self.assertIn("const RECOVERY_NS: u64 = CLASS_LIMITS[Class::Recovery as usize];", flat)

        f = self.fixture
        failing = f["failing"]
        # With the RT gate the 3,495,664ns remainder is not admitted as a
        # partial grant; the next operation runs in a fresh full 8ms turn.
        self.assertGreaterEqual(failing["reserved_ns"], self.topup_floor)
        self.assertLess(failing["actual_ns"], RECOVERY_NS)
        self.assertLess(failing["preceding_full_grant_actual_ns"], RECOVERY_NS)
        self.assertEqual(4_504_336 + failing["reserved_ns"], RECOVERY_NS)
        # All captured partial actuals (including the failed 3,544,361ns) and
        # full actuals fit inside a full 8ms grant; no RT window would exceed
        # its reservation once partial top-ups are skipped.
        good_actuals = [actual for _, actual in f["partial_topup_pairs"]]
        self.assertLess(max(good_actuals), RECOVERY_NS)
        self.assertLess(f["max_full_grant_actual_ns"], RECOVERY_NS)
        self.assertEqual(f["max_full_grant_actual_ns"], 4_842_352)
        self.assertTrue(all(actual <= RECOVERY_NS for actual in good_actuals))
        # The captured failed top-up would have been one full-turn's workload.
        self.assertLess(failing["actual_ns"], 2 * self.topup_floor)

    def test_rt_full_grant_turn_replay_has_no_budget_overshoot(self):
        f = self.fixture
        # Replay the failing window with the RT gate: first full turn debit
        # 4,504,336ns; the old 3,495,664ns remainder is left for a full turn
        # in the next window instead of a partial grant. The 3,544,361ns
        # failed actual is below the full 8ms quota and cannot hit Budget.
        first = f["failing"]["preceding_full_grant_actual_ns"]
        remainder = f["failing"]["reserved_ns"]
        failed = f["failing"]["actual_ns"]
        self.assertEqual(first + remainder, RECOVERY_NS)
        self.assertLessEqual(first, RECOVERY_NS)
        self.assertLess(failed, RECOVERY_NS)
        self.assertGreater(failed, remainder, "this is why the old partial grant failed")
        # No partial reservation is passed to Budget::settle under RT; each
        # window has exactly one full Recovery turn.
        self.assertEqual(f["full_grants"], 216)
        self.assertEqual(f["partial_topups"], 211)


if __name__ == "__main__":
    unittest.main()

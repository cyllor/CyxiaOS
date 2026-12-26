"""Replay the captured runtime-fork-vm startup-media Recovery turn evidence.

The fixture contains the observed CPU0 first-turn actual debits for the 585
full 100ms windows of run 50297769930's runtime-fork-vm failure (window 0's
trace origin predates the retained prefix and is excluded; the trace had 586
windows in total and saturated its 4096-row ring). The old scheduler admitted
one 8ms-quota Recovery turn per window and stopped at the 4.5ms CPU checkpoint
(8ms quota minus the 3.5ms media operation margin). No same-window remainder
was reclaimed, so 586 windows elapsed before the 60s guest deadline while the
startup media zero scan was still running.

This is a deterministic arithmetic replay of the production admission rule
against captured turn costs, not a new workload claim. The production Rust
branches themselves are exercised by tests/host/test_signed_runtime_recovery.py.
The captured top-up arithmetic is historical, not a current boot-latency claim.
Current boot media uses a full Recovery grant in all profiles; non-startup
snapshot media keeps its measured top-up path. Dynamic FILE keeps its STARTUP
margin and 4ms try_reserve_runtime_recovery floor.
"""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
WINDOW_NS = 100_000_000
RECOVERY_NS = 8_000_000


def resident_constant(name: str) -> str:
    source = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    match = re.search(r"const " + name + r":.*?;", source, re.S)
    if match is None:
        raise AssertionError("missing production constant " + name)
    return match[0]


def value_of(text: str) -> int:
    literal = text.rstrip(";").rsplit("=", 1)[1].strip()
    if "STARTUP_OPERATION_MARGIN_NS" in literal:
        return int(re.search(r"= ([0-9_]+);",
                             resident_constant("STARTUP_OPERATION_MARGIN_NS"))[1].replace("_", ""))
    return int(literal.replace("_", ""))


class ForkVmMediaRecoveryReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(
            (ROOT / "tests/host/f02_runtime_fork_vm_recovery_windows.json").read_text())
        cls.media_margin = int(re.search(r"= ([0-9_]+);",
                                         resident_constant("MEDIA_OPERATION_MARGIN_NS"))[1].replace("_", ""))
        cls.topup_floor = value_of(resident_constant("MIN_MEDIA_TOPUP_NS"))

    def test_captured_evidence_shape_and_provenance(self):
        fixture = self.fixture
        acts = fixture["first_turn_actual_ns"]
        self.assertEqual(fixture["source_run"], 50297769930)
        self.assertEqual(fixture["job"], "native-executors (runtime-fork-vm)")
        self.assertEqual(fixture["deadline_seconds"], 60.0)
        self.assertEqual(fixture["trace_rows_capacity"], 4096)
        self.assertEqual(fixture["rows"], 4096)
        self.assertEqual(fixture["trace_sha256"],
                         "7b466e02ea88998505e548d3179f50a037b898979466526c649811acf5420b9b")
        self.assertEqual(fixture["windows_with_one_full_grant"], 585)
        self.assertEqual(fixture["all_windows_observed"], 586)
        self.assertEqual(len(acts), 585)
        self.assertEqual(sum(acts), 2_627_134_024)
        self.assertTrue(all(0 < actual < RECOVERY_NS for actual in acts))
        # 576 of 585 windows settle at the 4.5ms media checkpoint threshold;
        # the rest are the slower early scan batches that were already split.
        self.assertEqual(sum(1 for actual in acts if 4_500_000 <= actual < 4_600_000), 576)
        self.assertEqual(sum(1 for actual in acts if actual >= 5_000_000), 3)
        self.assertEqual(sum(1 for actual in acts if actual < 2_000_000), 5)
        self.assertEqual(len(Counter(actual // 100_000 for actual in acts)), 7)

    def test_old_rule_replays_the_586_window_stall(self):
        acts = self.fixture["first_turn_actual_ns"]
        # One 8ms-quota Recovery turn per window, stopped at 8ms - 3.5ms.
        old_windows = len(acts) + 1  # plus the trace-origin window
        self.assertEqual(old_windows, 586)
        self.assertEqual(old_windows, self.fixture["all_windows_observed"])
        elapsed = old_windows * WINDOW_NS
        self.assertEqual(elapsed, 58_600_000_000)
        self.assertLess(elapsed, 60_000_000_000)
        self.assertGreater(elapsed, 58_000_000_000)
        # The deadline elapsed while the media scan was still running: every
        # captured turn stayed below 8ms, so the old rule never reclaimed the
        # 3.5ms remainder and could not finish inside 60s.
        measured = sum(acts) / len(acts)
        self.assertAlmostEqual(measured, 4_490_827.39, places=1)
        self.assertLess(measured, self.media_margin + 1_000_000)
        self.assertLess(sum(acts), RECOVERY_NS * old_windows)

    def test_historical_media_topup_replay_fits_the_unchanged_deadline(self):
        acts = self.fixture["first_turn_actual_ns"]
        self.assertEqual(self.media_margin, 3_500_000)
        self.assertEqual(self.topup_floor, 2_000_000)
        self.assertEqual(self.topup_floor, value_of(
            resident_constant("STARTUP_OPERATION_MARGIN_NS")))

        def capacity(first_actual: int) -> int:
            """Same-window remainder top-up replay (production next_operation)."""
            remaining = RECOVERY_NS - first_actual
            while remaining >= self.topup_floor:
                margin = min(self.media_margin, remaining // 2)
                work = remaining - margin
                if work <= 0:
                    break
                remaining -= work
            return RECOVERY_NS - remaining

        capacities = [capacity(actual) for actual in acts]
        self.assertTrue(all(first <= cap <= RECOVERY_NS
                            for first, cap in zip(acts, capacities)))
        self.assertEqual(min(capacities), 6_005_076)
        self.assertEqual(max(capacities), 6_483_725)
        self.assertAlmostEqual(sum(capacities) / len(capacities), 6_255_813.09, places=1)

        total_work = sum(acts)
        used = 0
        windows = 0
        for cap in capacities:
            used += cap
            windows += 1
            if used >= total_work:
                break
        self.assertEqual(windows, 420)
        self.assertLessEqual(windows * WINDOW_NS, 45_000_000_000)
        self.assertLess(windows * WINDOW_NS, self.fixture["deadline_seconds"] * 1_000_000_000 - 10_000_000_000)
        self.assertLess(windows, self.fixture["all_windows_observed"] * 3 // 4)
        # Every top-up is funded from the same 8ms Recovery class limit; the
        # replay never assumes extra quota or coordination credit.
        self.assertTrue(all(cap <= RECOVERY_NS for cap in capacities))

    def test_production_media_topup_branch_is_present(self):
        source = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
        flat = re.sub(r"\s+", " ", source)
        self.assertIn("fn try_reserve_media_recovery(", flat)
        self.assertIn("try_reserve_media_recovery(start.wall / WINDOW_NS)?", flat)
        self.assertIn("self.operation_margin_ns.min(grant.reserved_ns() / 2)", flat)
        self.assertIn("const MIN_MEDIA_TOPUP_NS: u64 = STARTUP_OPERATION_MARGIN_NS;", flat)
        # The unchanged limits remain visible in production.
        self.assertIn("const MEDIA_OPERATION_MARGIN_NS: u64 = 3_500_000;", flat)
        self.assertIn("const RECOVERY_NS: u64 = CLASS_LIMITS[Class::Recovery as usize];", flat)

    def test_dynamic_build_boot_media_excludes_partial_and_runtime_retains_topup(self):
        source = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
        flat = re.sub(r"\s+", " ", source)
        # All boot media wait for a full grant. Non-startup media still
        # shares the runtime margin selector and existing refill gate.
        eligible = "not(any(cyxia_business_realtime, cyxia_mobile_roots))"
        self.assertIn(
            f"let media_partial = !self.startup_media && cfg!({eligible}) "
            "&& self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS;", flat)
        self.assertIn(
            f"#[cfg(all(cyxia_startup_catalog, {eligible}))] if !separate "
            "&& !self.startup_media && self.operation_margin_ns == MEDIA_OPERATION_MARGIN_NS "
            "&& wall_margin_ns > self.operation_margin_ns", flat)
        self.assertIn(
            f"#[cfg(all(cyxia_startup_catalog, {eligible}))] fn try_reserve_media_recovery(", flat)
        self.assertIn("try_reserve_media_recovery(start.wall / WINDOW_NS)?", flat)
        self.assertIn("RecoveryBatches::new_startup_media(&mut budget)", flat)
        self.assertIn("(!self.startup_media || grant.reserved_ns() == RECOVERY_NS)", flat)
        # The old exclusion of (cyxia_file_read_client && dynamic) remains only
        # on the runtime Recovery election gate, not on snapshot media top-up.
        exclusion = 'not(all(cyxia_file_read_client, feature = "v0303-dynamic-runtime-trial"))'
        self.assertEqual(flat.count(exclusion), 1)
        self.assertLess(flat.index(exclusion), flat.index("let recovery_ready = true;"))
        # Dynamic FILE retains its own STARTUP margin and 4ms top-up path.
        self.assertIn("fn try_reserve_runtime_recovery(", flat)
        self.assertIn("try_reserve_runtime_recovery(start.wall / WINDOW_NS)?", flat)
        self.assertIn("const MIN_FILE_RECOVERY_NS: u64 = 2 * STARTUP_OPERATION_MARGIN_NS;", flat)

    def test_historical_dynamic_replay_has_the_same_captured_topup_capacity(self):
        # Historical arithmetic is retained for the top-up path, not evidence
        # of current boot timing. The production Rust tests in
        # tests/host/test_signed_runtime_recovery.py replay the same media
        # branch (Four new dynamic cases: half-wall, CPU-limited, 2ms floor,
        # and the FILE margin/4ms floor control).
        acts = self.fixture["first_turn_actual_ns"]
        def capacity(first_actual: int) -> int:
            remaining = RECOVERY_NS - first_actual
            while remaining >= self.topup_floor:
                margin = min(self.media_margin, remaining // 2)
                work = remaining - margin
                if work <= 0:
                    break
                remaining -= work
            return RECOVERY_NS - remaining
        capacities = [capacity(actual) for actual in acts]
        self.assertAlmostEqual(sum(capacities) / len(capacities), 6_255_813.09, places=1)
        used = windows = 0
        for cap in capacities:
            used += cap
            windows += 1
            if used >= sum(acts):
                break
        self.assertEqual(windows, 420)
        self.assertLessEqual(windows * WINDOW_NS, 45_000_000_000)


if __name__ == "__main__":
    unittest.main()

"""Deterministic replay of the captured Linux-process trial window-207 overrun.

Run 50432094166 (PR head fcbf724f, CI merge commit 2603197185bb3b8bf281f8837e8ae815108fd5aa)
failed with V020_SIGNED_RESIDENT_COORD_OVERRUN after the first L06 console-headroom
fix. The adjacent ``tests/host/f02_linux_trial_coord_window207.json`` fixture holds
the exact CPU0 accounting event order decoded from the raw unsealed
``failure-cpu0-budget-trace.bin`` retained by that artifact. This module replays
the fixture on the real ``Cpu0BudgetLedger`` and the real ``console_turn_quota``
extracted from the current production source.

The L06 adaptive follow-up (f59bb5a9) changed the API to
``console_turn_quota(ledger, now, gap_high_water_ns)``: a completed-window EL1
gap high-water replaces the fixed three-quarter reserve when it is larger.
This module therefore keeps two clearly separated models:

1. LEGACY / NEGATIVE BASELINE: ``replay_window(events, guarded, high_water=0)``
   is the first L06 fixed-3/4-headroom rule (and ``guarded=False`` is the older
   fixed 1 ms console rule). On this captured window both admit the console
   turn and overrun: gap 1,680,970 + console actual 323,151 = 2,004,121 ns,
   which reproduces serial ``a=5517 b=20784661616 c=0``.
2. CURRENT ADAPTIVE PRODUCTION: with the captured window-206 gap high-water
   1,847,991 ns the third argument yields a quota of only 43,380 ns at the
   captured 108,629 ns spend. That is below MIN_CONSOLE_TURN_NS=125,000, so the
   console turn defers and gap-only spend 1,680,970 ns stays inside the
   unchanged 2,000,000 ns limit.

The captured console actual 323,151 ns is above the old optimistic
``quota - quota/4`` = 293,529 ns checkpoint bound (still inside the 391,371 ns
quota): an indivisible UART / settlement tail. The shared harness now settles
``min(captured actual, quota)``; replaying the clipped bound would hide the
legacy overrun (1,974,499 ns).

Replay evidence only. These tests make no native timing or PASS verdict claim;
the raw trace is explicitly non-authoritative diagnostic evidence.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_console_retry import source_program


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
FIXTURE = Path(__file__).with_name("f02_linux_trial_coord_window207.json")

INPUTS = (
    "kernel/src/arch/aarch64/production/signed_resident.rs",
    "kernel/src/arch/aarch64/production/signed_resident/console_turn.rs",
    "crates/kernel-core/src/control_plane/role_budget_v0199.rs",
    "tests/host/test_f02_linux_trial_coord_overrun.py",
    "tests/host/f02_linux_trial_coord_window207.json",
)

# Appends tests over the shared L06 console replay harness (`replay_window`
# with its third gap_high_water argument). Positive events are coordination
# gaps; the negative event is the captured console-turn actual. Only
# kernel_coordination_spent is modelled: omitted Recovery/role grants never
# add to that counter.
REPLAY_TEMPLATE = r'''
const LINUX_TRIAL_WINDOW207: &[i64] = &[__EVENTS__];
const LINUX_TRIAL_WINDOW207_HIGH_WATER: u64 = 1_847_991;
const LINUX_TRIAL_WINDOW207_SPENT: u64 = 108_629;
const LINUX_TRIAL_WINDOW207_QUOTA: u64 = 391_371;
const LINUX_TRIAL_WINDOW207_CONSOLE: u64 = 323_151;
const LINUX_TRIAL_WINDOW207_GAP_TOTAL: u64 = 1_680_970;

/// LEGACY baseline: the first L06 fix (fixed 3/4 gap headroom, no adaptive
/// high-water) with the captured console debit. `replay_window(..., true, 0)`
/// runs that exact rule on the real ledger, so it must reproduce the old
/// overrun. The even older fixed 1 ms console rule reaches the same total on
/// this window because the captured 323,151 ns actual fits either quota.
#[test] fn legacy_fixed_headroom_rule_overruns_captured_window207() {
    let (spent, overrun, grants) = replay_window(LINUX_TRIAL_WINDOW207, true, 0);
    assert_eq!(grants, 1, "fixed-rule replay admits the captured console turn");
    assert_eq!(spent, 2_004_121, "captured fixed-rule kernel coordination debit");
    assert_eq!(spent - KERNEL_COORDINATION_LIMIT_NS, 4_121, "overrun amount");
    assert!(overrun && spent > KERNEL_COORDINATION_LIMIT_NS);
    let (old_spent, old_overrun, old_grants) = replay_window(LINUX_TRIAL_WINDOW207, false, 0);
    assert_eq!((old_spent, old_overrun, old_grants), (2_004_121, true, 1));
}

/// CURRENT adaptive production rule (L06 f59bb5a9): the captured completed
/// window gap high-water 1,847,991 ns leaves only 43,380 ns at the captured
/// admission, below MIN_CONSOLE_TURN_NS=125,000. The console turn defers and
/// gap-only spend 1,680,970 ns stays inside the unchanged 2 ms limit.
#[test] fn adaptive_high_water_defers_console_and_fits_captured_window207() {
    let (spent, overrun, grants) =
        replay_window(LINUX_TRIAL_WINDOW207, true, LINUX_TRIAL_WINDOW207_HIGH_WATER);
    assert_eq!(grants, 0, "43,380 ns < MIN_CONSOLE_TURN_NS=125,000: console must defer");
    assert_eq!(spent, 1_680_970, "gap-only spend for the captured window");
    assert!(!overrun && spent <= KERNEL_COORDINATION_LIMIT_NS);
    // Removing the adaptive high-water reverts to the fixed headroom and
    // overruns, so the defer is caused by the measured high-water alone.
    let (legacy, legacy_overrun, legacy_grants) = replay_window(LINUX_TRIAL_WINDOW207, true, 0);
    assert_eq!(legacy_grants, 1);
    assert!(legacy_overrun && legacy == 2_004_121);
}

/// The third `gap_high_water_ns` argument is what selects the adaptive
/// headroom: at the captured 108,629 ns spend the fixed reserve admits
/// 391,371 ns, the captured high-water admits nothing, and the floor is
/// still 125,000 ns for a fresh window.
#[test] fn console_turn_quota_third_argument_uses_gap_high_water_and_floor() {
    let base = 2 * WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, base, || Ok(())).unwrap();
    ledger
        .account_coordination_gap(0, base, base + LINUX_TRIAL_WINDOW207_SPENT,
                                  LINUX_TRIAL_WINDOW207_SPENT)
        .unwrap();
    let now = base + LINUX_TRIAL_WINDOW207_SPENT;
    assert_eq!(console_turn_quota(&ledger, now, 0), Some(LINUX_TRIAL_WINDOW207_QUOTA));
    assert_eq!(console_turn_quota(&ledger, now, 1_500_000), Some(LINUX_TRIAL_WINDOW207_QUOTA));
    assert_eq!(console_turn_quota(&ledger, now, LINUX_TRIAL_WINDOW207_HIGH_WATER), None);
    assert_eq!(console_turn_quota(&ledger, now, 1_900_000), None);

    let mut fresh = Cpu0BudgetLedger::new();
    fresh.start_continuous(0, base, || Ok(())).unwrap();
    assert_eq!(console_turn_quota(&fresh, base, LINUX_TRIAL_WINDOW207_HIGH_WATER),
               Some(152_009));
    assert_eq!(console_turn_quota(&fresh, base, 1_875_000), Some(125_000));
    assert_eq!(console_turn_quota(&fresh, base, 1_875_001), None);
}

/// Arithmetic guard for the captured fixture: the window's gap demand is
/// above the fixed 3/4 headroom and the captured console debit is above the
/// `quota - quota/4` checkpoint bound (but inside the quota), which is why
/// the shared replay settles the captured actual / `min(actual, quota)`.
#[test] fn captured_window207_gap_demand_exceeds_fixed_reserve_and_checkpoint_bound() {
    let gap_total: u64 = LINUX_TRIAL_WINDOW207.iter().filter(|e| **e > 0)
        .map(|e| *e as u64).sum();
    assert_eq!(gap_total, LINUX_TRIAL_WINDOW207_GAP_TOTAL);
    assert!(gap_total > CONSOLE_GAP_HEADROOM_NS);
    assert_eq!(CONSOLE_GAP_HEADROOM_NS, KERNEL_COORDINATION_LIMIT_NS * 3 / 4);
    assert_eq!(CONSOLE_TURN_NS, 1_000_000);
    assert_eq!(MIN_CONSOLE_TURN_NS, 125_000);
    assert!(LINUX_TRIAL_WINDOW207_CONSOLE
            > LINUX_TRIAL_WINDOW207_QUOTA - LINUX_TRIAL_WINDOW207_QUOTA / 4);
    assert!(LINUX_TRIAL_WINDOW207_CONSOLE <= LINUX_TRIAL_WINDOW207_QUOTA);
}
'''


def source_program_with_replay(fixture):
    events = ", ".join(str(value) for value in fixture["events"])
    return source_program() + REPLAY_TEMPLATE.replace("__EVENTS__", events)


class LinuxTrialWindow207Replay(unittest.TestCase):
    def fixture(self):
        return json.loads(FIXTURE.read_text())

    def test_fixture_metadata_and_arithmetic(self):
        fixture = self.fixture()
        self.assertEqual(fixture["source"]["run_id"], 50432094166)
        self.assertEqual(fixture["source"]["head_sha"],
                         "2603197185bb3b8bf281f8837e8ae815108fd5aa")
        self.assertEqual(fixture["source"]["artifact_id"], 17287260647)
        self.assertEqual(fixture["source"]["artifact_member_bytes"], 266240)
        expected = fixture["expected"]
        events = fixture["events"]
        gaps = [value for value in events if value > 0]
        console = [value for value in events if value < 0]
        self.assertEqual(console, [-323151])
        self.assertEqual(sum(gaps), expected["gap_total_ns"])
        cut = events.index(console[0])
        self.assertEqual(sum(events[:cut]), expected["gap_before_console_ns"])
        self.assertEqual(sum(events[cut + 1:]), expected["gap_after_console_ns"])
        self.assertEqual(expected["gap_total_ns"] + expected["console_actual_ns"],
                         expected["kernel_coordination_spent_ns"])
        self.assertEqual(expected["kernel_coordination_spent_ns"]
                         - 2_000_000, expected["overrun_ns"])
        self.assertEqual(events[-1], expected["last_gap_ns"])
        self.assertEqual(2_000_000 - expected["gap_before_console_ns"] - 1_500_000,
                         expected["console_quota_ns"])
        self.assertEqual(expected["console_quota_ns"] - expected["console_quota_ns"] // 4,
                         expected["console_checkpoint_allowance_ns"])
        self.assertEqual(expected["console_actual_ns"]
                         - expected["console_checkpoint_allowance_ns"],
                         expected["console_checkpoint_overshoot_ns"])
        self.assertEqual(expected["gap_total_ns"]
                         + expected["console_checkpoint_allowance_ns"],
                         expected["optimistic_checkpoint_clipped_spent_ns"])
        self.assertFalse(expected["optimistic_checkpoint_clipped_overrun"])
        self.assertEqual(expected["gap_total_ns"] + expected["console_quota_ns"],
                         expected["worst_case_reserved_quota_spent_ns"])
        # Adaptive (current production) expectation captured in the fixture.
        adaptive = fixture["adaptive"]
        self.assertEqual(adaptive["prior_gap_high_water_ns"], 1_847_991)
        self.assertEqual(2_000_000 - expected["gap_before_console_ns"]
                         - adaptive["prior_gap_high_water_ns"],
                         adaptive["quota_before_defer_ns"])
        self.assertEqual(adaptive["quota_before_defer_ns"], 43_380)
        self.assertLess(adaptive["quota_before_defer_ns"], adaptive["min_console_turn_ns"])
        self.assertTrue(adaptive["console_turn_deferred"])
        self.assertEqual(adaptive["gap_only_spent_ns"], expected["gap_total_ns"])
        self.assertFalse(adaptive["overrun"])
        self.assertEqual(adaptive["fixed_headroom_only_quota_ns"],
                         expected["console_quota_ns"])
        self.assertTrue(adaptive["fixed_headroom_only_overrun"])
        # The last event is the same gap the serial marker reports (a=5517),
        # and the window ends at the marker's b value.
        self.assertEqual(fixture["window"]["last_row_end_wall_ns"], 20784661616)
        self.assertIn("a=5517 b=20784661616 c=0", fixture["source"]["serial_marker"])
        self.assertEqual(len(events), 57)

    def test_captured_window_replay_on_product_ledger(self):
        fixture = self.fixture()
        source_text = source_program_with_replay(fixture)
        with tempfile.TemporaryDirectory(prefix="cyx-linux-window207-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "window207.rs", directory / "window207"
            source.write_text(source_text)
            command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O", "--test",
                       "--cfg", "cyxia_business_package", str(source), "-o", str(binary)]
            built = subprocess.run(command, text=True, capture_output=True, timeout=120)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--nocapture", "--test-threads=1"],
                                 text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            for name in (
                "legacy_fixed_headroom_rule_overruns_captured_window207",
                "adaptive_high_water_defers_console_and_fits_captured_window207",
                "console_turn_quota_third_argument_uses_gap_high_water_and_floor",
                "captured_window207_gap_demand_exceeds_fixed_reserve_and_checkpoint_bound",
            ):
                self.assertIn(name + " ... ok", ran.stdout)

    def test_inputs_still_match_the_source_used_by_the_replay(self):
        # The replay extracts production functions from these paths. A change
        # to signed_resident.rs / role_budget_v0199.rs shifts the numbers, so
        # the deterministic replay must be re-derived against the new evidence.
        for name in INPUTS:
            self.assertTrue((ROOT / name).is_file(), name)
        resident = (ROOT / INPUTS[0]).read_text()
        flat = " ".join(resident.split())
        self.assertIn("const CONSOLE_GAP_HEADROOM_NS: u64 = "
                      "KERNEL_COORDINATION_LIMIT_NS * 3 / 4;", flat)
        self.assertIn("const MIN_CONSOLE_TURN_NS: u64 = CONSOLE_TURN_NS / 8;", flat)
        # L06 f59bb5a9 adaptive wiring: third gap_high_water argument, measured
        # high-water note from sample_gap/account_idle, and the call site.
        self.assertIn("fn console_turn_quota( ledger: &Cpu0BudgetLedger, now: u64, "
                      "gap_high_water_ns: u64, ) -> Option<u64>", flat)
        self.assertIn("let headroom = CONSOLE_GAP_HEADROOM_NS.max(gap_high_water_ns);", flat)
        self.assertIn("let gap_high_water = budget.gap_high_water_ns;", flat)
        self.assertIn("console_turn_quota(&budget.ledger, start.wall, gap_high_water)", flat)
        self.assertIn("gap_high_water_ns: u64,", flat)
        self.assertIn("gap_high_water_ns: 0,", flat)
        self.assertIn("self.note_gap(receipt.actual_ns, end.wall);", flat)
        self.assertIn("self.gap_high_water_ns = self.gap_high_water_ns.max(self.gap_window_ns);", flat)
        # The old two-argument call must be gone from product and harness.
        self.assertNotIn("fn console_turn_quota(ledger: &Cpu0BudgetLedger, now: u64) "
                         "-> Option<u64>", flat)
        harness = (ROOT / "tests/host/signed_console_retry_harness.rs.in").read_text()
        harness_flat = " ".join(harness.split())
        self.assertIn("fn replay_window(events: &[i64], guarded: bool, high_water: u64)", harness_flat)
        self.assertIn("console_turn_quota(&ledger, wall, high_water)", harness_flat)
        self.assertIn("let used = actual.min(quota);", harness_flat)
        ledger = (ROOT / INPUTS[2]).read_text()
        self.assertIn("pub const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;", ledger)


if __name__ == "__main__":
    unittest.main()

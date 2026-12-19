"""Deterministic replay of the captured Linux-process trial window-207 overrun.

Run 50432094166 (PR head fcbf724f, CI merge commit 2603197185bb3b8bf281f8837e8ae815108fd5aa)
failed with
V020_SIGNED_RESIDENT_COORD_OVERRUN after the L06 console-headroom fix. The
adjacent ``tests/host/f02_linux_trial_coord_window207.json`` fixture holds the
exact CPU0 accounting event order decoded from the raw unsealed
``failure-cpu0-budget-trace.bin`` retained by that artifact. This module
replays the fixture on the real ``Cpu0BudgetLedger`` and the real
``console_turn_quota`` extracted from the current production source.

It proves the overrun is reproducible from captured bytes without native
timing, and it exposes two facts the L06 replay harness cannot see:

1. The guarded replay in ``signed_console_retry_harness.rs.in`` settles the
   console turn at ``min(actual, quota - quota / 4)``. The artifact measured
   ``actual = 323,151`` ns against ``quota = 391,371`` ns, i.e. 29,622 ns above
   the 293,529 ns checkpoint allowance (the documented indivisible UART /
   settlement tail). Clipping at the allowance yields 1,974,499 ns and hides
   the overrun; the captured actual yields 2,004,121 ns and reproduces it.
2. Window 207 needed 1,680,970 ns of continuous EL1 coordination gaps; the
   fixed CONSOLE_GAP_HEADROOM_NS is only 1,500,000 ns. Window 206 already
   reached 1,847,991 ns in-window gap debit (1,909,249 ns including the
   boundary-crossing gap) without any console turn. Reserving against that
   observed high-water defers the window-207 console turn (quota 43,380 ns is
   below MIN_CONSOLE_TURN_NS=125,000) and keeps gap-only spend at 1,680,970 ns.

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

# Replays the fixture on the product ledger and product console-admission rule.
# Positive events are coordination gaps; the negative event is the measured
# console-turn actual. Only kernel_coordination_spent is modelled: the fixture
# omits Recovery/role-class grants because they never add to that counter.
REPLAY_TEMPLATE = r'''
const LINUX_TRIAL_WINDOW207: &[i64] = &[__EVENTS__];

/// Captured-actual replay: settle the console turn with the debit measured in
/// the artifact (323,151 ns) instead of clipping at quota - quota/4.
/// Returns (kernel_coordination_spent, overrun, console_grants, last_quota).
fn replay_linux_captured_actual(events: &[i64]) -> (u64, bool, usize, u64) {
    let base = 2 * WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, base, || Ok(())).unwrap();
    let (mut wall, mut overrun, mut grants, mut last_quota, mut deferred) =
        (base, false, 0usize, 0u64, false);
    for &event in events {
        if event > 0 {
            let delta = event as u64;
            let receipt = ledger
                .account_coordination_gap(0, wall, wall + delta, delta)
                .unwrap();
            wall += delta;
            overrun |= receipt.overrun
                || ledger.kernel_coordination_spent() > KERNEL_COORDINATION_LIMIT_NS;
        } else if !deferred {
            match console_turn_quota(&ledger, wall) {
                Some(quota) => {
                    last_quota = quota;
                    let grant = ledger
                        .reserve_kernel_with_wall(0, Class::Coordination, quota,
                                                  MAX_WALL_NS, wall)
                        .unwrap();
                    let actual = (-event) as u64;
                    let receipt = ledger.settle(0, grant, actual, wall + actual).unwrap();
                    wall += actual;
                    grants += 1;
                    overrun |= receipt.overrun
                        || ledger.kernel_coordination_spent() > KERNEL_COORDINATION_LIMIT_NS;
                }
                None => deferred = true,
            }
        }
    }
    (ledger.kernel_coordination_spent(), overrun, grants, last_quota)
}

/// Counterfactual admission that reserves an observed gap high-water instead
/// of the fixed three-quarter fraction. Returns
/// (kernel_coordination_spent, overrun, console_grants).
fn replay_linux_adaptive_headroom(events: &[i64], headroom: u64) -> (u64, bool, usize) {
    let base = 2 * WINDOW_NS;
    let mut ledger = Cpu0BudgetLedger::new();
    ledger.start_continuous(0, base, || Ok(())).unwrap();
    let (mut wall, mut overrun, mut grants, mut deferred) = (base, false, 0usize, false);
    for &event in events {
        if event > 0 {
            let delta = event as u64;
            let receipt = ledger
                .account_coordination_gap(0, wall, wall + delta, delta)
                .unwrap();
            wall += delta;
            overrun |= receipt.overrun
                || ledger.kernel_coordination_spent() > KERNEL_COORDINATION_LIMIT_NS;
        } else if !deferred {
            let available =
                KERNEL_COORDINATION_LIMIT_NS.saturating_sub(ledger.kernel_coordination_spent());
            let quota = CONSOLE_TURN_NS.min(available.saturating_sub(headroom));
            if quota < MIN_CONSOLE_TURN_NS {
                deferred = true;
                continue;
            }
            let grant = ledger
                .reserve_kernel_with_wall(0, Class::Coordination, quota, MAX_WALL_NS, wall)
                .unwrap();
            let actual = (-event) as u64;
            let receipt = ledger.settle(0, grant, actual, wall + actual).unwrap();
            wall += actual;
            grants += 1;
            overrun |= receipt.overrun
                || ledger.kernel_coordination_spent() > KERNEL_COORDINATION_LIMIT_NS;
        }
    }
    (ledger.kernel_coordination_spent(), overrun, grants)
}

#[test] fn captured_window207_reproduces_the_coord_overrun_with_captured_console_debit() {
    let (spent, overrun, grants, quota) = replay_linux_captured_actual(LINUX_TRIAL_WINDOW207);
    assert_eq!(quota, 391_371, "production console quota for this admission");
    assert_eq!(grants, 1, "exactly one console turn in the captured window");
    assert_eq!(spent, 2_004_121, "kernel coordination debit at the fault row");
    assert_eq!(spent - KERNEL_COORDINATION_LIMIT_NS, 4_121, "overrun amount");
    assert!(overrun && spent > KERNEL_COORDINATION_LIMIT_NS,
            "captured window must reproduce V020_SIGNED_RESIDENT_COORD_OVERRUN");
}

#[test] fn checkpoint_clipped_model_hides_the_captured_overrun() {
    // The current L06 replay harness settles at min(actual, quota - quota/4),
    // i.e. 293,529 ns instead of the measured 323,151 ns. It claims a pass.
    let (spent, overrun, grants) = replay_window(LINUX_TRIAL_WINDOW207, true);
    assert_eq!(grants, 1);
    assert_eq!(spent, 1_974_499);
    assert!(!overrun && spent <= KERNEL_COORDINATION_LIMIT_NS);
}

#[test] fn captured_window207_exceeds_the_fixed_tree_quarter_gap_headroom() {
    let gap_total: u64 = LINUX_TRIAL_WINDOW207.iter().filter(|e| **e > 0)
        .map(|e| *e as u64).sum();
    assert_eq!(gap_total, 1_680_970);
    assert!(gap_total > CONSOLE_GAP_HEADROOM_NS,
            "window-207 gap demand exceeds the fixed 1.5 ms headroom");
    let console_actual = LINUX_TRIAL_WINDOW207.iter().filter(|e| **e < 0)
        .map(|e| -*e as u64).next().unwrap();
    assert_eq!(console_actual, 323_151);
    assert!(console_actual > (391_371 - 391_371 / 4),
            "measured console debit exceeds the quota - quota/4 checkpoint bound");
}

#[test] fn observed_window206_gap_high_water_defers_the_window207_console_turn() {
    // Window 206 had no console turn but already spent 1,847,991 ns of
    // in-window gaps (1,909,249 ns including the boundary-crossing gap).
    let (spent, overrun, grants) =
        replay_linux_adaptive_headroom(LINUX_TRIAL_WINDOW207, 1_847_991);
    assert_eq!(grants, 0, "adaptive headroom must defer the console turn");
    assert_eq!(spent, 1_680_970, "gap-only spend stays safely below the limit");
    assert!(!overrun && spent <= KERNEL_COORDINATION_LIMIT_NS);
    // The fixed headroom does not defer it and overruns instead.
    let (fixed_spent, fixed_overrun, fixed_grants, _) =
        replay_linux_captured_actual(LINUX_TRIAL_WINDOW207);
    assert_eq!(fixed_grants, 1);
    assert!(fixed_overrun && fixed_spent == 2_004_121);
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
                "captured_window207_reproduces_the_coord_overrun_with_captured_console_debit",
                "checkpoint_clipped_model_hides_the_captured_overrun",
                "captured_window207_exceeds_the_fixed_tree_quarter_gap_headroom",
                "observed_window206_gap_high_water_defers_the_window207_console_turn",
            ):
                self.assertIn(name + " ... ok", ran.stdout)

    def test_inputs_still_match_the_source_used_by_the_replay(self):
        # The replay extracts production functions from these paths. A change
        # to signed_resident.rs / role_budget_v0199.rs shifts the numbers, so
        # the deterministic replay must be re-derived against the new evidence.
        for name in INPUTS:
            self.assertTrue((ROOT / name).is_file(), name)
        resident = (ROOT / INPUTS[0]).read_text()
        self.assertIn("const CONSOLE_GAP_HEADROOM_NS: u64 = "
                      "KERNEL_COORDINATION_LIMIT_NS * 3 / 4;", resident)
        self.assertIn("fn console_turn_quota(ledger: &Cpu0BudgetLedger, now: u64) -> Option<u64> {",
                      resident)
        ledger = (ROOT / INPUTS[2]).read_text()
        self.assertIn("pub const KERNEL_COORDINATION_LIMIT_NS: u64 = 2_000_000;", ledger)


if __name__ == "__main__":
    unittest.main()

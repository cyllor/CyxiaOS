"""Host model for the opt-in SCHEDULER_GATE contention counters.

The actual probe module is compiled on the host with the production slot
count. The real gate functions are only inspected as source: this is not a
native timing or scheduler correctness claim.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[2]
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
PROBE = BUSINESS.with_suffix("") / "scheduler_gate_probe.rs"
CARGO = ROOT / "kernel/Cargo.toml"
FEATURE = 'scheduler-gate-probe'

HARNESS = r'''
#![allow(dead_code, unused_variables)]
extern crate self as cyxia_contracts;
pub const CPU_CAPACITY: usize = 8;
mod production {
    pub mod signed_business {
        use core::sync::atomic::Ordering;
        pub const BUSINESS_CORES: usize = 3;
        #[path = "// PROBE"]
        pub mod scheduler_gate_probe;

        pub fn header(word: usize) -> u64 {
            scheduler_gate_probe::V0303_SCHEDULER_GATE_PROBE.header[word]
                .load(Ordering::Relaxed)
        }
        pub fn word(slot: usize, word: usize) -> u64 {
            scheduler_gate_probe::V0303_SCHEDULER_GATE_PROBE.slots[slot][word]
                .load(Ordering::Relaxed)
        }
        pub fn attempt(slot: Option<usize>, now: u64, claimed: bool) {
            scheduler_gate_probe::attempt(slot, now, claimed)
        }
        pub fn release(slot: Option<usize>, now: u64) {
            scheduler_gate_probe::release(slot, now)
        }
        pub fn poll_later(slot: Option<usize>) {
            scheduler_gate_probe::poll_later(slot)
        }
    }
}

use production::signed_business as sb;

#[test]
fn header_names_a_versioned_fixed_layout() {
    assert_eq!(sb::header(0), 0x4359_5833_5347_5031);
    assert_eq!(sb::header(1), 1);
    assert_eq!(sb::header(2), 8);
    assert_eq!(sb::header(3), 16);
    for word in 4..8 {
        assert_eq!(sb::header(word), 0);
    }
}

#[test]
fn one_failed_then_successful_claim_records_wait_and_hold() {
    // The wait starts at the first failed CAS and ends at the next success.
    sb::attempt(Some(0), 100, false);
    assert_eq!(sb::word(0, 0), 1);   // attempts
    assert_eq!(sb::word(0, 2), 1);   // busy
    assert_eq!(sb::word(0, 9), 1);   // waiting
    assert_eq!(sb::word(0, 10), 100); // wait start

    // A repeated failure keeps the first wait start.
    sb::attempt(Some(0), 175, false);
    assert_eq!(sb::word(0, 0), 2);
    assert_eq!(sb::word(0, 2), 2);
    assert_eq!(sb::word(0, 10), 100);

    // A successful claim closes the wait and opens the hold.
    sb::attempt(Some(0), 240, true);
    assert_eq!(sb::word(0, 0), 3);
    assert_eq!(sb::word(0, 1), 1);    // acquired
    assert_eq!(sb::word(0, 3), 140);  // wait total
    assert_eq!(sb::word(0, 4), 140);  // wait max
    assert_eq!(sb::word(0, 13), 1);   // wait episodes
    assert_eq!(sb::word(0, 9), 0);
    assert_eq!(sb::word(0, 11), 1);   // holding
    assert_eq!(sb::word(0, 12), 240); // hold start
    assert_eq!(sb::word(0, 7), 0);    // not released yet

    // Release closes the hold. A second release cannot double count.
    sb::release(Some(0), 300);
    assert_eq!(sb::word(0, 11), 0);
    assert_eq!(sb::word(0, 5), 60);   // hold total
    assert_eq!(sb::word(0, 6), 60);   // hold max
    assert_eq!(sb::word(0, 7), 1);
    sb::release(Some(0), 900);
    assert_eq!(sb::word(0, 5), 60);
    assert_eq!(sb::word(0, 7), 1);
}

#[test]
fn successful_first_attempt_has_no_wait() {
    sb::attempt(Some(1), 10, true);
    assert_eq!(sb::word(1, 0), 1);
    assert_eq!(sb::word(1, 1), 1);
    assert_eq!(sb::word(1, 2), 0);
    assert_eq!(sb::word(1, 3), 0);
    assert_eq!(sb::word(1, 4), 0);
    assert_eq!(sb::word(1, 13), 0);
    sb::release(Some(1), 25);
    assert_eq!(sb::word(1, 5), 15);
    assert_eq!(sb::word(1, 6), 15);
}

#[test]
fn nested_failed_claim_does_not_become_a_wait_episode() {
    sb::attempt(Some(3), 10, true);
    // A nested CAS failure while this CPU already owns the gate is not
    // external contention; the release drops its orphaned wait interval.
    sb::attempt(Some(3), 20, false);
    sb::release(Some(3), 30);
    assert_eq!(sb::word(3, 9), 0);
    assert_eq!(sb::word(3, 5), 20);
    sb::attempt(Some(3), 1_000, true);
    assert_eq!(sb::word(3, 0), 3);
    assert_eq!(sb::word(3, 1), 2);
    assert_eq!(sb::word(3, 2), 1);
    assert_eq!(sb::word(3, 3), 0);
    assert_eq!(sb::word(3, 4), 0);
    assert_eq!(sb::word(3, 13), 0);
    sb::release(Some(3), 1_100);
    assert_eq!(sb::word(3, 5), 120);
    assert_eq!(sb::word(3, 6), 100);
    assert_eq!(sb::word(3, 7), 2);
}

#[test]
fn maxima_and_episodes_accumulate_per_cpu() {
    for (slot, start) in [(0usize, 1_000u64), (2usize, 5_000u64)] {
        sb::attempt(Some(slot), start, false);
        sb::attempt(Some(slot), start + 30, false);
        sb::attempt(Some(slot), start + 80, true);   // wait 80, hold start
        sb::release(Some(slot), start + 130);       // hold 50
        sb::attempt(Some(slot), start + 200, true); // no wait
        sb::release(Some(slot), start + 260);       // hold 60
        sb::attempt(Some(slot), start + 400, false);
        sb::attempt(Some(slot), start + 550, true); // wait 150
        sb::release(Some(slot), start + 700);       // hold 150
    }
    for slot in [0usize, 2usize] {
        assert_eq!(sb::word(slot, 0), 6);
        assert_eq!(sb::word(slot, 1), 3);
        assert_eq!(sb::word(slot, 2), 3);
        assert_eq!(sb::word(slot, 3), 230);
        assert_eq!(sb::word(slot, 4), 150);
        assert_eq!(sb::word(slot, 5), 260);
        assert_eq!(sb::word(slot, 6), 150);
        assert_eq!(sb::word(slot, 7), 3);
        assert_eq!(sb::word(slot, 13), 2);
    }
    // Slots 1 and 3 were untouched by these two CPUs.
    for slot in [1usize, 3usize] {
        for word in 0..16 {
            assert_eq!(sb::word(slot, word), 0, "slot {slot} word {word}");
        }
    }
}

#[test]
fn poll_later_is_counted_only_for_a_valid_registered_slot() {
    sb::poll_later(Some(1));
    sb::poll_later(Some(1));
    sb::poll_later(Some(2));
    sb::poll_later(None);
    sb::poll_later(Some(99));
    assert_eq!(sb::word(1, 8), 2);
    assert_eq!(sb::word(2, 8), 1);
    assert_eq!(sb::word(0, 8), 0);
}

#[test]
fn invalid_or_missing_slots_and_clock_regression_do_not_corrupt_counters() {
    sb::attempt(None, 10, false);
    sb::attempt(Some(99), 10, true);
    for slot in 0..8 {
        for word in 0..16 {
            assert_eq!(sb::word(slot, word), 0, "slot {slot} word {word}");
        }
    }
    // A regression saturates the delta and is still counted as an episode.
    sb::attempt(Some(0), 100, false);
    sb::attempt(Some(0), 90, true);
    assert_eq!(sb::word(0, 3), 0);
    assert_eq!(sb::word(0, 4), 0);
    assert_eq!(sb::word(0, 13), 1);
}
'''


def function(source, signature):
    start = source.index(signature)
    body = source.index("{", start)
    depth, end = 1, body + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


class SchedulerGateProbeTest(unittest.TestCase):
    def run_program(self, case):
        program = HARNESS.replace("// PROBE", str(PROBE))
        with tempfile.TemporaryDirectory(prefix="cyx-scheduler-gate-probe-") as temporary:
            folder = Path(temporary)
            source, binary = folder / "probe.rs", folder / "probe"
            source.write_text(program)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                 str(source), "-o", str(binary)],
                text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            return subprocess.run([str(binary), "--exact", case, "--nocapture"],
                                  text=True, capture_output=True, timeout=10)

    def test_counter_model(self):
        cases = (
            "header_names_a_versioned_fixed_layout",
            "one_failed_then_successful_claim_records_wait_and_hold",
            "successful_first_attempt_has_no_wait",
            "nested_failed_claim_does_not_become_a_wait_episode",
            "maxima_and_episodes_accumulate_per_cpu",
            "poll_later_is_counted_only_for_a_valid_registered_slot",
            "invalid_or_missing_slots_and_clock_regression_do_not_corrupt_counters",
        )
        for case in cases:
            with self.subTest(case=case):
                ran = self.run_program(case)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn("1 passed; 0 failed", ran.stdout)

    def test_all_production_probe_calls_are_feature_gated(self):
        lines = BUSINESS.read_text().splitlines()
        calls = [i for i, line in enumerate(lines) if "scheduler_gate_probe::" in line]
        self.assertTrue(calls, "the probe must be reachable from the real gate")
        for index in calls:
            self.assertEqual(lines[index - 1].strip(), f'#[cfg(feature = "{FEATURE}")]',
                             f"ungated probe call at signed_business.rs:{index + 1}")
        # The module declaration is gated as well, so a default build does not
        # even parse the counter module.
        declaration = next(i for i, line in enumerate(lines)
                           if line.strip() == "mod scheduler_gate_probe;")
        self.assertEqual(lines[declaration - 2].strip(), f'#[cfg(feature = "{FEATURE}")]')

    def test_ordinary_admission_attempts_are_observed(self):
        claim = function(BUSINESS.read_text(), "fn try_claim_scheduler(")
        self.assertIn("let claimed = !settlement::occupied()", claim)
        self.assertIn(
            "scheduler_gate_probe::attempt(cpu::registered_slot(), attempt_ns, claimed);",
            claim,
        )
        self.assertIn("let attempt_ns = now_ns();", claim)

    def test_gate_and_poll_order_is_unchanged(self):
        business = BUSINESS.read_text()
        claim = function(business, "fn try_claim_settlement_scheduler(")
        # One ownership RMW. Changing a peer's reservation during the claim
        # must neither clobber its bit nor defer a stopped worker to CPU0.
        self.assertEqual(claim.count(".fetch_or("), 1)
        self.assertNotIn("compare_exchange(", claim)
        self.assertIn("fetch_or(SCHEDULER_HELD, Ordering::Acquire) & SCHEDULER_HELD == 0", claim)
        ordinary = function(business, "fn try_claim_scheduler(")
        self.assertIn("compare_exchange(0, SCHEDULER_HELD", ordinary)
        self.assertIn("let claimed = state & SCHEDULER_HELD == 0", claim)
        release = function(business, "fn release_scheduler(")
        self.assertEqual(
            release.count("SCHEDULER_GATE.fetch_and(!SCHEDULER_HELD, Ordering::Release);"),
            1,
        )
        self.assertLess(
            release.index("SCHEDULER_GATE.fetch_and(!SCHEDULER_HELD, Ordering::Release);"),
                        release.index("scheduler_gate_probe::release("))
        poll = function(business, "fn poll_later(")
        self.assertLess(poll.index("scheduler_gate_probe::poll_later("),
                        poll.index("match cpu::registered_slot()"))
        # The probe is internal measurement, not another scheduler or gate.
        probe = PROBE.read_text()
        for forbidden in ("SCHEDULER_HELD", "settlement::", "MAILBOXES", "compare_exchange",
                          "fetch_or", "sleep_until", "Scheduler::"):
            self.assertNotIn(forbidden, probe)

    def test_feature_is_off_by_default_and_unreferenced(self):
        features = tomllib.loads(CARGO.read_text())["features"]
        self.assertEqual(features[FEATURE], [])
        self.assertNotIn(FEATURE, features["default"])
        for name, values in features.items():
            if name != FEATURE:
                self.assertNotIn(FEATURE, values, f"{name} would enable the probe")


if __name__ == "__main__":
    unittest.main()

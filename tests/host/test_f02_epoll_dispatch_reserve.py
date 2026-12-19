"""Deterministic host regression for the runtime-epoll first-stop reserve.

Captured evidence: run 50432094071, job ``runtime-epoll`` (artifact
17287176193), ``native_observations.ipc_first_stop`` window 419 / CPU2 /
actor 258, origin=1 (FAILED_SETTLEMENT): ``reserved_ns=2,000,000``,
``actual_ns=2,123,172``, ``deadline_ns=41,981,756,232``,
``finished_ns=41,996,259,936``.  The failed turn is the browser
``shared_map`` first-page-fault / forced-stop turn; its EL1 stop fence,
leaf installation and exit bookkeeping are charged to the same dispatch as
the faulting EL0.

The fix grants the group-arena turn an explicit bounded stop reserve
(``GROUP_ARENA_STOP_RESERVE_NS = 750,000``) above the unchanged
``MAX_SLICE_NS`` while the wall deadline still uses the original
``MAX_SLICE_NS - TASK_SERVICE_EXIT_MARGIN_NS`` basis.  The Scheduler's
``actual_ns > reserved_ns`` check is untouched; the real ``Scheduler``
source is compiled and the captured actual is replayed against both the old
and the new reservation.

These are deterministic host seams (synthetic clocks), not a native QEMU
result and not a claim that a single captured turn bounds every future
fault/stop turn.
"""
from __future__ import annotations

import re
import subprocess
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_chromium_native_vm import ROOT  # noqa: E402
from test_native_arena_recovery import scheduler_source  # noqa: E402


BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SCHEDULER = ROOT / "crates/prototype/src/domains/tasks/scheduler.rs"

# Captured ipc_first_stop (run 50432094071, artifact 17287176193), ns.
CAPTURED = {
    "reserved_ns": 2_000_000,
    "actual_ns": 2_123_172,
    "started_ns": 41_980_254_624,
    "deadline_ns": 41_981_756_232,
    "finished_ns": 41_996_259_936,
}


def u64_constant(source: str, name: str) -> int:
    match = re.search(r"const " + re.escape(name) + r":\s*u64\s*=\s*([0-9_]+);", source)
    if match is None:
        raise AssertionError("missing production constant " + name)
    return int(match.group(1).replace("_", ""))


HARNESS = r'''
use domains::{Error, ObjectKey};
use domains::tasks::{CpuLayout, RunState, Scheduler, ThreadSpec};

fn layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1110, healthy_mask: 0b1110, generation: 7 }
}
fn key(id: u64) -> ObjectKey { ObjectKey { id, generation: 7 } }

fn fresh() -> Scheduler {
    let mut s = Scheduler::new();
    let group = key(0x2000);
    s.register_group(group).unwrap();
    s.admit(
        ThreadSpec {
            key: key(258),
            group,
            cpu: 2,
            allowed_mask: 1 << 2,
            minimum_ns: 0,
            budget_ns: 20_000_000,
        },
        layout(),
        1,
    ).unwrap();
    s
}

#[test]
fn observed_two_ms_turn_still_faults_with_budget() {
    let mut s = fresh();
    let d = s.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_000_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(d.reserved_ns, 2_000_000);
    assert_eq!(d.window, 419);
    assert_eq!(d.stop_at_ns, 42_000_000_000);
    assert_eq!(
        s.settle_dispatch(d, 2_123_172, RunState::Runnable, 41_996_259_936, true),
        Err(Error::Budget)
    );
    let stats = s.stats();
    assert_eq!(stats.overruns, 1);
    assert_ne!(stats.quarantine_mask & (1 << 2), 0);
    assert_eq!(s.cpu_spent_ns(2), Ok(2_123_172));
}

#[test]
fn stop_reserve_covers_the_same_observed_turn() {
    let mut s = fresh();
    let d = s.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_750_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(d.reserved_ns, 2_750_000);
    assert_eq!(d.window, 419);
    assert_eq!(d.stop_at_ns, 42_000_000_000);
    assert_eq!(
        s.settle_dispatch(d, 2_123_172, RunState::Runnable, 41_996_259_936, true),
        Ok(())
    );
    let stats = s.stats();
    assert_eq!(stats.overruns, 0);
    assert_eq!(stats.quarantine_mask, 0);
    assert_eq!(s.cpu_spent_ns(2), Ok(2_123_172));
}

#[test]
fn unchanged_boundary_is_exact_at_reserved() {
    let mut ok = fresh();
    let d = ok.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_750_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(ok.settle_dispatch(d, 2_750_000, RunState::Runnable, 41_996_259_936, true), Ok(()));

    let mut bad = fresh();
    let d = bad.dispatch_with_window_headroom(2, layout(), 41_980_254_624, 2_750_000, 5_000_000)
        .unwrap().unwrap();
    assert_eq!(
        bad.settle_dispatch(d, 2_750_001, RunState::Runnable, 41_996_259_936, true),
        Err(Error::Budget)
    );
    assert_eq!(bad.stats().overruns, 1);
}
'''


class EpollDispatchReserveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.business = BUSINESS.read_text()
        cls.flat = re.sub(r"\s+", " ", cls.business)
        cls.max_slice = u64_constant(cls.business, "MAX_SLICE_NS")
        cls.margin = u64_constant(cls.business, "TASK_SERVICE_EXIT_MARGIN_NS")
        cls.reserve = u64_constant(cls.business, "GROUP_ARENA_STOP_RESERVE_NS")
        cls.scheduler = SCHEDULER.read_text()

    def test_captured_turn_replays_the_old_two_ms_budget_fault(self):
        reserved = CAPTURED["reserved_ns"]
        actual = CAPTURED["actual_ns"]
        self.assertEqual(reserved, 2_000_000)
        self.assertEqual(actual, 2_123_172)
        self.assertEqual(actual - reserved, 123_172)
        self.assertGreater(actual, reserved)
        self.assertEqual(self.max_slice, 2_000_000)
        self.assertEqual(self.margin, 500_000)
        # The old rule's wall deadline basis: MAX_SLICE_NS - margin.
        deadline_basis = CAPTURED["deadline_ns"] - CAPTURED["started_ns"]
        self.assertEqual(deadline_basis, 1_501_608)
        self.assertEqual(deadline_basis - (self.max_slice - self.margin), 1_608)
        # The observed overrun is exactly the gap above the unchanged exit
        # margin when the turn's deadline basis is applied.
        self.assertEqual(actual - (self.max_slice - self.margin), 623_172)
        self.assertEqual((self.max_slice - self.margin) + self.margin, reserved)

    def test_stop_reserve_covers_the_captured_turn_without_moving_el0_deadline(self):
        self.assertEqual(self.reserve, 750_000)
        reserved = self.max_slice + self.reserve
        self.assertEqual(reserved, 2_750_000)
        actual = CAPTURED["actual_ns"]
        self.assertLessEqual(actual, reserved)
        self.assertEqual(reserved - actual, 626_828)
        self.assertGreaterEqual(self.reserve, CAPTURED["actual_ns"] - CAPTURED["reserved_ns"])
        # The EL0 envelope stays at the old MAX_SLICE_NS - margin basis; the
        # extra reserve is never part of the timed slice.
        el0_basis = min(reserved, self.max_slice)
        self.assertEqual(el0_basis, self.max_slice)
        self.assertEqual(el0_basis - self.margin, self.max_slice - self.margin)
        # A residual grant (less than MAX_SLICE_NS) is still capped by its
        # actual reservation, never extended by the old envelope.
        self.assertEqual(min(1_900_000, self.max_slice), 1_900_000)

    def test_production_source_grants_the_reserve_only_to_group_arena(self):
        flat = self.flat
        token = "let maximum_ns = maximum_ns + GROUP_ARENA_STOP_RESERVE_NS;"
        self.assertEqual(flat.count(token), 1)
        before = flat[: flat.index(token)]
        cfg = before[before.rfind("#[cfg("):]
        self.assertIn('feature = "v0303-group-arena-trial"', cfg)
        # The default `v0303-realtime` feature is on in the runtime-epoll
        # build; only a signed RT catalog sets cyxia_business_realtime and
        # must keep the original reservation.
        self.assertIn("not(cyxia_business_realtime)", cfg)
        self.assertIn("not(cyxia_resident_net)", cfg)
        # Both original grant bases remain: DISPATCH_NS under the default
        # realtime feature (2 ms for task services) and MAX_SLICE_NS without.
        self.assertEqual(flat.count("let maximum_ns = native_turn::DISPATCH_NS;"), 1)
        self.assertEqual(flat.count("let maximum_ns = MAX_SLICE_NS;"), 1)
        # Both the parallel and the ordinary task-service deadline paths use
        # the capped EL0 basis, so the extra reserve never extends the slice.
        self.assertEqual(flat.count("task_service_el0_basis(dispatch.reserved_ns)"), 2)
        self.assertIn("if reserved_ns < MAX_SLICE_NS { reserved_ns } else { MAX_SLICE_NS }", flat)
        # The fix must not be a timeout/assertion change.
        self.assertIn("const MAX_SLICE_NS: u64 = 2_000_000;", self.business)
        self.assertIn("const TASK_SERVICE_EXIT_MARGIN_NS: u64 = 500_000;", self.business)

    def test_scheduler_budget_check_is_not_relaxed(self):
        flat = re.sub(r"\s+", " ", self.scheduler)
        self.assertIn("let overrun = actual_ns > d.reserved_ns;", flat)
        # The boundary faults at reserved+1 in the compiled harness, and the
        # production overrun branch still returns the original Error::Budget.
        self.assertIn("self.stats.overruns = self.stats.overruns.saturating_add(1);", flat)
        self.assertIn("return Err(Error::Budget);", flat)

    def test_real_scheduler_replays_old_fault_and_new_reserve(self):
        source = scheduler_source() + HARNESS
        with tempfile.TemporaryDirectory(prefix="cyx-epoll-dispatch-reserve-") as folder:
            path, binary = Path(folder) / "reserve.rs", Path(folder) / "reserve"
            path.write_text(source)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                 "-o", str(binary)],
                text=True, capture_output=True, timeout=90,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--test-threads=1", "--nocapture"],
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("test result: ok.", ran.stdout)
            self.assertIn("0 failed", ran.stdout)
            for case in (
                "observed_two_ms_turn_still_faults_with_budget",
                "stop_reserve_covers_the_same_observed_turn",
                "unchanged_boundary_is_exact_at_reserved",
            ):
                self.assertIn(case + " ... ok", ran.stdout)
            print(ran.stdout, flush=True)


if __name__ == "__main__":
    unittest.main()

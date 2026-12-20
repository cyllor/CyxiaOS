"""F02-01/G3 GENERAL-only native completion-supply candidate.

The candidate in ``kernel/.../signed_business/completion_supply.rs`` is
compiled against the real production ``Scheduler`` sources extracted from the
tree. Synthetic clocks and wall samples are explicit host seams; these tests do
not execute a native turn, capture a hardware stop or claim a QEMU/board
result. They prove the native call sequence, capacity reallocation, fallback
and RT exclusion that the default-off build gate selects.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source


BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SUPPLY = BUSINESS.with_suffix("") / "completion_supply.rs"
BUILD = ROOT / "kernel/build.rs"


HARNESS = r'''
const BUSINESS_CORES: usize = 3;
const BUSINESS_RECORDS: usize = 4;
const BUSINESS_FAULT: u64 = 0x5342_0001;
fn fatal(_: u64) -> ! { panic!("fatal") }
#[path = "ACTUAL_COMPLETION_SUPPLY"]
mod completion_supply;

use std::cell::Cell;
use domains::{Error, ObjectKey, WINDOW_NS};
use domains::tasks::{
    CPU_BUDGET_NS, CompletionReservation, CpuLayout, Dispatch, DispatchReason, ExecutionStop,
    PeriodicContract, RunState, Scheduler, ThreadSpec,
};

const CPU: usize = 2;
const MS: u64 = 1_000_000;
const NATIVE: u64 = 4 * MS;
const HEADROOM: u64 = 5 * MS;
const RESERVE: u64 = 1_000_000;

fn layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1110, healthy_mask: 0b1110, generation: 7 }
}
fn cpu0_layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1111, healthy_mask: 0b1111, generation: 7 }
}
fn key(id: u64) -> ObjectKey { ObjectKey { id, generation: 7 } }
fn root_spec(cpu: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(0x100 + u64::from(cpu)),
        group: key(0x100),
        cpu,
        allowed_mask: 0b1110,
        minimum_ns: 0,
        budget_ns,
    }
}
fn cpu0_spec(budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(0x104),
        group: key(0x100),
        cpu: 0,
        allowed_mask: 1,
        minimum_ns: 0,
        budget_ns,
    }
}
fn candidate(budget_ns: u64) -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(0x100)).unwrap();
    for cpu in [1u16, 2, 3] {
        s.admit(root_spec(cpu, budget_ns), layout(), 1).unwrap();
    }
    s.admit(cpu0_spec(budget_ns), cpu0_layout(), 1).unwrap();
    s
}
fn wall(cell: &Cell<u64>, step: u64) -> u64 {
    let value = cell.get();
    cell.set(value + step);
    value
}
fn cpu(cell: &Cell<u64>, step: u64) -> u64 {
    let value = cell.get();
    cell.set(value + step);
    value
}

#[test]
fn candidate_profile_prepays_and_settles_business_then_measured_completion() {
    assert_eq!(completion_supply::admission_reserve_ns(), RESERVE);
    assert_eq!(
        completion_supply::admission_budget_ns(CPU_BUDGET_NS),
        CPU_BUDGET_NS - RESERVE,
    );
    let mut s = candidate(completion_supply::admission_budget_ns(CPU_BUDGET_NS));
    assert_eq!(s.committed_ns(CPU), CPU_BUDGET_NS - RESERVE);
    assert_eq!(s.thread_count(), BUSINESS_RECORDS);
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    assert_eq!(d.reserved_ns, NATIVE);
    let reservation = paired.expect("candidate profile must prepay completion");
    assert_eq!(s.active(CPU), Some(d));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + RESERVE));
    // The paired grant cannot be cancelled or resized through the old API.
    assert_eq!(s.cancel_unstarted(d, 2), Err(Error::Busy));
    assert_eq!(s.resize_dispatch(d, NATIVE / 2), Err(Error::Busy));

    let stopped = 1_500_000;
    let wall_now = Cell::new(stopped);
    let cpu_now = Cell::new(1_000);
    let result = completion_supply::settle(
        &mut s, d, reservation, ExecutionStop::Returned, RunState::Runnable,
        true, false, 1_500_000, stopped, layout(),
        || wall(&wall_now, 10),
        || cpu(&cpu_now, 1_000),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.thread_cpu_ns(d.thread), Ok(1_500_000));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(1_500_000 + 1_000));
    // Both debts are settled; a later window can dispatch again.
    let later = WINDOW_NS + 1;
    // `paired` is a Copy `Option`; clear it explicitly so the later-window
    // assertion cannot pass on the previous window's stale reservation.
    paired = None;
    assert!(completion_supply::dispatch(
        &mut s, CPU, layout(), later, NATIVE, HEADROOM, &mut paired,
    ).unwrap().is_some());
    let later_reservation = paired.expect(
        "the later window must acquire a fresh paired completion reservation",
    );
    assert_ne!(later_reservation, reservation);
    // The new window resets the physical ledger and then debits exactly the
    // fresh business slice plus its prepaid completion allowance.
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + RESERVE));
}

#[test]
fn default_full_ninety_ms_promise_has_no_room_for_completion_reserve() {
    let mut s = candidate(CPU_BUDGET_NS);
    // Direct API evidence: with the whole 90 ms promised to the root, the
    // paired reservation defers and creates no debit.
    assert_eq!(
        s.dispatch_with_completion_reserve(CPU, layout(), 1, NATIVE, HEADROOM, RESERVE),
        Ok(None),
    );
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));

    // The adapter falls back to the exact original dispatch path and leaves
    // no completion reservation for the worker to settle.
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    assert!(paired.is_none());
    assert_eq!(d.reserved_ns, NATIVE);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE));
    s.cancel_unstarted(d, 2).unwrap();
    assert_eq!(s.active(CPU), None);
}

#[test]
fn admitted_rt_contract_falls_back_and_never_uses_paired_supply() {
    let mut s = Scheduler::new();
    s.register_group(key(0x100)).unwrap();
    for cpu in [1u16, 3] {
        s.admit(root_spec(cpu, CPU_BUDGET_NS - RESERVE), layout(), 1).unwrap();
    }
    s.admit(
        cpu0_spec(CPU_BUDGET_NS - RESERVE),
        cpu0_layout(),
        1,
    ).unwrap();
    s.admit_realtime(
        root_spec(2, CPU_BUDGET_NS - RESERVE),
        PeriodicContract {
            anchor_ns: 1,
            period_ns: 50 * MS,
            deadline_ns: 20 * MS,
            budget_ns: 10 * MS,
            priority: 3,
        },
        layout(),
        1,
    ).unwrap();
    assert_eq!(s.thread_count(), BUSINESS_RECORDS);
    assert_eq!(s.committed_ns(CPU), CPU_BUDGET_NS - RESERVE);
    // The paired API itself refuses coexistence in the RT -> GENERAL order.
    assert_eq!(
        s.dispatch_with_completion_reserve(CPU, layout(), 1, NATIVE, HEADROOM, RESERVE),
        Err(Error::Unsupported),
    );
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().expect("original RT dispatch path must still run");
    assert!(paired.is_none(), "no paired completion supply with an admitted RT contract");
    assert_eq!(d.reason, DispatchReason::Realtime);
    assert_eq!(s.active(CPU), Some(d));
}

#[test]
fn proven_not_entered_paired_grant_settles_zero_business_and_paid_completion() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    let wall_now = Cell::new(100);
    let cpu_now = Cell::new(1_000);
    let result = completion_supply::settle(
        &mut s, d, reservation, ExecutionStop::NotEntered, RunState::Runnable,
        false, false, 0, 100, layout(),
        || wall(&wall_now, 10),
        || cpu(&cpu_now, 1_000),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.thread_cpu_ns(d.thread), Ok(0));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(1_000));
}

#[test]
fn entered_paired_grant_with_unknown_zero_cost_keeps_its_reservation() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    let reservation = paired.unwrap();
    let wall_now = Cell::new(100);
    let cpu_now = Cell::new(1_000);
    let result = completion_supply::settle(
        &mut s, d, reservation, ExecutionStop::Returned, RunState::Runnable,
        true, false, 0, 100, layout(),
        || wall(&wall_now, 10),
        || cpu(&cpu_now, 1_000),
    );
    assert_eq!(result, Err(Error::NotReady));
    assert_eq!(s.active(CPU), Some(d));
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + RESERVE));
}

#[test]
fn short_window_tail_never_starts_a_paired_grant() {
    let mut s = candidate(CPU_BUDGET_NS - RESERVE);
    let now = WINDOW_NS - 4_999_999;
    let mut paired: Option<CompletionReservation> = None;
    let result = completion_supply::dispatch(
        &mut s, CPU, layout(), now, NATIVE, HEADROOM, &mut paired,
    );
    assert_eq!(result, Ok(None));
    assert!(paired.is_none());
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
}
'''


class CompletionSupplyNativeTests(unittest.TestCase):
    def scheduler_source(self):
        """Stage the shared scheduler source plus the L01 profile module.

        The shared helper in ``test_native_arena_recovery`` predates L01's
        validated ``scheduler/profile.rs``; its module declaration otherwise
        stays unresolved in this synthetic crate because only the scheduler
        file is staged at the temporary harness root.  When the profile
        module is present, bind its real source path into the ``mod profile;``
        declaration; on a tree without L01's module the declaration is absent
        and this is a no-op.
        """
        source = scheduler_source()
        profile = ROOT / "crates/prototype/src/domains/tasks/scheduler/profile.rs"
        if profile.is_file() and "mod profile;" in source and 'profile.rs"] mod profile;' not in source:
            self.assertEqual(source.count("mod profile;"), 1)
            source = source.replace(
                "mod profile;",
                '#[path = "' + str(profile) + '"] mod profile;',
                1,
            )
        return source

    def run_harness(self):
        source = self.scheduler_source()
        source += HARNESS.replace("ACTUAL_COMPLETION_SUPPLY", str(SUPPLY))
        with tempfile.TemporaryDirectory(prefix="cyx-completion-native-") as folder:
            path, binary = Path(folder) / "completion.rs", Path(folder) / "completion"
            path.write_text(source)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                 "-o", str(binary)],
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--test-threads=1", "--nocapture"],
                text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("test result: ok.", ran.stdout)
            self.assertIn("0 failed", ran.stdout)
            for case in (
                "candidate_profile_prepays_and_settles_business_then_measured_completion",
                "default_full_ninety_ms_promise_has_no_room_for_completion_reserve",
                "admitted_rt_contract_falls_back_and_never_uses_paired_supply",
                "proven_not_entered_paired_grant_settles_zero_business_and_paid_completion",
                "entered_paired_grant_with_unknown_zero_cost_keeps_its_reservation",
                "short_window_tail_never_starts_a_paired_grant",
            ):
                self.assertIn(case + " ... ok", ran.stdout)
            print(ran.stdout, flush=True)

    def test_actual_completion_supply_adapter_on_the_real_scheduler(self):
        self.run_harness()

    def test_native_call_sites_and_default_off_gate(self):
        business = BUSINESS.read_text()
        module = SUPPLY.read_text()
        build = BUILD.read_text()
        # The new module is compiled only behind the build-time gate, and the
        # default dispatch/settlement statements remain present for fallback.
        self.assertIn(
            '#[cfg(cyxia_completion_supply)]\n'
            '#[path = "signed_business/completion_supply.rs"]\n'
            'mod completion_supply;', business)
        self.assertIn("completion_supply::dispatch(", business)
        self.assertIn("completion_supply::settle(", business)
        self.assertIn("completion_supply::admission_budget_ns(budget_ns)", business)
        self.assertIn("let budget_ns = if slot == 0 {", business)
        self.assertIn("pub(super) const fn admission_budget_ns", module)
        self.assertIn("pub(super) const fn admission_reserve_ns", module)
        self.assertIn("dispatch_with_window_headroom(", business)
        self.assertIn("#[cfg(not(cyxia_completion_supply))]", business)
        # The four scheduler primitives are actually invoked from the candidate
        # path, not described only in comments.
        for call in (
            "scheduler.dispatch_with_completion_reserve(",
            "scheduler.confirm_dispatch_stopped(",
            "scheduler.begin_completion(",
            "scheduler.settle_dispatch(",
            "scheduler.complete_completion(",
        ):
            self.assertIn(call, module)
        # The raw production worker still keeps its original three submission
        # points and mailbox ownership for every non-candidate/fallback turn.
        worker = block(business, "pub(crate) fn worker(")
        self.assertEqual(worker.count("settlement::submit(request)"), 3)
        self.assertEqual(worker.count("pending_permit = Some(permit)"), 3)
        # The opt-in gate is explicit, default-off and validated by build.rs.
        self.assertIn("CYXIA_COMPLETION_SUPPLY", build)
        self.assertIn("cargo:rustc-check-cfg=cfg(cyxia_completion_supply)", build)
        self.assertIn('Ok("1") => println!("cargo:rustc-cfg=cyxia_completion_supply")', build)
        # The candidate is GENERAL-only: an unsupported profile must compile
        # with an explicit error instead of silently changing its accounting.
        for incompatible in (
            "cyxia_business_task_services", "cyxia_file_owner_package",
            "cyxia_resident_net", "cyxia_business_realtime",
        ):
            self.assertIn(incompatible, module)
        self.assertIn("compile_error!", module)


if __name__ == "__main__":
    unittest.main()

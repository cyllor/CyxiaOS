"""A09/W09: completion supply with the optional unified-cpu-pool feature.

The model-level cross (real ``Scheduler`` + real ``CompletionSupply`` + real
A09-02 eligibility observation) is a Rust integration test under
``crates/prototype/tests/unified_completion_supply.rs`` and runs through
``cargo test --features unified-cpu-pool``.

The native adapter now has a sealed, immutable boot CPU inventory. Exercise
the actual dispatch and scheduler with synthetic protected reads. No live
slot, stale epoch, or lost qualification may fall through to unpaid dispatch.
The generic CpuRef model remains a separate, non-production interface.

These are host/source checks only. They do not run QEMU, a board, a native
worker, or establish G1-IF-01.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT
from tests.host.test_native_arena_recovery import scheduler_source

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SUPPLY = BUSINESS.with_suffix("") / "completion_supply.rs"
BUILD = ROOT / "kernel/build.rs"
KERNEL_CARGO = ROOT / "kernel/Cargo.toml"
PROTOTYPE_CARGO = ROOT / "crates/prototype/Cargo.toml"
ADAPTER = ROOT / "crates/prototype/src/domains/tasks/scheduler/unified_completion_supply.rs"
PROTOTYPE_TEST = (
    ROOT
    / "crates/prototype/src/domains/tasks/scheduler/unified_completion_supply/tests.rs"
)


def feature_scheduler_source():
    """The shared scheduler source with the round-2 feature-gated scheduler
    extension declarations removed. This native harness only exercises the
    feature-gated ``completion_supply.rs`` branch and has no
    ``cyxia_kernel_core`` crate."""
    source = scheduler_source()
    for removed in ("mod owner_stop;", "mod unified_completion_supply;"):
        assert removed not in source, removed
    return source


HARNESS = r'''
const BUSINESS_CORES: usize = 3;
const BUSINESS_RECORDS: usize = 4;
const BUSINESS_FAULT: u64 = 0x5342_0001;
fn fatal(_: u64) -> ! { panic!("fatal") }
#[path = "ACTUAL_COMPLETION_SUPPLY"]
mod completion_supply;

use domains::{ObjectKey, WINDOW_NS};
use domains::tasks::{
    CPU_BUDGET_NS, CompletionReservation, CpuLayout, Dispatch, ExecutionStop, RunState, Scheduler,
    ThreadSpec,
};

const CPU: usize = 2;
const MS: u64 = 1_000_000;
const NATIVE: u64 = 4 * MS;
const HEADROOM: u64 = 5 * MS;
const RESERVE: u64 = 1_000_000;

fn layout() -> CpuLayout {
    CpuLayout { business_mask: 0b1110, healthy_mask: 0b1110, generation: 7 }
}
fn key(id: u64) -> ObjectKey { ObjectKey { id, generation: 7 } }
fn candidate() -> Scheduler {
    let mut s = Scheduler::new();
    s.register_group(key(0x100)).unwrap();
    for cpu in [1u16, 2, 3] {
        s.admit(ThreadSpec {
            key: key(0x100 + u64::from(cpu)),
            group: key(0x100),
            cpu,
            allowed_mask: 0b1110,
            minimum_ns: 0,
            budget_ns: completion_supply::admission_budget_ns(CPU_BUDGET_NS),
        }, layout(), 1).unwrap();
    }
    s
}

// Model only the SMP inputs. Scheduler checks and accounting are the real code.
use std::sync::atomic::{AtomicUsize, Ordering};
static MISSING: AtomicUsize = AtomicUsize::new(0);
fn is_live_epoch(epoch: u64) -> bool { epoch == 7 && MISSING.load(Ordering::Relaxed)!=1 }
fn on_signed_cpu(slot: usize) -> bool { slot == CPU && MISSING.load(Ordering::Relaxed)!=2 }
#[derive(Clone,Copy,PartialEq,Eq)]
struct BootCpu { topology:u64, generation:u64 }
fn context_cpu(slot: usize) -> Option<BootCpu> {
    (slot==CPU && MISSING.load(Ordering::Relaxed)!=3).then_some(BootCpu {topology:11,generation:4})
}
fn signed_layout(_epoch:u64,_general:bool) -> CpuLayout {
    let mut live = layout();
    match MISSING.load(Ordering::Relaxed) {
        4 => live.healthy_mask &= !(1<<CPU),
        5 => live.business_mask &= !(1<<CPU),
        6 => live.generation += 1,
        _ => (),
    }
    live
}

#[test]
fn unified_signed_turn_revalidates_before_both_debits() {
    let mut s = candidate();
    let mut paired = None;
    for unavailable in 1..=6 {
        MISSING.store(unavailable, Ordering::Relaxed);
        let d = completion_supply::dispatch(
            &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
        ).unwrap();
        assert!(d.is_none() && paired.is_none());
        assert_eq!(s.active(CPU), None);
        assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
    }
    MISSING.store(0, Ordering::Relaxed);
    assert_eq!(completion_supply::admission_reserve_ns(), RESERVE);
    assert_eq!(s.committed_ns(CPU), CPU_BUDGET_NS - RESERVE);
    assert_eq!(s.admission_observation(CPU).0, CPU_BUDGET_NS - RESERVE);
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().unwrap();
    assert_eq!(d.reserved_ns, NATIVE);
    assert_eq!(d.core_generation, layout().generation);
    assert!(paired.is_some());
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE + 250_000));
    // Retirement of the old debt must not depend on new admission.
    MISSING.store(1, Ordering::Relaxed);
    completion_supply::cancel_prepayment(&mut s, d, paired).unwrap();
    s.cancel_unstarted(d, 2).unwrap();
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
    MISSING.store(0, Ordering::Relaxed);
}

'''


class CompletionUnifiedBoundaryTests(unittest.TestCase):
    def test_feature_on_native_admission_requires_live_inventory(self):
        source = feature_scheduler_source()
        source += HARNESS.replace("ACTUAL_COMPLETION_SUPPLY", str(SUPPLY))
        with tempfile.TemporaryDirectory(prefix="cyx-completion-unified-") as folder:
            path, binary = Path(folder) / "completion.rs", Path(folder) / "completion"
            path.write_text(source)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                 "--cfg", 'feature="unified-cpu-pool"', str(path), "-o", str(binary)],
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
            self.assertIn(
                "unified_signed_turn_revalidates_before_both_debits ... ok",
                ran.stdout,
            )
            print(ran.stdout, flush=True)

    def test_gate_and_model_adapter_wiring_are_present_and_default_off(self):
        module = SUPPLY.read_text()
        adapter = ADAPTER.read_text()
        prototype_test = PROTOTYPE_TEST.read_text()
        kernel_cargo = KERNEL_CARGO.read_text()
        prototype_cargo = PROTOTYPE_CARGO.read_text()
        build = BUILD.read_text()

        # The signed boot profile must not downgrade an ineligible pair.
        self.assertIn('super::context_cpu(slot)', module)
        self.assertIn('super::signed_layout(placement.generation, slot == 0)', module)
        self.assertNotIn("dispatch_with_window_headroom(", module)

        # Model adapter is gated by the non-default feature and uses the real
        # eligibility observation + real completion sequence, not a copy.
        self.assertIn('unified-cpu-pool = ["dep:cyxia-kernel-core", "cyxia-kernel-core/unified-cpu-pool"]', prototype_cargo)
        self.assertIn("EligibilityObservation", adapter)
        self.assertIn("ObservationDenial", adapter)
        self.assertIn("CompletionSupply::reserve(", adapter)
        self.assertIn("confirm_dispatch_stopped", SUPPLY.read_text())
        self.assertIn("begin_completion(", adapter)
        self.assertIn("complete_completion", SUPPLY.read_text())
        self.assertIn("UnifiedCompletionSupply::reserve(", prototype_test)
        # The new admission entry takes a crate-private protected token (not a
        # public, forgeable EligibilityObservation) and an explicit current
        # profile generation; the scheduler slot is resolved from the token.
        self.assertIn("ProtectedCompletionAdmission", adapter)
        self.assertIn("pub(crate) const fn from_protected_adapter(", adapter)
        self.assertNotIn("pub const fn from_protected_adapter(", adapter)
        self.assertNotIn("pub fn from_protected_adapter(", adapter)
        self.assertNotIn("pub observation:", adapter)
        self.assertNotIn("pub bindings:", adapter)
        self.assertIn("admission: &ProtectedCompletionAdmission<'_>", adapter)
        self.assertNotIn("observation: &EligibilityObservation<'_>", adapter)
        self.assertIn("current_profile_generation: u64", adapter)
        self.assertIn("profile_generation: current_profile_generation,", adapter)
        self.assertIn("pub(crate) const fn new(slot: usize, cpu: CpuId, cpu_generation: u64)", adapter)
        self.assertIn("PlacementDenial", adapter)
        self.assertIn("StaleProfileGeneration", prototype_test)
        self.assertIn("PlacementDenial::NotBound", prototype_test)
        # The admission budget is tied to the gate, not a sub-1ms hole.
        self.assertIn("pub(super) const fn admission_budget_ns", module)
        self.assertIn("pub(super) const fn admission_reserve_ns", module)
        self.assertIn("admission_budget_ns(budget_ns)", BUSINESS.read_text())

        # The kernel feature exposes the eligibility model but is not a default.
        self.assertIn('unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]', kernel_cargo)
        self.assertIn('default = ["v0199-local-native", "v020-production", "v0303-realtime", "v0303-linux-process-trial", "v040-ipc-wait-bridge-trial", "v040-cap-validate-native-gate-trial", "v040-role-handoff"]', kernel_cargo)
        # An explicit build override cannot bypass the protected inventory check.
        self.assertIn("CYXIA_COMPLETION_SUPPLY", build)
        self.assertIn('Ok("1") => println!("cargo:rustc-cfg=cyxia_completion_supply")', build)
        # No old 89/1 ms allocation is made a universal constant in the adapter:
        # every numeric value is supplied by the caller's profile.
        self.assertNotIn("const RESERVE_NS", adapter)
        self.assertNotIn("RESERVE_NS", adapter)
        self.assertNotIn("1_000_000", adapter)


if __name__ == "__main__":
    unittest.main()

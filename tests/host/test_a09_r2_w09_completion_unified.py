"""A09/W09: default-off completion-supply x unified-cpu-pool boundary checks.

The model-level cross (real ``Scheduler`` + real ``CompletionSupply`` + real
A09-02 eligibility observation) is a Rust integration test under
``crates/prototype/tests/unified_completion_supply.rs`` and runs through
``cargo test --features unified-cpu-pool``.

This Python carrier adds the narrow *native* fail-closed check: with
``CYXIA_COMPLETION_SUPPLY=1`` and the ``unified-cpu-pool`` Cargo feature the
native candidate has no protected eligibility observation source yet, so the
old unqualified paired path must not run. The actual ``completion_supply.rs``
adapter is compiled against the real Scheduler source and must take the exact
original ``dispatch_with_window_headroom`` fallback without leaving a
completion reservation or an extra debit.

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
PROTOTYPE_TEST = ROOT / "crates/prototype/tests/unified_completion_supply.rs"


def feature_scheduler_source():
    """The shared scheduler source with the W09 model adapter declaration
    removed. This native harness only exercises the feature-gated
    ``completion_supply.rs`` branch and has no ``cyxia_kernel_core`` crate."""
    source = scheduler_source()
    for pending in (
        '#[cfg(feature = "unified-cpu-pool")]\nmod unified_completion_supply;\n',
        '#[cfg(feature = "unified-cpu-pool")]\npub use unified_completion_supply::{\n'
        '    UnifiedCompletionBinding, UnifiedCompletionError, UnifiedCompletionSupply,\n'
        '};\n',
    ):
        assert source.count(pending) == 1, pending
        source = source.replace(pending, "", 1)
    return source


HARNESS = r'''
const BUSINESS_CORES: usize = 3;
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
            budget_ns: CPU_BUDGET_NS - RESERVE,
        }, layout(), 1).unwrap();
    }
    s
}

/// With the unified-pool feature on, no protected eligibility observation
/// exists in the native tree: the paired branch must be refused and the exact
/// original dispatch path must run (with no completion reservation/debit).
#[test]
fn unified_feature_refuses_the_unpaired_native_candidate_and_falls_back_exactly() {
    let mut s = candidate();
    let mut paired: Option<CompletionReservation> = None;
    let d = completion_supply::dispatch(
        &mut s, CPU, layout(), 1, NATIVE, HEADROOM, &mut paired,
    ).unwrap().expect("legacy fallback must still dispatch");
    assert!(paired.is_none(), "no unqualified paired completion supply");
    assert_eq!(d.reserved_ns, NATIVE);
    assert_eq!(d.core_generation, layout().generation);
    // Exactly the original legacy debit: neither business+reserve nor a
    // second ledger was created.
    assert_eq!(s.cpu_spent_ns(CPU), Ok(NATIVE));
    // The unpaired grant is still cancellable by the original path.
    s.cancel_unstarted(d, 2).unwrap();
    assert_eq!(s.active(CPU), None);
    assert_eq!(s.cpu_spent_ns(CPU), Ok(0));
}

'''


class CompletionUnifiedBoundaryTests(unittest.TestCase):
    def test_feature_on_native_candidate_falls_back_without_a_paired_grant(self):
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
                "unified_feature_refuses_the_unpaired_native_candidate_and_falls_back_exactly ... ok",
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

        # Native fail-closed seam: feature off keeps the old behaviour, feature
        # on refuses the paired branch until a protected observation source is
        # actually wired. Both halves must exist.
        self.assertIn('#[cfg(feature = "unified-cpu-pool")]\nfn unified_qualification_allows', module)
        self.assertIn("#[cfg(not(feature = \"unified-cpu-pool\"))]\nfn unified_qualification_allows", module)
        self.assertIn("if unified_qualification_allows(slot, placement)\n        && can_prepay(", module)
        self.assertIn("fn unified_qualification_allows(_slot: usize, _placement: CpuLayout) -> bool {\n    false\n}", module)
        self.assertIn("dispatch_with_window_headroom(", module)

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

        # The kernel feature exposes the eligibility model but is not a default.
        self.assertIn('unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]', kernel_cargo)
        self.assertIn('default = ["v0199-local-native", "v020-production", "v0303-realtime"]', kernel_cargo)
        # The build gate itself remains default-off and still validated.
        self.assertIn("CYXIA_COMPLETION_SUPPLY", build)
        self.assertIn('Ok("1") => println!("cargo:rustc-cfg=cyxia_completion_supply")', build)
        # No old 89/1 ms allocation is made a universal constant in the adapter:
        # every numeric value is supplied by the caller's profile.
        self.assertNotIn("const RESERVE_NS", adapter)
        self.assertNotIn("RESERVE_NS", adapter)
        self.assertNotIn("1_000_000", adapter)


if __name__ == "__main__":
    unittest.main()

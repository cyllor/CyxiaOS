"""Run the real reusable registry against bounded platform/owner seams.

The registry, reader gates, generations and state transitions are actual
production source. Root/IRQ receipts are explicit test doubles: this is host
lifecycle evidence, not native root reclamation or target-CPU ACK evidence.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block, declaration

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/runtime_registry.rs"
OWNER_CONTEXT = REGISTRY.with_name("owner_context.rs")

class RuntimeRegistryTests(unittest.TestCase):
    def run_harness(self, name, harness, expected=0):
        with tempfile.TemporaryDirectory(prefix="cyx-runtime-registry-") as folder:
            path = Path(os.environ.get("CYX_RUNTIME_REGISTRY_EVIDENCE_DIR", folder)) / name
            path.mkdir(parents=True, exist_ok=True)
            source = path / "registry.rs"
            source.write_text(harness)
            rustc = os.environ.get("RUSTC", "rustc")
            command = [rustc, "--edition=2024", "--cfg", 'feature="v0303-native-owner-trial"',
                       "--test", str(source), "-o", str(path / "test")]
            built = subprocess.run(command, capture_output=True, text=True, timeout=60)
            (path / "compile.log").write_text(built.stdout + built.stderr)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run_command = [str(path / "test"), "--test-threads=1", "--nocapture"]
            ran = subprocess.run(run_command, capture_output=True, text=True, timeout=60)
            (path / "run.log").write_text(ran.stdout + ran.stderr)
            inputs = [REGISTRY, OWNER_CONTEXT, Path(__file__),
                      Path(__file__).with_name("native_runtime_registry_harness.rs.in"),
                      ROOT / "crates/kernel-core/src/security/memory/process_owner.rs"]
            receipt = {"kind": "HOST_ACTUAL_REGISTRY_AND_ROOT_LOOKUP_WITH_EXPLICIT_BOUNDARY_SEAMS",
                       "guest_execution": False, "variant": name,
                       "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},
                       "harness_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                       "compile_command": command, "compile_exit": built.returncode,
                       "run_command": run_command, "run_exit": ran.returncode, "expected_exit": expected}
            (path / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
            self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
            print(ran.stdout)
            return ran

    def test_actual_registry_lifecycle(self):
        harness = (Path(__file__).with_name("native_runtime_registry_harness.rs.in")).read_text()
        actual = "\n".join(line for line in REGISTRY.read_text().splitlines() if not line.startswith("//!"))
        memory = ROOT / "crates/kernel-core/src/security/memory/process_owner.rs"
        lookup = block(OWNER_CONTEXT.read_text(), "pub(in super::super) fn registered_root(")
        harness = harness.replace("// ACTUAL_REGISTRY", actual).replace("ACTUAL_PROCESS_OWNER", str(memory))
        harness = harness.replace("// ACTUAL_REGISTERED_ROOT", lookup)
        ran = self.run_harness("actual-lifecycle", harness)
        self.assertIn("test result: ok", ran.stdout)
        self.assertIn("visible_prepared_writer_refuses_unrelated_root_lookup_until_release ... ok", ran.stdout)

    def test_actual_reader_has_eight_attempt_limit(self):
        actual = REGISTRY.read_text()
        reader = block(actual, "fn reader(")
        source = r'''
#![allow(dead_code)]
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::marker::PhantomData;
#[derive(Debug, PartialEq)] enum SvcError { Busy, Stale }
const BUSINESS_FAULT: u32 = 1;
fn fatal(_: u32) -> ! { panic!("reader custody corrupted") }
mod actual {
    use super::*;
    // ACTUAL_WRITER_BIT
    // A deterministic competing-reader seam increments the real atomic
    // immediately before selected CAS attempts. No production loop, branch,
    // result, pin acquisition or pin release is replaced.
    struct Gate { value: AtomicU64, failures: AtomicUsize, attempts: AtomicUsize, loads: AtomicUsize }
    impl Gate {
        fn load(&self, order: Ordering) -> u64 { self.loads.fetch_add(1, Ordering::Relaxed); self.value.load(order) }
        fn compare_exchange(&self, old: u64, new: u64, success: Ordering, failure: Ordering) -> Result<u64, u64> {
            let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
            if attempt < self.failures.load(Ordering::Relaxed) { self.value.fetch_add(1, Ordering::Relaxed); }
            self.value.compare_exchange(old, new, success, failure)
        }
        fn fetch_sub(&self, value: u64, order: Ordering) -> u64 { self.value.fetch_sub(value, order) }
    }
    struct Slot { gate: Gate }
    static REGISTRY: [Slot; 1] = [Slot { gate: Gate { value: AtomicU64::new(0), failures: AtomicUsize::new(0),
        attempts: AtomicUsize::new(0), loads: AtomicUsize::new(0) } }];
    // ACTUAL_READ_PIN
    // ACTUAL_READ_PIN_DROP
    // ACTUAL_READER
    fn reset(value: u64, failures: usize) {
        let gate = &REGISTRY[0].gate;
        gate.value.store(value, Ordering::Relaxed); gate.failures.store(failures, Ordering::Relaxed);
        gate.attempts.store(0, Ordering::Relaxed); gate.loads.store(0, Ordering::Relaxed);
    }
    #[test] fn eight_lost_cas_attempts_return_busy_without_a_pin() {
        reset(0, usize::MAX); assert!(matches!(reader(0), Err(SvcError::Busy)));
        let gate = &REGISTRY[0].gate;
        assert_eq!(gate.loads.load(Ordering::Relaxed), 8); assert_eq!(gate.attempts.load(Ordering::Relaxed), 8);
        assert_eq!(gate.value.load(Ordering::Relaxed), 8, "only the competing reader counts remain");
    }
    #[test] fn eighth_cas_may_acquire_exactly_one_pin() {
        reset(0, 7); let pin = reader(0).unwrap(); let gate = &REGISTRY[0].gate;
        assert_eq!(gate.attempts.load(Ordering::Relaxed), 8); assert_eq!(gate.value.load(Ordering::Relaxed), 8);
        drop(pin); assert_eq!(gate.value.load(Ordering::Relaxed), 7);
    }
    #[test] fn writer_saturation_and_invalid_slot_return_without_cas() {
        for value in [WRITER, WRITER - 1] {
            reset(value, 0); assert!(matches!(reader(0), Err(SvcError::Busy)));
            assert_eq!(REGISTRY[0].gate.loads.load(Ordering::Relaxed), 1);
            assert_eq!(REGISTRY[0].gate.attempts.load(Ordering::Relaxed), 0);
            assert_eq!(REGISTRY[0].gate.value.load(Ordering::Relaxed), value);
        }
        reset(0, 0); assert!(matches!(reader(1), Err(SvcError::Stale)));
        assert_eq!(REGISTRY[0].gate.loads.load(Ordering::Relaxed), 0);
    }
}
'''
        source = source.replace("// ACTUAL_WRITER_BIT", declaration(actual, "WRITER"))
        source = source.replace("// ACTUAL_READ_PIN_DROP", block(actual, "impl Drop for ReadPin {"))
        source = source.replace("// ACTUAL_READ_PIN", block(actual, "pub(super) struct ReadPin {"))
        self.run_harness("actual-reader-bound", source.replace("// ACTUAL_READER", reader))
        self.assertEqual(reader.count("0..8"), 1)
        negative = source.replace("// ACTUAL_READER", reader.replace("0..8", "0..9"))
        rejected = self.run_harness("negative-reader-ninth-attempt", negative, expected=101)
        self.assertIn("eight_lost_cas_attempts_return_busy_without_a_pin ... FAILED", rejected.stdout)

if __name__ == "__main__":
    unittest.main()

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
MANAGED_ROOTS = REGISTRY.with_name("managed_roots.rs")

def root_lookup():
    owner = OWNER_CONTEXT.read_text()
    return "\n".join(block(owner, marker) for marker in (
        "fn registered_for_scan(", "pub(in super::super) fn registered_root("))


class RuntimeRegistryTests(unittest.TestCase):
    def run_harness(self, name, harness, expected=0):
        with tempfile.TemporaryDirectory(prefix="cyx-runtime-registry-") as folder:
            path = Path(os.environ.get("CYX_RUNTIME_REGISTRY_EVIDENCE_DIR", folder)) / name
            path.mkdir(parents=True, exist_ok=True)
            source = path / "registry.rs"
            source.write_text(harness)
            rustc = os.environ.get("RUSTC", "rustc")
            command = [rustc, "--edition=2024", "--cfg", 'feature="v0303-native-owner-trial"',
                       "--cfg", 'feature="v0303-group-arena-trial"', "--test", str(source), "-o", str(path / "test")]
            built = subprocess.run(command, capture_output=True, text=True, timeout=60)
            (path / "compile.log").write_text(built.stdout + built.stderr)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            run_command = [str(path / "test"), "--test-threads=1", "--nocapture"]
            ran = subprocess.run(run_command, capture_output=True, text=True, timeout=60)
            (path / "run.log").write_text(ran.stdout + ran.stderr)
            inputs = [REGISTRY, OWNER_CONTEXT, MANAGED_ROOTS, Path(__file__),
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
        lookup = root_lookup()
        harness = harness.replace("// ACTUAL_REGISTRY", actual).replace("ACTUAL_PROCESS_OWNER", str(memory))
        harness = harness.replace("// ACTUAL_REGISTERED_ROOT", lookup)
        ran = self.run_harness("actual-lifecycle", harness)
        self.assertIn("test result: ok", ran.stdout)
        self.assertIn("visible_prepared_writer_refuses_unrelated_root_lookup_until_release ... ok", ran.stdout)

    def test_managed_root_scan_holds_one_actual_root_pin(self):
        harness = Path(__file__).with_name("native_runtime_registry_harness.rs.in").read_text()
        actual = "\n".join(line for line in REGISTRY.read_text().splitlines() if not line.startswith("//!"))
        signature = "pub(super) fn root_access(slot: usize, binding: OwnerBinding) -> Result<RootReadPin, SvcError> {"
        self.assertEqual(actual.count(signature), 1)
        actual = actual.replace(signature, signature + "\n    SCAN_ACCESSES.fetch_add(1, Ordering::Relaxed);", 1)
        # The complete registry and three managed-root methods are actual
        # production source. RootToken's stored identity/frame and table bytes
        # are explicit seams; real registry pins guard every observed read.
        managed = r'''
    mod managed_roots {
        use super::*;
        const ROOT: usize = 0;
        #[derive(Clone, Copy)] pub struct Frame { pub address: u64 }
        #[derive(Clone, Copy)]
        pub struct RootToken {
            pub binding: OwnerBinding, pub registry_slot: usize, pub epoch: u64,
            pub tables: [Frame; 1],
        }
        impl RootToken {
            pub fn binding(self) -> OwnerBinding { self.binding }
            pub fn registry_slot(self) -> usize { self.registry_slot }
            pub fn epoch(self) -> u64 { self.epoch }
            // ACTUAL_MANAGED_METHODS
        }
        fn read_table(frame: Frame, index: usize) -> Result<u64, SvcError> {
            super::runtime_registry::scan_table_read(frame.address, index)
        }
        pub struct RootRetired { pub binding: OwnerBinding, pub slot: usize, pub epoch: u64 }
        impl RootRetired {
            pub fn matches(&self, binding: OwnerBinding, slot: usize, epoch: u64) -> bool {
                self.binding == binding && self.slot == slot && self.epoch == epoch
            }
        }
    }
'''
        methods = "\n".join(block(MANAGED_ROOTS.read_text(), sig) for sig in (
            "pub(super) fn validate_binding(", "pub(super) fn read_entry(",
            "pub(super) fn count_nonzero_entries("))
        managed = managed.replace("// ACTUAL_MANAGED_METHODS", methods)
        harness = harness.replace(block(harness, "mod managed_roots {"), managed)
        harness = harness.replace("slot: reservation.slot(), epoch: reservation.epoch(),",
            "registry_slot: reservation.slot(), epoch: reservation.epoch(),\n"
            "                    tables: [managed_roots::Frame { address: (reservation.slot() as u64 + 1) * 4096 }],")
        observations = r'''
        static SCAN_ACCESSES: AtomicUsize = AtomicUsize::new(0);
        static SCAN_READS: AtomicUsize = AtomicUsize::new(0);
        static SCAN_SEEN: [AtomicBool; 512] = [const { AtomicBool::new(false) }; 512];
        static SCAN_FAIL_AT: AtomicUsize = AtomicUsize::new(usize::MAX);
        static SCAN_RECLAIM_AT: AtomicUsize = AtomicUsize::new(usize::MAX);
        fn scan_reset() {
            SCAN_ACCESSES.store(0, Ordering::Relaxed); SCAN_READS.store(0, Ordering::Relaxed);
            SCAN_FAIL_AT.store(usize::MAX, Ordering::Relaxed);
            SCAN_RECLAIM_AT.store(usize::MAX, Ordering::Relaxed);
            for seen in &SCAN_SEEN { seen.store(false, Ordering::Relaxed); }
        }
        pub(super) fn scan_table_read(address: u64, index: usize) -> Result<u64, SvcError> {
            assert!(index < 512);
            let slot = owner_context::CURRENT.load(Ordering::Acquire);
            let binding = owner_context::current()?.0;
            assert_eq!(address, binding.root_pa());
            assert_eq!(REGISTRY[slot - FIRST].root_readers.load(Ordering::Acquire), 1,
                "the real root pin must span every table-byte observation");
            assert!(!SCAN_SEEN[index].swap(true, Ordering::Relaxed), "visit each slot once");
            SCAN_READS.fetch_add(1, Ordering::Relaxed);
            if SCAN_RECLAIM_AT.load(Ordering::Relaxed) == index {
                assert_eq!(begin_root_reclaim(slot, binding), Err(SvcError::Busy),
                    "revocation may close admission but cannot free an actively scanned root");
            }
            if SCAN_FAIL_AT.load(Ordering::Relaxed) == index { return Err(SvcError::Unauthorized); }
            Ok(if index % 17 == 0 { (index as u64 + 1) * 4096 | 3 } else { 0 })
        }
'''
        cases = r'''
            fn scan_root(token: Registration) -> managed_roots::RootToken {
                managed_roots::RootToken { binding: token.binding, registry_slot: token.slot, epoch: token.epoch,
                    tables: [managed_roots::Frame { address: token.binding.root_pa() }] }
            }
            #[test]
            fn managed_scan_visits_every_slot_with_one_root_access() {
                reset(); let token = published(2); let root = scan_root(token); scan_reset();
                owner_context::CURRENT.store(token.slot, Ordering::Release);
                let count = root.count_nonzero_entries(token.binding, 128..384).unwrap();
                assert_eq!(count, (128..384).filter(|index| index % 17 == 0).count());
                assert_eq!(SCAN_READS.load(Ordering::Relaxed), 256);
                assert_eq!(SCAN_ACCESSES.load(Ordering::Relaxed), 1,
                    "one bounded scan must not reacquire custody for each root slot");
                for (index, seen) in SCAN_SEEN.iter().enumerate() {
                    assert_eq!(seen.load(Ordering::Relaxed), (128..384).contains(&index));
                }
                assert_eq!(REGISTRY[token.slot - FIRST].root_readers.load(Ordering::Acquire), 0);
                assert_eq!(REGISTRY[token.slot - FIRST].gate.load(Ordering::Acquire), 0);
            }
            #[test]
            fn managed_scan_retains_pin_across_mid_scan_revocation() {
                reset(); let token = published(2); let root = scan_root(token);
                let finalizer = begin_close(token).unwrap(); scan_reset();
                owner_context::CURRENT.store(token.slot, Ordering::Release);
                SCAN_RECLAIM_AT.store(128, Ordering::Relaxed);
                assert_eq!(root.count_nonzero_entries(token.binding, 0..256),
                    Ok((0..256).filter(|index| index % 17 == 0).count()));
                assert_eq!(SCAN_ACCESSES.load(Ordering::Relaxed), 1);
                assert_eq!(SCAN_READS.load(Ordering::Relaxed), 256);
                assert_eq!(REGISTRY[token.slot - FIRST].root_readers.load(Ordering::Acquire), 0);
                assert_eq!(root.count_nonzero_entries(token.binding, 0..1), Err(SvcError::Stale));
                assert_eq!(SCAN_READS.load(Ordering::Relaxed), 256, "revoked copies cannot read");
                assert_eq!(with_finalizer(&finalizer, || begin_root_reclaim(token.slot, token.binding)).unwrap(), Ok(()));
            }
            #[test]
            fn managed_scan_releases_pin_on_table_error_and_preserves_admission_checks() {
                reset(); let token = published(2); let root = scan_root(token); scan_reset();
                owner_context::CURRENT.store(token.slot, Ordering::Release);
                for range in [8..7, 511..513, 513..513] {
                    assert_eq!(root.count_nonzero_entries(token.binding, range), Err(SvcError::Invalid));
                }
                assert_eq!(root.count_nonzero_entries(owner_context::parent(), 0..1), Err(SvcError::Stale));
                owner_context::CURRENT.store(0, Ordering::Release);
                assert_eq!(root.count_nonzero_entries(token.binding, 0..1), Err(SvcError::Unauthorized));
                owner_context::CURRENT.store(token.slot, Ordering::Release);
                let held = writer(token.slot - FIRST).unwrap();
                assert_eq!(root.count_nonzero_entries(token.binding, 0..1), Err(SvcError::Busy)); drop(held);
                assert_eq!(SCAN_ACCESSES.load(Ordering::Relaxed), 0);
                assert_eq!(SCAN_READS.load(Ordering::Relaxed), 0);
                SCAN_FAIL_AT.store(17, Ordering::Relaxed);
                assert_eq!(root.count_nonzero_entries(token.binding, 0..256), Err(SvcError::Unauthorized));
                assert_eq!(SCAN_READS.load(Ordering::Relaxed), 18);
                assert_eq!(SCAN_ACCESSES.load(Ordering::Relaxed), 1);
                assert_eq!(REGISTRY[token.slot - FIRST].root_readers.load(Ordering::Acquire), 0);
                assert_eq!(REGISTRY[token.slot - FIRST].gate.load(Ordering::Acquire), 0);
                let finalizer = begin_close(token).unwrap();
                assert_eq!(with_finalizer(&finalizer, || begin_root_reclaim(token.slot, token.binding)).unwrap(), Ok(()));
            }
'''
        marker = "            #[test]\n            fn duplicate_reserved_actor_and_capacity_are_bounded()"
        self.assertIn(marker, harness)
        harness = harness.replace(marker, cases + marker, 1)
        harness = harness.replace("// ACTUAL_REGISTRY", actual + observations)
        harness = harness.replace("ACTUAL_PROCESS_OWNER", str(ROOT / "crates/kernel-core/src/security/memory/process_owner.rs"))
        harness = harness.replace("// ACTUAL_REGISTERED_ROOT", root_lookup())
        result = self.run_harness("actual-managed-root-scan", harness)
        self.assertIn("managed_scan_visits_every_slot_with_one_root_access ... ok", result.stdout)
        # Frozen original read choreography: retain every per-entry check,
        # but reacquire registry custody for each word as the old tree walk did.
        legacy = r'''pub(super) fn count_nonzero_entries(self, binding: OwnerBinding,
            indices: core::ops::Range<usize>) -> Result<usize, SvcError> {
            if indices.start > indices.end || indices.end > 512 { return Err(SvcError::Invalid); }
            let mut linked = 0;
            for index in indices { linked += usize::from(self.read_entry(binding, index)? != 0); }
            Ok(linked)
        }'''
        negative = harness.replace(block(harness, "pub(super) fn count_nonzero_entries("), legacy, 1)
        result = self.run_harness("negative-managed-root-per-entry-pins", negative, expected=101)
        self.assertIn("managed_scan_visits_every_slot_with_one_root_access ... FAILED", result.stdout)
        self.assertIn("managed_scan_retains_pin_across_mid_scan_revocation ... FAILED", result.stdout)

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

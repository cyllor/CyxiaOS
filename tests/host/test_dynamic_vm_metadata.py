"""Keep every dynamic VM obligation while reducing the actual retained storage.

VM operations below execute the production bodies with the existing counted
ledger/table seams. The optional ELF check instead consumes the immutable
report from a complete AArch64 build and executes the real startup charge gate.
Neither test executes a guest or proves native PTE/TLB/FrameMeta effects.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_browser_runtime_vm import JIT, large_frame_source, process_source
from tests.host.test_chromium_native_vm import ROOT, CORE, NATIVE, block, execute, adapt_vm_fixture_source
from tools import elf64

FEATURES = ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
            "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
            "v0303-browser-runtime-trial")

SDK_FEATURES = ("v0303-native-owner-trial", "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial")

CASES = r'''
        const SDK: bool = !cfg!(feature = "v0303-browser-runtime-trial");

        fn dynamic_vm() -> Vm<'static> {
            #[cfg(feature = "v0303-browser-runtime-trial")]
            { browser_vm(0) }

            #[cfg(not(feature = "v0303-browser-runtime-trial"))]
            {
                let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
                v.budget = VmBudget::new(SPACE.actor, v.capacity.vm_limits()).unwrap();
                v.quota = SPARSE_PAGE_SLOTS;
                v
            }
        }
        fn dynamic_pending(v: &Vm, state: &PageState) -> Option<Handle> {
            state.reserved_handle(&v.header.pending_frames).unwrap()
        }

        #[test]
        fn dynamic_metadata_primary_and_second_identity_preserve_every_bit() {
            for table in [1, u32::MAX] {
                for generation in [1, 1u64 << 63, u64::MAX] {
                    let held = Handle { table, index: u32::MAX,
                        generation, owner: Owner { slot: u32::MAX - 1, generation: u64::MAX - generation + 1 } };
                    let owned = Handle { index: 0, generation: generation.wrapping_add(1), ..held };
                    for address in [0, (1u64 << 32) + 4096, 1u64 << 63, u64::MAX] {
                        let frame = Frame { handle: held, address };
                        let mut pending = PendingFrames::empty();
                        let mut state = PageState::default();
                        state.hold_reserved(frame, &mut pending);
                        assert!(state.has_reserved() && state.mapping().is_none());
                        assert_eq!(state.reserved_handle(&pending), Ok(Some(held)));
                        let mapping = Mapping { frame: Frame { handle: owned, address },
                            owned: true, shared: false, write: true, execute: false, present: true };
                        pending.check_owned(1).unwrap();
                        state.set_owned_mapping(mapping, &mut pending);
                        assert_eq!(state.reserved_handle(&pending), Ok(Some(held)));
                        assert_eq!((state.mapping().unwrap().frame.handle, state.mapping().unwrap().frame.address),
                            (owned, address));
                        // An absent or out-of-range second key fails closed;
                        // it cannot silently borrow the primary mapping.
                        let mut missing = state;
                        missing.extra_pending = core::num::NonZeroU16::new(MAX_PAGES as u16 + 1);
                        assert_eq!(missing.reserved_handle(&pending), Err(SvcError::Stale));
                        assert!(missing.has_reserved());
                        missing.extra_pending = state.extra_pending;
                        state.clear_reserved(&mut pending);
                        assert_eq!(missing.reserved_handle(&pending), Err(SvcError::Stale));
                        assert_eq!(missing.mapping().unwrap().frame.handle, owned);
                        assert!(!state.has_reserved());
                        pending.check_owned(MAX_PAGES).unwrap();
                        state.set_mapping(None);
                        state.hold_reserved(frame, &mut pending);
                        state.reserved_committed = true;
                        state.publish_from_pending(Mapping { frame, owned: false, ..mapping }, &mut pending);
                        assert_eq!((state.mapping().unwrap().frame.handle, state.mapping().unwrap().frame.address),
                            (held, address));
                        assert!(!state.has_reserved() && !state.reserved_committed);
                    }
                }
            }
        }

        fn dynamic_owned_request(id: u64) -> [u64; 6] {
            let mut args = request(id, MAX_PAGES as u64, 1);
            // The SDK's legacy aperture starts in an unmappable guard.
            if SDK { args[0] = BrowserLayout::trial_v1().v8().sandbox.start; }
            args
        }

        fn dynamic_owned_eight() -> (Vm<'static>, u64, [Handle; MAX_PAGES]) {
            let mut v = dynamic_vm();
            v.page_count = MAX_PAGES;
            for i in 0..MAX_PAGES {
                v.owned[i] = Some(Frame {
                    handle: Handle { index: i as u32, table: 1, generation: 1, owner: v.owner },
                    address: FRAME_BASE + i as u64 * PAGE as u64,
                });
            }
            v.reserve(SPACE, 123, dynamic_owned_request(1)).unwrap();
            let cap = last_reply()[0];
            let pending = core::array::from_fn(|i| dynamic_pending(&v, v.states.get(0, i as u64).unwrap()).unwrap());
            let args = mapping(&v, 2);
            v.map(124, args).unwrap();
            let publications = EFFECTS.with(|e| e.borrow().publications);
            v.map(999, args).unwrap();
            assert_eq!(EFFECTS.with(|e| e.borrow().publications), publications,
                "replayed MapOwned published a second copy");
            for (i, original) in pending.iter().copied().enumerate() {
                let row = v.states.get(0, i as u64).unwrap();
                assert_eq!(dynamic_pending(&v, row), Some(original),
                    "MapOwned lost its independent eager responsibility");
                assert_eq!(row.mapping().unwrap().frame.handle, v.owned[i].unwrap().handle);
            }
            (v, cap, pending)
        }

        #[test]
        fn dynamic_metadata_all_pending_responsibilities_fit() {
            let mut v = dynamic_vm();
            assert_eq!(SPARSE_PAGE_SLOTS, if SDK { 2048 } else { 2304 });
            let count = SPARSE_PAGE_SLOTS as u64;
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, count + 1, Protection::ReadWrite, false)));
            let mut handles = Vec::new();
            // These are deliberately distinct first faults, with no second
            // fault completing the earlier one. A signal may redirect PC.
            for i in 0..count {
                let context = current_fault(&v, address + i * PAGE as u64, true);
                assert!(v.fault(SPACE, &context), "pending capacity shrank at row {i}");
                let state = v.states.get(0, i).unwrap();
                assert!(state.mapping().is_none() && !state.reserved_committed);
                handles.push(dynamic_pending(&v, state).expect("lost first-fault responsibility"));
            }
            assert_eq!(v.states.len(), SPARSE_PAGE_SLOTS);
            assert_eq!(v.states.free_capacity(), 0);
            assert!(!v.fault(SPACE, &current_fault(&v, address + count * PAGE as u64, true)));
            for (i, handle) in handles.iter().copied().enumerate() {
                assert_eq!(dynamic_pending(&v, v.states.get(0, i as u64).unwrap()), Some(handle));
            }
            EFFECTS.with(|e| assert!(e.borrow().commits.is_empty()));
            LEDGER.with(|l| assert_eq!(l.borrow().reserved, handles));
            println!("pending_rows={} row_bytes={} pending_table_bytes={}", count,
                core::mem::size_of::<Option<PageEntry<PageState>>>(),
                core::mem::size_of::<PendingFrames>());
            assert_eq!(core::mem::size_of::<PendingFrames>(), MAX_PAGES * 28);
            assert_eq!(PAGE_STATE_BYTES, if SDK { 2048 * 64 } else { 2304 * 56 });
        }

        #[test]
        fn dynamic_metadata_full_owned_set_does_not_block_fault_publication() {
            let (mut v, _, pending) = dynamic_owned_eight();
            let address = complete(v.linux_vm(SPACE, 123, 3,
                linux_mmap(0, 1, Protection::ReadWrite, false)));
            let context = current_fault(&v, address, true);
            assert!(v.fault(SPACE, &context));
            let held = dynamic_pending(&v, v.states.get(1, 0).unwrap()).unwrap();
            let fresh = current_fault(&v, address, true);
            EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Busy));
            assert!(v.fault(SPACE, &fresh));
            assert_eq!(dynamic_pending(&v, v.states.get(1, 0).unwrap()), Some(held));
            assert!(v.states.get(1, 0).unwrap().mapping().is_none());
            EFFECTS.with(|e| { let mut e = e.borrow_mut(); e.admission_error = None;
                e.commit_error = Some(SvcError::Busy); });
            assert!(!v.fault(SPACE, &fresh));
            assert_eq!(dynamic_pending(&v, v.states.get(1, 0).unwrap()), Some(held));
            EFFECTS.with(|e| e.borrow_mut().commit_error = None);
            assert!(v.fault(SPACE, &fresh), "publishing the ordinary pending frame needs no ninth side slot");
            let completed = v.states.get(1, 0).unwrap();
            assert_eq!(completed.mapping().unwrap().frame.handle, held);
            assert_eq!(dynamic_pending(&v, completed), None);
            assert!(!completed.reserved_committed);
            assert!(!v.fault(SPACE, &fresh), "replay cannot allocate or retain a second mapping");
            for (i, original) in pending.into_iter().enumerate() {
                assert_eq!(dynamic_pending(&v, v.states.get(0, i as u64).unwrap()), Some(original));
            }
            LEDGER.with(|l| assert_eq!(l.borrow().retained.iter().filter(|h| **h == held).count(), 1));
        }

        #[test]
        fn dynamic_metadata_failed_cleanup_keeps_second_custody_until_reclaim() {
            let (mut v, cap, pending) = dynamic_owned_eight();
            LEDGER.with(|l| l.borrow_mut().shares.push(pending[0]));
            let release = [cap, 0, MAX_PAGES as u64 * PAGE as u64, 3, 0, 0];
            assert_eq!(v.unmap(SPACE.actor, 123, release), Err(Errno::Again));
            let row = v.states.get(0, 0).unwrap();
            assert_eq!(row.cleanup_stage, 3);
            assert_eq!(dynamic_pending(&v, row), Some(pending[0]),
                "failed reclaim freed second custody before its external reference stopped");
            let retained = LEDGER.with(|l| l.borrow().retained.clone());
            assert_eq!(v.unmap(SPACE.actor, 456, release), Err(Errno::Again));
            assert_eq!(LEDGER.with(|l| l.borrow().retained.clone()), retained,
                "cleanup replay released a mapping reference twice");
            assert_eq!(dynamic_pending(&v, v.states.get(0, 0).unwrap()), Some(pending[0]));
            EFFECTS.with(|e| assert!(!e.borrow().reclaimed.contains(&pending[0])));
            LEDGER.with(|l| l.borrow_mut().shares.clear());
            v.unmap(SPACE.actor, 789, release).unwrap();
            assert!(v.states.is_empty());
            assert!(!v.owned_mapped);
            let reclaimed = EFFECTS.with(|e| e.borrow().reclaimed.clone());
            for handle in pending { assert_eq!(reclaimed.iter().filter(|h| **h == handle).count(), 1); }
            v.unmap(SPACE.actor, 999, release).unwrap();
            EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed, reclaimed));
            // A second MapOwned cycle must have all eight second-custody slots.
            v.reserve(SPACE, 123, dynamic_owned_request(4)).unwrap();
            let again = [last_reply()[0], selector(7, OWNED_PAGE_SLOT), 0, 2, 5, 0];
            v.map(124, again).unwrap();
            assert_eq!(v.states.len(), MAX_PAGES);
        }
'''


def behavior_source(*, sdk=False):
    actual = large_frame_source() if sdk else process_source()
    end = actual.rfind("    }\n}")
    return actual[:end] + adapt_vm_fixture_source(CASES) + actual[end:]


def report_from_elf(path, name="V0303_KERNEL_METADATA_REPORT", words=4):
    raw = path.read_bytes()
    decoded = elf64.decode(raw)
    if decoded["machine"] != 183:
        raise ValueError("expected an actual AArch64 kernel")
    loads = [s for s in decoded["segments"] if s["type"] == 1]
    symbol = elf64.symbol(raw, name, loads)
    size = words * 8
    if symbol["size"] != size:
        raise ValueError("metadata report size differs")
    locations = [s["offset"] + symbol["va"] - s["va"] for s in loads
                 if s["va"] <= symbol["va"] and symbol["va"] + size <= s["va"] + s["size"]]
    if len(locations) != 1:
        raise ValueError("metadata report must be backed by unique ELF bytes")
    return struct.unpack_from(f"<{words}Q", raw, locations[0])


class DynamicVmMetadataTests(unittest.TestCase):
    def test_actual_pending_mapping_and_cleanup_behavior(self):
        result = execute(behavior_source(), "dynamic-metadata-behavior", ("dynamic_metadata_", "--nocapture"),
                         FEATURES, (Path(__file__),))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("4 passed", result.stdout)

    def test_sdk_pending_mapping_and_cleanup_behavior(self):
        result = execute(behavior_source(sdk=True), "sdk-metadata-behavior", ("dynamic_metadata_", "--nocapture"),
                         SDK_FEATURES, (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("4 passed", result.stdout)

    def test_negative_controls_detect_lost_or_prematurely_freed_responsibilities(self):
        actual = behavior_source()
        start = "let mut state = self.states.get(index, i).copied().unwrap_or_default();"
        self.assertEqual(actual.count(start), 1)
        lost = actual.replace(start, "let mut state = PageState::default();")
        cleanup = block(actual, "fn drop_page(")
        reclaim = "reclaim(ledger, frame_for(ledger, handle))?;"
        self.assertEqual(cleanup.count(reclaim), 1)
        premature = actual.replace(cleanup, cleanup.replace(reclaim,
            "state.clear_reserved(pending_frames);\n                " + reclaim))

        storage_path = NATIVE.parent / "task_vm/mapping_storage.rs"
        storage = storage_path.read_text()
        publish = block(storage, "pub(super) fn publish_from_pending(&mut self, mapping: Mapping, _: &mut PendingFrames)")
        allocate_first = r'''pub(super) fn publish_from_pending(&mut self, mapping: Mapping, pending: &mut PendingFrames) {
            if self.primary_is_reserved {
                let held = self.reserved_handle(pending).unwrap().unwrap();
                self.extra_pending = Some(pending.hold_owned(held));
                self.primary_is_reserved = false;
            }
            self.mapping_record = Some(mapping.into());
            self.clear_reserved(pending);
            self.reserved_committed = false;
        }'''
        include = f'#[path = "{storage_path}"] mod mapping_storage;'
        self.assertEqual(actual.count(include), 1)
        transient_ninth = actual.replace(include,
            "mod mapping_storage {\n" + storage.replace(publish, allocate_first) + "\n}")
        cases = (
            ("negative-lost-owned-pending", lost,
             "dynamic_metadata_full_owned_set_does_not_block_fault_publication",
             "MapOwned lost its independent eager responsibility"),
            ("negative-premature-second-release", premature,
             "dynamic_metadata_failed_cleanup_keeps_second_custody_until_reclaim",
             "failed reclaim freed second custody"),
            ("negative-transient-ninth-pending", transient_ninth,
             "dynamic_metadata_full_owned_set_does_not_block_fault_publication",
             "production fail-stop reached in host seam"),
        )
        for name, mutant, case, message in cases:
            with self.subTest(mutation=name):
                result = execute(mutant, name, ("--exact", "production::tests::" + case),
                                 FEATURES, (Path(__file__),))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)

    @unittest.skipUnless(os.environ.get("CYX_DYNAMIC_METADATA_ELF"), "needs a complete signed AArch64 ELF")
    def test_signed_elf_passes_actual_startup_charge_gate(self):
        elf = Path(os.environ["CYX_DYNAMIC_METADATA_ELF"]).resolve()
        report = report_from_elf(elf)
        vm_report = report_from_elf(elf, "V0303_VM_CAPACITY_REPORT", 13)
        self.assertEqual(report[:2], (0x4359584D45544131, 1))
        self.assertEqual(report[3], 512 * 1024)
        owner = (CORE / "control_plane/mod.rs").read_text()
        pool = (CORE / "control_plane/control_pool_v0199.rs").read_text().split("#[cfg(test)]", 1)[0]
        media = (CORE / "security/file_media_unified_v1.rs").read_text()
        snapshot = re.search(r"pub const SNAP_MGMT_CONTROL_KIB: u32 = \d+;", media).group(0)
        source = "\n".join((
            "#![allow(dead_code)]",
            "mod security { pub mod file_media_unified_v1 {", snapshot, "}}",
            "mod control_plane {", block(owner, "pub enum Error {", True),
            "pub mod control_pool_v0199 {", pool, "}}",
            "#[test] fn actual_signed_metadata_admission() {",
            "use control_plane::control_pool_v0199::{Row, check_charges};",
            f"let actual_bytes = {report[2]}usize;",
            'println!("signed_kernel_metadata={} limit={}", actual_bytes, Row::KernelMetadata.limit_bytes());',
            "assert_eq!(check_charges(&[(Row::KernelMetadata, actual_bytes)]), Ok(()),",
            '"the complete signed kernel must pass its unchanged startup gate");', "}",
        ))
        with tempfile.TemporaryDirectory(prefix="cyx-dynamic-charge-") as temp:
            directory = Path(os.environ.get("CYX_DYNAMIC_METADATA_EVIDENCE_DIR", temp))
            directory.mkdir(parents=True, exist_ok=True)
            path, binary = directory / "signed-charge.rs", directory / "signed-charge"
            path.write_text(source)
            command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path), "-o", str(binary)]
            compiled = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
            (directory / "signed-charge-compile.log").write_text(compiled.stdout + compiled.stderr)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            run_command = [str(binary), "--nocapture"]
            result = subprocess.run(run_command, capture_output=True, text=True, timeout=30)
            (directory / "signed-charge-run.log").write_text(result.stdout + result.stderr)
            (directory / "signed-charge-receipt.json").write_text(json.dumps({
                "kind": "HOST_ACTUAL_STARTUP_GATE_WITH_COMPLETE_AARCH64_ELF_REPORT",
                "guest_execution": False, "formal_verdict": False,
                "elf": str(elf), "elf_sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
                "report": report, "vm_report": vm_report,
                "command": command, "compile_exit": compiled.returncode,
                "run_command": run_command, "run_exit": result.returncode,
            }, indent=2) + "\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            case = os.environ.get("CYX_DYNAMIC_METADATA_CASE", "dynamic-epoll")
            expected = {"dynamic-sdk": (2, 2048, 64), "dynamic-epoll": (5, 2304, 56)}
            self.assertIn(case, expected)
            revision, slots, row_size = expected[case]
            self.assertEqual(vm_report[:7], (0x435958564D434150, revision, 8, slots, 64, 128, 32))
            self.assertEqual(vm_report[8], slots * row_size)
            self.assertEqual(vm_report[10:], (448 * 1024, 118, 0))


if __name__ == "__main__":
    unittest.main()

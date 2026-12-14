"""Source-executed VM stop custody with counted, explicit CPU return seams.

This verifies the actual Linux/native VM dispatch path. It does not qualify
hardware SGIs, native CPU concurrency or a Chromium workload.
"""
from pathlib import Path
import unittest

from tests.host.test_chromium_native_vm import NATIVE, block, execute, adapt_vm_fixture_source
from tests.host.test_native_jit_owner import source as jit_source


CASES = r'''
        fn parallel_peer_enter(v: &mut Vm) {
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 0, 7)));
            v.observe_enter(0, 7).unwrap();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 2, 7)));
        }
        fn parallel_peer_return(v: &mut Vm) {
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 0, 7)));
            v.observe_stopped(0, 7).unwrap();
            stop_requests::simulated_complete_user_return(v.owner_binding, 7);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 2, 7)));
        }

        #[test]
        fn parallel_vm_stop_retains_original_call_until_actual_peer_return() {
            let mut v = vm();
            parallel_peer_enter(&mut v);
            let call = linux_mmap(0, 2, Protection::ReadWrite, false);
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Pending));
            let stop = v.execution_stop.expect("accepted request must own its stop");
            assert!(v.linux_request_retained(1));
            assert_eq!((v.used, v.active_pages()), (0, 0));
            no_allocations_or_publications();
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Err(linux_vm::Error::Again));
            assert_eq!(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::ReadWrite, false)),
                Err(linux_vm::Error::Invalid));
            assert_eq!(v.execution_stop, Some(stop));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 0, 8)));
            stop_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 2, 7)));
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Pending));
            assert_eq!((v.used, v.active_pages()), (0, 0));
            parallel_peer_return(&mut v);
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Complete(v.base)));
            assert!(v.execution_stop.is_none()); assert!(!v.linux_request_retained(1));
            assert_eq!((v.used, v.active_pages()), (1, 2));
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Complete(v.base)));
            assert_eq!(v.used, 1);
        }

        #[test]
        fn parallel_vm_stop_jit_refusal_waits_for_return_and_preserves_rx_mapping() {
            for unmap in [false, true] {
                let (mut v, address, ticket) = jit_page();
                jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
                let leaf = v.tables.read_leaf(0).unwrap();
                let used = v.used;
                let frame = v.states.get(0, 0).unwrap().mapping().unwrap().frame.handle;
                parallel_peer_enter(&mut v);
                let call = if unmap { linux_vm::Call::Munmap { address, length: PAGE as u64 } }
                    else { linux_vm::Call::Mprotect { address, length: PAGE as u64,
                        protection: Protection::ReadWrite } };
                assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
                let stop = v.execution_stop.unwrap();
                assert_eq!(v.linux_vm(SPACE, 123, 3, call), Err(linux_vm::Error::Again));
                assert_eq!(v.execution_stop, Some(stop));
                assert_eq!(v.pending_vm_stop, Some((2, call)));
                assert_eq!(v.tables.read_leaf(0).unwrap(), leaf);
                parallel_peer_return(&mut v);
                assert_eq!(v.linux_vm(SPACE, 123, 2, call),
                    Ok(linux::Outcome::Refused(linux_vm::Error::Access)));
                assert!(!v.linux_request_retained(2));
                assert!(v.execution_stop.is_none());
                assert!(v.execution.stopping_request().is_none());
                assert!(v.execution.frozen_request().is_none());
                assert_eq!(v.used, used);
                assert_eq!(v.tables.read_leaf(0).unwrap(), leaf);
                let mapping = v.states.get(0, 0).unwrap().mapping().unwrap();
                assert!(mapping.execute && !mapping.write);
                assert_eq!(mapping.frame.handle, frame);
                v.observe_enter(2, 7).unwrap();
                v.observe_stopped(2, 7).unwrap();
                stop_requests::simulated_complete_user_return(v.owner_binding, 7);
            }
        }

        #[test]
        fn parallel_vm_partial_protect_error_keeps_receipt_and_true_permissions() {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            v.budget = VmBudget::new(SPACE.actor, VmLimits {
                virtual_pages: v.region.pages(), committed_pages: SPARSE_PAGE_SLOTS as u64 + MAX_PAGES as u64,
                page_table_pages: 123, metadata_bytes: VM_METADATA_LIMIT_BYTES,
            }).unwrap();
            v.quota = SPARSE_PAGE_SLOTS;
            let pages = MAX_PAGES * 2;
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, pages as u64, Protection::ReadWrite, false)));
            for page in 0..pages {
                let va = address + page as u64 * PAGE as u64;
                finish_anonymous_fault(&mut v, va, true);
                let state = v.states.get(0, page as u64).unwrap();
                let mapping = state.mapping().expect("partial-protect setup needs a published page");
                assert!(mapping.present && mapping.write && !mapping.execute);
                assert!(state.reserved.is_none());
                assert_eq!(v.tables.leaf(SPACE, va), Ok(mapping.descriptor().unwrap()));
            }
            assert_eq!(v.states.len(), pages);
            EFFECTS.with(|e| {
                assert_eq!(e.borrow().commits.len(), pages);
                assert_eq!(e.borrow().publications, pages);
            });
            let call = linux_vm::Call::Mprotect { address, length: pages as u64 * PAGE as u64,
                protection: Protection::Read };
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            // Acceptance breaks the first batch; its ACK and settlement need
            // the next paid turn before injecting the later-batch refusal.
            assert!(!v.pending_protect.unwrap().batch_complete);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert!(v.pending_protect.unwrap().batch_complete);
            EFFECTS.with(|e| e.borrow_mut().metadata_error = Some(Errno::NoMemory));
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Err(linux_vm::Error::NoMemory));
            assert!(v.pending_protect.is_none());
            assert!(v.execution_stop.is_none());
            assert!(v.execution.frozen_request().is_none());
            assert!(!v.linux_request_retained(2));
            assert_eq!(v.receipts[v.used - 1].unwrap().error, Some(Errno::NoMemory));
            for page in 0..pages {
                let expected = if page < MAX_PAGES { Protection::Read } else { Protection::ReadWrite };
                assert_eq!(v.permissions[0].unwrap().at(page as u64), Some(expected));
                let mapping = v.states.get(0, page as u64).unwrap().mapping().unwrap();
                assert_eq!((mapping.present, mapping.write), (expected.readable(), expected.writable()));
            }
            EFFECTS.with(|e| e.borrow_mut().metadata_error = None);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Err(linux_vm::Error::NoMemory));
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }

        #[test]
        fn parallel_vm_stop_definite_refusal_releases_only_its_completed_stop() {
            let mut v = vm();
            parallel_peer_enter(&mut v);
            let call = linux_vm::Call::Mmap { hint: 0, length: 3,
                protection: Protection::ReadWrite, fixed_noreplace: false,
                backing: linux_vm::Backing::Anonymous };
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Pending));
            parallel_peer_return(&mut v);
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Err(linux_vm::Error::Invalid));
            assert!(v.execution_stop.is_none()); assert!(!v.linux_request_retained(1));
            assert_eq!((v.used, v.active_pages()), (0, 0));
            no_allocations_or_publications();
            v.observe_enter(2, 7).unwrap();
            v.observe_stopped(2, 7).unwrap();
            stop_requests::simulated_complete_user_return(v.owner_binding, 7);
        }

        #[test]
        fn parallel_vm_stop_metadata_busy_keeps_the_same_custody() {
            let mut v = vm();
            let call = linux_mmap(0, 2, Protection::ReadWrite, false);
            EFFECTS.with(|e| e.borrow_mut().metadata_error = Some(Errno::Again));
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Pending));
            let key = v.execution_stop.unwrap();
            assert!(v.linux_request_retained(1));
            assert_eq!(v.mutation_stop(), Err(Errno::Again), "fault cannot steal a VM request's stop");
            assert_eq!(v.execution_stop, Some(key));
            EFFECTS.with(|e| e.borrow_mut().metadata_error = None);
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Complete(v.base)));
            assert!(v.execution_stop.is_none()); assert_eq!(v.used, 1);
        }

        #[test]
        fn parallel_vm_stop_does_not_take_an_existing_fault_stop() {
            let mut v = vm();
            assert_eq!(v.mutation_stop(), Ok(true));
            let fault_key = v.execution_stop.unwrap();
            let call = linux_mmap(0, 1, Protection::ReadWrite, false);
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Err(linux_vm::Error::Again));
            assert!(!v.linux_request_retained(1));
            assert_eq!(v.execution_stop, Some(fault_key));
            assert_eq!((v.used, v.active_pages()), (0, 0));
            v.mutation_resume().unwrap();
            assert_eq!(v.linux_vm(SPACE, 123, 1, call), Ok(linux::Outcome::Complete(v.base)));
        }

        #[test]
        fn parallel_vm_stop_bbm_needs_separate_stop_and_tlb_receipts() {
            let mut v = vm();
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert!(v.fault(SPACE, &current_fault(&v, address, true)));
            let original = v.tables.read_leaf(0).unwrap();
            parallel_peer_enter(&mut v);
            let call = linux_vm::Call::Mprotect { address, length: PAGE as u64, protection: Protection::Read };
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.tables.read_leaf(0).unwrap(), original);
            let stop = v.execution_stop.unwrap();
            parallel_peer_return(&mut v);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.execution_stop, Some(stop));
            assert_eq!(v.tables.read_leaf(0).unwrap(), 0);
            // A completed execution stop does not ACK the new BBM batch.
            // The next paid turn services CPU2 while CPU0 still owes its TLB ACK.
            assert_eq!(v.execution.pending_mask(), (1 << 0) | (1 << 2));
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.execution_stop, Some(stop));
            assert_eq!(v.tables.read_leaf(0).unwrap(), 0);
            assert_eq!(v.execution.pending_mask(), 1);
            assert!(v.linux_request_retained(2));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 0, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((v.owner_binding, 2, 7)));
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Complete(0)));
            assert!(v.execution_stop.is_none()); assert!(!v.linux_request_retained(2));
            assert_eq!(v.tables.read_leaf(0).unwrap() & 2, 0);
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }

        #[test]
        fn parallel_vm_stop_transition_capacity_failure_cancels_only_unpublished_work() {
            for unmap in [false, true] {
                let mut v = vm();
                let address = complete(v.linux_vm(SPACE, 123, 1,
                    linux_mmap(0, 1, Protection::ReadWrite, false)));
                assert!(v.fault(SPACE, &current_fault(&v, address, true)));
                let original = v.tables.read_leaf(0).unwrap();
                V020_TASK_VM_TRANSITION_GENERATION.store(u64::MAX, Ordering::Relaxed);
                let call = if unmap { linux_vm::Call::Munmap { address, length: PAGE as u64 } }
                    else { linux_vm::Call::Mprotect { address, length: PAGE as u64, protection: Protection::Read } };
                assert_eq!(v.linux_vm(SPACE, 123, 2, call), Err(linux_vm::Error::NoMemory));
                assert!(v.execution_stop.is_none()); assert!(!v.linux_request_retained(2));
                assert!(v.execution.frozen_request().is_none());
                assert_eq!(v.tables.read_leaf(0).unwrap(), original);
                LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
                assert_eq!((v.states.len(), v.used), (1, 1));
            }
        }

        #[test]
        fn parallel_vm_stop_retirement_drains_a_retained_metadata_only_request() {
            let mut v = vm();
            EFFECTS.with(|e| e.borrow_mut().metadata_error = Some(Errno::Again));
            assert_eq!(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::ReadWrite, false)),
                Ok(linux::Outcome::Pending));
            assert!(v.linux_request_retained(1));
            EFFECTS.with(|e| e.borrow_mut().metadata_error = None);
            v.try_retire().unwrap();
            assert!(v.retired); assert!(v.execution_stop.is_none());
            assert!(!v.linux_request_retained(1));
            assert_eq!((v.states.len(), v.active_pages()), (0, 0));
        }
'''


def source():
    actual = jit_source()
    native = NATIVE.read_text()
    actual = actual.replace("    impl Vm<'_> {", "    impl Vm<'_> {\n" + "\n".join(
        block(native, signature) for signature in (
            "pub(super) fn mutation_stop(", "pub(super) fn mutation_resume(")), 1)
    return actual.replace("mod tests {", "mod tests {\n" + adapt_vm_fixture_source(CASES), 1)


class ParallelVmStopTests(unittest.TestCase):
    def test_actual_vm_dispatch_retains_stop_and_original_request(self):
        result = execute(source(), "parallel-vm-stop", filters=("parallel_vm_stop_",),
            features=("v0303-browser-vm-trial", "v0303-native-owner-trial", "v0303-group-parallel-trial"),
            extra_inputs=(Path(__file__), Path(__file__).with_name("test_native_jit_owner.py")))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_actual_partial_protect_receipt_is_not_a_no_effects_refusal(self):
        result = execute(source(), "parallel-vm-partial-protect", filters=("parallel_vm_partial_",),
            features=("v0303-browser-vm-trial", "v0303-browser-capacity-trial",
                      "v0303-native-owner-trial", "v0303-group-parallel-trial"),
            extra_inputs=(Path(__file__), Path(__file__).with_name("test_native_jit_owner.py")))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

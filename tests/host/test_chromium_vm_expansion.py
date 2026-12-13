"""Real VM methods: aggregate capacity is independent from eight-page batches.

The existing host seams count native effects; this is not a guest or a browser
workload qualification. The expanded deployment remains an opt-in experiment.
"""
import unittest

from tests.host.test_chromium_native_vm import execute, harness_source, adapt_vm_fixture_source


CASES = r'''
        #[test]
        fn expansion_external_storage_initializes_actual_enum_tags_and_full_slot_bound() {
            let mut storage = Box::<PageStates>::new_uninit();
            let rows = initialize_sparse(&mut storage);
            assert!(rows.is_empty());
            for page in 0..SPARSE_PAGE_SLOTS {
                rows.insert(7, page as u64, PageState::default()).unwrap();
            }
            assert_eq!(rows.len(), SPARSE_PAGE_SLOTS);
            assert!(rows.insert(7, SPARSE_PAGE_SLOTS as u64, PageState::default()).is_err());
            for page in 0..SPARSE_PAGE_SLOTS {
                assert!(rows.remove(7, page as u64).is_some());
            }
            assert!(rows.is_empty());
        }

        fn expanded_vm() -> Vm {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            v.budget = VmBudget::new(SPACE.actor, VmLimits {
                virtual_pages: v.region.pages(), committed_pages: SPARSE_PAGE_SLOTS as u64 + MAX_PAGES as u64,
                page_table_pages: 123, metadata_bytes: VM_METADATA_LIMIT_BYTES,
            }).unwrap();
            v.quota = SPARSE_PAGE_SLOTS;
            v
        }

        fn fault_expanded(v: &mut Vm, count: usize) -> u64 {
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, count as u64, Protection::ReadWrite, false)));
            for offset in 0..count {
                finish_anonymous_fault(v, address + offset as u64 * PAGE as u64, true);
            }
            assert_expanded_pages_ready(v, address, count);
            address
        }

        fn assert_expanded_pages_ready(v: &Vm, address: u64, count: usize) {
            assert_eq!(v.states.len(), count);
            for offset in 0..count {
                let state = v.states.get(0, offset as u64).unwrap();
                let mapping = state.mapping().expect("expanded setup needs a published page");
                assert!(mapping.present && mapping.write && !mapping.execute);
                assert!(state.reserved.is_none());
                assert_eq!(v.tables.leaf(SPACE, address + offset as u64 * PAGE as u64),
                    Ok(mapping.descriptor().unwrap()));
            }
            assert_eq!(v.usage().unwrap().committed_pages, count as u64 + 2);
            EFFECTS.with(|e| {
                assert_eq!(e.borrow().commits.len(), count);
                assert_eq!(e.borrow().publications, count);
            });
        }

        #[test]
        fn expansion_keeps_more_live_pages_than_the_transition_batch() {
            let mut v = expanded_vm();
            fault_expanded(&mut v, MAX_PAGES * 3);
            assert_eq!(MAX_PAGES, 8, "expanding capacity must not expand a lock batch");
        }

        #[test]
        fn expansion_large_unmap_keeps_original_request_until_all_batches_end() {
            let mut v = expanded_vm();
            let pages = MAX_PAGES * 3;
            let address = fault_expanded(&mut v, pages);
            let operation = linux_vm::Call::Munmap { address, length: pages as u64 * PAGE as u64 };
            for turn in 0..=pages + 8 {
                let before = v.states.len();
                match v.linux_vm(SPACE, 123, 2, operation).unwrap() {
                    linux::Outcome::Complete(0) => {
                        assert!(v.states.is_empty()); assert_eq!(v.active_pages(), 0);
                        assert_eq!(v.used, 2); assert!(v.pending_unmap.is_none());
                        assert_eq!(complete(v.linux_vm(SPACE, 123, 2, operation)), 0);
                        return;
                    }
                    linux::Outcome::Pending => {
                        assert!(before - v.states.len() <= 1);
                        assert_eq!(v.used, 1); assert_eq!(v.active_pages(), pages as u64);
                        assert_eq!(v.pending_unmap.unwrap().receipt.id, 2);
                        assert!(v.execution.frozen_request().is_some());
                    }
                    _ => panic!("unexpected completion on turn {turn}"),
                }
            }
            panic!("large unmap did not make finite progress");
        }

        #[test]
        fn expansion_process_retirement_is_bounded_by_one_small_batch() {
            let mut v = expanded_vm();
            let pages = MAX_PAGES * 3;
            fault_expanded(&mut v, pages);
            for _ in 0..pages + 8 {
                let before = v.states.len();
                match v.try_retire() {
                    Ok(()) => {
                        assert!(v.states.is_empty()); assert!(v.retired); return;
                    }
                    Err(Errno::Again) => {
                        assert!(before - v.states.len() <= MAX_PAGES);
                        assert!(!v.retired); assert!(v.retiring);
                    }
                    result => panic!("unexpected retirement result {result:?}"),
                }
            }
            panic!("retirement did not make finite progress");
        }

        #[test]
        fn expansion_large_mprotect_keeps_one_operation_across_small_batches() {
            let mut v = expanded_vm();
            let pages = MAX_PAGES * 3;
            let address = fault_expanded(&mut v, pages);
            let call = linux_vm::Call::Mprotect { address,
                length: pages as u64 * PAGE as u64, protection: Protection::Read };
            for _ in 0..pages + 8 {
                let before = v.states.iter().filter(|(_, _, state)| state.mapping().unwrap().write).count();
                match v.linux_vm(SPACE, 123, 2, call).unwrap() {
                    linux::Outcome::Complete(0) => {
                        assert!(v.states.iter().all(|(_, _, state)| !state.mapping().unwrap().write));
                        assert_eq!(v.states.len(), pages); assert_eq!(v.used, 2);
                        assert_eq!(v.permissions[0].unwrap().at(0), Some(Protection::Read));
                        assert_eq!(v.permissions[0].unwrap().at(pages as u64 - 1), Some(Protection::Read));
                        return;
                    }
                    linux::Outcome::Pending => {
                        let after = v.states.iter().filter(|(_, _, state)| state.mapping().unwrap().write).count();
                        assert!(before - after <= MAX_PAGES);
                        assert_eq!(v.used, 1); assert_eq!(v.pending_protect.unwrap().receipt.id, 2);
                        assert!(v.execution.frozen_request().is_some());
                    }
                    _ => panic!("unexpected mprotect completion"),
                }
            }
            panic!("protection change did not make finite progress");
        }

        #[test]
        fn expansion_each_protection_batch_requires_fresh_exact_cpu_acks() {
            let mut v = expanded_vm();
            let pages = MAX_PAGES * 3;
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, pages as u64, Protection::ReadWrite, false)));
            // Sparse insertion order must not select a non-prefix permission
            // batch or accidentally skip the middle of this operation.
            for offset in (0..pages).rev() {
                finish_anonymous_fault(&mut v, address + offset as u64 * PAGE as u64, true);
            }
            assert_expanded_pages_ready(&v, address, pages);
            let binding = v.owner_binding;
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            v.observe_enter(0, 7).unwrap(); v.observe_stopped(0, 7).unwrap();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            let call = linux_vm::Call::Mprotect { address,
                length: pages as u64 * PAGE as u64, protection: Protection::Read };
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.pending_protect.unwrap().offsets, core::array::from_fn(|i| Some(i as u64)));
            let first_key = v.pending_protect.unwrap().fence;
            // The accepting turn only breaks the batch. The next paid turn
            // services this CPU's ACK before checking the outstanding peer.
            assert_eq!(v.linux_vm(SPACE, 124, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.pending_protect.unwrap().fence, first_key);
            assert_eq!(v.execution.pending_mask(), 1);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert!(v.pending_protect.unwrap().batch_complete);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            let second_key = v.pending_protect.unwrap().fence;
            assert_ne!(first_key, second_key);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 1, "old CPU0 ACK cannot settle a later batch");
            assert_eq!(tlb_requests::completed(binding, first_key, v.execution.generations()), Err(SvcError::Stale));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 8)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert_eq!(v.execution.pending_mask(), 1);
            assert_eq!(v.states.iter().filter(|(_, _, s)| !s.mapping().unwrap().write).count(), MAX_PAGES);
            for _ in 0..16 {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
                tlb_requests::service_current();
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
                if v.linux_vm(SPACE, 123, 2, call) == Ok(linux::Outcome::Complete(0)) {
                    assert!(v.execution.frozen_request().is_none());
                    assert_eq!(v.used, 2);
                    assert!(v.states.iter().all(|(_, _, s)| !s.mapping().unwrap().write));
                    return;
                }
            }
            panic!("fresh ACKs must permit finite progress across all three batches");
        }

        #[test]
        fn expansion_refused_later_batch_preserves_truthful_prefix_and_suffix() {
            let mut v = expanded_vm();
            let pages = MAX_PAGES * 3;
            let address = fault_expanded(&mut v, pages);
            let call = linux_vm::Call::Mprotect { address,
                length: pages as u64 * PAGE as u64, protection: Protection::Read };
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert!(!v.pending_protect.unwrap().batch_complete);
            assert_eq!(v.linux_vm(SPACE, 124, 2, call), Ok(linux::Outcome::Pending));
            assert!(v.pending_protect.unwrap().batch_complete);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Ok(linux::Outcome::Pending));
            assert!(!v.pending_protect.unwrap().batch_complete);
            EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Err(linux_vm::Error::Access));
            assert!(v.pending_protect.is_none()); assert!(v.execution.frozen_request().is_none());
            assert_eq!(v.used, 2); assert_eq!(v.states.len(), pages);
            for page in 0..pages {
                let expected = if page < MAX_PAGES { Protection::Read }
                    else if page < 2 * MAX_PAGES { Protection::None } else { Protection::ReadWrite };
                assert_eq!(v.permissions[0].unwrap().at(page as u64), Some(expected));
                let mapping = v.states.get(0, page as u64).unwrap().mapping().unwrap();
                assert_eq!((mapping.present, mapping.write), (expected.readable(), expected.writable()));
                assert_eq!(v.tables.read_leaf((address - v.base) / PAGE as u64 + page as u64).unwrap(), mapping.descriptor().unwrap(),
                    "page {page}, protection {expected:?}");
            }
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
            EFFECTS.with(|e| e.borrow_mut().admission_error = None);
            let publications = EFFECTS.with(|e| e.borrow().publications);
            assert_eq!(v.linux_vm(SPACE, 123, 2, call), Err(linux_vm::Error::Access));
            assert_eq!(v.used, 2);
            assert_eq!(EFFECTS.with(|e| e.borrow().publications), publications);
        }
'''


class ExpandedNativeVmTests(unittest.TestCase):
    def test_actual_expanded_native_owner_with_small_transition_batches(self):
        source = harness_source().replace("mod tests {", "mod tests {\n" + adapt_vm_fixture_source(CASES), 1)
        result = execute(source, "expanded", filters=("expansion_",),
                         features=("v0303-browser-vm-trial", "v0303-browser-capacity-trial"),
                         extra_inputs=(__import__("pathlib").Path(__file__),))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

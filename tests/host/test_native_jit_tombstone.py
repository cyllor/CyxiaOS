"""Source-execute the opt-in native page retirement path with counted seams.

These tests do not claim V8 liveness, real TLB execution, or Chromium support.
They require native invalidation and exact target receipts before physical
reuse, while the old virtual address remains reserved until VM destruction.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_native_jit_owner import JIT, source, execute
from tests.host.test_chromium_native_vm import adapt_vm_fixture_source


TESTS = r'''
        fn tombstone_map_page(v: &mut Vm, at: u64) {
            let (commits, publications) = EFFECTS.with(|e| {
                let e = e.borrow(); (e.commits.len(), e.publications)
            });
            // Complete the bounded reservation yield using fresh fault status
            // before any JIT object or retirement test assumes this page exists.
            finish_anonymous_fault(v, at, true);
            let mapping = v.mapping((at - v.base) / PAGE as u64)
                .expect("JIT setup requires a mapped data page, not a retained reservation");
            assert!(mapping.present && mapping.write && !mapping.execute);
            assert_eq!(v.tables.leaf(SPACE, at), Ok(mapping.descriptor().unwrap()),
                "JIT setup leaf must match its mapped data page");
            EFFECTS.with(|e| {
                let e = e.borrow();
                assert_eq!(&e.commits[commits..], &[mapping.frame.handle]);
                assert_eq!(e.publications - publications, 1);
            });
        }

        #[test]
        fn jit_tombstone_range_keeps_lazy_holes_and_private_headers_non_reusable() {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            v.budget = VmBudget::new(SPACE.actor, VmLimits {
                virtual_pages: v.region.pages(), committed_pages: SPARSE_PAGE_SLOTS as u64 + MAX_PAGES as u64,
                page_table_pages: 123, metadata_bytes: VM_METADATA_LIMIT_BYTES,
            }).unwrap();
            v.quota = SPARSE_PAGE_SLOTS;
            let ticket = jit_many_ticket(&mut v, jit_request(1, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, 9, Protection::ReadWrite, false)));
            for offset in [0, 1, 8] {
                let at = address + offset * PAGE as u64;
                tombstone_map_page(&mut v, at);
            }
            for (id, offset) in [(2, 0), (3, 8)] {
                jit_many_ticket(&mut v, jit_request(id, jit::Command::RegisterObject,
                    ticket, address + offset * PAGE as u64, 64));
            }
            jit_many_ticket(&mut v, jit_request(4, jit::Command::EndWrite, ticket, 0, 0));
            assert_eq!(v.states.len(), 3);
            jit_many_ticket(&mut v, jit_request(5, jit::Command::RetireRange,
                jit::Ticket::default(), address, 9 * PAGE as u64));
            assert!(v.states.is_empty());
            assert!(v.jit_tombstone_covers(address, 9 * PAGE as u64));
            let fault = current_fault(&v, address + 4 * PAGE as u64, true);
            assert!(!v.fault(SPACE, &fault), "a previously untouched code-page hole must stay closed");
        }

        #[test]
        fn jit_tombstone_only_native_delivery_recycles_completed_receipts() {
            let (mut v, address, ticket) = jit_page();
            let end = jit_request(3, jit::Command::EndWrite, ticket, 0, 0);
            jit_ticket(&mut v, 123, end);
            assert_eq!(v.jit_receipt_delivered(17, 99), Err(Errno::Stale));
            assert_eq!(v.jit_receipt_delivered(99, 3), Err(Errno::Stale));
            for id in 4..100 {
                let request = jit_request(id, jit::Command::Flush, jit::Ticket::default(), address, 64);
                jit_ticket(&mut v, 123, request);
                v.jit_receipt_delivered(17, id).unwrap();
                assert_eq!(v.jit_receipt_delivered(17, id), Err(Errno::Stale));
                assert_eq!(v.jit(SPACE, 123, request), Err(Errno::Stale));
            }
            assert!(matches!(v.jit(SPACE, 123, end), Ok(jit::Outcome::Complete(_))),
                "a newer delivered reply must never discard an unknown earlier result");
            let retire = jit_request(100, jit::Command::RetireRange, jit::Ticket::default(), address, PAGE as u64);
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit_receipt_delivered(17, 100), Err(Errno::Stale));
            jit_ticket(&mut v, 123, retire);
            v.jit_receipt_delivered(17, 100).unwrap();
        }

        fn jit_many_ticket(v: &mut Vm, request: jit::Request) -> jit::Ticket {
            for _ in 0..256 {
                let before = v.states.len();
                match v.jit(SPACE, 123, request).unwrap() {
                    jit::Outcome::Complete(ticket) => return ticket,
                    jit::Outcome::Pending => {
                        assert!(!v.jit_allows_entry(SPACE.actor));
                        assert!(before.saturating_sub(v.states.len()) <= 1);
                    }
                }
            }
            panic!("accepted JIT request made no finite progress");
        }

        fn jit_many_pages(count: usize) -> (Vm, u64, jit::Ticket, u64) {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            v.budget = VmBudget::new(SPACE.actor, VmLimits {
                virtual_pages: v.region.pages(), committed_pages: SPARSE_PAGE_SLOTS as u64 + MAX_PAGES as u64,
                page_table_pages: 123, metadata_bytes: VM_METADATA_LIMIT_BYTES,
            }).unwrap();
            v.quota = SPARSE_PAGE_SLOTS;
            let ticket = jit_many_ticket(&mut v, jit_request(1, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            let address = complete(v.linux_vm(SPACE, 123, 1,
                linux_mmap(0, count as u64, Protection::ReadWrite, false)));
            for offset in 0..count {
                let at = address + offset as u64 * PAGE as u64;
                tombstone_map_page(&mut v, at);
                jit_many_ticket(&mut v, jit_request(offset as u64 + 2,
                    jit::Command::RegisterObject, ticket, at, 64));
            }
            let next = count as u64 + 2;
            jit_many_ticket(&mut v, jit_request(next, jit::Command::EndWrite, ticket, 0, 0));
            (v, address, ticket, next + 1)
        }

        #[test]
        fn jit_tombstone_final_gc_can_close_only_its_own_lazy_tail() {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserTrial256GiBV1);
            let empty = jit::Ticket::default();
            let page = PAGE as u64;
            let ticket = jit_many_ticket(&mut v, jit_request(1, jit::Command::BeginWrite, empty, 0, 0));
            let base = complete(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 2, Protection::ReadWrite, false)));
            let other = complete(v.linux_vm(SPACE, 123, 2, linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert_eq!(other, base + 2 * page);
            tombstone_map_page(&mut v, base);
            jit_many_ticket(&mut v, jit_request(2, jit::Command::RegisterObject, ticket, base, 64));
            jit_many_ticket(&mut v, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            jit_many_ticket(&mut v, jit_request(4, jit::Command::RetireObject, empty, base, 64));
            assert!(v.jit_tombstone_covers(base, page));
            assert!(!v.jit_tombstone_covers(base, 2 * page));
            for (start, len) in [(base, 3 * page), (other, page)] {
                let invalid = jit_request(5, jit::Command::RetireRange, empty, start, len);
                assert_eq!(v.jit(SPACE, 123, invalid), Err(Errno::Stale));
            }
            let gc = jit_request(6, jit::Command::RetireRange, empty, base, 2 * page);
            jit_many_ticket(&mut v, gc);
            jit_many_ticket(&mut v, gc);
            assert!(v.jit_tombstone_covers(base, 2 * page));
            assert!(!v.jit_tombstone_covers(other, page));
            assert!(!v.fault(SPACE, &current_fault(&v, base + page, true)));
            EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), 1));
        }

        #[test]
        fn jit_tombstone_v8_whole_page_gc_after_individual_objects() {
            let count = MAX_PAGES + 1;
            let (mut v, address, _, next) = jit_many_pages(count);
            let page = PAGE as u64;
            let old = address + 2 * page;
            let last = address + (count as u64 - 1) * page;
            let empty = jit::Ticket::default();
            jit_many_ticket(&mut v, jit_request(next, jit::Command::RetireObject, empty, old, 64));
            jit_many_ticket(&mut v, jit_request(next+1, jit::Command::RetireObject, empty, last, 64));
            assert_eq!(v.states.len(), count - 2);
            assert!(v.jit_tombstone_covers(old, page));
            let gc = jit_request(next+2, jit::Command::RetireRange, empty, address, count as u64 * page);
            jit_many_ticket(&mut v, gc);
            assert!(v.jit_tombstone_covers(address, count as u64 * page));
            assert!(v.states.is_empty());
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(!v.fault(SPACE, &current_fault(&v, old, true)));
            jit_many_ticket(&mut v, gc);
            EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), count));
        }

        #[test]
        fn jit_tombstone_multi_batch_publishes_and_retires_one_original_request() {
            let pages = MAX_PAGES * 2 + 1;
            let (mut v, address, _, next) = jit_many_pages(pages);
            assert!(v.states.iter().all(|(_, _, s)| s.mapping().unwrap().execute));
            let request = jit_request(next, jit::Command::RetireRange, jit::Ticket::default(),
                address, pages as u64 * PAGE as u64);
            jit_many_ticket(&mut v, request);
            assert!(v.states.is_empty());
            assert!(v.jit_tombstone_covers(address, pages as u64 * PAGE as u64));
            assert!(v.jit_allows_entry(SPACE.actor));
            let effects = EFFECTS.with(|e| e.borrow().timeline.clone());
            assert!(matches!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Complete(_))));
            assert_eq!(EFFECTS.with(|e| e.borrow().timeline.clone()), effects);
        }

        #[test]
        fn jit_tombstone_multi_batch_does_not_inherit_the_previous_cpu_ack() {
            let pages = MAX_PAGES + 1;
            let (mut v, address, _, next) = jit_many_pages(pages);
            let binding = v.owner_binding;
            let first_page = (address - v.base) / PAGE as u64;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
                if cpu == 0 { jit_stopped(&mut v, cpu, 7); }
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            let request = jit_request(next, jit::Command::RetireRange, jit::Ticket::default(),
                address, pages as u64 * PAGE as u64);
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            let stop = v.execution_stop_key();
            assert!(stop.is_some());
            assert_ne!(v.tables.read_leaf(first_page), Ok(0));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            jit_stopped(&mut v, 2, 7);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            for _ in 0..32 {
                assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                assert_eq!(v.execution_stop_key(), stop, "all batches retain the same stop owner");
                if v.tables.read_leaf(first_page) == Ok(0) { break; }
            }
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            for _ in 0..32 {
                assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                if v.states.len() == 1 && v.tables.read_leaf(first_page + MAX_PAGES as u64) == Ok(0) { break; }
            }
            assert_eq!(v.states.len(), 1);
            for _ in 0..4 {
                assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                assert_eq!(v.states.len(), 1, "old batch ACK cannot free the new physical page");
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            jit_many_ticket(&mut v, request);
            assert!(v.states.is_empty());
            assert_eq!(v.execution_stop_key(), None);
        }

        #[test]
        fn jit_tombstone_late_preflight_refusal_changes_no_earlier_page() {
            let pages = MAX_PAGES + 1;
            let (mut v, address, _, next) = jit_many_pages(pages);
            let last = (address - v.base) / PAGE as u64 + pages as u64 - 1;
            let frame = v.mapping(last).unwrap().frame.handle;
            LEDGER.with(|l| l.borrow_mut().shares.push(frame));
            let request = jit_request(next, jit::Command::RetireRange, jit::Ticket::default(),
                address, pages as u64 * PAGE as u64);
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
            assert_eq!(v.jit(SPACE, 123, request), Err(Errno::Again));
            assert_eq!(v.states.len(), pages);
            assert!(v.states.iter().all(|(_, _, s)| s.mapping().unwrap().execute));
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(!v.jit_request_retained(request.request_id));
            for offset in 0..pages {
                assert_ne!(v.tables.read_leaf((address - v.base) / PAGE as u64 + offset as u64), Ok(0));
            }
        }

        #[test]
        fn jit_tombstone_published_page_reclaims_physical_but_keeps_virtual_guard() {
            let (mut v, address, ticket) = jit_page();
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            let frame = v.states.get(0, 0).unwrap().mapping().unwrap().frame.handle;
            let retire = jit_request(4, jit::Command::RetireRange, jit::Ticket::default(), address, PAGE as u64);
            jit_ticket(&mut v, 123, retire);
            assert!(v.states.get(0, 0).is_none());
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(v.jit_overlaps(address, PAGE as u64));
            assert!(!JIT_CLAIMS.with(|c| c.borrow().contains(&frame)));
            let access = current_fault(&v, address, true);
            assert!(!v.fault(SPACE, &access), "a tombstone must never demand-fault a fresh backing page");
            assert_eq!(v.linux_vm(SPACE, 123, 2, linux_mmap(address, 1, Protection::ReadWrite, true)),
                Err(linux_vm::Error::Exists));
            assert_eq!(v.linux_vm(SPACE, 123, 2, linux_vm::Call::Mprotect {
                address, length: PAGE as u64, protection: Protection::ReadWrite }),
                Ok(linux::Outcome::Refused(linux_vm::Error::Access)));
            assert_eq!(v.linux_vm(SPACE, 123, 2, linux_vm::Call::Munmap { address, length: PAGE as u64 }),
                Ok(linux::Outcome::Complete(0)));
            assert!(v.jit_overlaps(address, PAGE as u64), "munmap must retain the VA guard");
            let other = complete(v.linux_vm(SPACE, 123, 3, linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert_ne!(other, address);
            let before = EFFECTS.with(|e| e.borrow().timeline.clone());
            assert!(matches!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Complete(_))));
            assert_eq!(EFFECTS.with(|e| e.borrow().timeline.clone()), before,
                "exact replay must not release mapping or frame twice");
        }

        #[test]
        fn jit_tombstone_neighbour_object_is_not_destroyed_by_subpage_retirement() {
            let (mut v, address, ticket) = jit_page();
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::RegisterObject, ticket, address + 128, 64));
            jit_ticket(&mut v, 123, jit_request(4, jit::Command::EndWrite, ticket, 0, 0));
            let before = v.tables.read_leaf(0).unwrap();
            let partial = jit_request(5, jit::Command::RetireObject, jit::Ticket::default(), address, 64);
            assert_eq!(v.jit(SPACE, 123, partial), Err(Errno::Conflict));
            assert_eq!(v.tables.read_leaf(0), Ok(before));
            assert!(v.jit_allows_entry(SPACE.actor));
            jit_ticket(&mut v, 123, jit_request(5, jit::Command::RetireRange,
                jit::Ticket::default(), address, PAGE as u64));
            assert!(v.states.get(0, 0).is_none());
        }

        #[test]
        fn jit_tombstone_physical_cleanup_is_not_new_authority() {
            let (mut v, address, ticket) = jit_page();
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            let frame = v.states.get(0, 0).unwrap().mapping().unwrap().frame.handle;
            let retire = jit_request(4, jit::Command::RetireRange, jit::Ticket::default(), address, PAGE as u64);
            v.observe_enter(2, 7).unwrap();
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            let stop = v.execution_stop_key().unwrap();
            jit_stopped(&mut v, 2, 7);
            for _ in 0..8 {
                assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
                if v.states.is_empty() { break; }
            }
            assert!(v.states.is_empty());
            EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending),
                "reclaiming a page must not reopen a revoked VM");
            EFFECTS.with(|e| e.borrow_mut().admission_error = None);
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert_eq!(v.execution_stop_key(), Some(stop));
            assert!(v.jit_tombstone_covers(address, PAGE as u64));
            assert!(v.jit_request_retained(retire.request_id));
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert!(!jit::review_receipted(&v, retire));
            v.try_retire().unwrap();
            assert!(v.retired && v.execution_stop_key().is_none());
            EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.iter().filter(|f| **f == frame).count(), 1));
        }

        #[test]
        fn jit_tombstone_native_references_hold_back_physical_reuse() {
            let (mut v, address, ticket) = jit_page();
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            let reference = v.jit_hold_reference(address).unwrap();
            let retire = jit_request(4, jit::Command::RetireRange, jit::Ticket::default(), address, PAGE as u64);
            for _ in 0..4 { assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending)); }
            assert!(v.states.get(0, 0).is_some());
            assert!(!v.jit_allows_entry(SPACE.actor));
            assert_eq!(v.jit_hold_reference(address), Err(Errno::Busy));
            v.jit_release_reference(reference).unwrap();
            jit_ticket(&mut v, 123, retire);
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(v.states.get(0, 0).is_none());
            assert_eq!(v.jit_release_reference(reference), Err(Errno::Stale));
        }

        #[test]
        fn jit_tombstone_keeps_stop_and_tlb_receipts_independent() {
            let (mut v, address, ticket) = jit_page();
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::EndWrite, ticket, 0, 0));
            let binding = v.owner_binding;
            for cpu in [0, 2] {
                OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, 7)));
                v.observe_enter(cpu, 7).unwrap();
            }
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            jit_stopped(&mut v, 0, 7);
            let retire = jit_request(4, jit::Command::RetireRange, jit::Ticket::default(), address, PAGE as u64);
            let old_leaf = v.tables.read_leaf(0).unwrap();
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert_eq!(v.tables.read_leaf(0), Ok(old_leaf));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            jit_stopped(&mut v, 2, 7);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            for _ in 0..8 {
                assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
                if v.tables.read_leaf(0) == Ok(0) { break; }
            }
            assert_eq!(v.tables.read_leaf(0), Ok(0));
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            assert!(v.states.get(0, 0).is_some(), "stop ACK cannot substitute for invalidation ACK");
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            tlb_requests::service_current();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            jit_ticket(&mut v, 123, retire);
            assert!(v.states.get(0, 0).is_none());
            assert!(v.jit_allows_entry(SPACE.actor));
        }

        #[test]
        fn jit_tombstone_exclusive_object_keeps_other_code_executable() {
            let (mut v, first, ticket) = jit_page();
            let second = complete(v.linux_vm(SPACE, 123, 2, linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert!(v.fault(SPACE, &current_fault(&v, second, true)));
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::RegisterObject, ticket, second, 64));
            jit_ticket(&mut v, 123, jit_request(4, jit::Command::EndWrite, ticket, 0, 0));
            let second_mapping = v.mapping((second - v.base) / PAGE as u64).unwrap();
            let retire = jit_request(5, jit::Command::RetireObject, jit::Ticket::default(), first, 64);
            jit_ticket(&mut v, 123, retire);
            assert!(v.jit_allows_entry(SPACE.actor));
            assert!(v.mapping((first - v.base) / PAGE as u64).is_none());
            let still_executable = v.mapping((second - v.base) / PAGE as u64).unwrap();
            assert_eq!(still_executable.frame.handle, second_mapping.frame.handle);
            assert!(still_executable.execute && !still_executable.write);
            let writer = jit_ticket(&mut v, 123, jit_request(6, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            assert_eq!(v.jit(SPACE, 123, jit_request(7, jit::Command::RegisterObject, writer, first, 64)),
                Err(Errno::Conflict));
            jit_ticket(&mut v, 123, jit_request(7, jit::Command::EndWrite, writer, 0, 0));
            assert!(v.mapping((second - v.base) / PAGE as u64).unwrap().execute);
            v.try_retire().unwrap();
            assert!(v.retired && v.states.is_empty());
        }
'''


def retirement_source():
    actual = source()
    end = actual.rfind("    }\n}")
    return actual[:end] + adapt_vm_fixture_source(TESTS) + actual[end:]


class NativeJitTombstoneTests(unittest.TestCase):
    def test_native_page_retirement_and_virtual_identity(self):
        result = execute(retirement_source(), "jit-tombstone", ("jit_tombstone_",),
                         ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
                          "v0303-browser-capacity-trial"),
                         (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("13 passed", result.stdout)

    def test_negative_control_mapping_without_a_leaf_is_not_a_ready_jit_page(self):
        actual = retirement_source()
        original = "finish_anonymous_fault(v, at, true);"
        self.assertEqual(actual.count(original), 1)
        mutant = actual.replace(original, original + "\n"
            "LEAVES.with(|leaves| { for leaf in leaves.borrow_mut().values_mut() { **leaf = 0; } });", 1)
        result = execute(mutant, "jit-tombstone-missing-leaf", (
            "--exact", "production::tests::jit_tombstone_range_keeps_lazy_holes_and_private_headers_non_reusable"),
            ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
             "v0303-browser-capacity-trial"), (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("JIT setup leaf must match its mapped data page", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

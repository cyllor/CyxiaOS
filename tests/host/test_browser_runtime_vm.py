"""Exercise the opt-in process aperture through actual native VM/JIT methods.

FrameMeta, table bytes, target mailboxes and cache maintenance retain the
counted host seams from test_native_jit_owner. This is not guest evidence.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import adapt_vm_fixture_source, execute, harness_source
from test_native_jit_owner import JIT, source

CASES = r'''
        const G: u64 = 1 << 30;
        const FIRST_ANON: u64 = 320 * G + 128 * PAGE as u64;

        fn browser_vm(role: u8) -> Vm {
            let mut v = vm_with_geometry(placement::AnonymousGeometry::BrowserProcess352GiBV2);
            v.browser_class = ProcessClass::for_runtime_role(role).unwrap();
            v.budget = VmBudget::new(SPACE.actor, v.capacity.vm_limits()).unwrap();
            v.quota = SPARSE_PAGE_SLOTS;
            v
        }

        fn owner_alloc(size: u64, align: u64, jit: bool, protection: Protection) -> linux_vm::Call {
            linux_vm::Call::Mmap {
                hint: 0, length: size, protection, fixed_noreplace: false,
                backing: linux_vm::Backing::ProcessPrivate { alignment: align, jit },
            }
        }

        fn v8_call() -> linux_vm::Call {
            owner_alloc(256 * G, 4 * G, false, Protection::None)
        }

        #[test]
        fn runtime_va_mapping_roundtrip_preserves_identity_and_hidden_pages() {
            let handle = Handle {
                index: u32::MAX - 1,
                table: u32::MAX,
                generation: u64::MAX - 5,
                owner: Owner { slot: 7, generation: (1 << 63) + 9 },
            };
            for address in [FRAME_BASE, 0x7fff_f000, 0xffff_f000] {
                for flags in 0..32 {
                    let mapping = Mapping {
                        frame: Frame { handle, address },
                        owned: flags & 1 != 0,
                        shared: flags & 2 != 0,
                        write: flags & 4 != 0,
                        execute: flags & 8 != 0,
                        present: flags & 16 != 0,
                    };
                    let mut row = PageState::default();
                    row.set_mapping(Some(mapping));
                    let out = row.mapping().unwrap();
                    assert_eq!((out.frame.handle, out.frame.address), (handle, address));
                    assert_eq!((out.owned, out.shared, out.write, out.execute, out.present),
                        (mapping.owned, mapping.shared, mapping.write, mapping.execute, mapping.present));
                    if out.present && out.write && out.execute {
                        // The JIT seam must still reject publication of a W+X leaf.
                        assert!(std::panic::catch_unwind(|| out.descriptor()).is_err());
                    } else {
                        assert_eq!(out.descriptor(), mapping.descriptor());
                    }
                }
            }
            assert!(PageState::default().mapping().is_none());
            #[cfg(feature = "v0303-browser-image-trial")]
            for address in [FRAME_BASE + 1, 1_u64 << 32] {
                let bad = Mapping {
                    frame: Frame { handle, address },
                    owned: false, shared: false, write: false, execute: false, present: false,
                };
                assert!(std::panic::catch_unwind(|| compact::StoredMapping::from(bad)).is_err());
            }
        }

        #[cfg(feature = "v0303-browser-image-trial")]
        #[test]
        fn runtime_va_pending_slots_follow_frame_ownership() {
            let mut v = browser_vm(0);
            let count = (REGION_SLOTS + 1) * MAX_PAGES;
            assert_eq!(v.header.pending_frames.check(count), Ok(()));
            v.reserve(SPACE, 123, request(1, 2, 1)).unwrap();
            let key = v.states.get(0, 0).unwrap().reserved.unwrap();
            let frame = v.header.pending_frames.handle(key).unwrap();
            assert_eq!(v.header.pending_frames.check(count - 2), Ok(()));
            assert_eq!(v.header.pending_frames.check(count - 1), Err(SvcError::Capacity));
            let args = mapping(&v, 2);
            v.map(124, args).unwrap();
            let state = v.states.get(0, 0).unwrap();
            assert_eq!(state.reserved, Some(key));
            assert_ne!(state.mapping().unwrap().frame.handle, frame);
            let args = [last_reply()[0], 0, 2 * PAGE as u64, 3, 0, 0];
            v.unmap(SPACE.actor, 123, args).unwrap();
            assert_eq!(v.header.pending_frames.handle(key), Err(SvcError::Stale));
            assert_eq!(v.header.pending_frames.check(count), Ok(()));
            LEDGER.with(|ledger| assert!(ledger.borrow().reserved.is_empty()));
        }

        #[test]
        fn runtime_va_coexists_with_heap_file_shared_guards_and_code() {
            let mut v = browser_vm(2);
            let page = PAGE as u64;
            let heap = complete(v.linux_vm(SPACE, 123, 1, linux_mmap(0, 1, Protection::ReadWrite, false)));
            assert_eq!(heap, FIRST_ANON);
            finish_anonymous_fault(&mut v, heap, true);
            let pad = linux_vm::Call::Mmap {
                hint: 336 * G, length: 65536, protection: Protection::None,
                fixed_noreplace: true, backing: linux_vm::Backing::RuntimePadding,
            };
            assert_eq!(complete(v.linux_vm(SPACE, 123, 2, pad)), 336 * G);
            let shared = linux_vm::Call::Mmap {
                hint: 0, length: page, protection: Protection::ReadWrite,
                fixed_noreplace: false, backing: linux_vm::Backing::AnonymousShared,
            };
            assert_eq!(complete(v.linux_vm(SPACE, 123, 3, shared)), 352 * G);
            let code = owner_alloc(page, 65536, true, Protection::ReadWrite);
            assert_eq!(complete(v.linux_vm(SPACE, 123, 4, code)), 32 * G);
            let old = v.usage().unwrap();
            let before = (v.states.len(), v.tables.paths.len());
            let base = complete(v.linux_vm(SPACE, 123, 5, v8_call()));
            assert_eq!(base, 64 * G);
            let usage = v.usage().unwrap();
            assert_eq!(usage.virtual_pages - old.virtual_pages, 67_108_864);
            assert_eq!(usage.committed_pages, old.committed_pages);
            assert_eq!((v.states.len(), v.tables.paths.len()), before);
            assert_eq!(complete(v.linux_vm(SPACE, 123, 5, v8_call())), base);
            assert_eq!(v.usage().unwrap(), usage);
            assert_eq!(v.linux_vm(SPACE, 123, 6, v8_call()), Err(linux_vm::Error::NoMemory));
            for (id, address) in [base, 128 * G - page, 256 * G, 320 * G - page].into_iter().enumerate() {
                let denied = linux_vm::Call::Mprotect {
                    address, length: page, protection: Protection::ReadWrite,
                };
                assert_eq!(v.linux_vm(SPACE, 123, 7 + id as u64, denied), Err(linux_vm::Error::Access));
                let context = current_fault(&v, address, true);
                assert!(!v.fault(SPACE, &context));
            }
            assert_eq!(v.usage().unwrap(), usage);
            for (id, address) in [128 * G, 256 * G - page].into_iter().enumerate() {
                let change = linux_vm::Call::Mprotect {
                    address, length: page, protection: Protection::ReadWrite,
                };
                assert_eq!(complete(v.linux_vm(SPACE, 123, 11 + id as u64, change)), 0);
                finish_anonymous_fault(&mut v, address, true);
            }
            assert_eq!(v.usage().unwrap().committed_pages, old.committed_pages + 2);
            let release = linux_vm::Call::Munmap { address: base, length: 256 * G };
            assert_eq!(finish_unmap(&mut v, 13, release), 0);
            assert_eq!(v.usage().unwrap(), old);
            assert!(v.mapping((heap - v.base) / page).unwrap().write);
            assert_eq!(complete(v.linux_vm(SPACE, 123, 14, v8_call())), base);
            assert_eq!(finish_unmap(&mut v, 13, release), 0);
            assert_eq!(v.usage().unwrap(), usage, "replaying old release cannot affect a new V8 mapping");
        }

        #[cfg(feature = "v0303-browser-image-trial")]
        #[test]
        fn runtime_va_signed_image_rejects_fragmented_cage_release() {
            let mut v = browser_vm(0);
            let original = v.usage().unwrap();
            let base = complete(v.linux_vm(SPACE, 123, 1, v8_call()));
            for (i, at) in [base, 128 * G, base + 256 * G - PAGE as u64].into_iter().enumerate() {
                let release = linux_vm::Call::Munmap { address: at, length: PAGE as u64 };
                assert_eq!(v.linux_vm(SPACE, 123, 2 + i as u64, release), Err(linux_vm::Error::Access));
                assert_eq!(v.usage().unwrap().virtual_pages - original.virtual_pages, 67_108_864);
                assert!(v.pending_unmap.is_none());
            }
            let release = linux_vm::Call::Munmap { address: base, length: 256 * G };
            assert_eq!(finish_unmap(&mut v, 5, release), 0);
            assert_eq!(v.usage().unwrap(), original);
        }

        #[test]
        fn runtime_va_scope_alignment_backing_and_signed_role_fail_closed() {
            let mut v = browser_vm(0);
            let page = PAGE as u64;
            let first = owner_alloc(page, page, false, Protection::ReadWrite);
            assert_eq!(complete(v.linux_vm(SPACE, 123, 1, first)), FIRST_ANON);
            let aligned = owner_alloc(page, 4 * G, false, Protection::ReadWrite);
            assert_eq!(complete(v.linux_vm(SPACE, 123, 2, aligned)), 324 * G);
            assert_eq!(v.linux_vm(SPACE, 123, 2, first), Err(linux_vm::Error::Exists));
            let bad = owner_alloc(page, 3 * page, true, Protection::None);
            assert_eq!(v.linux_vm(SPACE, 123, 3, bad), Err(linux_vm::Error::Invalid));
            for (id, at) in [32, 56, 64, 128, 256, 336, 352, 368].into_iter().enumerate() {
                let call = linux_mmap(at * G, 1, Protection::None, true);
                assert_eq!(v.linux_vm(SPACE, 123, 4 + id as u64, call), Err(linux_vm::Error::Access));
            }
            assert_eq!(v.active_pages(), 2);
            assert!(v.states.is_empty());
            for role in [3, 4] {
                let mut v = browser_vm(role);
                let jit = owner_alloc(page, page, true, Protection::ReadWrite);
                assert_eq!(v.linux_vm(SPACE, 123, 1, v8_call()), Err(linux_vm::Error::Access));
                assert_eq!(v.linux_vm(SPACE, 123, 2, jit), Err(linux_vm::Error::Access));
                let enter = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
                assert_eq!(v.jit(SPACE, 123, enter), Err(Errno::Auth));
                assert_eq!(v.active_pages(), 0);
                assert_eq!(complete(v.linux_vm(SPACE, 123, 3, first)), FIRST_ANON);
            }
            assert!(ProcessClass::for_runtime_role(5).is_err());
        }

        // Run a request with the real VM continuation and two simulated
        // generations. Charge only the chosen target for each acknowledgement.
        fn dual_cpu(v: &mut Vm, request: jit::Request) -> (jit::Ticket, u64) {
            let binding = v.owner_binding;
            let mut remote = 0;
            for _ in 0..512 {
                match v.jit(SPACE, 123, request).unwrap() {
                    jit::Outcome::Complete(ticket) => return (ticket, remote),
                    jit::Outcome::Pending => (),
                }
                assert!(!v.jit_allows_entry(SPACE.actor));
                if v.execution.pending_mask() == 1 {
                    // Neither local progress nor a stale target generation
                    // may stand in for the actual remote CPU.
                    OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 6)));
                    tlb_requests::service_current();
                    OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
                    assert_eq!(v.jit(SPACE, 123, request), Ok(jit::Outcome::Pending));
                    assert_eq!(v.execution.pending_mask(), 1);
                    assert!(!jit::review_receipted(v, request));
                    OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
                    tlb_requests::service_current();
                    OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
                    remote += 1;
                }
            }
            panic!("request did not finish");
        }

        #[test]
        fn runtime_va_cross_cpu_publish_rewrite_retire_preserves_adjacent_data() {
            let mut v = browser_vm(2);
            let page = PAGE as u64;
            let ticket = jit_ticket(&mut v, 123, jit_request(1, jit::Command::BeginWrite,
                jit::Ticket::default(), 0, 0));
            let code = owner_alloc(page, 65536, true, Protection::ReadWrite);
            let address = complete(v.linux_vm(SPACE, 123, 1, code));
            finish_anonymous_fault(&mut v, address, true);
            let heap = complete(v.linux_vm(SPACE, 123, 2, linux_mmap(0, 24, Protection::ReadWrite, false)));
            for i in 0..24 { finish_anonymous_fault(&mut v, heap + page * i, true); }
            assert_eq!(v.jit(SPACE, 123, jit_request(2, jit::Command::RegisterObject, ticket, heap, 64)),
                Err(Errno::Auth));
            jit_ticket(&mut v, 123, jit_request(3, jit::Command::RegisterObject, ticket, address, 64));
            let binding = v.owner_binding;
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 0, 7)));
            v.observe_enter(0, 7).unwrap();
            jit_stopped(&mut v, 0, 7);
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, 2, 7)));
            let end = jit_request(4, jit::Command::EndWrite, ticket, 0, 0);
            assert_eq!(dual_cpu(&mut v, end), (ticket, 2), "one BBM and one publication round");
            let mapping = v.mapping((address - v.base) / page).unwrap();
            assert!(mapping.execute && !mapping.write);
            let begin = jit_request(5, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            let (next, remote) = dual_cpu(&mut v, begin);
            assert_eq!(remote, 1);
            assert!(next.content_generation > ticket.content_generation);
            let writing = v.mapping((address - v.base) / page).unwrap();
            assert!(writing.write && !writing.execute);
            assert_eq!(v.jit(SPACE, 123, jit_request(6, jit::Command::EndWrite, ticket, 0, 0)), Err(Errno::Auth));
            let publish = jit_request(7, jit::Command::EndWrite, next, 0, 0);
            assert_eq!(dual_cpu(&mut v, publish), (next, 2));
            assert_eq!(CLEAN_CALLS.with(|c| c.get()), 2);
            let retire = jit_request(8, jit::Command::RetireRange, jit::Ticket::default(), address, page);
            assert_eq!(v.jit(SPACE, 123, retire), Ok(jit::Outcome::Pending));
            for _ in 0..8 {
                assert_eq!(v.jit(SPACE, 0, retire), Ok(jit::Outcome::Pending));
                assert!(v.mapping((address - v.base) / page).unwrap().execute);
                assert!(!v.jit_allows_entry(SPACE.actor));
            }
            assert_eq!(dual_cpu(&mut v, retire).1, 1);
            assert!(v.mapping((address - v.base) / page).is_none());
            assert!(v.jit_tombstone_covers(address, page));
            let fault = current_fault(&v, address, true);
            assert!(!v.fault(SPACE, &fault));
            assert_eq!(v.states.len(), 24);
            assert!(v.mapping((heap - v.base) / page).unwrap().write);
            let next_code = complete(v.linux_vm(SPACE, 123, 3, code));
            assert_eq!(next_code, address + 65536, "old VA stays unavailable");
        }

        #[test]
        fn runtime_va_empty_and_resident_teardown_are_sparse_and_bounded() {
            let mut v = browser_vm(0);
            let initial = v.usage().unwrap();
            let page = PAGE as u64;
            let base = complete(v.linux_vm(SPACE, 123, 1, v8_call()));
            let release = linux_vm::Call::Munmap { address: base, length: 256 * G };
            assert_eq!(v.linux_vm(SPACE, 123, 2, release), Ok(linux::Outcome::Complete(0)));
            assert!(v.states.is_empty() && v.tables.paths.is_empty());
            assert_eq!(v.usage().unwrap(), initial);
            EFFECTS.with(|e| assert!(e.borrow().reclaimed.is_empty()));

            let mut limits = v.budget.limits();
            limits.committed_pages = initial.committed_pages + 9;
            v.budget = VmBudget::new(SPACE.actor, limits).unwrap();
            assert_eq!(complete(v.linux_vm(SPACE, 123, 3, v8_call())), base);
            let change = linux_vm::Call::Mprotect {
                address: 128 * G, length: 10 * page, protection: Protection::ReadWrite,
            };
            assert_eq!(complete(v.linux_vm(SPACE, 123, 4, change)), 0);
            for n in 0..9 { finish_anonymous_fault(&mut v, 128 * G + n * page, true); }
            let over = current_fault(&v, 128 * G + 9 * page, true);
            assert!(!v.fault(SPACE, &over));
            assert_eq!(v.states.len(), 9);
            assert_eq!(v.usage().unwrap().committed_pages, limits.committed_pages);
            for _ in 0..18 {
                let before = v.states.len();
                let result = v.linux_vm(SPACE, 123, 5, release).unwrap();
                assert!(before.saturating_sub(v.states.len()) <= 1);
                match result {
                    linux::Outcome::Pending => {
                        assert_eq!(v.active_pages(), 67_108_864);
                        assert!(v.execution.frozen_request().is_some());
                    }
                    linux::Outcome::Complete(0) => {
                        assert!(v.states.is_empty() && v.tables.paths.is_empty());
                        assert_eq!(v.usage().unwrap(), initial);
                        EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), 9));
                        return;
                    }
                    _ => panic!("unexpected release result"),
                }
            }
            panic!("bounded release still pending");
        }

        #[test]
        fn runtime_va_compact_rows_grow_without_consuming_metadata_headroom() {
            let mut v = browser_vm(0);
            const COUNT: usize = if cfg!(feature = "v0303-browser-image-trial") { 3584 } else { 2304 };
            assert_eq!(SPARSE_PAGE_SLOTS, COUNT);
            assert!(PAGE_STATE_BYTES <= 245_760, "do not borrow the global metadata margin");
            // The full native scheduler also counts against the 512 KiB limit.
            let row_limit = if COUNT == 3584 { 44 } else { 80 };
            assert!(PAGE_STATE_BYTES <= row_limit * COUNT as u64, "keep joint group metadata in bounds");
            assert_eq!(v.capacity.vm_limits().committed_pages, COUNT as u64 + MAX_PAGES as u64);
            let base = 128 * G;
            let page = PAGE as u64;
            let original = v.usage().unwrap();
            let mut limits = v.budget.limits();
            limits.committed_pages = original.committed_pages + COUNT as u64;
            v.budget = VmBudget::new(SPACE.actor, limits).unwrap();
            let reservation = complete(v.linux_vm(SPACE, 123, 1, v8_call()));
            let protect = linux_vm::Call::Mprotect {
                address: base, length: (COUNT as u64 + 1) * page, protection: Protection::ReadWrite,
            };
            assert_eq!(complete(v.linux_vm(SPACE, 123, 2, protect)), 0);
            for n in 0..COUNT as u64 {
                finish_anonymous_fault(&mut v, base + n * page, true);
            }
            assert_eq!(v.states.free_capacity(), 0);
            assert_eq!(v.usage().unwrap().committed_pages, limits.committed_pages);
            let over = current_fault(&v, base + COUNT as u64 * page, true);
            assert!(!v.fault(SPACE, &over));
            EFFECTS.with(|e| assert_eq!(e.borrow().commits.len(), COUNT));
            LEDGER.with(|l| assert!(l.borrow().capacity > l.borrow().next));
            assert_eq!(v.states.insert(0, COUNT as u64, PageState::default()), Err(SvcError::Capacity));
            let release = linux_vm::Call::Munmap { address: reservation, length: 256 * G };
            #[cfg(feature = "v0303-browser-image-trial")]
            {
                // An authenticated leaf scan, invalidation and the first
                // data refund cannot share one large-image CPU turn.
                assert_eq!(v.linux_vm(SPACE, 123, 3, release), Ok(linux::Outcome::Pending));
                let pending = v.pending_unmap.unwrap();
                assert_eq!(pending.receipt.id, 3);
                assert_eq!(pending.offsets.iter().flatten().count(), MAX_PAGES);
                assert_eq!(v.states.len(), COUNT);
                EFFECTS.with(|e| assert!(e.borrow().reclaimed.is_empty()));
            }
            // Every additional 8-page BBM batch has a separate paid turn.
            // Count an offset change only after the previous batch drains.
            let mut batches = 1;
            let mut complete = false;
            let bound = COUNT + COUNT / MAX_PAGES - 1 + v.tables.paths.len() + 2;
            for _ in 0..bound {
                let before = v.states.len();
                let paths = v.tables.paths.len();
                let previous = v.pending_unmap;
                let result = v.linux_vm(SPACE, 123, 3, release).unwrap();
                if result == linux::Outcome::Complete(0) {
                    complete = true;
                    break;
                }
                assert_eq!(result, linux::Outcome::Pending);
                let pending = v.pending_unmap.unwrap();
                assert_eq!(pending.receipt.id, 3);
                #[cfg(feature = "v0303-browser-image-trial")]
                {
                    let first = usize::from(pending.retired_prefix);
                    let prior = previous.filter(|old| old.offsets == pending.offsets)
                        .map_or(0, |old| usize::from(old.retired_prefix));
                    assert_eq!(first, prior + (before - v.states.len()));
                    assert!(first <= MAX_PAGES);
                    for (n, offset) in pending.offsets.iter().flatten().enumerate() {
                        assert_eq!(v.states.get(pending.receipt.region, *offset).is_none(), n < first);
                    }
                }
                if let Some(old) = previous {
                    let rotated = u64::from(old.offsets != pending.offsets);
                    assert_eq!(pending.fence, old.fence + rotated);
                }
                assert_eq!(v.execution.frozen_request(), Some(pending.fence));
                assert_eq!(v.active_pages(), 67_108_864);
                if let Some(old) = previous.filter(|old| old.offsets != pending.offsets) {
                    assert_eq!(v.states.len(), before);
                    assert_eq!(paths, v.tables.paths.len());
                    assert!(old.offsets.iter().flatten().all(|i| v.states.get(old.receipt.region, *i).is_none()));
                    assert_eq!(pending.offsets.iter().flatten().count(), MAX_PAGES);
                    assert!(pending.offsets.iter().flatten().all(|i| v.states.get(pending.receipt.region, *i).is_some()));
                    batches += 1;
                } else {
                    let pruned = pending.data_retired && previous.is_some_and(|old| !old.data_retired);
                    assert!(matches!((before - v.states.len(), paths - v.tables.paths.len(), pruned),
                        (1, 0, false) | (0, 1, false) | (0, 0, true)));
                }
            }
            assert!(complete);
            assert_eq!(batches, COUNT / MAX_PAGES);
            assert_eq!(v.usage().unwrap(), original);
            EFFECTS.with(|e| assert_eq!(e.borrow().reclaimed.len(), COUNT));
            assert_eq!(v.states.free_capacity(), COUNT);
            println!("browser_trial_sparse_slots={SPARSE_PAGE_SLOTS} row_bytes={} total={PAGE_STATE_BYTES}",
                core::mem::size_of::<Option<PageEntry<PageState>>>());
        }

        #[test]
        fn runtime_va_no_partial_stop_on_insufficient_batch_keys() {
            let mut v = browser_vm(2);
            v.observe_enter(2, 7).unwrap();
            v.fence_sequence = u64::MAX - 3;
            let begin = jit_request(1, jit::Command::BeginWrite, jit::Ticket::default(), 0, 0);
            assert_eq!(v.jit(SPACE, 123, begin), Err(Errno::Capacity));
            assert!(v.execution_stop_key().is_none());
            assert!(v.execution.frozen_request().is_none());
            assert!(!v.jit_request_retained(1));
        }
'''


def large_frame_source():
    actual = source()
    for old, new, count in (
        # One spare simulated frame ensures the first denial comes from the
        # VM budget/rows. Put the enlarged test byte store on the heap.
        ("const SEAM_FRAMES: usize = 64;", "const SEAM_FRAMES: usize = SPARSE_PAGE_SLOTS + MAX_PAGES + 1;", 1),
        ("RefCell<Box<[[u8; PAGE]; SEAM_FRAMES]>> = RefCell::new(Box::new([[0; PAGE]; SEAM_FRAMES]))",
         "RefCell<Box<[[u8; PAGE]]>> = RefCell::new(vec![[0; PAGE]; SEAM_FRAMES].into_boxed_slice())", 1),
    ):
        if actual.count(old) != count:
            raise AssertionError(f"stale VM fixture at {old}")
        actual = actual.replace(old, new, count)
    return actual


def process_source():
    # Only the fixture's class, base and capacity differ from the V1 harness.
    # No production bodies or outcomes are substituted.
    actual = large_frame_source()
    for old, new, count in (
        ("use crate::security::memory::browser_layout::{BrowserLayout, Purpose};",
         "use crate::security::memory::browser_layout::{BrowserLayout, Purpose, ProcessLayout, ProcessClass, V8_RESERVATION_BYTES};", 1),
        ("base: 64 << 30,", "base: 32 << 30,", 2),
        ("placement::AnonymousRegion::new(geometry, 64 << 30)", "placement::AnonymousRegion::new(geometry, 32 << 30)", 1),
        ("                jit: jit::State::new(),", "                browser_class: ProcessClass::V8Host,\n                jit: jit::State::new(),", 1),
    ):
        if actual.count(old) != count:
            raise AssertionError(f"stale VM fixture at {old}")
        actual = actual.replace(old, new, count)
    end = actual.rfind("    }\n}")
    return actual[:end] + adapt_vm_fixture_source(CASES) + actual[end:]


class BrowserRuntimeVmTests(unittest.TestCase):
    def test_sdk_profile_storage_keeps_owner_capacity_and_retirement(self):
        # The original SDK feature deliberately excludes browser-runtime and
        # its narrower page keys. Exercise the actual VM owner under that
        # configuration, using the existing counted hardware/ledger seams.
        result = execute(source(), "sdk-runtime-storage-vm", (
            "mapping_storage_",
            "eager_reserve_records_exact_owner_and_sparse_frames",
            "eager_reserve_and_owned_map_retain_both_obligations",
            "fault_commit_refusal_keeps_the_acquired_frame_obligation",
            "fault_mapping_uses_anchor_relative_sparse_offset",
            "linux_unmap_partial_release_busy_retries_without_double_release",
            "retirement_drains_linux_pending_without_an_expired_user_deadline",
        ), ("v0303-native-owner-trial", "v0303-browser-capacity-trial",
            "v0303-dynamic-runtime-trial"), (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("9 passed", result.stdout)

    def test_mapping_storage_preserves_full_values_and_nonbrowser_layout(self):
        for name, actual, features in (
                ("mapping-storage-browser", process_source(),
                 ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
                  "v0303-browser-capacity-trial", "v0303-browser-runtime-trial")),
                ("mapping-storage-nonbrowser", source(), ("v0303-native-owner-trial",))):
            with self.subTest(profile=name):
                result = execute(actual, name, ("mapping_storage_",), features, (JIT, Path(__file__)))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("2 passed", result.stdout)

    def test_browser_image_resident_rows(self):
        result = execute(process_source(), "browser-image-vm", ("runtime_va_",),
                         ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
                          "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
                          "v0303-browser-runtime-trial",
                          "v0303-segmented-runtime-trial", "v0303-browser-image-trial"),
                         (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("9 passed", result.stdout)

    def test_compact_segmented_resident_rows(self):
        result = execute(process_source(), "segmented-runtime-vm", ("runtime_va_",),
                         ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
                          "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
                          "v0303-browser-runtime-trial",
                          "v0303-segmented-runtime-trial"), (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("7 passed", result.stdout)

    def test_native_aperture_and_jit(self):
        result = execute(process_source(), "browser-runtime-vm", ("runtime_va_",),
                         ("v0303-native-owner-trial", "v0303-jit-tombstone-trial",
                          "v0303-browser-capacity-trial", "v0303-dynamic-runtime-trial",
                          "v0303-browser-runtime-trial"),
                         (JIT, Path(__file__)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("7 passed", result.stdout)


if __name__ == "__main__":
    unittest.main()

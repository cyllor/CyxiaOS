"""Count real pool-projection/first-fault sparse work, without a timing verdict.

Production pool, quota and fault bodies run unchanged. The existing VM/JIT
harness supplies its explicit table, FrameMeta and protected-selection seams.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import unittest

from tests.host.test_chromium_native_vm import NATIVE, SERVICES, VIRTUAL, block, execute
from tests.host.test_native_jit_owner import source as jit_source
from tests.host.test_sparse_vm_cost import COUNTER

POOL = NATIVE.parent / "task_vm/pool.rs"
FORK = NATIVE.parent / "task_vm/fork.rs"

POOL_FIXTURE = r"""
        pub(super) fn cost_fixture(state: VmState, capacity: BoundVmCapacity) -> VmPool {
            let key = AddressSpaceKey { slot: 0, generation: 1 };
            let region = state.region;
            let mut headers = core::array::from_fn(|_| core::mem::MaybeUninit::uninit());
            headers[0] = core::mem::MaybeUninit::new(VmHeader {
                state, tables: tables::Header { region, paths: BTreeSet::new() }, root_lease: None,
            });
            VmPool {
                headers,
                keys: core::array::from_fn(|i| if i == 0 { Some(key) } else { None }),
                serials: [1; ADDRESS_SPACES],
                initialized: core::array::from_fn(|i| i == 0),
                root_data: [0; ADDRESS_SPACES], root: key,
                pages: PageStates::new(),
                regions: Regions { rows: core::array::from_fn(|_| RegionRow::empty()) },
                receipts: MemoryReceipts { rows: [None; RECEIPTS] },
                jit_receipts: JitReceipts { rows: [None; jit::JIT_RECEIPTS] },
                nodes: tables::Nodes, table_budget: TableBudget,
                budget: VmBudget::new(SPACE.actor, capacity.vm_limits()).unwrap(),
                budget_subject: SPACE.actor, capacity,
                boot_epoch: 7, jit_limit: jit::JIT_RECEIPTS,
                policy_bound: true, jobs: core::array::from_fn(|_| None),
            }
        }
        impl VmPool {
            pub(super) fn cost_stale_key(&self) -> AddressSpaceKey {
                AddressSpaceKey { slot: self.root.slot, generation: self.root.generation + 1 }
            }
            pub(super) fn cost_limit(&mut self, committed: u64) {
                let mut limits = self.capacity.vm_limits();
                limits.committed_pages = committed;
                self.budget = VmBudget::new(self.budget_subject, limits).unwrap();
            }
            pub(super) fn cost_foreign(&mut self, state: PageState) {
                // Retained foreign custody is charged even with no published header.
                self.pages.insert(REGION_SLOTS, 0, state).unwrap();
            }
            pub(super) fn cost_foreign_state(&self) -> PageState {
                *self.pages.get(REGION_SLOTS, 0).unwrap()
            }
        }
"""

CASES = r"""
        fn fault_cost_prepare(pool: &mut VmPool) -> (pool::AddressSpaceKey, user::Context) {
            let key = pool.root_key();
            let context = pool.with_space(key, |view| {
                let address = complete(view.linux_vm(SPACE, 123, 1,
                    linux_mmap(0, 3, Protection::ReadWrite, false)));
                Ok(current_fault(view, address, true))
            }).unwrap();
            (key, context)
        }
        #[test]
        fn pool_fault_cost_enter_stop_does_not_project_sparse_state() {
            let mut pool = fault_cost_pool();
            let key = pool.root_key();
            let stale = pool.cost_stale_key();
            let before = pool.with_space(key, |vm| vm.usage()).unwrap();
            assert_eq!(pool.with_execution(stale, |_| Ok(())), Err(Errno::Stale));
            let original = OWNER_CONTEXT.with(|c| c.borrow_mut().take());
            assert_eq!(pool.with_execution(key, |_| Ok(())), Err(Errno::Auth));
            let (binding, cpu, epoch) = original.unwrap();
            // Matching actor and ASID cannot authorize a different incarnation.
            let reused = OwnerBinding::new(binding.subject(), binding.frames(),
                binding.root_pa(), binding.asid(), binding.asid_generation() + 1).unwrap();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((reused, cpu, epoch)));
            assert_eq!(pool.with_execution(key, |_| Ok(())), Err(Errno::Stale));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = original);
            crate::sparse_row_cost::reset();
            pool.with_execution(key, |vm| {
                assert!(vm.jit_allows_entry(SPACE.actor));
                assert_eq!(vm.observe_enter(cpu, epoch + 1), Err(SvcError::Unauthorized));
                assert_eq!(vm.observe_enter(cpu + 1, epoch), Err(SvcError::Unauthorized));
                vm.observe_enter(cpu, epoch).unwrap();
                Ok(())
            }).unwrap();
            pool.with_execution(key, |vm| {
                assert_eq!(vm.observe_stopped(cpu, epoch + 1), Err(SvcError::Unauthorized));
                vm.observe_stopped(cpu, epoch).unwrap();
                Ok(())
            }).unwrap();
            stop_requests::simulated_complete_user_return(binding, epoch);
            let visits = crate::sparse_row_cost::total();
            println!("pool_execution rows={visits} capacity={SPARSE_PAGE_SLOTS}");
            assert_eq!(visits, 0);
            assert_eq!(pool.with_space(key, |vm| vm.usage()), Ok(before));
        }
        #[test]
        fn pool_fault_cost_first_touch_separates_reservation_from_commit_and_make() {
            let mut pool = fault_cost_pool();
            let (key, context) = fault_cost_prepare(&mut pool);
            crate::sparse_row_cost::reset();
            let handled = pool.with_space(key, |view| Ok(view.fault(SPACE, &context))).unwrap();
            let visits = crate::sparse_row_cost::total();
            println!("pool_first_anonymous_fault rows={visits} capacity={SPARSE_PAGE_SLOTS}");
            assert!(handled);
            // Pool inventory, local usage/key observation, canonical missing
            // insertion, and two bounded slot accesses.
            assert!(visits <= 3 * SPARSE_PAGE_SLOTS + 2,
                "first fault separately scanned the same read-only key and usage");
            EFFECTS.with(|e| {
                let e = e.borrow();
                assert!(e.commits.is_empty(), "reservation turn must defer data commit");
                assert_eq!(e.publications, 0);
            });
            let (saved, fresh) = pool.with_space(key, |view| {
                assert_eq!(view.states.len(), 1);
                let state = *view.states.get(0, 0).unwrap();
                assert!(state.mapping().is_none() && !state.reserved_committed);
                assert_eq!(view.usage().unwrap().committed_pages, 3);
                assert_eq!(view.tables.leaf(SPACE, context.far), Ok(0));
                let (retained, count) = view.retained_table_pages();
                assert_eq!(&retained[..count], &[(context.far - view.header.base) / PAGE as u64]);
                Ok((view.header.pending_frames.handle(state.reserved.unwrap()).unwrap(),
                    current_fault(view, context.far, true)))
            }).unwrap();
            assert_eq!(context.esr & 0x3f, 5);
            assert_eq!(fresh.esr & 0x3f, 7);
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &context))), Ok(false),
                "a saved parent-level ESR must not stand in for a fresh fault");
            pool.cost_limit(3); // Exactly the two root frames and retained reservation.
            crate::sparse_row_cost::reset();
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(true));
            let completion_visits = crate::sparse_row_cost::total();
            println!("pool_anonymous_fault_completion rows={completion_visits} capacity={SPARSE_PAGE_SLOTS}");
            assert!(completion_visits <= 2 * SPARSE_PAGE_SLOTS + 2);
            pool.with_space(key, |view| {
                let state = view.states.get(0, 0).unwrap();
                assert_eq!(state.mapping().unwrap().frame.handle, saved);
                assert!(state.reserved.is_none() && !state.reserved_committed);
                assert!(!state.mapping().unwrap().execute);
                assert_eq!(view.usage().unwrap().committed_pages, 3);
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| { let e = e.borrow();
                assert_eq!(e.commits, [saved]);
                assert_eq!(e.publications, 1);
                assert_eq!(e.paths.len(), 1, "completion must reuse its prepared path");
                assert!(e.timeline.iter().position(|x| *x == "commit").unwrap()
                    < e.timeline.iter().position(|x| *x == "publish").unwrap());
            });
            LEDGER.with(|l| assert_eq!(l.borrow().reserved, [saved]));
        }
        fn fault_cost_reservation(pool: &mut VmPool) -> (pool::AddressSpaceKey, user::Context, Handle) {
            let (key, first) = fault_cost_prepare(pool);
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &first))), Ok(true));
            let (fresh, handle) = pool.with_space(key, |view| {
                let state = view.states.get(0, 0).unwrap();
                assert!(state.mapping().is_none() && !state.reserved_committed,
                    "first turn must retain an unpublished reservation");
                Ok((current_fault(view, first.far, true),
                    view.header.pending_frames.handle(state.reserved.unwrap()).unwrap()))
            }).unwrap();
            (key, fresh, handle)
        }
        #[test]
        fn pool_fault_cost_gate_close_retains_reservation_until_authoritative_cleanup() {
            let mut pool = fault_cost_pool();
            let (key, fresh, saved) = fault_cost_reservation(&mut pool);
            EFFECTS.with(|e| e.borrow_mut().admission_error = Some(SvcError::Unauthorized));
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(false));
            pool.with_space(key, |view| {
                let state = view.states.get(0, 0).unwrap();
                assert_eq!(view.header.pending_frames.handle(state.reserved.unwrap()).unwrap(), saved);
                assert!(state.mapping().is_none() && !state.reserved_committed);
                assert_eq!(view.tables.leaf(SPACE, fresh.far), Ok(0));
                assert_eq!(view.usage().unwrap().committed_pages, 3);
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| {
                assert!(e.borrow().commits.is_empty());
                assert_eq!(e.borrow().publications, 0);
            });
            // Cleanup is the existing recorded-obligation path, not a new
            // admission. Keep the gate closed for both retirement calls.
            pool.with_space(key, |view| view.try_retire()).unwrap();
            pool.with_space(key, |view| view.try_retire()).unwrap();
            pool.with_space(key, |view| {
                assert!(view.header.retired);
                assert!(view.states.is_empty() && view.tables.paths.is_empty());
                assert_eq!(view.active_pages(), 0);
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| {
                let e = e.borrow();
                assert_eq!(e.reclaimed.iter().filter(|h| **h == saved).count(), 1);
                assert!(e.commits.is_empty());
                assert_eq!(e.publications, 0);
            });
        }
        #[test]
        fn pool_fault_cost_continuation_rechecks_key_owner_and_quota() {
            let mut pool = fault_cost_pool();
            let (key, fresh, saved) = fault_cost_reservation(&mut pool);
            let stale = pool.cost_stale_key();
            assert_eq!(pool.with_space(stale, |view| Ok(view.fault(SPACE, &fresh))), Err(Errno::Stale));
            let original = OWNER_CONTEXT.with(|c| c.borrow_mut().take());
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Err(Errno::Auth));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = original);
            let (binding, cpu, epoch) = original.unwrap();
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = Some((binding, cpu, epoch + 1)));
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(false));
            OWNER_CONTEXT.with(|c| *c.borrow_mut() = original);
            let mut foreign = SPACE;
            foreign.actor.generation += 1;
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(foreign, &fresh))), Ok(false));
            pool.cost_limit(2);
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(false));
            EFFECTS.with(|e| { assert!(e.borrow().commits.is_empty()); assert_eq!(e.borrow().publications, 0); });
            pool.cost_limit(3);
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(true));
            EFFECTS.with(|e| { assert_eq!(e.borrow().commits, [saved]); assert_eq!(e.borrow().publications, 1); });
        }
        #[test]
        fn pool_fault_cost_commit_failure_keeps_custody_and_is_not_an_endless_retry() {
            let mut pool = fault_cost_pool();
            let (key, fresh, saved) = fault_cost_reservation(&mut pool);
            EFFECTS.with(|e| e.borrow_mut().commit_error = Some(SvcError::Busy));
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(false));
            pool.with_space(key, |view| {
                let state = view.states.get(0, 0).unwrap();
                assert_eq!(view.header.pending_frames.handle(state.reserved.unwrap()).unwrap(), saved);
                assert!(state.mapping().is_none() && !state.reserved_committed);
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| { assert_eq!(e.borrow().commits, [saved]); assert_eq!(e.borrow().publications, 0); });
        }
        #[test]
        fn pool_fault_cost_gate_close_at_commit_cannot_publish_the_leaf() {
            let mut pool = fault_cost_pool();
            let (key, fresh, saved) = fault_cost_reservation(&mut pool);
            EFFECTS.with(|e| e.borrow_mut().close_admission_on_commit = true);
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(false));
            pool.with_space(key, |view| {
                let state = view.states.get(0, 0).unwrap();
                assert_eq!(view.header.pending_frames.handle(state.reserved.unwrap()).unwrap(), saved);
                assert!(state.mapping().is_none() && state.reserved_committed);
                assert_eq!(view.tables.leaf(SPACE, fresh.far), Ok(0));
                Ok(())
            }).unwrap();
            pool.with_space(key, |view| view.try_retire()).unwrap();
            pool.with_space(key, |view| view.try_retire()).unwrap();
            EFFECTS.with(|e| { let e = e.borrow();
                assert_eq!(e.commits, [saved]);
                assert_eq!(e.publications, 0);
                assert_eq!(e.reclaimed.iter().filter(|h| **h == saved).count(), 1);
            });
        }
        #[test]
        fn pool_fault_cost_unmap_between_turns_releases_only_the_retained_frame() {
            let mut pool = fault_cost_pool();
            let (key, fresh, saved) = fault_cost_reservation(&mut pool);
            pool.with_space(key, |view| {
                let call = linux_vm::Call::Munmap { address: fresh.far, length: 3 * PAGE as u64 };
                assert_eq!(finish_unmap(view, 2, call), 0);
                assert!(view.states.is_empty() && view.tables.paths.is_empty());
                assert!(!view.fault(SPACE, &fresh), "unmapped reservation cannot resume");
                assert_eq!(view.usage().unwrap().committed_pages, 2);
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| { let e = e.borrow();
                assert!(e.commits.is_empty()); assert_eq!(e.publications, 0);
                assert_eq!(e.reclaimed, [saved]);
            });
        }
        #[test]
        fn pool_fault_cost_fork_does_not_read_an_uncommitted_reservation() {
            let mut pool = fault_cost_pool();
            let (key, fresh, saved) = fault_cost_reservation(&mut pool);
            FRAME_BYTES.with(|bytes| bytes.borrow_mut()[saved.index as usize].fill(0xa5));
            pool.with_space(key, |view| {
                let mut bytes = [0xcc; PAGE];
                let page = view.fork_source_page(0, &mut bytes).unwrap().unwrap();
                assert_eq!((page.region, page.offset), (0, 0));
                assert_eq!(view.header.pending_frames.handle(page.state.reserved.unwrap()).unwrap(), saved);
                assert!(!page.state.reserved_committed);
                assert!(bytes.iter().all(|byte| *byte == 0));
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| assert_eq!(e.borrow().fork_source_copies, 0));
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &fresh))), Ok(true));
            // Explicit host byte storage models a later write to the now
            // published page; the real fork/pinned bodies must copy it.
            FRAME_BYTES.with(|bytes| bytes.borrow_mut()[saved.index as usize].fill(0x7b));
            pool.with_space(key, |view| {
                let mut bytes = [0; PAGE];
                let page = view.fork_source_page(0, &mut bytes).unwrap().unwrap();
                assert_eq!(page.state.mapping().unwrap().frame.handle, saved);
                assert!(bytes.iter().all(|byte| *byte == 0x7b));
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| assert_eq!(e.borrow().fork_source_copies, 1));
            LEDGER.with(|l| assert!(l.borrow().pins.is_empty()));
        }
        #[test]
        fn pool_fault_cost_scope_and_foreign_quota_refuse_before_effects() {
            let mut pool = fault_cost_pool();
            let (key, context) = fault_cost_prepare(&mut pool);
            let foreign = PageState { reserved: Some(Frame {
                handle: Handle { index: 40, table: 1, generation: 4,
                    owner: Owner { slot: 12, generation: 7 } },
                address: FRAME_BASE + 40 * PAGE as u64,
            }.into()), ..PageState::default() };
            pool.cost_foreign(foreign);
            pool.cost_limit(3); // Two root frames plus the foreign commitment.
            assert_eq!(pool.with_space(key, |view| Ok(view.fault(SPACE, &context))), Ok(false));
            assert_eq!(pool.cost_foreign_state().reserved.unwrap().handle, foreign.reserved.unwrap().handle);
            assert_eq!(pool.with_space(key, |view| Ok(view.states.len())), Ok(0));
            no_allocations_or_publications();
            let stale = pool.cost_stale_key();
            crate::sparse_row_cost::reset();
            assert_eq!(pool.with_space(stale, |_| -> Result<(), Errno> {
                panic!("stale key must not reach the projection");
            }), Err(Errno::Stale));
            assert_eq!(crate::sparse_row_cost::total(), 0);
        }
        #[test]
        fn pool_fault_cost_reserved_row_does_not_charge_a_second_frame() {
            let mut pool = fault_cost_pool();
            let (key, mut context) = fault_cost_prepare(&mut pool);
            let frame = Frame { handle: Handle { index: 20, table: 1, generation: 1,
                owner: Owner { slot: 9, generation: 7 } },
                address: FRAME_BASE + 20 * PAGE as u64 };
            pool.with_space(key, |view| {
                view.states.insert(0, 0, PageState { reserved: Some(frame.into()),
                    reserved_committed: true, ..PageState::default() }).unwrap();
                Ok(())
            }).unwrap();
            pool.cost_limit(3);
            context.esr = (0x24 << 26) | (1 << 6) | 7;
            pool.with_space(key, |view| {
                // The table seam represents the previously prepared eager path.
                let page = (context.far - view.header.base) / PAGE as u64;
                view.tables.paths.insert(view.tables.region.page_address(page).unwrap() >> 21);
                assert!(view.fault(SPACE, &context));
                assert_eq!(view.states.get(0, 0).unwrap().mapping().unwrap().frame.handle, frame.handle);
                Ok(())
            }).unwrap();
            EFFECTS.with(|e| { assert!(e.borrow().commits.is_empty()); assert_eq!(e.borrow().publications, 1); });
        }
"""


def source(directory):
    actual = jit_source()
    actual = actual.replace("        commits: Vec<Handle>,",
                            "        commits: Vec<Handle>,\n        close_admission_on_commit: bool,\n        fork_source_copies: usize,", 1)
    actual = actual.replace('            effects.timeline.push("commit");',
                            '            effects.timeline.push("commit");\n'
                            '            if effects.close_admission_on_commit { effects.admission_error = Some(SvcError::Unauthorized); }', 1)
    pool = POOL.read_text()
    methods = ("fn index(&self, key:", "fn header(", "pub(in super::super) fn space(",
               "pub(in super::super) const fn root_key(",
               "fn stored_usage(", "fn completion_debt(", "fn withheld_pages(",
               "fn table_promises(", "fn with_bound<T>", "pub(in super::super) fn with_execution<T>",
               "pub(in super::super) fn with_space<T>")
    bodies = "\n".join(block(pool, marker) for marker in methods)
    bodies = bodies.replace("pub(in super::super)", "pub(super)")
    actual = actual.replace("        // Only final storage", "        impl VmPool {\n" + bodies + "\n}\n" + POOL_FIXTURE + "\n        // Only final storage", 1)
    fork = FORK.read_text()
    records = "\n".join(block(fork, marker, True) for marker in
                        ("pub(super) enum Phase", "pub(super) struct ForkJob", "impl ForkJob", "pub(super) struct ForkPage"))
    actual = actual.replace("    mod pool {", "    mod fork { use super::*; use super::pool::AddressSpaceKey; use crate::machine::copy_window;\n"
        + records + "\nimpl Vm<'_> {\n" + block(fork, "pub(super) fn fork_source_page(") + "\n}\n}\n    mod pool {", 1)
    actual = actual.replace("pub use crate::production::Owner;", "pub use crate::production::{Owner, Handle};", 1)
    actual = actual.replace("    impl Vm<'_> {", block(SERVICES.read_text(), "struct Fragment {")
        + "\n" + block(NATIVE.read_text(), "pub(super) fn pinned<E>(") + "\n    impl Vm<'_> {", 1)
    actual = actual.replace("    pub mod copy_window {", """    pub mod copy_window {
        pub unsafe fn copy_in(physical: u64, _: crate::control_plane::Identity,
            _: u8, output: &mut [u8]) -> Result<(), crate::security::Error> {
            crate::production::fault_cost_copy_in(physical, output)
        }
""", 1)
    actual = actual.replace("    // Explicit test seams.", """    pub(super) fn fault_cost_copy_in(physical: u64, output: &mut [u8]) -> Result<(), SvcError> {
        let index = ((physical - FRAME_BASE) / PAGE as u64) as usize;
        FRAME_BYTES.with(|bytes| output.copy_from_slice(&bytes.borrow()[index]));
        EFFECTS.with(|e| e.borrow_mut().fork_source_copies += 1);
        Ok(())
    }
    // Explicit test seams.""", 1)

    # Extra host-only table/root/selection seams for the real pool entry.
    # No production pool, quota or fault method is replaced.
    actual = actual.replace("        pub(super) struct Header;", "        pub(super) struct Header { pub(super) region: placement::AnonymousRegion, pub(super) paths: BTreeSet<u64> }", 1)
    # Keep the table seam's path storage across separate real pool projections.
    # This is host storage only: no actual pool/fault method or PTE operation is
    # changed, and cloning these markers is not a native timing measurement.
    actual = actual.replace("            pub(super) borrow: PhantomData<&'a mut Header>,",
                            "            pub(super) borrow: PhantomData<&'a mut Header>,\n            saved_paths: Option<&'a mut BTreeSet<u64>>,", 1)
    actual = actual.replace("paths: BTreeSet::new(), borrow: PhantomData },",
                            "paths: BTreeSet::new(), borrow: PhantomData, saved_paths: None },", 1)
    # Tables is constructed by a sibling fixture as well as the real view.
    actual = actual.replace("            saved_paths: Option<", "            pub(super) saved_paths: Option<", 1)
    actual = actual.replace("        impl Tables<'_> {", """        impl<'a> Tables<'a> {
            pub(super) fn view(header: &'a mut Header, _: &'a mut Nodes,
                _: pool::AddressSpaceKey, _: [u16; pool::TABLE_ACCOUNTS]) -> Self {
                Self { region: header.region, paths: header.paths.clone(), borrow: PhantomData,
                    saved_paths: Some(&mut header.paths) }
            }
""", 1)
    actual = actual.replace("    mod user {", """    impl Drop for tables::Tables<'_> {
        fn drop(&mut self) {
            if let Some(saved) = self.saved_paths.as_deref_mut() {
                *saved = core::mem::take(&mut self.paths);
            }
        }
    }
    mod user {""", 1)
    actual = actual.replace("&mut TableBudget<2>", "&mut TableBudget<{ pool::TABLE_ACCOUNTS }>")
    actual = actual.replace("        pub(super) struct Registration;", """        #[derive(Clone, Copy)]
        pub(super) struct Registration;
        pub(super) fn binding(space: Space) -> Result<OwnerBinding, SvcError> {
            authorize(space.actor).map(|(binding, _, _)| binding)
        }
        pub(super) fn with_registration<T>(_: Registration, call: impl FnOnce() -> T) -> Result<T, SvcError> {
            Ok(call())
        }
""", 1)
    actual = actual.replace("    mod owner_context {", """    mod managed_roots {
        use super::*;
        pub(super) struct RootLease;
        impl RootLease {
            pub(super) fn unlink_root(&mut self, _: &mut Ledger<'_>, _: OwnerBinding,
                _: &ExecutionSet<8>, _: u64) -> Result<(), SvcError> { Err(SvcError::Invalid) }
            pub(super) fn reclaim_step(&mut self, _: &mut Ledger<'_>, _: OwnerBinding,
                _: u64, _: &ExecutionSet<8>) -> Result<bool, SvcError> { Err(SvcError::Invalid) }
        }
    }
    mod owner_context {""", 1)
    actual = actual.replace("                retiring: false,", "                root_retirement_key: None,\n                retiring: false,", 1)
    actual = actual.replace("                header,\n", "                header, root_lease: Box::leak(Box::new(None)),\n", 1)
    actual = actual.replace("    impl Vm<'_> {", "    impl Vm<'_> {\n" + block(NATIVE.read_text(), "fn retire_managed_root("), 1)
    actual = actual.replace("BoundVmCapacity::bind(HardwareCapabilities", "BoundVmCapacity::bind_for_spaces(HardwareCapabilities", 1)
    actual = actual.replace("core::mem::size_of::<Vm>() as u64 + PAGE_STATE_BYTES).unwrap()", "core::mem::size_of::<Vm>() as u64 + PAGE_STATE_BYTES, 3).unwrap()", 1)

    setup = block(actual, "fn vm_with_geometry(")
    prefix = setup[:setup.index("            let header = Box::leak(Box::new(")]
    prefix = prefix.replace("fn vm_with_geometry(geometry: placement::AnonymousGeometry) -> Vm<'static>", "fn fault_cost_pool() -> VmPool")
    prefix = prefix.replace("{\n", "{\n            let geometry = placement::AnonymousGeometry::BrowserTrial256GiBV1;\n", 1)
    state = block(setup, "VmState {")
    fixture = prefix + "            let state = " + state + ";\n            pool::cost_fixture(state, capacity)\n        }\n"
    actual = actual.replace("        fn vm() ->", fixture + CASES + "\n        fn vm() ->", 1)

    original = VIRTUAL.read_text()
    observed, changes = re.subn(r"(self\s*\.entries\s*\.iter(?:_mut)?\(\))",
                                r"\1.inspect(|_| crate::sparse_row_cost::hit())", original)
    if changes < 8:
        raise ValueError("missing physical sparse iterator observation")
    observed = observed.replace("#[cfg(test)]\nmod tests;", "#[cfg(test)]\n#[path = " + json.dumps(str(VIRTUAL.with_suffix("") / "tests.rs")) + "]\nmod tests;")
    path = directory / "counted_virtual_ranges.rs"
    path.write_text(observed)
    actual = actual.replace("extern crate self as cyxia_kernel_core;", "extern crate self as cyxia_kernel_core;\n" + COUNTER, 1)
    actual = actual.replace("pub mod virtual_ranges;", "#[path = " + json.dumps(str(path)) + "] pub mod virtual_ranges;", 1)
    return actual, {"measurement": "underlying sparse physical row iterator visits, not time",
                    "iterator_sites": changes,
                    "pool_sha256": hashlib.sha256(pool.encode()).hexdigest(),
                    "fork_sha256": hashlib.sha256(fork.encode()).hexdigest(),
                    "vm_sha256": hashlib.sha256(NATIVE.read_bytes()).hexdigest(),
                    "sparse_sha256": hashlib.sha256(original.encode()).hexdigest()}


class NativeVmFaultCostTests(unittest.TestCase):
    def test_actual_pool_entry_and_first_fault(self):
        with tempfile.TemporaryDirectory(prefix="cyx-pool-fault-cost-") as temporary:
            evidence = os.environ.get("CYX_NATIVE_VM_EVIDENCE_DIR")
            directory = Path(evidence) / "pool-fault-cost" if evidence else Path(temporary)
            directory.mkdir(parents=True, exist_ok=True)
            actual, receipt = source(directory)
            if evidence:
                (directory / "cost-instrumentation.json").write_text(json.dumps(receipt, indent=2) + "\n")
            result = execute(actual, "pool-fault-cost", ("pool_fault_cost_", "--nocapture"),
                             ("v0303-native-owner-trial", "v0303-native-fork-vm-trial", "v0303-group-arena-trial", "v0303-browser-capacity-trial"),
                             extra_inputs=(Path(__file__), POOL, FORK))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_negative_control_continued_reservation_cannot_bypass_closed_gate(self):
        with tempfile.TemporaryDirectory(prefix="cyx-pool-fault-gate-") as temporary:
            evidence = os.environ.get("CYX_NATIVE_VM_EVIDENCE_DIR")
            directory = Path(evidence) / "pool-fault-closed-gate-negative" if evidence else Path(temporary)
            directory.mkdir(parents=True, exist_ok=True)
            actual, _ = source(directory)
            guard = """            if defer_anonymous {
                // This recorded reservation may outlive the admission gate.
                // Refusal keeps its exact frame for authoritative cleanup.
                admit_vm(subject, deadline_ns)?;
            }
"""
            self.assertEqual(actual.count(guard), 1)
            result = execute(actual.replace(guard, ""), "pool-fault-closed-gate-negative",
                             ("pool_fault_cost_gate_close_retains_reservation_", "--nocapture"),
                             ("v0303-native-owner-trial", "v0303-native-fork-vm-trial", "v0303-group-arena-trial", "v0303-browser-capacity-trial"),
                             extra_inputs=(Path(__file__), POOL, FORK))
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("assertion failed: state.mapping().is_none() && !state.reserved_committed", result.stdout + result.stderr)

    def test_negative_control_leaf_make_cannot_bypass_closed_gate(self):
        with tempfile.TemporaryDirectory(prefix="cyx-pool-fault-make-") as temporary:
            evidence = os.environ.get("CYX_NATIVE_VM_EVIDENCE_DIR")
            directory = Path(evidence) / "pool-fault-make-gate-negative" if evidence else Path(temporary)
            directory.mkdir(parents=True, exist_ok=True)
            actual, _ = source(directory)
            guard = """            if defer_anonymous {
                revalidate_vm_make(subject)?;
            }
"""
            self.assertEqual(actual.count(guard), 1)
            result = execute(actual.replace(guard, ""), "pool-fault-make-gate-negative",
                             ("pool_fault_cost_gate_close_at_commit_", "--nocapture"),
                             ("v0303-native-owner-trial", "v0303-native-fork-vm-trial", "v0303-group-arena-trial", "v0303-browser-capacity-trial"),
                             extra_inputs=(Path(__file__), POOL, FORK))
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("pool_fault_cost_gate_close_at_commit_cannot_publish_the_leaf", result.stdout)
            self.assertIn("assertion `left == right` failed", result.stdout + result.stderr)
            self.assertIn("left: Ok(true)", result.stdout + result.stderr)
            self.assertIn("right: Ok(false)", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

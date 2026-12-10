//! Independent-root eager anonymous fork. The parent's one aggregate VM and
//! table budgets retain all child obligations. Every child data page has its
//! own canonical FrameMeta owner and mapping reference; no COW is claimed.
//!
//! The first bounded profile preserves anonymous reservations, permissions,
//! holes and populated contents. File/shared/JIT-backed VMAs fail closed until
//! their object leases and cross-process executable references can be cloned.
use super::*;

const FORK_PAGE_SLOTS: usize = if SPARSE_PAGE_SLOTS < 256 {
    SPARSE_PAGE_SLOTS
} else {
    256
};
const COPY_PAGES: usize = 2;
type ForkPages = SparsePages<PageState, FORK_PAGE_SLOTS>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Staged,
    Copying,
    Ready,
    Retiring,
    Retired,
}

pub(super) struct Snapshot {
    space: Option<Space>,
    binding: Option<OwnerBinding>,
    registration: Option<owner_context::Registration>,
    tables: Option<tables::Tables>,
    execution: Option<ExecutionSet<VM_EXECUTION_CPUS>>,
    regions: [Option<Region>; REGION_SLOTS],
    permissions: [Option<Permissions<MAX_PAGES>>; REGION_SLOTS],
    states: ForkPages,
    phase: Phase,
    request: u64,
    cursor: usize,
    planned_pages: u64,
    virtual_pages: u64,
    fence_sequence: u64,
    retirement_key: Option<u64>,
    invalidated: bool,
    batch: [Option<(usize, u64)>; MAX_PAGES],
}

impl Snapshot {
    fn space(&self) -> Space {
        self.space.unwrap_or_else(|| fatal(BUSINESS_FAULT))
    }
    fn binding(&self) -> OwnerBinding {
        self.binding.unwrap_or_else(|| fatal(BUSINESS_FAULT))
    }
    fn tables(&self) -> &tables::Tables {
        self.tables
            .as_ref()
            .unwrap_or_else(|| fatal(BUSINESS_FAULT))
    }

    fn mapping(&self, index: u64) -> Option<Mapping> {
        let (slot, region) = self
            .regions
            .iter()
            .enumerate()
            .filter_map(|(slot, region)| region.as_ref().map(|region| (slot, region)))
            .find(|(_, region)| region.owns(index))?;
        self.states
            .get(slot, index - region.start())
            .and_then(|state| state.mapping)
    }

    fn lend_tables(
        &self,
        budget: &mut TableBudget<2>,
        parent: Identity,
        page: u64,
    ) -> Result<(), SvcError> {
        let needed = self.tables().required_tables(page, 1)? as u16;
        let child = budget.account(self.space().actor)?;
        let usage = budget.snapshot(child)?;
        let available = usage.limit - usage.fixed - usage.dynamic;
        if needed > available {
            budget.transfer_available(budget.account(parent)?, child, needed - available)?;
        }
        Ok(())
    }

    fn fragment(
        &self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        if self.phase != Phase::Ready || space.actor != self.space().actor {
            return Err(Errno::Fault);
        }
        let region = space.layout.anonymous.ok_or(Errno::Fault)?;
        checked_user_span(address, count, region.base(), region.end()).map_err(|_| Errno::Fault)?;
        let offset = address - region.base();
        let mapping = self.mapping(offset / PAGE as u64).ok_or(Errno::Fault)?;
        let entry = self.tables().leaf(space, address)?;
        let physical = mmu::checked_user_leaf_span(
            entry,
            PhysAddr(mapping.frame.address),
            offset % PAGE as u64,
            count,
            write,
        )
        .map_err(|_| Errno::Fault)?;
        Ok(Fragment {
            physical: physical.0,
            managed: Some(mapping.frame.handle),
        })
    }

    fn install_copy(
        &mut self,
        budget: &mut TableBudget<2>,
        parent: Identity,
        slot: usize,
        offset: u64,
        source: PageState,
        bytes: &[u8; PAGE],
    ) -> Result<(), SvcError> {
        let space = self.space();
        let owner = self.binding().frames();
        let page = self.regions[slot].ok_or(SvcError::Conflict)?.start() + offset;
        if self.states.get(slot, offset).is_none() {
            self.states.insert(slot, offset, PageState::default())?;
        }
        self.lend_tables(budget, parent, page)?;
        let tables = self.tables.as_mut().ok_or(SvcError::Stale)?;
        let state = self
            .states
            .get_mut(slot, offset)
            .ok_or(SvcError::Conflict)?;
        with_business_ledger(|ledger| {
            let frame = if let Some(frame) = state.reserved {
                frame
            } else {
                let frames = tables
                    .prepare_range(ledger, budget, page, 1, 1, || admit_vm(space.actor, None))?;
                let frame = frames[0].ok_or(SvcError::Conflict)?;
                state.reserved = Some(frame);
                frame
            };
            if !state.reserved_committed {
                commit_frame(ledger, frame)?;
                state.reserved_committed = true;
            }
            ledger.retain(frame.handle, Reference::Pin, |pa| {
                if pa != frame.address || frame.handle.owner() != owner {
                    return Err(SvcError::Stale);
                }
                Ok(())
            })?;
            // SAFETY: this is the exact exclusively owned committed child
            // frame. The writable direct alias was disconnected at commit.
            let copied = unsafe {
                copy_window::copy_out_and_check(frame.address, space.actor, space.asid, bytes)
            };
            ledger
                .release_ref(frame.handle, Reference::Pin, |_| Ok(()))
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            if !copied? {
                return Err(SvcError::Conflict);
            }
            if let Some(source) = source.mapping {
                let mapping = Mapping {
                    frame,
                    owned: false,
                    shared: false,
                    write: source.write,
                    execute: false,
                    present: source.present,
                };
                tables.with_leaf(ledger, page, |ledger, entry| {
                    ledger.retain(frame.handle, Reference::Mapping, |_| {
                        if mapping.present {
                            publish_leaf(entry, mapping, space.asid)
                        } else if entry.read() == 0 {
                            Ok(())
                        } else {
                            Err(SvcError::Conflict)
                        }
                    })
                })?;
                state.mapping = Some(mapping);
                state.reserved = None;
                state.reserved_committed = false;
            }
            Ok(())
        })
    }

    fn retire(&mut self, budget: &mut TableBudget<2>, parent: Identity) -> Result<(), SvcError> {
        if self.phase == Phase::Retired {
            return Ok(());
        }
        self.phase = Phase::Retiring;
        let binding = self.binding();
        let space = self.space();
        let key = if let Some(key) = self.retirement_key {
            key
        } else {
            let next = self
                .fence_sequence
                .checked_add(1)
                .ok_or(SvcError::Capacity)?;
            self.execution.as_mut().unwrap().freeze(next)?;
            self.fence_sequence = next;
            self.retirement_key = Some(next);
            next
        };
        if !self.invalidated {
            let mut batch = [None; MAX_PAGES];
            for (n, (slot, offset, _)) in self.states.iter().take(MAX_PAGES).enumerate() {
                batch[n] = Some((slot, offset));
            }
            with_business_ledger(|ledger| {
                self.tables().validate_leaves(|index| {
                    self.mapping(index).map_or(Ok(0), Mapping::descriptor)
                })?;
                for (slot, offset) in batch.into_iter().flatten() {
                    let state = *self.states.get(slot, offset).ok_or(SvcError::Conflict)?;
                    if let Some(mapping) = state.mapping {
                        let page = self.regions[slot].unwrap().start() + offset;
                        self.tables().with_leaf(ledger, page, |ledger, entry| {
                            ledger.retain(mapping.frame.handle, Reference::Pin, |pa| {
                                if pa == mapping.frame.address {
                                    Ok(())
                                } else {
                                    Err(SvcError::Stale)
                                }
                            })?;
                            entry.compare_replace(mapping.descriptor()?, 0)
                        })?;
                        self.states.get_mut(slot, offset).unwrap().retirement_pin = true;
                    }
                }
                publish_breaks();
                self.execution.as_mut().unwrap().mark_invalidated(key)?;
                self.batch = batch;
                self.invalidated = true;
                Ok(())
            })?;
        }
        let execution = self.execution.as_mut().unwrap();
        let generations = execution.generations();
        tlb_requests::start(binding, key, generations)?;
        tlb_requests::service_current();
        let completed =
            tlb_requests::completed(binding, key, generations)? & execution.pending_mask();
        for (cpu, generation) in generations.into_iter().enumerate() {
            if completed & (1u64 << cpu) != 0 {
                execution.ack(key, cpu, generation)?;
            }
        }
        if execution.pending_mask() != 0 {
            return Err(SvcError::Busy);
        }
        with_business_ledger(|ledger| {
            for (slot, offset) in self.batch.into_iter().flatten() {
                if self.states.get(slot, offset).is_none() {
                    continue;
                }
                let tables = self.tables.as_ref().unwrap();
                let region = self.regions[slot].unwrap();
                Vm::drop_page(
                    ledger,
                    tables,
                    &region,
                    offset,
                    self.states.get_mut(slot, offset).unwrap(),
                    space.asid,
                )?;
                self.states.remove(slot, offset);
            }
            if !self.states.is_empty() {
                let next = self
                    .fence_sequence
                    .checked_add(1)
                    .ok_or(SvcError::Capacity)?;
                tlb_requests::finish(binding, key)?;
                self.execution.as_mut().unwrap().next_phase(key, next)?;
                self.fence_sequence = next;
                self.retirement_key = Some(next);
                self.invalidated = false;
                self.batch = [None; MAX_PAGES];
                return Err(SvcError::Busy);
            }
            self.tables.as_mut().unwrap().retire(ledger, budget)?;
            let child = budget.account(space.actor)?;
            let usage = budget.snapshot(child)?;
            if usage.dynamic != 0 {
                return Err(SvcError::Conflict);
            }
            budget.transfer_available(child, budget.account(parent)?, usage.limit - usage.fixed)?;
            tlb_requests::finish(binding, key)?;
            self.execution.as_mut().unwrap().finish(key)?;
            self.retirement_key = None;
            self.planned_pages = 0;
            self.virtual_pages = 0;
            self.phase = Phase::Retired;
            Ok(())
        })
    }
}

pub(super) const METADATA_BYTES: usize =
    core::mem::size_of::<Snapshot>() + core::mem::size_of::<AtomicBool>();
#[unsafe(link_section = ".bss.sec_n")]
static mut SNAPSHOT: core::mem::MaybeUninit<Snapshot> = core::mem::MaybeUninit::uninit();
static CLAIMED: AtomicBool = AtomicBool::new(false);

impl Vm {
    pub(in super::super) fn prepare_fork_child(
        &mut self,
        child: Space,
        parent: owner_context::Registration,
    ) -> Result<(), Errno> {
        if !owner_context::staging()
            || self.fork.is_some()
            || child.layout.anonymous != Some(self.region)
            || child.actor == self.subject()
        {
            return Err(Errno::Auth);
        }
        let registration = managed(owner_context::register_child(parent, child))?;
        let binding = managed(owner_context::binding(child))?;
        let account = managed(self.table_budget.account(child.actor))?;
        let tables = managed(with_business_ledger(|ledger| {
            tables::Tables::prepare(
                child,
                binding,
                self.region,
                &self.table_budget,
                account,
                ledger,
            )
        }))?;
        if CLAIMED.swap(true, Ordering::AcqRel) {
            return Err(Errno::Conflict);
        }
        // SAFETY: bootstrap owns the unique permanent claim. Initialize each
        // field at its final address; Rust enum None is not assumed all-zero,
        // and the aggregate sparse array never appears on an EL1 stack.
        let snapshot = unsafe {
            let at = addr_of_mut!(SNAPSHOT).cast::<Snapshot>();
            addr_of_mut!((*at).space).write(None);
            addr_of_mut!((*at).binding).write(None);
            addr_of_mut!((*at).registration).write(None);
            addr_of_mut!((*at).tables).write(None);
            addr_of_mut!((*at).execution).write(None);
            for slot in 0..REGION_SLOTS {
                addr_of_mut!((*at).regions)
                    .cast::<Option<Region>>()
                    .add(slot)
                    .write(None);
                addr_of_mut!((*at).permissions)
                    .cast::<Option<Permissions<MAX_PAGES>>>()
                    .add(slot)
                    .write(None);
            }
            initialize_sparse(
                &mut *addr_of_mut!((*at).states).cast::<core::mem::MaybeUninit<ForkPages>>(),
            );
            addr_of_mut!((*at).phase).write(Phase::Staged);
            addr_of_mut!((*at).request).write(0);
            addr_of_mut!((*at).cursor).write(0);
            addr_of_mut!((*at).planned_pages).write(0);
            addr_of_mut!((*at).virtual_pages).write(0);
            addr_of_mut!((*at).fence_sequence).write(0);
            addr_of_mut!((*at).retirement_key).write(None);
            addr_of_mut!((*at).invalidated).write(false);
            addr_of_mut!((*at).batch).write([None; MAX_PAGES]);
            &mut *at
        };
        snapshot.space = Some(child);
        snapshot.binding = Some(binding);
        snapshot.registration = Some(registration);
        snapshot.tables = Some(tables);
        snapshot.execution = Some(managed(ExecutionSet::new(binding))?);
        self.fork = Some(snapshot);
        Ok(())
    }

    pub(in super::super) fn fork_registration(&self) -> Option<owner_context::Registration> {
        self.fork
            .as_ref()
            .and_then(|snapshot| snapshot.registration)
    }

    pub(in super::super) fn fork_pending(&self, request: u64) -> bool {
        self.fork
            .as_ref()
            .is_some_and(|snapshot| request != 0 && snapshot.request == request)
    }

    pub(super) fn fork_usage(&self) -> Result<VmUsage, Errno> {
        let Some(snapshot) = self.fork.as_ref() else {
            return Ok(VmUsage::ZERO);
        };
        let account = managed(self.table_budget.account(snapshot.space().actor))?;
        let tables = managed(self.table_budget.snapshot(account))?;
        Ok(VmUsage {
            virtual_pages: snapshot.virtual_pages,
            committed_pages: snapshot.planned_pages.max(snapshot.states.len() as u64),
            page_table_pages: u64::from(tables.dynamic),
            metadata_bytes: 0,
        })
    }

    pub(super) fn fork_retirement_usage(&self) -> (u64, u64) {
        let Some(snapshot) = self.fork.as_ref() else {
            return (0, 0);
        };
        let tables = self
            .table_budget
            .account(snapshot.space().actor)
            .and_then(|account| self.table_budget.snapshot(account))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        (
            snapshot.states.len() as u64
                + u64::from(tables.dynamic)
                + u64::from(snapshot.retirement_key.is_some()),
            snapshot.virtual_pages,
        )
    }

    /// The native caller has already validated the signed role edge, exact
    /// request digest and real OFD whitelist. Stop all actual parent entrants
    /// before copying either fixed image pages or this dynamic snapshot.
    pub(in super::super) fn fork_start(&mut self, request: u64) -> Result<bool, Errno> {
        let snapshot = self.fork.as_ref().ok_or(Errno::Unsupported)?;
        if request == 0 || snapshot.request != 0 && snapshot.request != request {
            return Err(Errno::Conflict);
        }
        if matches!(snapshot.phase, Phase::Copying | Phase::Ready) {
            return Ok(true);
        }
        if snapshot.phase != Phase::Staged
            || !self.live()
            || self.retiring
            || self.retired
            || self.pending_protect.is_some()
            || self.pending_unmap.is_some()
            || !self.jit_allows_exec()
        {
            return Err(Errno::Busy);
        }
        if self.backing_leases.iter().any(Option::is_some)
            || self.states.iter().any(|(_, _, state)| {
                state.retirement_pin
                    || state.cleanup_stage != 0
                    || state
                        .mapping
                        .is_some_and(|mapping| mapping.shared || mapping.execute)
            })
        {
            return Err(Errno::Unsupported);
        }
        let pages = self.states.len() as u64;
        if pages > FORK_PAGE_SLOTS as u64 {
            return Err(Errno::Capacity);
        }
        let virtual_pages = self.active_pages();
        self.preflight_budget(VmUsage {
            virtual_pages,
            committed_pages: pages,
            ..VmUsage::ZERO
        })?;
        self.fork.as_mut().unwrap().request = request;
        if !self.mutation_stop()? {
            return Ok(false);
        }
        if self.execution.running_mask() != 0 {
            return Err(Errno::Again);
        }
        managed(self.validate_leaves())?;
        let snapshot = self.fork.as_mut().unwrap();
        snapshot.regions.copy_from_slice(&self.regions);
        snapshot.permissions.copy_from_slice(&self.permissions);
        snapshot.planned_pages = pages;
        snapshot.virtual_pages = virtual_pages;
        snapshot.phase = Phase::Copying;
        // This turn completed snapshot validation and retained the execution
        // stop. Yield before copying fixed image/stack pages; the same request
        // observes Copying above on its next charged owner turn.
        Ok(false)
    }

    pub(in super::super) fn fork_copy_step(&mut self, request: u64) -> Result<bool, Errno> {
        let snapshot = self.fork.as_ref().ok_or(Errno::Unsupported)?;
        if snapshot.request != request || !matches!(snapshot.phase, Phase::Copying | Phase::Ready) {
            return Err(Errno::Stale);
        }
        if snapshot.phase == Phase::Ready {
            return Ok(true);
        }
        let stop = self.execution_stop_key().ok_or(Errno::Conflict)?;
        if !managed(self.poll_execution_stop(stop))? {
            return Err(Errno::Again);
        }
        let parent = self.subject();
        let parent_asid = self.asid();
        let mut bytes = [0u8; PAGE];
        for _ in 0..COPY_PAGES {
            let cursor = self.fork.as_ref().unwrap().cursor;
            let Some((slot, offset, source)) = self
                .states
                .iter()
                .nth(cursor)
                .map(|(slot, offset, source)| (slot, offset, *source))
            else {
                self.mutation_resume()?;
                self.fork.as_mut().unwrap().phase = Phase::Ready;
                self.fork.as_mut().unwrap().planned_pages = 0;
                return Ok(true);
            };
            bytes.fill(0);
            if let Some(mapping) = source.mapping {
                pinned(
                    Fragment {
                        physical: mapping.frame.address,
                        managed: Some(mapping.frame.handle),
                    },
                    |pa| unsafe { copy_window::copy_in(pa, parent, parent_asid, &mut bytes) },
                )?;
            }
            let snapshot = self.fork.as_deref_mut().unwrap();
            let registration = snapshot.registration.unwrap();
            let copied = managed(owner_context::with_registration(registration, || {
                snapshot.install_copy(&mut self.table_budget, parent, slot, offset, source, &bytes)
            }))?;
            managed(copied)?;
            snapshot.cursor += 1;
        }
        Ok(false)
    }

    pub(super) fn fork_fragment(
        &self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        let snapshot = self.fork.as_ref().ok_or(Errno::Fault)?;
        managed(owner_context::with_registration(
            snapshot.registration.ok_or(Errno::Auth)?,
            || snapshot.fragment(space, address, count, write),
        ))?
    }

    pub(in super::super) fn fork_observe_enter(
        &mut self,
        cpu: usize,
        generation: u64,
    ) -> Result<(), SvcError> {
        let snapshot = self.fork.as_deref_mut().ok_or(SvcError::Unauthorized)?;
        let binding = snapshot.binding();
        let actual = owner_context::authorize(binding.subject())?;
        if actual != (binding, cpu, generation) {
            return Err(SvcError::Unauthorized);
        }
        if !matches!(snapshot.phase, Phase::Staged | Phase::Ready) {
            return Err(SvcError::Busy);
        }
        let execution = snapshot.execution.as_mut().unwrap();
        execution.enter(binding, cpu, generation)?;
        if let Err(error) = stop_requests::enter(binding, generation) {
            execution
                .stopped(binding, cpu, generation)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            return Err(error);
        }
        Ok(())
    }

    pub(in super::super) fn fork_observe_stopped(
        &mut self,
        cpu: usize,
        generation: u64,
    ) -> Result<(), SvcError> {
        let snapshot = self.fork.as_deref_mut().ok_or(SvcError::Unauthorized)?;
        let binding = snapshot.binding();
        if owner_context::authorize(binding.subject())? != (binding, cpu, generation) {
            return Err(SvcError::Unauthorized);
        }
        snapshot
            .execution
            .as_mut()
            .unwrap()
            .stopped(binding, cpu, generation)
    }

    pub(super) fn fork_fault(&mut self, space: Space, context: &user::Context) -> bool {
        let Some(snapshot) = self.fork.as_ref() else {
            return false;
        };
        let binding = snapshot.binding();
        let esr = context.esr;
        if snapshot.phase != Phase::Ready
            || space.actor != binding.subject()
            || owner_context::authorize(binding.subject()).is_err()
            || !is_live_epoch(binding.asid_generation())
            || esr >> 26 != 0x24
            || !(0x05..=0x07).contains(&(esr & 0x3f))
            || !self.region.contains(context.far)
            || snapshot.tables().fault_level(space, context.far) != Ok(Some((esr & 0x3f) as u8))
        {
            return false;
        }
        if snapshot.execution.as_ref().unwrap().running_mask() != 0 {
            return true;
        }
        let index = (context.far - self.base) / PAGE as u64;
        let Some((slot, region)) = snapshot
            .regions
            .iter()
            .enumerate()
            .filter_map(|(slot, region)| region.as_ref().map(|region| (slot, region)))
            .find(|(_, region)| region.owns(index))
        else {
            return false;
        };
        let offset = index - region.start();
        let protection = match snapshot.permissions[slot].as_ref() {
            Some(permissions) => match permissions.at(offset) {
                Some(protection) => protection,
                None => return false,
            },
            None => Protection::ReadWrite,
        };
        if !protection.readable()
            || esr & (1 << 6) != 0 && !protection.writable()
            || snapshot
                .states
                .get(slot, offset)
                .is_some_and(|state| state.mapping.is_some())
        {
            return false;
        }
        let added = u64::from(
            snapshot
                .states
                .get(slot, offset)
                .is_none_or(|s| s.reserved.is_none()),
        );
        if self
            .preflight_budget(VmUsage {
                committed_pages: added,
                ..VmUsage::ZERO
            })
            .is_err()
        {
            return false;
        }
        let parent = self.subject();
        let snapshot = self.fork.as_deref_mut().unwrap();
        let source = PageState {
            mapping: Some(Mapping {
                // Only permissions are consumed by install_copy, never this
                // placeholder frame. The actual frame comes from FrameMeta.
                frame: match snapshot.states.get(slot, offset).and_then(|s| s.reserved) {
                    Some(frame) => frame,
                    None => {
                        // Reserve first; a new state is not yet a published PTE.
                        if snapshot
                            .states
                            .insert(slot, offset, PageState::default())
                            .is_err()
                        {
                            return false;
                        }
                        if snapshot
                            .lend_tables(&mut self.table_budget, parent, index)
                            .is_err()
                        {
                            return false;
                        }
                        let tables = snapshot.tables.as_mut().unwrap();
                        let result = with_business_ledger(|ledger| {
                            tables.prepare_range(
                                ledger,
                                &mut self.table_budget,
                                index,
                                1,
                                1,
                                || admit_vm(space.actor, None),
                            )
                        });
                        let frame = match result {
                            Ok(frames) => frames[0].unwrap(),
                            Err(SvcError::Busy) => {
                                snapshot.states.remove(slot, offset);
                                return true;
                            }
                            Err(_) => {
                                snapshot.states.remove(slot, offset);
                                return false;
                            }
                        };
                        snapshot.states.get_mut(slot, offset).unwrap().reserved = Some(frame);
                        frame
                    }
                },
                owned: false,
                shared: false,
                write: protection.writable(),
                execute: false,
                present: true,
            }),
            ..PageState::default()
        };
        // Inherited untouched anonymous pages have zero-fill semantics. An
        // eager reserved page was zero at fork and remains private here.
        matches!(
            snapshot.install_copy(
                &mut self.table_budget,
                parent,
                slot,
                offset,
                source,
                &[0; PAGE]
            ),
            Ok(()) | Err(SvcError::Busy)
        )
    }

    pub(in super::super) fn fork_retire(&mut self) -> Result<(), Errno> {
        let parent = self.subject();
        let Some(snapshot) = self.fork.as_deref_mut() else {
            return Ok(());
        };
        if owner_context::staging() {
            return managed(snapshot.retire(&mut self.table_budget, parent));
        }
        let registration = snapshot.registration.ok_or(Errno::Auth)?;
        let retired = managed(owner_context::with_registration(registration, || {
            snapshot.retire(&mut self.table_budget, parent)
        }))?;
        managed(retired)
    }
}

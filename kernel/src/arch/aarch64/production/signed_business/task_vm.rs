//! Anonymous mappings and an explicitly registered owned page set. The same
//! native foreground owns the TTBR0, VA ranges, side-effect keys and exact
//! FrameMeta handles. The RAM alias is disconnected before any EL0 mapping.
use super::super::super::frames::with_business_ledger;
use super::*;
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::LOCK_TICKET_PAGE_BYTES;
#[cfg(not(feature = "v0301-sharded-tickets"))]
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::LockTicketPage as MetadataTickets;
#[cfg(feature = "v0301-sharded-tickets")]
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::sharded::{
    QueueKey, ShardedTicketPage as MetadataTickets,
};
use cyxia_kernel_core::frame_meta_v0199::{Handle, Ledger, Owner, Reference};
use cyxia_kernel_core::security::linux_vm::{self, Permissions, Protection};
use cyxia_kernel_core::security::memory::browser_layout::{BrowserLayout, Purpose};
use cyxia_kernel_core::security::memory::table_budget::{SubjectLimit, TableBudget};
use cyxia_kernel_core::security::memory::transitions::{
    BBM_TRANSITION_PAGE_BYTES, METADATA_BATCH_MAX, TransitionKey, TransitionPage, TransitionRequest,
};
use cyxia_kernel_core::security::memory::virtual_ranges::{
    SparsePages, VirtualReservation, first_fit,
};
use cyxia_kernel_core::security::memory::vm_budget::{
    Limits as VmLimits, Usage as VmUsage, VmBudget,
};
use cyxia_kernel_core::security::startup_catalog_v0199::PAGE_TABLE_PAGES_PER_GROUP;
use zeroize::Zeroize;

#[cfg(feature = "v0303-linux-vm-trial")]
#[path = "task_vm/linux.rs"]
pub(super) mod linux;
#[path = "task_vm/tables.rs"]
mod tables;
use crate::machine::table_window::Entry;

pub(super) const MAX_PAGES: usize = 8;
pub(super) const BBM_PROTECTED_BYTES: usize = BBM_TRANSITION_PAGE_BYTES;
pub(super) const LOCK_TICKET_PROTECTED_BYTES: usize = LOCK_TICKET_PAGE_BYTES;
const _: () = assert!(MAX_PAGES <= METADATA_BATCH_MAX);
const REGION_SLOTS: usize = 16;
const REGION_CAP: u32 = 0x410;
const RECEIPTS: usize = 64;
const REPLY_BYTES: usize = 32;
// Internal bounded owner-storage profile, including all preallocated slots.
const VM_METADATA_LIMIT_BYTES: u64 = 32 * 1024;
#[cfg(feature = "v0303-linux-process-trial")]
const CONTINUATION_BYTES: u64 = core::mem::size_of::<super::linux_process::Process>() as u64;
#[cfg(not(feature = "v0303-linux-process-trial"))]
const CONTINUATION_BYTES: u64 = 0;
// Each admitted owner/child Backing contains root, two middles and two leaves.
// They remain permanently pinned Arena pages; the logical group budget must
// include them without allocating those same physical frames a second time.
const FIXED_TABLE_PAGES_PER_SUBJECT: u16 = 5;
const _: () = assert!(
    core::mem::size_of::<Backing>() - IMAGE_BYTES - ROLE_STACK_BYTES
        == FIXED_TABLE_PAGES_PER_SUBJECT as usize * PAGE
);
const _: () = assert!(PAGE_TABLE_PAGES_PER_GROUP >= 2 * FIXED_TABLE_PAGES_PER_SUBJECT);
const DIRECT_FLAGS: u64 = 0x0060_0000_0000_0703;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V020_TASK_VM_BBM: TransitionPage = TransitionPage::new();
#[unsafe(no_mangle)]
static V020_TASK_VM_TRANSITION_GENERATION: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static mut V020_TASK_VM_LOCK_TICKETS: MetadataTickets = MetadataTickets::EMPTY;
#[cfg(feature = "v0301-sharded-tickets")]
const _: () = assert!(GROUP_CPU == 2);

pub(super) fn try_metadata<T>(
    holder: Identity,
    deadline_ns: u64,
    access: impl FnOnce() -> Result<T, Errno>,
) -> Result<T, Errno> {
    if cpu::registered_slot() != Some(GROUP_CPU) || !is_live_epoch(holder.generation) {
        return Err(Errno::Auth);
    }
    let now = now_ns();
    let ticket = {
        // SAFETY: the authenticated CPU2 foreground alone owns the gate.
        // The reference ends before any actual metadata lock is attempted.
        let queue = unsafe { &mut *addr_of_mut!(V020_TASK_VM_LOCK_TICKETS) };
        #[cfg(not(feature = "v0301-sharded-tickets"))]
        let ticket = queue
            .reserve(holder, deadline_ns, now)
            .map_err(|_| Errno::Again)?;
        // The signed group owner is the sole caller of this registered
        // context. Other contexts and physical queue gates remain unbound.
        #[cfg(feature = "v0301-sharded-tickets")]
        let ticket = {
            if holder.id != BUSINESS_THREAD_ID_BASE + GROUP_CPU as u64 {
                return Err(Errno::Auth);
            }
            queue
                .reserve(GROUP_CPU, holder, QueueKey::Cpu2, deadline_ns, now)
                .map_err(|_| Errno::Again)?
        };
        if queue.is_head(ticket, now) != Ok(true) || now_ns() >= deadline_ns {
            queue
                .retire(ticket)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            return Err(Errno::Again);
        }
        ticket
    };
    let result = access();
    // SAFETY: all actual locks have returned and the same CPU still owns
    // the gate. A syscall retains no ordinary ticket on EAGAIN or success.
    unsafe { &mut *addr_of_mut!(V020_TASK_VM_LOCK_TICKETS) }
        .retire(ticket)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    result
}

fn with_transitions<T>(
    access: impl FnOnce(&mut TransitionPage) -> Result<T, SvcError>,
) -> Result<T, SvcError> {
    if cpu::registered_slot() != Some(GROUP_CPU) {
        return Err(SvcError::Unauthorized);
    }
    // SAFETY: CPU2 exclusively owns this root after release publication.
    // IRQ handlers cannot borrow or enter the foreground task service.
    access(unsafe { &mut *addr_of_mut!(V020_TASK_VM_BBM) })
}

#[derive(Clone, Copy)]
struct Frame {
    handle: Handle,
    address: u64,
}

#[derive(Clone, Copy)]
struct Mapping {
    frame: Frame,
    owned: bool,
    write: bool,
}

#[derive(Clone, Copy, Default)]
struct PageState {
    reserved: Option<Frame>,
    mapping: Option<Mapping>,
}

// Stable reservation descriptors retain their identity after the final unmap.
// Only live VA extents live here; physical obligations are sparse and separate.
type Region = VirtualReservation<MAX_PAGES>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Operation {
    Reserve {
        hint: u64,
        length: u64,
        flags: u64,
    },
    Map {
        region: u64,
        page_set: u64,
        offset: u64,
        flags: u64,
    },
    Unmap {
        region: u64,
        offset: u64,
        length: u64,
    },
    Linux(linux_vm::Call),
}

#[derive(Clone, Copy)]
struct Receipt {
    id: u64,
    operation: Operation,
    region: usize,
}

#[derive(Clone, Copy)]
struct PendingUnmap {
    receipt: Receipt,
    first: u64,
    end: u64,
    remaining: Region,
    tickets: [Option<TransitionKey>; MAX_PAGES],
    // Actual sparse responsibilities, never an array sized by virtual length.
    offsets: [Option<u64>; MAX_PAGES],
}

pub(super) struct Vm {
    base: u64,
    region: placement::AnonymousRegion,
    owner: Owner,
    tables: tables::Tables,
    table_budget: TableBudget<2>,
    budget: VmBudget,
    quota: usize,
    page_count: usize,
    owned: [Option<Frame>; MAX_PAGES],
    owned_mapped: bool,
    regions: [Option<Region>; REGION_SLOTS],
    // None preserves native RW anonymous behavior. Only the explicit Linux
    // candidate installs a bounded permission interval map in an enrolled slot.
    permissions: [Option<Permissions<MAX_PAGES>>; REGION_SLOTS],
    states: SparsePages<PageState, MAX_PAGES>,
    receipts: [Option<Receipt>; RECEIPTS],
    used: usize,
    pending_unmap: Option<PendingUnmap>,
}
const _: () =
    assert!(core::mem::size_of::<Vm>() as u64 + CONTINUATION_BYTES <= VM_METADATA_LIMIT_BYTES);

fn managed<E>(result: Result<E, SvcError>) -> Result<E, Errno> {
    result.map_err(|error| match error {
        SvcError::Invalid => Errno::Format,
        SvcError::Unauthorized => Errno::Auth,
        SvcError::Stale => Errno::Stale,
        SvcError::Capacity | SvcError::Exhausted => Errno::NoMemory,
        SvcError::Busy => Errno::Again,
        SvcError::Conflict => Errno::Conflict,
        SvcError::Unknown => Errno::Io,
    })
}

fn frame_for(ledger: &Ledger<'_>, handle: Handle) -> Frame {
    Frame {
        address: ledger.address(handle),
        handle,
    }
}

fn direct_leaf(address: u64) -> Result<*mut u64, SvcError> {
    if !(cyxia_platform_virt::KERNEL_POOL_END..cyxia_platform_virt::USER_RAM_END).contains(&address)
        || !address.is_multiple_of(PAGE as u64)
    {
        return Err(SvcError::Unauthorized);
    }
    Ok(high_leaf(address))
}

fn zero(address: u64) -> Result<(), SvcError> {
    let leaf = direct_leaf(address)?;
    if unsafe { leaf.read_volatile() } != (address | DIRECT_FLAGS) {
        return Err(SvcError::Unauthorized);
    }
    // SAFETY: FrameMeta reserved/quarantined the frame exclusively. The
    // checked actual high leaf is kernel-only RW and no user/DMA pins remain.
    unsafe { core::slice::from_raw_parts_mut((crate::HIGH + address) as *mut u8, PAGE) }.zeroize();
    Ok(())
}

fn invalidate_direct_alias(address: u64) {
    let va = crate::HIGH + address;
    // VAAE1IS takes VA[55:12]. The shared high alias is global and may
    // have been cached by any registered CPU under any user ASID.
    let operand = (va >> 12) & ((1u64 << 44) - 1);
    unsafe {
        core::arch::asm!(
            "dsb ishst", "tlbi vaae1is, {}", "dsb ish", "isb",
            in(reg) operand, options(nostack, preserves_flags),
        );
    }
}

fn commit_frame(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    ledger.commit(frame.handle, true, zero)?;
    let alias = direct_leaf(frame.address)?;
    // SAFETY: the canonical ordinary pool ledger owns the cleared frame.
    // Complete broadcast invalidation of the EL1 alias before any EL0 use.
    unsafe { alias.write_volatile(0) };
    invalidate_direct_alias(frame.address);
    Ok(())
}

fn reclaim(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    ledger.quarantine(frame.handle)?;
    ledger.reclaim(frame.handle, |pa| {
        let alias = direct_leaf(pa)?;
        // SAFETY: no mapping, pin, DMA or share is left and its unmap TLBI
        // has completed before the ledger lets us restore the direct map.
        if unsafe { alias.read_volatile() } == 0 {
            unsafe { alias.write_volatile(pa | DIRECT_FLAGS) };
            invalidate_direct_alias(pa);
        }
        zero(pa)
    })
}

fn publish_leaf(entry: &mut Entry<'_>, mapping: Mapping) -> Result<(), SvcError> {
    let address = mapping.frame.address;
    if entry.read() != 0 || unsafe { direct_leaf(address)?.read_volatile() } != 0 {
        return Err(SvcError::Conflict);
    }
    let leaf = mmu::encode_user_leaf(PhysAddr(address), mapping.write, false)
        .map_err(|_| SvcError::Unauthorized)?;
    // The table's FrameMeta pin and temporary write window remain held.
    // The data frame has no high alias; this leaf is UXN/PXN/non-global.
    entry.compare_replace(0, leaf)?;
    invalidate_user_asid(OWNER_ASID);
    Ok(())
}

fn publish_breaks() {
    // SAFETY: the caller holds every affected table pin and has completed
    // invalid descriptor stores before exposing its WAIT_ACK transitions.
    unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) };
}

pub(super) fn pinned<E>(
    fragment: Fragment,
    copy: impl FnOnce(u64) -> Result<E, SvcError>,
) -> Result<E, Errno> {
    let Some(handle) = fragment.managed else {
        return managed(copy(fragment.physical));
    };
    managed(with_business_ledger(|ledger| {
        let frame = fragment.physical & !(PAGE as u64 - 1);
        ledger.retain(handle, Reference::Pin, |pa| {
            if pa != frame {
                return Err(SvcError::Stale);
            }
            Ok(())
        })?;
        let result = copy(fragment.physical);
        // CopyWindow invalidation is complete on either returning path.
        ledger.release_ref(handle, Reference::Pin, |_| Ok(()))?;
        result
    }))
}

impl Vm {
    pub(super) fn prepare(space: Space, grant: Grant) -> Result<Self, Errno> {
        let region = space.layout.anonymous.ok_or(Errno::Auth)?;
        let trial = region.geometry() == placement::AnonymousGeometry::BrowserTrial256GiBV1;
        if trial && !cfg!(feature = "v0303-browser-vm-trial") {
            return Err(Errno::Auth);
        }
        let base = region.base();
        let page_count = usize::from(grant.owned_pages);
        let owner = Owner {
            slot: space.actor.id as u32,
            generation: space.actor.generation,
        };
        let group = grant.group(owner.generation);
        let table_budget = managed(TableBudget::new(
            Identity {
                id: group.id,
                generation: group.generation,
            },
            PAGE_TABLE_PAGES_PER_GROUP,
            [
                SubjectLimit {
                    subject: space.actor,
                    limit: PAGE_TABLE_PAGES_PER_GROUP - FIXED_TABLE_PAGES_PER_SUBJECT,
                    fixed: FIXED_TABLE_PAGES_PER_SUBJECT,
                },
                SubjectLimit {
                    subject: Identity {
                        id: CHILD_ID,
                        generation: owner.generation,
                    },
                    limit: FIXED_TABLE_PAGES_PER_SUBJECT,
                    fixed: FIXED_TABLE_PAGES_PER_SUBJECT,
                },
            ],
        ))?;
        let account = managed(table_budget.account(space.actor))?;
        let budget = managed(VmBudget::new(
            space.actor,
            VmLimits {
                virtual_pages: if trial {
                    region.pages()
                } else {
                    u64::from(grant.vm_pages)
                },
                // The old anonymous and owned grants remain the only data supply.
                committed_pages: u64::from(grant.vm_pages) + u64::from(grant.owned_pages),
                page_table_pages: u64::from(
                    PAGE_TABLE_PAGES_PER_GROUP - FIXED_TABLE_PAGES_PER_SUBJECT,
                ),
                metadata_bytes: VM_METADATA_LIMIT_BYTES,
            },
        ))?;
        managed(budget.check(
            space.actor,
            VmUsage {
                committed_pages: page_count as u64,
                page_table_pages: u64::from(FIXED_TABLE_PAGES_PER_SUBJECT),
                metadata_bytes: core::mem::size_of::<Self>() as u64 + CONTINUATION_BYTES,
                ..VmUsage::ZERO
            },
        ))?;
        let (owned, tables) = managed(with_business_ledger(|ledger| {
            // Reuse this canonical borrow for the permanent root proofs and
            // ordinary allocations; a nested static-ledger gate is forbidden.
            let tables =
                tables::Tables::prepare(space, owner, region, &table_budget, account, ledger)?;
            let frames = ledger
                .reserve_batch::<MAX_PAGES>(page_count, owner)?
                .map(|handle| handle.map(|h| frame_for(ledger, h)));
            for frame in frames.iter().flatten().copied() {
                if let Err(error) = commit_frame(ledger, frame) {
                    // None of these frames was published to a runnable root.
                    // Retain every handle through quarantine and clean proof.
                    for reserved in frames.iter().flatten().copied() {
                        reclaim(ledger, reserved).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    return Err(error);
                }
            }
            Ok((frames, tables))
        }))?;
        Ok(Self {
            base,
            region,
            owner,
            tables,
            table_budget,
            budget,
            quota: usize::from(grant.vm_pages),
            page_count,
            owned,
            owned_mapped: false,
            regions: [None; REGION_SLOTS],
            permissions: [None; REGION_SLOTS],
            states: SparsePages::new(),
            receipts: [None; RECEIPTS],
            used: 0,
            pending_unmap: None,
        })
    }

    pub(super) fn possesses(&self, slot: u32) -> bool {
        self.slot(slot)
            .is_some_and(|index| self.regions[index].is_some())
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.region.contains(address)
    }

    fn slot(&self, selector: u32) -> Option<usize> {
        let slot = selector.checked_sub(REGION_CAP)? as usize;
        (slot < self.regions.len()).then_some(slot)
    }

    fn region(&self, cap: u64) -> Result<usize, Errno> {
        let index = self.slot(cap as u32).ok_or(Errno::Auth)?;
        if self.regions[index].is_none() {
            return Err(Errno::Auth);
        }
        if cap >> 32 != self.owner.generation {
            return Err(Errno::Stale);
        }
        Ok(index)
    }

    fn retry(&self, id: u64, operation: Operation) -> Result<Option<usize>, Errno> {
        if id == 0 {
            return Err(Errno::Format);
        }
        if let Some(receipt) = self.receipts[..self.used]
            .iter()
            .flatten()
            .find(|r| r.id == id)
        {
            return if receipt.operation == operation {
                Ok(Some(receipt.region))
            } else {
                Err(Errno::Conflict)
            };
        }
        if self.used == RECEIPTS {
            return Err(Errno::Capacity);
        }
        if self.used != 0 && id < self.receipts[self.used - 1].unwrap().id {
            return Err(Errno::Stale);
        }
        Ok(None)
    }

    fn record(&mut self, id: u64, operation: Operation, region: usize) {
        self.receipts[self.used] = Some(Receipt {
            id,
            operation,
            region,
        });
        self.used += 1;
    }

    fn active_pages(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(Region::active_pages)
            .sum()
    }

    fn subject(&self) -> Identity {
        Identity {
            id: u64::from(self.owner.slot),
            generation: self.owner.generation,
        }
    }

    fn browser_trial(&self) -> bool {
        self.region.geometry() == placement::AnonymousGeometry::BrowserTrial256GiBV1
    }

    fn usage(&self) -> Result<VmUsage, Errno> {
        let table = managed(
            self.table_budget
                .snapshot(managed(self.table_budget.account(self.subject()))?),
        )?;
        let anonymous = self
            .states
            .iter()
            .map(|(_, _, state)| {
                u64::from(state.reserved.is_some())
                    + u64::from(state.mapping.is_some_and(|mapping| !mapping.owned))
            })
            .sum::<u64>();
        Ok(VmUsage {
            virtual_pages: self.active_pages(),
            committed_pages: self.owned.iter().flatten().count() as u64 + anonymous,
            page_table_pages: u64::from(table.fixed) + u64::from(table.dynamic),
            metadata_bytes: core::mem::size_of::<Self>() as u64 + CONTINUATION_BYTES,
        })
    }

    fn preflight_budget(&self, added: VmUsage) -> Result<(), Errno> {
        managed(self.budget.preflight(self.subject(), self.usage()?, added)).map(|_| ())
    }

    fn completion_runs(&self) -> u64 {
        self.regions
            .iter()
            .flatten()
            .map(|region| region.live_runs() as u64)
            .sum()
    }

    fn check_mapping_range(&self, address: u64, length: u64) -> Result<(), Errno> {
        if self.browser_trial() {
            managed(BrowserLayout::trial_v1().check_mapping(
                Purpose::V8Reservation,
                address,
                length,
            ))?;
        }
        Ok(())
    }

    /// Keep a completion receipt for each page that may need its own unmap.
    fn reserve_receipt(&self, active_pages: u64) -> Result<(), Errno> {
        if active_pages
            .checked_add(self.used as u64 + 1)
            .is_none_or(|needed| needed > RECEIPTS as u64)
        {
            return Err(Errno::Capacity);
        }
        Ok(())
    }

    fn reserve_completion(&self, active_pages: u64, live_runs: u64) -> Result<(), Errno> {
        self.reserve_receipt(if self.browser_trial() {
            live_runs
        } else {
            active_pages
        })
    }

    fn available(&self, start: u64, pages: u64) -> bool {
        pages != 0
            && start.checked_add(pages).is_some_and(|end| {
                end <= self.region.pages()
                    && self
                        .regions
                        .iter()
                        .flatten()
                        .all(|region| region.overlaps(start, pages) == Ok(false))
            })
    }

    fn choose(&self, hint: u64, pages: u64) -> Result<u64, Errno> {
        if hint != 0 {
            if !self.contains(hint) || !hint.is_multiple_of(PAGE as u64) {
                return Err(Errno::Format);
            }
            let start = (hint - self.base) / PAGE as u64;
            return if self.available(start, pages) {
                Ok(start)
            } else {
                Err(Errno::Conflict)
            };
        }
        managed(first_fit(self.region.pages(), pages, &self.regions))
    }

    pub(super) fn reserve(
        &mut self,
        space: Space,
        deadline_ns: u64,
        [hint, len, flags, id, reply, capacity]: [u64; 6],
    ) -> Result<(), Errno> {
        let pages = len / PAGE as u64;
        if pages == 0 || pages > self.budget.limits().virtual_pages {
            return Err(Errno::NoMemory);
        }
        let operation = Operation::Reserve {
            hint,
            length: len,
            flags,
        };
        self.retry(id, operation)?;
        visit_span(space, Some(self), reply, capacity, true, |_, _, _| Ok(()))?;
        let slot = self.reserve_owned(deadline_ns, hint, len, flags, id, operation, None)?;
        let region = self.regions[slot].unwrap();
        let mut result = [0; REPLY_BYTES];
        let epoch = self.owner.generation;
        result[..8].copy_from_slice(&selector(epoch, REGION_CAP + slot as u32).to_le_bytes());
        result[8..16].copy_from_slice(&(self.base + region.start() * PAGE as u64).to_le_bytes());
        result[16..24].copy_from_slice(&len.to_le_bytes());
        result[24..].copy_from_slice(&epoch.to_le_bytes());
        copy_out(space, Some(self), reply, &result)
    }

    // The native ABI reply copy and Linux x0 return share this one owner path.
    // `operation` retains the original request, not a recomputed hint/VA key.
    #[allow(clippy::too_many_arguments)]
    fn reserve_owned(
        &mut self,
        deadline_ns: u64,
        hint: u64,
        len: u64,
        flags: u64,
        id: u64,
        operation: Operation,
        permissions: Option<Permissions<MAX_PAGES>>,
    ) -> Result<usize, Errno> {
        let pages = len / PAGE as u64;
        if !len.is_multiple_of(PAGE as u64) || flags > 1 {
            return Err(Errno::Format);
        }
        if pages == 0
            || pages > self.budget.limits().virtual_pages
            || (flags == 1 && pages > self.quota as u64)
        {
            return Err(Errno::NoMemory);
        }
        let slot = if let Some(slot) = self.retry(id, operation)? {
            slot
        } else {
            if self.pending_unmap.is_some() || recovery::audit_degraded() {
                return Err(Errno::Again);
            }
            let reserved = self.active_pages();
            if reserved > self.budget.limits().virtual_pages - pages {
                return Err(Errno::NoMemory);
            }
            self.reserve_completion(reserved + pages, self.completion_runs() + 1)?;
            self.preflight_budget(VmUsage {
                virtual_pages: pages,
                committed_pages: if flags == 1 { pages } else { 0 },
                ..VmUsage::ZERO
            })?;
            let region = self
                .regions
                .iter()
                .position(Option::is_none)
                .ok_or(Errno::Capacity)?;
            let start = self.choose(hint, pages)?;
            let descriptor = managed(Region::new(start, pages))?;
            if flags == 1 {
                self.check_mapping_range(self.base + start * PAGE as u64, len)?;
                managed(self.states.can_insert_range(region, 0..pages))?;
            }
            managed(with_business_ledger(|ledger| {
                // CPU2 owns both the VM quota (region occupancy) and the
                // real receipt slot. No other caller can alter either while
                // this request preflights the exact FrameMeta rows.
                let admit = || admit_vm(self.owner.generation, Some(deadline_ns));
                if flags == 1 {
                    // COMMIT_RESERVE promises both data and the table paths
                    // needed to reach it. One canonical batch preflights the
                    // complete physical demand before admission or effects.
                    let frames = self.tables.prepare_range(
                        ledger,
                        &mut self.table_budget,
                        start,
                        pages,
                        pages as usize,
                        admit,
                    )?;
                    for (offset, frame) in frames.into_iter().take(pages as usize).enumerate() {
                        let frame = frame.unwrap_or_else(|| fatal(BUSINESS_FAULT));
                        self.states
                            .insert(
                                region,
                                offset as u64,
                                PageState {
                                    reserved: Some(frame),
                                    mapping: None,
                                },
                            )
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                } else {
                    admit()?;
                }
                self.regions[region] = Some(descriptor);
                self.permissions[region] = permissions;
                self.record(id, operation, region);
                Ok(())
            }))?;
            region
        };
        Ok(slot)
    }

    pub(super) fn map(
        &mut self,
        deadline_ns: u64,
        [cap, set, offset, flags, id, _]: [u64; 6],
    ) -> Result<(), Errno> {
        let index = self.region(cap)?;
        if self.permissions[index].is_some() {
            // Native MapOwned cannot overwrite a Linux protection contract.
            return Err(Errno::Auth);
        }
        check_selector(set, self.owner.generation, OWNED_PAGE_SLOT)?;
        let operation = Operation::Map {
            region: cap,
            page_set: set,
            offset,
            flags,
        };
        if self.retry(id, operation)?.is_some() {
            return Ok(());
        }
        if self.pending_unmap.is_some() || recovery::audit_degraded() {
            return Err(Errno::Again);
        }
        self.reserve_completion(self.active_pages(), self.completion_runs())?;
        self.preflight_budget(VmUsage::ZERO)?;
        let region = self.regions[index].unwrap();
        let range = managed(region.range(offset, self.page_count as u64, PAGE as u64))?;
        self.check_mapping_range(
            self.base + (region.start() + range.start) * PAGE as u64,
            self.page_count as u64 * PAGE as u64,
        )?;
        if self.owned_mapped
            || range.clone().any(|i| {
                self.states
                    .get(index, i)
                    .is_some_and(|s| s.mapping.is_some())
            })
        {
            return Err(Errno::Conflict);
        }
        managed(self.states.can_insert_range(index, range.clone()))?;
        // All ordinary owned frames were registered for this exact holder and
        // epoch during boot. Validate the destination and aliases before any
        // effects. Only this root can map their single live copy.
        managed(with_business_ledger(|ledger| {
            for (n, i) in range.clone().enumerate() {
                let frame = self.owned[n].ok_or(SvcError::Conflict)?;
                if self.tables.read_leaf(region.start() + i)? != 0
                    || unsafe { direct_leaf(frame.address)?.read_volatile() } != 0
                {
                    return Err(SvcError::Conflict);
                }
            }
            // Prepare every destination path before publishing the first
            // data leaf. A later path cannot fail with ordinary pool OOM
            // after a prefix of this owned set has become visible.
            self.tables.prepare_range(
                ledger,
                &mut self.table_budget,
                region.start() + range.start,
                self.page_count as u64,
                0,
                || admit_vm(self.owner.generation, Some(deadline_ns)),
            )?;
            for (n, i) in range.enumerate() {
                let frame = self.owned[n].unwrap();
                let mapping = Mapping {
                    frame,
                    owned: true,
                    write: flags == 2,
                };
                self.tables
                    .with_leaf(ledger, region.start() + i, |ledger, entry| {
                        ledger.retain(frame.handle, Reference::Mapping, |_| {
                            publish_leaf(entry, mapping)
                        })
                    })
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                let mut state = self.states.get(index, i).copied().unwrap_or_default();
                // An eager anonymous commitment is independent of this owned
                // mapping. Retain both obligations until native unmap completes.
                state.mapping = Some(mapping);
                self.states
                    .upsert(index, i, state)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            }
            self.owned_mapped = true;
            self.record(id, operation, index);
            Ok(())
        }))?;
        Ok(())
    }

    pub(super) fn unmap(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        [cap, offset, len, id, _, _]: [u64; 6],
    ) -> Result<(), Errno> {
        let operation = Operation::Unmap {
            region: cap,
            offset,
            length: len,
        };
        self.unmap_owned(holder, deadline_ns, cap, offset, len, id, operation)
    }

    #[allow(clippy::too_many_arguments)]
    fn unmap_owned(
        &mut self,
        holder: Identity,
        deadline_ns: u64,
        cap: u64,
        offset: u64,
        len: u64,
        id: u64,
        operation: Operation,
    ) -> Result<(), Errno> {
        let index = self.region(cap)?;
        if self.retry(id, operation)?.is_some() {
            return Ok(());
        }
        if let Some(pending) = self.pending_unmap {
            return if pending.receipt.id != id {
                Err(Errno::Again)
            } else if pending.receipt.operation != operation {
                Err(Errno::Conflict)
            } else {
                self.advance_unmap()
            };
        }
        let pages = len / PAGE as u64;
        if pages == 0 || !len.is_multiple_of(PAGE as u64) {
            return Err(Errno::Format);
        }
        let region = self.regions[index].unwrap();
        let range = managed(region.range(offset, pages, PAGE as u64))?;
        // Reserve all extent-split metadata before any PTE is cleared. While
        // this unmap is pending, no other operation may change VA ownership.
        let remaining = managed(region.removed(range.clone()))?;
        self.reserve_completion(
            self.active_pages() - pages,
            self.completion_runs() - region.live_runs() as u64 + remaining.live_runs() as u64,
        )?;
        self.validate_leaves()
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let mut offsets = [None; MAX_PAGES];
        let mut requests = [None; MAX_PAGES];
        for (n, (_, i, _)) in self
            .states
            .iter()
            .filter(|(slot, page, _)| *slot == index && range.contains(page))
            .enumerate()
        {
            offsets[n] = Some(i);
            requests[n] = managed(self.unmap_request(index, &region, i))?;
        }
        let tickets = try_metadata(holder, deadline_ns, || {
            managed(with_business_ledger(|ledger| {
                with_transitions(|transitions| {
                    let mut sequence = V020_TASK_VM_TRANSITION_GENERATION.load(Ordering::Relaxed);
                    let tickets = transitions.begin(
                        GROUP_CPU,
                        self.owner.generation,
                        &mut sequence,
                        &requests,
                    )?;
                    V020_TASK_VM_TRANSITION_GENERATION.store(sequence, Ordering::Release);
                    for (n, i) in offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                        .filter(|&(n, _)| tickets[n].is_some())
                    {
                        let frame = self.states.get(index, i).unwrap().mapping.unwrap().frame;
                        self.tables
                            .with_leaf(ledger, region.start() + i, |ledger, entry| {
                                ledger.retain(frame.handle, Reference::Pin, |pa| {
                                    if pa != frame.address {
                                        return Err(SvcError::Stale);
                                    }
                                    Ok(())
                                })?;
                                entry.compare_replace(requests[n].unwrap().old_pte, 0)
                            })
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    publish_breaks();
                    for (n, i) in offsets
                        .iter()
                        .enumerate()
                        .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                    {
                        if let Some(ticket) = tickets[n] {
                            // Breaks and Pins already exist, but pending_unmap
                            // has not been published. An unexpected table
                            // identity failure cannot return as an ordinary
                            // retry and leave those obligations untracked.
                            let observed = self
                                .tables
                                .read_leaf(region.start() + i)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                            transitions
                                .wait_ack(ticket, observed)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        }
                    }
                    Ok(tickets)
                })
            }))
        })?;
        // The ordinary ticket and FrameMeta lock have both been released.
        // Only CPU2 loads the owner ASID. A completed TLBI followed by this
        // CPU's ISB establishes its ACK.
        if tickets.iter().any(Option::is_some) {
            invalidate_user_asid(OWNER_ASID);
            with_transitions(|table| {
                for ticket in tickets.into_iter().flatten() {
                    table.acknowledge(ticket, GROUP_CPU, self.owner.generation)?;
                }
                Ok(())
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        }
        self.pending_unmap = Some(PendingUnmap {
            receipt: Receipt {
                id,
                operation,
                region: index,
            },
            first: range.start,
            end: range.end,
            remaining,
            tickets,
            offsets,
        });
        self.advance_unmap()
    }

    fn unmap_request(
        &self,
        region_index: usize,
        region: &Region,
        i: u64,
    ) -> Result<Option<TransitionRequest>, SvcError> {
        let Some(mapping) = self.states.get(region_index, i).and_then(|s| s.mapping) else {
            return Ok(None);
        };
        let old_pte = mmu::encode_user_leaf(PhysAddr(mapping.frame.address), mapping.write, false)
            .map_err(|_| SvcError::Conflict)?;
        Ok(Some(TransitionRequest {
            address_space_id: u64::from(self.owner.slot),
            address_space_generation: self.owner.generation,
            va: self.base + (region.start() + i) * PAGE as u64,
            old_pte,
            proposed_pte: 0,
        }))
    }

    pub(super) fn advance_unmap(&mut self) -> Result<(), Errno> {
        let Some(pending) = self.pending_unmap else {
            return Ok(());
        };
        let index = pending.receipt.region;
        let region = self.regions[index].unwrap();
        managed(with_business_ledger(|ledger| {
            with_transitions(|transitions| {
                for (n, i) in pending
                    .offsets
                    .iter()
                    .enumerate()
                    .filter_map(|(n, offset)| offset.map(|i| (n, i)))
                {
                    let state = self.states.get(index, i).copied().unwrap_or_default();
                    let page = region.start() + i;
                    if let (Some(ticket), Some(mapping)) = (pending.tickets[n], state.mapping) {
                        let request = self
                            .unmap_request(index, &region, i)?
                            .ok_or(SvcError::Conflict)?;
                        transitions.verify_invalid(
                            ticket,
                            request,
                            self.tables.read_leaf(page)?,
                        )?;
                        ledger.release_ref(mapping.frame.handle, Reference::Mapping, |pa| {
                            if pa != mapping.frame.address {
                                return Err(SvcError::Stale);
                            }
                            Ok(())
                        })?;
                        ledger.release_ref(mapping.frame.handle, Reference::Pin, |_| Ok(()))?;
                        if !mapping.owned {
                            reclaim(ledger, mapping.frame)?;
                        }
                        transitions.finish(ticket, request, self.tables.read_leaf(page)?)?;
                    } else if pending.tickets[n].is_some()
                        || state.mapping.is_some()
                        || self.tables.read_leaf(page)? != 0
                    {
                        return Err(SvcError::Conflict);
                    }
                    if let Some(frame) = state.reserved {
                        reclaim(ledger, frame)?;
                    }
                    self.states.remove(index, i);
                }
                Ok(())
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            // Every affected data mapping, pin, ACK and transition is now
            // retired. Outstanding eager commitments elsewhere retain their
            // actual page paths even when no data PTE is present yet.
            let (retained, count) = self.retained_table_pages();
            self.tables
                .prune_empty(ledger, &mut self.table_budget, &retained[..count])
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            Ok(())
        }))?;
        // The stable descriptor remains, even when it now owns no live pages.
        // Publish the free hole only after all corresponding native obligations
        // reached their checked completion above.
        self.regions[index] = Some(pending.remaining);
        self.pending_unmap = None;
        self.owned_mapped = self
            .states
            .iter()
            .any(|(_, _, state)| state.mapping.is_some_and(|m| m.owned));
        self.record(pending.receipt.id, pending.receipt.operation, index);
        Ok(())
    }

    fn retained_table_pages(&self) -> ([u64; MAX_PAGES], usize) {
        let mut pages = [0; MAX_PAGES];
        let mut count = 0;
        for (slot, offset, state) in self.states.iter() {
            if state.reserved.is_some() || state.mapping.is_some() {
                let region = self.regions[slot]
                    .as_ref()
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                let page = region.start() + offset;
                if !region.owns(page) || count == pages.len() {
                    fatal(BUSINESS_FAULT);
                }
                pages[count] = page;
                count += 1;
            }
        }
        (pages, count)
    }

    fn drop_page(
        ledger: &mut Ledger<'_>,
        tables: &tables::Tables,
        region: &Region,
        i: u64,
        state: PageState,
    ) -> Result<(), SvcError> {
        let page = region.start() + i;
        if let Some(mapping) = state.mapping {
            tables.with_leaf(ledger, page, |ledger, entry| {
                ledger.release_ref(mapping.frame.handle, Reference::Mapping, |pa| {
                    let expected = mmu::encode_user_leaf(PhysAddr(pa), mapping.write, false)
                        .map_err(|_| SvcError::Conflict)?;
                    entry.compare_replace(expected, 0)?;
                    // The stopped root and table pin remain held until this
                    // user-ASID invalidation and window revocation complete.
                    invalidate_user_asid(OWNER_ASID);
                    Ok(())
                })
            })?;
            if !mapping.owned {
                reclaim(ledger, mapping.frame)?;
            }
        } else if tables.read_leaf(page)? != 0 {
            return Err(SvcError::Conflict);
        }
        if let Some(frame) = state.reserved {
            reclaim(ledger, frame)?;
        }
        Ok(())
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

    fn validate_leaves(&self) -> Result<(), SvcError> {
        for (slot, offset, state) in self.states.iter() {
            let region = self.regions[slot].as_ref().ok_or(SvcError::Conflict)?;
            if !region.owns(region.start() + offset) {
                return Err(SvcError::Conflict);
            }
            let expected = if let Some(mapping) = state.mapping {
                mmu::encode_user_leaf(PhysAddr(mapping.frame.address), mapping.write, false)
                    .map_err(|_| SvcError::Conflict)?
            } else {
                0
            };
            if self.tables.read_leaf(region.start() + offset)? != expected {
                return Err(SvcError::Conflict);
            }
        }
        // Enumerate allocated table pages, including unexpected nonzero PTEs.
        // A huge virtual hole does not turn this into a per-virtual-page walk.
        self.tables.validate_leaves(|page| {
            self.mapping(page).map_or(Ok(0), |mapping| {
                mmu::encode_user_leaf(PhysAddr(mapping.frame.address), mapping.write, false)
                    .map_err(|_| SvcError::Conflict)
            })
        })
    }

    pub(super) fn fragment(
        &self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        checked_user_span(address, count, self.base, self.region.end())
            .map_err(|_| Errno::Fault)?;
        let offset = address - self.base;
        let index = offset / PAGE as u64;
        let mapping = self.mapping(index).ok_or(Errno::Fault)?;
        let entry = self.tables.leaf(space, address)?;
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

    pub(super) fn fault(&mut self, space: Space, context: &user::Context) -> bool {
        // Require a classified lower-EL AArch64 translation abort matching
        // the first missing level in this exact root. Permission faults and fetches
        // still follow the ordinary task retirement path.
        let esr = context.esr;
        if !is_live_epoch(space.actor.generation)
            || esr >> 26 != 0x24
            || !(0x05..=0x07).contains(&(esr & 0x3f))
            || !self.contains(context.far)
            || self.tables.fault_level(space, context.far) != Ok(Some((esr & 0x3f) as u8))
        {
            return false;
        }
        let index = (context.far - self.base) / PAGE as u64;
        if let Some(pending) = self.pending_unmap {
            let root = self.regions[pending.receipt.region]
                .as_ref()
                .unwrap()
                .start();
            if (root + pending.first..root + pending.end).contains(&index) {
                // The pending record retains the exact invalid leaf and
                // its frame pins until the foreground finishes reclamation.
                return true;
            }
        }
        let Some((slot, region)) = self
            .regions
            .iter()
            .enumerate()
            .filter_map(|(slot, region)| region.as_ref().map(|region| (slot, region)))
            .find(|(_, region)| region.owns(index))
        else {
            return false;
        };
        let offset = index - region.start();
        let protection = if let Some(permissions) = self.permissions[slot].as_ref() {
            let Some(protection) = permissions.at(offset) else {
                return false;
            };
            protection
        } else {
            Protection::ReadWrite
        };
        if !protection.readable()
            || (esr & (1 << 6) != 0 && !protection.writable())
            || self
                .check_mapping_range(context.far & !(PAGE as u64 - 1), PAGE as u64)
                .is_err()
            || self
                .preflight_budget(VmUsage {
                    committed_pages: u64::from(
                        self.states
                            .get(slot, offset)
                            .is_none_or(|state| state.reserved.is_none()),
                    ),
                    ..VmUsage::ZERO
                })
                .is_err()
        {
            return false;
        }
        if self
            .states
            .get(slot, offset)
            .is_some_and(|state| state.mapping.is_some())
            || self.tables.leaf(space, context.far) != Ok(0)
        {
            return false;
        }
        // Reserve bounded metadata before requesting a physical frame. A Busy
        // ledger turn leaves no empty row behind; an acquired frame remains
        // recorded through commit failure and owner retirement.
        if self.states.get(slot, offset).is_none()
            && self
                .states
                .insert(slot, offset, PageState::default())
                .is_err()
        {
            return false;
        }
        let state = self.states.get_mut(slot, offset).unwrap();
        let result = with_business_ledger(|ledger| {
            let frame = if let Some(frame) = state.reserved {
                // An eager commitment already owns its path. A missing
                // table here is an invariant failure, not a new allocation
                // that could break the previously admitted commitment.
                if esr & 0x3f != 0x07 {
                    return Err(SvcError::Conflict);
                }
                frame
            } else {
                let frames = self.tables.prepare_range(
                    ledger,
                    &mut self.table_budget,
                    index,
                    1,
                    1,
                    || admit_vm(self.owner.generation, None),
                )?;
                let frame = frames[0].unwrap_or_else(|| fatal(BUSINESS_FAULT));
                state.reserved = Some(frame);
                frame
            };
            commit_frame(ledger, frame).map_err(|error| match error {
                SvcError::Busy => SvcError::Conflict,
                other => other,
            })?;
            let mapping = Mapping {
                frame,
                owned: false,
                write: protection.writable(),
            };
            self.tables
                .with_leaf(ledger, index, |ledger, entry| {
                    ledger.retain(frame.handle, Reference::Mapping, |_| {
                        publish_leaf(entry, mapping)
                    })
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            state.mapping = Some(mapping);
            state.reserved = None;
            Ok(())
        });
        if state.reserved.is_none() && state.mapping.is_none() {
            self.states.remove(slot, offset);
        }
        // A transient ledger turn on CPU0 is retried by reentering the same
        // faulting instruction. No EL0 progress or unpublished PTE escapes.
        matches!(result, Ok(()) | Err(SvcError::Busy))
    }

    pub(super) fn retire(&mut self) {
        while self.pending_unmap.is_some() {
            match self.advance_unmap() {
                Ok(()) => break,
                Err(Errno::Again) => poll_later(),
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
        loop {
            let outcome = with_business_ledger(|ledger| {
                self.validate_leaves()
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                // Visit only bounded physical responsibilities. Missing and
                // unexpected descriptors were checked against every allocated
                // L3 above; virtual reservation size is not retirement work.
                let mut live = [None; MAX_PAGES];
                for (n, (slot, page, state)) in self.states.iter().enumerate() {
                    live[n] = Some((slot, page, *state));
                }
                for (slot, page, state) in live.into_iter().flatten() {
                    let region = self.regions[slot].unwrap_or_else(|| fatal(BUSINESS_FAULT));
                    Self::drop_page(ledger, &self.tables, &region, page, state)
                        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    self.states.remove(slot, page);
                }
                for frame in self.owned.iter_mut().filter_map(Option::take) {
                    reclaim(ledger, frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                }
                // The outer signed-business retire clears the remaining root
                // only after this method returns. Detach this exact subtree
                // and complete its walker/TLB retirement before freeing tables.
                self.tables
                    .retire(ledger, &mut self.table_budget)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                for region in self.regions.iter_mut().flatten() {
                    *region = region.retired();
                }
                Ok(())
            });
            match outcome {
                Ok(()) => return,
                Err(SvcError::Busy) => poll_later(),
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
    }

    #[cfg(feature = "v0303-linux-process-trial")]
    pub(super) fn linux_retirement_usage(&self) -> (u64, u64) {
        let tables = self
            .table_budget
            .account(self.subject())
            .and_then(|account| self.table_budget.snapshot(account))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let physical = self.states.iter().count() as u64
            + self.owned.iter().flatten().count() as u64
            + u64::from(tables.dynamic)
            + u64::from(self.pending_unmap.is_some());
        (physical, self.active_pages())
    }
}

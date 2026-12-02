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
use cyxia_kernel_core::security::memory::transitions::{
    BBM_TRANSITION_PAGE_BYTES, METADATA_BATCH_MAX, TransitionKey, TransitionPage, TransitionRequest,
};
use zeroize::Zeroize;

pub(super) const MAX_PAGES: usize = 8;
pub(super) const BBM_PROTECTED_BYTES: usize = BBM_TRANSITION_PAGE_BYTES;
pub(super) const LOCK_TICKET_PROTECTED_BYTES: usize = LOCK_TICKET_PAGE_BYTES;
const _: () = assert!(MAX_PAGES <= METADATA_BATCH_MAX);
const REGION_SLOTS: usize = 16;
const REGION_CAP: u32 = 0x410;
const RECEIPTS: usize = 64;
const REPLY_BYTES: usize = 32;
const VM_PAGES: usize = (placement::EL0_LEAF_BYTES as usize) / PAGE;
const DIRECT_FLAGS: u64 = 0x0060_0000_0000_0703;

#[unsafe(link_section = ".bss.sec_n")]
static mut VM_MIDDLE: Page = Page::ZERO;
#[unsafe(link_section = ".bss.sec_n")]
static mut VM_LEAF: Page = Page::ZERO;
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

#[derive(Clone, Copy)]
struct Region {
    start: usize,
    pages: usize,
    present: u16,
    state: [PageState; MAX_PAGES],
}

impl Region {
    fn owns(&self, page: usize) -> bool {
        page.checked_sub(self.start)
            .is_some_and(|n| n < self.pages && self.present & (1 << n) != 0)
    }

    fn range(&self, offset: u64, pages: usize) -> Result<core::ops::Range<usize>, Errno> {
        let first = usize::try_from(offset / PAGE as u64).map_err(|_| Errno::Format)?;
        let end = first.checked_add(pages).ok_or(Errno::Format)?;
        if pages > self.pages || end > self.pages {
            return Err(Errno::Format);
        }
        if (first..end).any(|index| self.present & (1 << index) == 0) {
            return Err(Errno::Stale);
        }
        Ok(first..end)
    }
}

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
    first: usize,
    end: usize,
    tickets: [Option<TransitionKey>; MAX_PAGES],
    reclaim_prepared: bool,
}

pub(super) struct Vm {
    base: u64,
    owner: Owner,
    quota: usize,
    page_count: usize,
    owned: [Option<Frame>; MAX_PAGES],
    owned_mapped: bool,
    regions: [Option<Region>; REGION_SLOTS],
    receipts: [Option<Receipt>; RECEIPTS],
    used: usize,
    pending_unmap: Option<PendingUnmap>,
}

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
    ledger.reclaim(frame.handle, restore_alias_and_zero)
}

fn restore_alias_and_zero(pa: u64) -> Result<(), SvcError> {
    let alias = direct_leaf(pa)?;
    // SAFETY: the acknowledged unmap and FrameMeta quarantine exclude all
    // user, DMA, or shared pins. A previous attempt may already have restored
    // this exact alias and completed its invalidation. zero checks it again.
    if unsafe { alias.read_volatile() } == 0 {
        unsafe { alias.write_volatile(pa | DIRECT_FLAGS) };
        invalidate_direct_alias(pa);
    }
    zero(pa)
}

fn page_entry(index: usize) -> *mut u64 {
    // Index is checked against the designated 2 MiB aperture on all paths.
    assert!(index < VM_PAGES);
    addr_of_mut!(VM_LEAF).cast::<u64>().wrapping_add(index)
}

fn publish_leaf(entry: *mut u64, mapping: Mapping) -> Result<(), SvcError> {
    let address = mapping.frame.address;
    if unsafe { entry.read_volatile() } != 0
        || unsafe { direct_leaf(address)?.read_volatile() } != 0
    {
        return Err(SvcError::Conflict);
    }
    let leaf = mmu::encode_user_leaf(PhysAddr(address), mapping.write, false)
        .map_err(|_| SvcError::Unauthorized)?;
    // SAFETY: checked absent entry in this stopped root. The frame has
    // already lost the high alias and this map is always UXN/PXN/non-global.
    unsafe { entry.write_volatile(leaf) };
    invalidate_user_asid(OWNER_ASID);
    Ok(())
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
        let base = space.layout.anonymous.ok_or(Errno::Auth)?;
        if !placement::valid_anonymous_aperture(base) {
            return Err(Errno::Auth);
        }
        // SAFETY: CPU0 owns the unpublished tables. The private aperture is
        // disjoint from every permitted PIE and stack L1 index.
        let (upper, lower) = unsafe {
            let upper = addr_of_mut!((*space.backing).root.0)
                .cast::<u64>()
                .add((base >> 30) as usize);
            let lower = addr_of_mut!(VM_MIDDLE.0)
                .cast::<u64>()
                .add((base >> 21 & 511) as usize);
            if upper.read_volatile() != 0 || lower.read_volatile() != 0 {
                return Err(Errno::Conflict);
            }
            (upper, lower)
        };
        let page_count = usize::from(grant.owned_pages);
        let owner = Owner {
            slot: space.actor.id as u32,
            generation: space.actor.generation,
        };
        let owned = managed(with_business_ledger(|ledger| {
            let frames = ledger
                .reserve_batch::<MAX_PAGES>(page_count, owner)?
                .map(|handle| handle.map(|handle| frame_for(ledger, handle)));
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
            Ok(frames)
        }))?;
        // SAFETY: the preflighted empty entries still belong solely to CPU0.
        unsafe {
            lower.write_volatile(pa(addr_of!(VM_LEAF).cast()).0 | 3);
            upper.write_volatile(pa(addr_of!(VM_MIDDLE).cast()).0 | 3);
        }
        tlbi();
        Ok(Self {
            base,
            owner,
            quota: usize::from(grant.vm_pages),
            page_count,
            owned,
            owned_mapped: false,
            regions: [None; REGION_SLOTS],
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
        (self.base..self.base + placement::EL0_LEAF_BYTES).contains(&address)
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

    fn active_pages(&self) -> usize {
        self.regions
            .iter()
            .flatten()
            .map(|r| r.present.count_ones() as usize)
            .sum()
    }

    /// Keep a completion receipt for each page that may need its own unmap.
    fn reserve_receipt(&self, active_pages: usize) -> Result<(), Errno> {
        if self.used + 1 + active_pages > RECEIPTS {
            return Err(Errno::Capacity);
        }
        Ok(())
    }

    fn available(&self, start: usize, pages: usize) -> bool {
        start.checked_add(pages).is_some_and(|end| {
            end <= VM_PAGES
                && (start..end).all(|page| {
                    self.regions
                        .iter()
                        .flatten()
                        .all(|region| !region.owns(page))
                })
        })
    }

    fn choose(&self, hint: u64, pages: usize) -> Result<usize, Errno> {
        if hint != 0 {
            if !self.contains(hint) || !hint.is_multiple_of(PAGE as u64) {
                return Err(Errno::Format);
            }
            let start = ((hint - self.base) / PAGE as u64) as usize;
            return if self.available(start, pages) {
                Ok(start)
            } else {
                Err(Errno::Conflict)
            };
        }
        (0..=VM_PAGES - pages)
            .find(|&start| self.available(start, pages))
            .ok_or(Errno::NoMemory)
    }

    pub(super) fn reserve(
        &mut self,
        space: Space,
        deadline_ns: u64,
        [hint, len, flags, id, reply, capacity]: [u64; 6],
    ) -> Result<(), Errno> {
        let pages = usize::try_from(len / PAGE as u64).map_err(|_| Errno::NoMemory)?;
        if pages == 0 || pages > self.quota {
            return Err(Errno::NoMemory);
        }
        let operation = Operation::Reserve {
            hint,
            length: len,
            flags,
        };
        let previous = self.retry(id, operation)?;
        if capacity < REPLY_BYTES as u64 {
            return Err(Errno::Fault);
        }
        visit_span(space, Some(self), reply, capacity, true, |_, _, _| Ok(()))?;
        let slot = if let Some(slot) = previous {
            slot
        } else {
            if self.pending_unmap.is_some() || recovery::audit_degraded() {
                return Err(Errno::Again);
            }
            let reserved = self.active_pages();
            if reserved > self.quota - pages {
                return Err(Errno::NoMemory);
            }
            self.reserve_receipt(reserved + pages)?;
            let region = self
                .regions
                .iter()
                .position(Option::is_none)
                .ok_or(Errno::Capacity)?;
            let start = self.choose(hint, pages)?;
            managed(with_business_ledger(|ledger| {
                // CPU2 owns both the VM quota (region occupancy) and the
                // real receipt slot. No other caller can alter either while
                // this request preflights the exact FrameMeta rows.
                let admit = || admit_vm(self.owner.generation, Some(deadline_ns));
                let state = if flags == 1 {
                    ledger
                        .reserve_batch_after::<MAX_PAGES>(pages, self.owner, admit)?
                        .map(|handle| PageState {
                            reserved: handle.map(|handle| frame_for(ledger, handle)),
                            mapping: None,
                        })
                } else {
                    admit()?;
                    [PageState::default(); MAX_PAGES]
                };
                self.regions[region] = Some(Region {
                    start,
                    pages,
                    present: (1 << pages) - 1,
                    state,
                });
                self.record(id, operation, region);
                Ok(())
            }))?;
            region
        };
        let region = self.regions[slot].unwrap();
        let mut result = [0; REPLY_BYTES];
        let epoch = self.owner.generation;
        result[..8].copy_from_slice(&selector(epoch, REGION_CAP + slot as u32).to_le_bytes());
        result[8..16].copy_from_slice(&(self.base + (region.start * PAGE) as u64).to_le_bytes());
        result[16..24].copy_from_slice(&len.to_le_bytes());
        result[24..].copy_from_slice(&epoch.to_le_bytes());
        copy_out(space, Some(self), reply, &result)
    }

    pub(super) fn map(
        &mut self,
        deadline_ns: u64,
        [cap, set, offset, flags, id, _]: [u64; 6],
    ) -> Result<(), Errno> {
        let index = self.region(cap)?;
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
        self.reserve_receipt(self.active_pages())?;
        let region = self.regions[index].as_ref().unwrap();
        let range = region.range(offset, self.page_count)?;
        if self.owned_mapped || range.clone().any(|i| region.state[i].mapping.is_some()) {
            return Err(Errno::Conflict);
        }
        // All ordinary owned frames were registered for this exact holder and
        // epoch during boot. Validate the destination and aliases before any
        // effects. Only this root can map their single live copy.
        managed(with_business_ledger(|ledger| {
            let region = self.regions[index].as_mut().unwrap();
            for (n, i) in range.clone().enumerate() {
                let frame = self.owned[n].ok_or(SvcError::Conflict)?;
                let pte = page_entry(region.start + i);
                if unsafe { pte.read_volatile() } != 0
                    || unsafe { direct_leaf(frame.address)?.read_volatile() } != 0
                {
                    return Err(SvcError::Conflict);
                }
            }
            admit_vm(self.owner.generation, Some(deadline_ns))?;
            for (n, i) in range.enumerate() {
                let frame = self.owned[n].unwrap();
                let mapping = Mapping {
                    frame,
                    owned: true,
                    write: flags == 2,
                };
                ledger
                    .retain(frame.handle, Reference::Mapping, |_| {
                        publish_leaf(page_entry(region.start + i), mapping)
                    })
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                region.state[i].mapping = Some(mapping);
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
        let index = self.region(cap)?;
        let operation = Operation::Unmap {
            region: cap,
            offset,
            length: len,
        };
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
        let pages = usize::try_from(len / PAGE as u64).map_err(|_| Errno::Format)?;
        if !(1..=METADATA_BATCH_MAX).contains(&pages) {
            return Err(Errno::Format);
        }
        let region = self.regions[index].as_ref().unwrap();
        let range = region.range(offset, pages)?;
        let mut requests = [None; MAX_PAGES];
        for i in range.clone() {
            let entry = page_entry(region.start + i);
            requests[i] = managed(self.unmap_request(region, i))?;
            if unsafe { entry.read_volatile() } != requests[i].map_or(0, |request| request.old_pte)
            {
                fatal(BUSINESS_FAULT);
            }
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
                    for i in range.clone().filter(|&i| tickets[i].is_some()) {
                        let frame = region.state[i].mapping.unwrap().frame;
                        ledger
                            .retain(frame.handle, Reference::Pin, |pa| {
                                if pa != frame.address {
                                    return Err(SvcError::Stale);
                                }
                                Ok(())
                            })
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        // SAFETY: exact valid descriptor, pinned FrameMeta, stopped
                        // root and exclusive CPU2 address-space ownership.
                        unsafe { page_entry(region.start + i).write_volatile(0) };
                    }
                    // SAFETY: complete the break stores before publishing WAIT_ACK.
                    unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) };
                    for i in range.clone() {
                        if let Some(ticket) = tickets[i] {
                            let observed = unsafe { page_entry(region.start + i).read_volatile() };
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
            tickets,
            reclaim_prepared: false,
        });
        self.advance_unmap()
    }

    fn unmap_request(
        &self,
        region: &Region,
        i: usize,
    ) -> Result<Option<TransitionRequest>, SvcError> {
        let Some(mapping) = region.state[i].mapping else {
            return Ok(None);
        };
        let old_pte = mmu::encode_user_leaf(PhysAddr(mapping.frame.address), mapping.write, false)
            .map_err(|_| SvcError::Conflict)?;
        Ok(Some(TransitionRequest {
            address_space_id: u64::from(self.owner.slot),
            address_space_generation: self.owner.generation,
            va: self.base + ((region.start + i) * PAGE) as u64,
            old_pte,
            proposed_pte: 0,
        }))
    }

    pub(super) fn advance_unmap(&mut self) -> Result<(), Errno> {
        let Some(pending) = self.pending_unmap else {
            return Ok(());
        };
        let index = pending.receipt.region;
        let mut region = self.regions[index].unwrap();
        managed(with_business_ledger(|ledger| {
            with_transitions(|transitions| {
                let mut returning = [None; MAX_PAGES];
                let mut acknowledged = [None; MAX_PAGES];
                for i in pending.first..pending.end {
                    let state = region.state[i];
                    if let (Some(reserved), Some(mapping)) = (state.reserved, state.mapping) {
                        // An eager reservation may back a VA temporarily mapped
                        // to a distinct, boot-owned frame. Keep that frame owned.
                        if !mapping.owned || reserved.handle == mapping.frame.handle {
                            return Err(SvcError::Conflict);
                        }
                    }
                    let observed = unsafe { page_entry(region.start + i).read_volatile() };
                    match (pending.tickets[i], self.unmap_request(&region, i)?) {
                        (Some(ticket), Some(request)) => {
                            transitions.verify_invalid(ticket, request, observed)?;
                            acknowledged[i] = Some((ticket, request, observed));
                        }
                        (None, None) if observed == 0 => (),
                        _ => return Err(SvcError::Conflict),
                    }
                    returning[i] = state
                        .reserved
                        .map(|frame| frame.handle)
                        .or_else(|| state.mapping.filter(|m| !m.owned).map(|m| m.frame.handle));
                }
                if !pending.reclaim_prepared {
                    for i in pending.first..pending.end {
                        if let Some(mapping) = region.state[i].mapping {
                            ledger
                                .release_ref(mapping.frame.handle, Reference::Mapping, |pa| {
                                    if pa == mapping.frame.address {
                                        Ok(())
                                    } else {
                                        Err(SvcError::Stale)
                                    }
                                })
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                            ledger
                                .release_ref(mapping.frame.handle, Reference::Pin, |_| Ok(()))
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        }
                        if let Some(handle) = returning[i] {
                            ledger
                                .quarantine(handle)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        }
                    }
                    // Retries keep the original BBM tickets and quota charge.
                    // A completed reference drop is applied only once.
                    self.pending_unmap.as_mut().unwrap().reclaim_prepared = true;
                }
                ledger
                    .reclaim_batch(&returning, restore_alias_and_zero)
                    .map_err(|error| {
                        if error == SvcError::Unknown {
                            SvcError::Busy
                        } else {
                            error
                        }
                    })?;
                for i in pending.first..pending.end {
                    if let Some((ticket, request, observed)) = acknowledged[i] {
                        // All of these tickets and their zero PTEs were verified
                        // above with the same stopped root and CPU2-only table.
                        transitions
                            .finish(ticket, request, observed)
                            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    }
                    region.state[i] = PageState::default();
                    region.present &= !(1 << i);
                }
                Ok(())
            })?;
            self.regions[index] = Some(region);
            self.pending_unmap = None;
            self.owned_mapped = self.regions.iter().flatten().any(|region| {
                region
                    .state
                    .iter()
                    .any(|state| state.mapping.is_some_and(|m| m.owned))
            });
            self.record(pending.receipt.id, pending.receipt.operation, index);
            Ok(())
        }))
    }

    fn drop_page(ledger: &mut Ledger<'_>, region: &mut Region, i: usize) -> Result<(), SvcError> {
        let state = &mut region.state[i];
        let entry = page_entry(region.start + i);
        if let Some(mapping) = state.mapping {
            ledger.release_ref(mapping.frame.handle, Reference::Mapping, |pa| {
                let expected = mmu::encode_user_leaf(PhysAddr(pa), mapping.write, false)
                    .map_err(|_| SvcError::Conflict)?;
                if unsafe { entry.read_volatile() } != expected {
                    return Err(SvcError::Conflict);
                }
                // SAFETY: synchronous fault/syscall owner is stopped. The
                // broadcast DSB/TLBI completes on all PEs before release.
                unsafe { entry.write_volatile(0) };
                invalidate_user_asid(OWNER_ASID);
                Ok(())
            })?;
            if !mapping.owned {
                reclaim(ledger, mapping.frame)?;
            }
        } else if unsafe { entry.read_volatile() } != 0 {
            return Err(SvcError::Conflict);
        }
        if let Some(frame) = state.reserved {
            reclaim(ledger, frame)?;
        }
        *state = PageState::default();
        region.present &= !(1 << i);
        Ok(())
    }

    fn mapping(&self, index: usize) -> Option<Mapping> {
        let region = self
            .regions
            .iter()
            .flatten()
            .find(|region| region.owns(index))?;
        region.state[index - region.start].mapping
    }

    pub(super) fn fragment(
        &self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        checked_user_span(
            address,
            count,
            self.base,
            self.base + placement::EL0_LEAF_BYTES,
        )
        .map_err(|_| Errno::Fault)?;
        let offset = address - self.base;
        let index = (offset / PAGE as u64) as usize;
        let mapping = self.mapping(index).ok_or(Errno::Fault)?;
        let entry = space.leaf(address, addr_of!(VM_MIDDLE), addr_of!(VM_LEAF))?;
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
        // Require a classified lower-EL AArch64 L3 translation abort in
        // this root's admitted aperture. Permission faults and fetches
        // still follow the ordinary task retirement path.
        let esr = context.esr;
        if !is_live_epoch(space.actor.generation)
            || esr >> 26 != 0x24
            || esr & 0x3f != 0x07
            || !self.contains(context.far)
        {
            return false;
        }
        let index = ((context.far - self.base) / PAGE as u64) as usize;
        if let Some(pending) = self.pending_unmap {
            let root = self.regions[pending.receipt.region].as_ref().unwrap().start;
            if (root + pending.first..root + pending.end).contains(&index) {
                // The pending record retains the exact invalid leaf and
                // its frame pins until the foreground finishes reclamation.
                return true;
            }
        }
        let Some(region) = self
            .regions
            .iter_mut()
            .flatten()
            .find(|region| region.owns(index))
        else {
            return false;
        };
        let state = &mut region.state[index - region.start];
        if state.mapping.is_some()
            || space.leaf(context.far, addr_of!(VM_MIDDLE), addr_of!(VM_LEAF)) != Ok(0)
        {
            return false;
        }
        let result = with_business_ledger(|ledger| {
            let frame = if let Some(frame) = state.reserved {
                frame
            } else {
                let [handle] = ledger.reserve_batch_after::<1>(1, self.owner, || {
                    admit_vm(self.owner.generation, None)
                })?;
                let frame = frame_for(ledger, handle.unwrap());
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
                write: true,
            };
            ledger
                .retain(frame.handle, Reference::Mapping, |_| {
                    publish_leaf(page_entry(index), mapping)
                })
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            state.mapping = Some(mapping);
            state.reserved = None;
            Ok(())
        });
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
                for region in self.regions.iter_mut().flatten() {
                    for i in 0..region.pages {
                        if region.present & (1 << i) != 0 {
                            Self::drop_page(ledger, region, i)
                                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                        }
                    }
                }
                for frame in self.owned.iter_mut().filter_map(Option::take) {
                    reclaim(ledger, frame).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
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
}

//! Canonical charged image/stack and exact-purpose root tables.
use super::super::super::frames::with_business_ledger;
use super::*;
use crate::machine::table_window::{self, Entry};
use cyxia_kernel_core::frame_meta_v0199::{Handle, Ledger, Owner, Reference};
use cyxia_kernel_core::security::memory::process_owner::{ExecutionSet, OwnerBinding};
use cyxia_kernel_core::security::memory::transitions::CPU_COUNT;
use zeroize::Zeroize;
const TABLES: usize = 5;
const IMAGE_PAGES: usize = IMAGE_BYTES / PAGE;
const STACK_PAGES: usize = ROLE_STACK_BYTES / PAGE;
const SIGRETURN_PAGE: usize = IMAGE_PAGES + STACK_PAGES;
const DATA_PAGES: usize = SIGRETURN_PAGE + 1;
const ROOT: usize = 0;
const IMAGE_MIDDLE: usize = 1;
const STACK_MIDDLE: usize = 2;
const IMAGE_LEAF: usize = 3;
const STACK_LEAF: usize = 4;
const DIRECT_FLAGS: u64 = 0x0060_0000_0000_0703;
const READONLY_FLAGS: u64 = DIRECT_FLAGS | (1 << 7);
const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const PAGES_PER_TURN: usize = 2;
const _: () = assert!(DATA_PAGES <= 32 && IMAGE_PAGES <= 16);
#[derive(Clone, Copy)]
struct Frame {
    handle: Handle,
    address: u64,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Preparing,
    Sealed,
    Unlinked,
    RollingBack,
    Reclaimed,
}
#[derive(Clone, Copy)]
pub(super) struct RootToken {
    key: vm::AddressSpaceKey,
    binding: OwnerBinding,
    registry_slot: usize,
    epoch: u64,
    tables: [Frame; TABLES],
    image_index: u16,
    stack_index: u16,
}
#[must_use = "retain canonical frames and quota until actual root retirement"]
pub(super) struct RootLease {
    key: vm::AddressSpaceKey,
    actor: Identity,
    epoch: u64,
    registry_slot: usize,
    owner: Owner,
    asid: u8,
    incarnation: u64,
    layout: Layout,
    package: &'static [u8],
    charge: Option<vm::RootDataCharge>,
    tables: [Option<Frame>; TABLES],
    data: [Option<Frame>; DATA_PAGES],
    table_pins: [bool; TABLES],
    table_links: [bool; TABLES],
    data_links: [bool; DATA_PAGES],
    table_committed: [bool; TABLES],
    data_committed: [bool; DATA_PAGES],
    flags: [u32; IMAGE_PAGES],
    cursor: usize,
    phase: Phase,
    token: Option<RootToken>,
    unlink_key: Option<u64>,
    reclaim_key: Option<u64>,
    broken_roots: u8,
}
pub(super) struct RootRetired {
    binding: OwnerBinding,
    slot: usize,
    epoch: u64,
}
impl RootRetired {
    pub(super) fn matches(&self, binding: OwnerBinding, slot: usize, epoch: u64) -> bool {
        self.binding == binding && self.slot == slot && self.epoch == epoch
    }
}

fn alias(address: u64) -> Result<*mut u64, SvcError> {
    if !(cyxia_platform_virt::KERNEL_POOL_END..cyxia_platform_virt::USER_RAM_END).contains(&address)
        || !address.is_multiple_of(PAGE as u64)
    {
        return Err(SvcError::Unauthorized);
    }
    Ok(high_leaf(address))
}
fn invalidate_alias(address: u64) {
    let operand = ((crate::HIGH + address) >> 12) & ((1u64 << 44) - 1);
    unsafe {
        core::arch::asm!("dsb ishst", "tlbi vaae1is, {}", "dsb ish", "isb",
        in(reg) operand, options(nostack, preserves_flags));
    }
}
fn replace_alias(address: u64, expected: u64, next: u64) -> Result<(), SvcError> {
    let pte = alias(address)?;
    if unsafe { pte.read_volatile() } != expected {
        return Err(SvcError::Conflict);
    }
    unsafe {
        pte.write_volatile(0);
    }
    invalidate_alias(address);
    if next != 0 {
        unsafe {
            pte.write_volatile(next);
        }
        invalidate_alias(address);
    }
    Ok(())
}
fn zero(address: u64) -> Result<(), SvcError> {
    if unsafe { alias(address)?.read_volatile() } != address | DIRECT_FLAGS {
        return Err(SvcError::Unauthorized);
    }
    // SAFETY: the canonical reserved/quarantined owner exclusively holds it.
    unsafe { core::slice::from_raw_parts_mut((crate::HIGH + address) as *mut u8, PAGE) }.zeroize();
    Ok(())
}
fn read_table(frame: Frame, index: usize) -> Result<u64, SvcError> {
    if index >= 512
        || unsafe { alias(frame.address)?.read_volatile() } != frame.address | READONLY_FLAGS
    {
        return Err(SvcError::Unauthorized);
    }
    Ok(unsafe {
        core::ptr::without_provenance::<u64>((crate::HIGH + frame.address) as usize)
            .add(index)
            .read_volatile()
    })
}
fn allocated(ledger: &Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    if ledger.owned_allocation(frame.handle.owner(), frame.address)? != frame.handle {
        return Err(SvcError::Stale);
    }
    Ok(())
}
fn image_flags(layout: Layout, image: &PieImage<'_>) -> Result<[u32; IMAGE_PAGES], SvcError> {
    if !placement::validate_image_and_stack(layout.image, layout.stack_top, (IMAGE_BYTES + PAGE) as u64)
        || image.native_tls_reserved_bytes() > PAGE
    {
        return Err(SvcError::Unauthorized);
    }
    let stack = layout.stack_top - ROLE_STACK_BYTES as u64;
    if (layout.image >> 30 & 511) == (stack >> 30 & 511)
        || layout.image & ((1 << 21) - 1) != 0
        || stack >> 12 & 511 == 0
        || (stack >> 12 & 511) + STACK_PAGES as u64 > 512
    {
        return Err(SvcError::Invalid);
    }
    let mut flags = [0u32; IMAGE_PAGES];
    for segment in image.loads[..image.load_count].iter().flatten() {
        let start = (segment.virtual_address / PAGE as u64) as usize;
        let end = (segment.virtual_address + segment.memory_bytes).div_ceil(PAGE as u64) as usize;
        flags
            .get_mut(start..end)
            .ok_or(SvcError::Invalid)?
            .fill(segment.flags);
    }
    if let Some((start, bytes)) = image.relro {
        let end = (start + bytes).div_ceil(PAGE as u64) as usize;
        flags
            .get_mut((start / PAGE as u64) as usize..end)
            .ok_or(SvcError::Invalid)?
            .fill(4);
    }
    if flags.iter().any(|value| value & 3 == 3) {
        return Err(SvcError::Unauthorized);
    }
    Ok(flags)
}

impl RootToken {
    pub(super) fn address(self) -> u64 {
        self.binding.root_pa()
    }
    pub(super) fn asid(self) -> u8 {
        self.binding.asid() as u8
    }
    pub(super) fn epoch(self) -> u64 {
        self.epoch
    }
    pub(super) fn registry_slot(self) -> usize {
        self.registry_slot
    }
    pub(super) fn binding(self) -> OwnerBinding {
        self.binding
    }
    pub(super) fn key(self) -> vm::AddressSpaceKey {
        self.key
    }
    /// Match a resident header under the Group metadata guard. This grants
    /// no access and deliberately also recognizes retained retirement debt.
    pub(super) fn matches_metadata(
        self,
        key: vm::AddressSpaceKey,
        binding: OwnerBinding,
        epoch: u64,
    ) -> bool {
        self.key == key
            && self.binding == binding
            && self.epoch == epoch
            && self.tables[ROOT].address == binding.root_pa()
            && self.tables[ROOT].handle.owner() == binding.frames()
    }
    pub(super) fn validate_binding(self, binding: OwnerBinding) -> Result<(), SvcError> {
        if binding != self.binding || owner_context::authorize(binding.subject())?.0 != binding {
            return Err(SvcError::Stale);
        }
        super::runtime_registry::root_available(self.registry_slot, binding)?;
        Ok(())
    }
    pub(super) fn validate(
        self,
        ledger: &Ledger<'_>,
        binding: OwnerBinding,
    ) -> Result<(), SvcError> {
        self.validate_binding(binding)?;
        let _access = super::runtime_registry::root_access(self.registry_slot, binding)?;
        for table in self.tables {
            allocated(ledger, table)?;
            read_table(table, 0)?;
        }
        Ok(())
    }
    pub(super) fn validate_ready(
        self,
        ledger: &Ledger<'_>,
        binding: OwnerBinding,
    ) -> Result<(), SvcError> {
        self.validate(ledger, binding)?;
        let _access = super::runtime_registry::root_access(self.registry_slot, binding)?;
        if read_table(self.tables[ROOT], self.image_index as usize)?
            != self.tables[IMAGE_MIDDLE].address | 3
            || read_table(self.tables[ROOT], self.stack_index as usize)?
                != self.tables[STACK_MIDDLE].address | 3
        {
            return Err(SvcError::Stale);
        }
        Ok(())
    }
    pub(super) fn validate_for_enter(self, ledger: &Ledger<'_>) -> Result<(), SvcError> {
        if !is_live_epoch(self.epoch) {
            return Err(SvcError::Unauthorized);
        }
        let registration = owner_context::registration(self.binding.subject())?;
        super::runtime_registry::live(registration)?;
        self.validate_ready(ledger, self.binding)
    }
    pub(super) fn read_entry(self, binding: OwnerBinding, index: usize) -> Result<u64, SvcError> {
        self.validate_binding(binding)?;
        let _access = super::runtime_registry::root_access(self.registry_slot, binding)?;
        read_table(self.tables[ROOT], index)
    }
    pub(super) fn count_nonzero_entries(
        self,
        binding: OwnerBinding,
        indices: core::ops::Range<usize>,
    ) -> Result<usize, SvcError> {
        if indices.start > indices.end || indices.end > 512 {
            return Err(SvcError::Invalid);
        }
        if binding != self.binding || owner_context::authorize(binding.subject())?.0 != binding {
            return Err(SvcError::Stale);
        }
        // One immutable pin protects the complete architectural scan. A
        // concurrent finalizer may revoke new readers, but cannot free this
        // root until the last checked load has returned and this pin drops.
        let _access = super::runtime_registry::root_access(self.registry_slot, binding)?;
        let mut linked = 0;
        for index in indices {
            // Keep the exact RO alias check for every physical table word.
            linked += usize::from(read_table(self.tables[ROOT], index)? != 0);
        }
        Ok(linked)
    }
    pub(super) fn with_entry<T>(
        self,
        ledger: &Ledger<'_>,
        binding: OwnerBinding,
        index: usize,
        operation: impl FnOnce(&mut Entry<'_>) -> Result<T, SvcError>,
    ) -> Result<T, SvcError> {
        self.validate(ledger, binding)?;
        let _access = super::runtime_registry::root_access(self.registry_slot, binding)?;
        // SAFETY: RootLease retains the five canonical Pins; this immutable
        // ledger borrow prevents releasing them during the bounded window.
        unsafe { table_window::with_entry(self.address(), index, operation) }
    }
    pub(super) fn sigreturn_vdso(self, space: Space) -> Result<cyxia_posix::signal::vdso_trampoline::SigreturnVdso, Errno> {
        let binding = owner_context::binding(space).map_err(|_| Errno::Auth)?;
        self.validate_binding(binding).map_err(|_| Errno::Auth)?;
        let _access = super::runtime_registry::root_access(self.registry_slot, binding).map_err(|_| Errno::Again)?;
        let base = space.layout.image.checked_add(IMAGE_BYTES as u64).ok_or(Errno::Fault)?;
        // fragment verifies the exact root path, canonical frame generation,
        // ownership and absence of a writable direct alias under this pin.
        let physical = self.fragment(space, base, PAGE, false)?.physical;
        let entry = read_table(self.tables[IMAGE_LEAF], IMAGE_PAGES).map_err(|_| Errno::Fault)?;
        if entry != mmu::encode_user_leaf(PhysAddr(physical), false, true).map_err(|_| Errno::Fault)? {
            return Err(Errno::Fault);
        }
        cyxia_posix::signal::vdso_image::at(base).map_err(|_| Errno::Fault)
    }

    pub(super) fn fragment(
        self,
        space: Space,
        address: u64,
        count: usize,
        write: bool,
    ) -> Result<Fragment, Errno> {
        let binding = owner_context::binding(space).map_err(|_| Errno::Auth)?;
        self.validate_binding(binding).map_err(|_| Errno::Auth)?;
        let _access = super::runtime_registry::root_access(self.registry_slot, binding)
            .map_err(|_| Errno::Again)?;
        let stack = space.layout.stack_top - ROLE_STACK_BYTES as u64;
        let (base, bytes, middle, leaf) = if address < stack {
            (space.layout.image, IMAGE_BYTES + PAGE, IMAGE_MIDDLE, IMAGE_LEAF)
        } else {
            (stack, ROLE_STACK_BYTES, STACK_MIDDLE, STACK_LEAF)
        };
        checked_user_span(address, count, base, base + bytes as u64).map_err(|_| Errno::Fault)?;
        with_business_ledger(|ledger| {
            self.validate(ledger, binding)?;
            if read_table(self.tables[ROOT], (address >> 30 & 511) as usize)?
                != self.tables[middle].address | 3
                || read_table(self.tables[middle], (address >> 21 & 511) as usize)?
                    != self.tables[leaf].address | 3
            {
                return Err(SvcError::Stale);
            }
            let entry = read_table(self.tables[leaf], (address >> 12 & 511) as usize)?;
            let physical = entry & ADDRESS_MASK;
            let handle = ledger.owned_allocation(binding.frames(), physical)?;
            if unsafe { alias(physical)?.read_volatile() } != 0 {
                return Err(SvcError::Unauthorized);
            }
            let exact = mmu::checked_user_leaf_span(
                entry,
                PhysAddr(physical),
                address & (PAGE as u64 - 1),
                count,
                write,
            )
            .map_err(|_| SvcError::Unauthorized)?;
            Ok(Fragment {
                physical: exact.0,
                managed: Some(handle),
            })
        })
        .map_err(|error| match error {
            SvcError::Busy => Errno::Again,
            _ => Errno::Fault,
        })
    }
}

impl RootLease {
    pub(super) fn begin(
        reservation: &owner_context::RuntimeReservation,
        key: vm::AddressSpaceKey,
        layout: Layout,
        charge: vm::RootDataCharge,
        image: PieImage<'static>,
    ) -> Result<Self, (vm::RootDataCharge, SvcError)> {
        let flags = match image_flags(layout, &image) {
            Ok(flags) if charge.matches(key, DATA_PAGES as u64) => flags,
            Ok(_) => return Err((charge, SvcError::Unauthorized)),
            Err(error) => return Err((charge, error)),
        };
        if let Err(error) = super::runtime_registry::claim_root(reservation) {
            return Err((charge, error));
        }
        Ok(Self {
            key,
            actor: reservation.actor(),
            epoch: reservation.epoch(),
            registry_slot: reservation.slot(),
            owner: reservation.frames(),
            asid: reservation.asid(),
            incarnation: reservation.incarnation(),
            layout,
            package: image.verified_bytes,
            charge: Some(charge),
            tables: [None; TABLES],
            data: [None; DATA_PAGES],
            table_pins: [false; TABLES],
            table_links: [false; TABLES],
            data_links: [false; DATA_PAGES],
            table_committed: [false; TABLES],
            data_committed: [false; DATA_PAGES],
            flags,
            cursor: 0,
            phase: Phase::Preparing,
            token: None,
            unlink_key: None,
            reclaim_key: None,
            broken_roots: 0,
        })
    }
    pub(super) fn matches(
        &self,
        key: vm::AddressSpaceKey,
        space: Space,
        binding: OwnerBinding,
    ) -> bool {
        self.phase == Phase::Sealed
            && self.key == key
            && self.actor == space.actor
            && self.epoch == space.actor.generation
            && self.asid == space.asid
            && self
                .token
                .is_some_and(|token| token.binding == binding && token.address() == space.root())
    }
    pub(super) fn token(&self) -> Result<RootToken, SvcError> {
        if self.phase != Phase::Sealed {
            return Err(SvcError::Busy);
        }
        self.token.ok_or(SvcError::Stale)
    }
    pub(super) const fn data_pages() -> u64 {
        DATA_PAGES as u64
    }
}

fn write_entry(
    ledger: &Ledger<'_>,
    frame: Frame,
    index: usize,
    old: u64,
    new: u64,
) -> Result<(), SvcError> {
    allocated(ledger, frame)?;
    if read_table(frame, index)? != old {
        return Err(SvcError::Conflict);
    }
    // SAFETY: RootLease owns a canonical Pin throughout preparation/retirement.
    // The ledger borrow and bounded window exclude concurrent canonical free.
    unsafe {
        table_window::with_entry(frame.address, index, |entry| {
            entry.compare_replace(old, new)
        })
    }
}

fn clear_entry(ledger: &Ledger<'_>, frame: Frame, index: usize, old: u64) -> Result<(), SvcError> {
    match read_table(frame, index)? {
        0 => Ok(()),
        value if value == old => write_entry(ledger, frame, index, old, 0),
        _ => Err(SvcError::Conflict),
    }
}

fn reclaim_frame(ledger: &mut Ledger<'_>, frame: Frame) -> Result<(), SvcError> {
    ledger.check_unreferenced(frame.handle)?;
    ledger.quarantine(frame.handle)?;
    ledger.reclaim(frame.handle, |address| {
        if address != frame.address {
            return Err(SvcError::Stale);
        }
        let old = unsafe { alias(address)?.read_volatile() };
        if old != 0 && old != address | READONLY_FLAGS && old != address | DIRECT_FLAGS {
            return Err(SvcError::Conflict);
        }
        if old != address | DIRECT_FLAGS {
            replace_alias(address, old, address | DIRECT_FLAGS)?;
        }
        zero(address)
    })
}

impl RootLease {
    fn same_image(&self, image: &PieImage<'static>) -> Result<(), SvcError> {
        // Only the immutable, authenticated package used by begin can provide
        // a page. Reuse the caller's parsed view instead of copying it per root.
        if !core::ptr::eq(self.package, image.verified_bytes)
            || image_flags(self.layout, image)? != self.flags
        {
            return Err(SvcError::Stale);
        }
        Ok(())
    }

    fn table(&self, index: usize) -> Result<Frame, SvcError> {
        self.tables
            .get(index)
            .copied()
            .flatten()
            .ok_or(SvcError::Stale)
    }

    fn data_slot(&self, index: usize) -> (usize, usize, u32) {
        if index < IMAGE_PAGES {
            (IMAGE_LEAF, index, self.flags[index])
        } else if index == SIGRETURN_PAGE {
            (IMAGE_LEAF, IMAGE_PAGES, 5)
        } else {
            let stack = self.layout.stack_top - ROLE_STACK_BYTES as u64;
            (
                STACK_LEAF,
                (stack >> 12 & 511) as usize + index - IMAGE_PAGES,
                6,
            )
        }
    }

    fn table_parent(&self, child: usize) -> Result<(usize, usize), SvcError> {
        let stack = self.layout.stack_top - ROLE_STACK_BYTES as u64;
        match child {
            IMAGE_MIDDLE => Ok((ROOT, (self.layout.image >> 30 & 511) as usize)),
            STACK_MIDDLE => Ok((ROOT, (stack >> 30 & 511) as usize)),
            IMAGE_LEAF => Ok((IMAGE_MIDDLE, (self.layout.image >> 21 & 511) as usize)),
            STACK_LEAF => Ok((STACK_MIDDLE, (stack >> 21 & 511) as usize)),
            _ => Err(SvcError::Invalid),
        }
    }

    fn prepare_table(&mut self, ledger: &mut Ledger<'_>, index: usize) -> Result<(), SvcError> {
        let frame = if let Some(frame) = self.tables[index] {
            frame
        } else {
            let handle = ledger.reserve(self.owner)?;
            let frame = Frame {
                address: ledger.address(handle),
                handle,
            };
            self.tables[index] = Some(frame); // custody precedes every fallible write
            frame
        };
        if !self.table_committed[index] {
            ledger.commit(frame.handle, true, zero)?;
            self.table_committed[index] = true;
        }
        if !self.table_pins[index] {
            ledger.retain(frame.handle, Reference::Pin, |address| {
                if address != frame.address {
                    return Err(SvcError::Stale);
                }
                Ok(())
            })?;
            self.table_pins[index] = true;
        }
        match unsafe { alias(frame.address)?.read_volatile() } {
            value if value == frame.address | DIRECT_FLAGS => {
                replace_alias(frame.address, value, frame.address | READONLY_FLAGS)
            }
            value if value == frame.address | READONLY_FLAGS => Ok(()),
            _ => Err(SvcError::Conflict),
        }
    }

    fn prepare_data(
        &mut self,
        ledger: &mut Ledger<'_>,
        image: &PieImage<'static>,
        index: usize,
    ) -> Result<(), SvcError> {
        let frame = if let Some(frame) = self.data[index] {
            frame
        } else {
            let handle = ledger.reserve(self.owner)?;
            let frame = Frame {
                address: ledger.address(handle),
                handle,
            };
            self.data[index] = Some(frame);
            frame
        };
        if !self.data_committed[index] {
            ledger.commit(frame.handle, true, |address| {
                if address != frame.address {
                    return Err(SvcError::Stale);
                }
                zero(address)?;
                // SAFETY: this reserved canonical page is unpublished and has
                // the exact RW direct alias; the lease is its sole owner.
                let page = unsafe {
                    core::slice::from_raw_parts_mut((crate::HIGH + address) as *mut u8, PAGE)
                };
                if index < IMAGE_PAGES {
                    image
                        .restore_native_owner_page(index * PAGE, self.layout.image, page)
                        .map_err(|_| SvcError::Invalid)?;
                    if self.flags[index] & 1 != 0 {
                        sync_code(crate::HIGH + address, PAGE);
                    }
                } else if index == SIGRETURN_PAGE {
                    page.copy_from_slice(&cyxia_posix::signal::vdso_image::IMAGE);
                    sync_code(crate::HIGH + address, PAGE);
                } else {
                    if index == IMAGE_PAGES {
                        image
                            .initialize_native_tls(
                                page,
                                self.layout.stack_top - ROLE_STACK_BYTES as u64,
                            )
                            .map_err(|_| SvcError::Invalid)?;
                    }
                    if index + 1 == SIGRETURN_PAGE {
                        let entry = self
                            .layout
                            .image
                            .checked_add(image.entry)
                            .ok_or(SvcError::Invalid)?;
                        let words = [0u64, 0, 0, 6, PAGE as u64, 9, entry, 33, self.layout.image + IMAGE_BYTES as u64, 0, 0, 0];
                        for (word, out) in
                            words.into_iter().zip(page[PAGE - 96..].chunks_exact_mut(8))
                        {
                            out.copy_from_slice(&word.to_le_bytes());
                        }
                    }
                }
                Ok(())
            })?;
            self.data_committed[index] = true;
        }
        match unsafe { alias(frame.address)?.read_volatile() } {
            0 => Ok(()),
            value if value == frame.address | DIRECT_FLAGS => {
                replace_alias(frame.address, value, 0)
            }
            _ => Err(SvcError::Conflict),
        }
    }

    /// One bounded turn. No root token exists until all bytes, descriptors,
    /// canonical references and alias removals are complete. Errors retain
    /// every frame and its original reservation for explicit rollback.
    pub(super) fn prepare_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        image: &PieImage<'static>,
    ) -> Result<bool, SvcError> {
        self.same_image(image)?;
        if self.phase == Phase::Sealed {
            return Ok(true);
        }
        if self.phase != Phase::Preparing {
            return Err(SvcError::Stale);
        }
        const LINKS: [usize; TABLES - 1] = [IMAGE_LEAF, STACK_LEAF, IMAGE_MIDDLE, STACK_MIDDLE];
        const END: usize = TABLES + DATA_PAGES * 2 + TABLES - 1;
        for _ in 0..PAGES_PER_TURN {
            if self.cursor < TABLES {
                self.prepare_table(ledger, self.cursor)?;
            } else if self.cursor < TABLES + DATA_PAGES {
                self.prepare_data(ledger, image, self.cursor - TABLES)?;
            } else if self.cursor < TABLES + DATA_PAGES * 2 {
                let index = self.cursor - TABLES - DATA_PAGES;
                let (leaf, entry, flags) = self.data_slot(index);
                if flags != 0 && !self.data_links[index] {
                    let frame = self.data[index].ok_or(SvcError::Stale)?;
                    let table = self.table(leaf)?;
                    let descriptor = mmu::encode_user_leaf(
                        PhysAddr(frame.address),
                        flags & 2 != 0,
                        flags & 1 != 0,
                    )
                    .map_err(|_| SvcError::Invalid)?;
                    // Preflight outside retain's mutable ledger borrow. The
                    // retained table Pin cannot disappear during this turn.
                    allocated(ledger, table)?;
                    if read_table(table, entry)? != 0 {
                        return Err(SvcError::Conflict);
                    }
                    ledger.retain(frame.handle, Reference::Mapping, |address| {
                        if address != frame.address
                            || unsafe { alias(address)?.read_volatile() } != 0
                        {
                            return Err(SvcError::Unauthorized);
                        }
                        unsafe {
                            table_window::with_entry(table.address, entry, |pte| {
                                pte.compare_replace(0, descriptor)
                            })
                        }
                    })?;
                    self.data_links[index] = true;
                }
            } else if self.cursor < END {
                let child_index = LINKS[self.cursor - TABLES - DATA_PAGES * 2];
                let child = self.table(child_index)?;
                let (parent_index, entry) = self.table_parent(child_index)?;
                let parent = self.table(parent_index)?;
                allocated(ledger, parent)?;
                if read_table(parent, entry)? != 0 {
                    return Err(SvcError::Conflict);
                }
                ledger.retain(child.handle, Reference::Mapping, |address| {
                    if address != child.address {
                        return Err(SvcError::Stale);
                    }
                    unsafe {
                        table_window::with_entry(parent.address, entry, |pte| {
                            pte.compare_replace(0, address | 3)
                        })
                    }
                })?;
                self.table_links[child_index] = true;
            } else {
                break;
            }
            self.cursor += 1;
        }
        if self.cursor != END {
            return Ok(false);
        }
        let tables = [
            self.table(ROOT)?,
            self.table(IMAGE_MIDDLE)?,
            self.table(STACK_MIDDLE)?,
            self.table(IMAGE_LEAF)?,
            self.table(STACK_LEAF)?,
        ];
        let binding = OwnerBinding::new(
            self.actor,
            self.owner,
            tables[ROOT].address,
            u16::from(self.asid),
            self.incarnation,
        )?;
        self.token = Some(RootToken {
            key: self.key,
            binding,
            registry_slot: self.registry_slot,
            epoch: self.epoch,
            tables,
            image_index: (self.layout.image >> 30 & 511) as u16,
            stack_index: ((self.layout.stack_top - ROLE_STACK_BYTES as u64) >> 30 & 511) as u16,
        });
        unsafe {
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        }
        self.phase = Phase::Sealed;
        Ok(true)
    }

    /// Recover the sealed root's own immutable placement when cancellation
    /// needs a retirement header before normal pool installation completed.
    pub(super) fn space(&self) -> Result<Space, SvcError> {
        let token = self.token()?;
        Ok(Space {
            actor: self.actor,
            backing: core::ptr::null_mut(),
            layout: self.layout,
            asid: self.asid,
            tables: Some(RootProvenance::Managed(token)),
        })
    }

    pub(super) fn initial_context(
        &self,
        image: &PieImage<'static>,
    ) -> Result<user::Context, SvcError> {
        self.same_image(image)?;
        self.token()?;
        let mut context = user::Context::empty();
        context.pc = self
            .layout
            .image
            .checked_add(image.entry)
            .ok_or(SvcError::Invalid)?;
        context.sp = self.layout.stack_top - 96;
        context.tpidr_el0 = image
            .native_tls_pointer(self.layout.stack_top - ROLE_STACK_BYTES as u64)
            .map_err(|_| SvcError::Invalid)?;
        Ok(context)
    }

    fn execution_complete(
        &self,
        binding: OwnerBinding,
        key: u64,
        execution: &ExecutionSet<CPU_COUNT>,
    ) -> Result<(), SvcError> {
        if self.token.ok_or(SvcError::Stale)?.binding != binding
            || execution.binding() != binding
            || execution.frozen_request() != Some(key)
            || execution.running_mask() != 0
            || execution.pending_mask() != 0
        {
            return Err(SvcError::Busy);
        }
        if tlb_requests::completed(binding, key, execution.generations())? != execution.seen_mask()
        {
            return Err(SvcError::Busy);
        }
        Ok(())
    }

    /// This only removes the root links. An earlier dynamic-VM ACK cannot
    /// retire these stores; the caller must keep ExecutionSet closed and
    /// advance to a fresh next_phase key before reclaim_step can succeed.
    pub(super) fn unlink_root(
        &mut self,
        ledger: &mut Ledger<'_>,
        binding: OwnerBinding,
        execution: &ExecutionSet<CPU_COUNT>,
        previous_key: u64,
    ) -> Result<(), SvcError> {
        self.execution_complete(binding, previous_key, execution)?;
        if !matches!(self.phase, Phase::Sealed | Phase::Unlinked) {
            return Err(SvcError::Stale);
        }
        if self.unlink_key.is_some_and(|key| key != previous_key) {
            return Err(SvcError::Stale);
        }
        super::runtime_registry::closing(self.registry_slot, binding)?;
        if self.phase == Phase::Unlinked {
            return Ok(());
        }
        let root = self.table(ROOT)?;
        let image_index = self.table_parent(IMAGE_MIDDLE)?.1;
        let stack_index = self.table_parent(STACK_MIDDLE)?.1;
        // VM retirement must have removed every dynamic root link first.
        for index in 0..512 {
            if index != image_index && index != stack_index && read_table(root, index)? != 0 {
                return Err(SvcError::Busy);
            }
        }
        self.unlink_key = Some(previous_key);
        for (bit, child_index) in [(1, IMAGE_MIDDLE), (2, STACK_MIDDLE)] {
            if self.broken_roots & bit == 0 {
                let (_, entry) = self.table_parent(child_index)?;
                clear_entry(ledger, root, entry, self.table(child_index)?.address | 3)?;
                self.broken_roots |= bit;
            }
        }
        unsafe {
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        }
        self.cursor = 0;
        self.phase = Phase::Unlinked;
        Ok(())
    }

    fn cleanup_step(&mut self, ledger: &mut Ledger<'_>) -> Result<bool, SvcError> {
        const ORDER: [usize; TABLES] = [IMAGE_LEAF, STACK_LEAF, IMAGE_MIDDLE, STACK_MIDDLE, ROOT];
        for _ in 0..PAGES_PER_TURN {
            if self.cursor < DATA_PAGES {
                let index = self.cursor;
                if let Some(frame) = self.data[index] {
                    if self.data_links[index] {
                        let (leaf, entry, flags) = self.data_slot(index);
                        let table = self.table(leaf)?;
                        let descriptor = mmu::encode_user_leaf(
                            PhysAddr(frame.address),
                            flags & 2 != 0,
                            flags & 1 != 0,
                        )
                        .map_err(|_| SvcError::Invalid)?;
                        clear_entry(ledger, table, entry, descriptor)?;
                        ledger.release_ref(frame.handle, Reference::Mapping, |address| {
                            if address != frame.address || read_table(table, entry)? != 0 {
                                return Err(SvcError::Conflict);
                            }
                            Ok(())
                        })?;
                        self.data_links[index] = false;
                    }
                    reclaim_frame(ledger, frame)?;
                    self.data[index] = None;
                }
            } else if self.cursor < DATA_PAGES + TABLES {
                let index = ORDER[self.cursor - DATA_PAGES];
                if let Some(frame) = self.tables[index] {
                    if self.table_links[index] {
                        let (parent_index, entry) = self.table_parent(index)?;
                        let parent = self.table(parent_index)?;
                        clear_entry(ledger, parent, entry, frame.address | 3)?;
                        ledger.release_ref(frame.handle, Reference::Mapping, |address| {
                            if address != frame.address || read_table(parent, entry)? != 0 {
                                return Err(SvcError::Conflict);
                            }
                            Ok(())
                        })?;
                        self.table_links[index] = false;
                    }
                    if self.table_pins[index] {
                        ledger.release_ref(frame.handle, Reference::Pin, |address| {
                            if address != frame.address {
                                return Err(SvcError::Stale);
                            }
                            Ok(())
                        })?;
                        self.table_pins[index] = false;
                    }
                    reclaim_frame(ledger, frame)?;
                    self.tables[index] = None;
                }
            } else {
                return Ok(true);
            }
            self.cursor += 1;
        }
        Ok(self.cursor == DATA_PAGES + TABLES)
    }

    pub(super) fn reclaim_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        binding: OwnerBinding,
        key: u64,
        execution: &ExecutionSet<CPU_COUNT>,
    ) -> Result<bool, SvcError> {
        if self.phase == Phase::Reclaimed {
            if self.token.ok_or(SvcError::Stale)?.binding != binding
                || self.reclaim_key != Some(key)
            {
                return Err(SvcError::Stale);
            }
            return Ok(true);
        }
        if self.phase != Phase::Unlinked
            || key <= self.unlink_key.ok_or(SvcError::Stale)?
            || self.reclaim_key.is_some_and(|old| old != key)
        {
            return Err(SvcError::Stale);
        }
        self.execution_complete(binding, key, execution)?;
        // Revoke every copied RootToken before releasing even the first data
        // frame. Closing records still serve IRQ/finalizer readers afterward.
        super::runtime_registry::begin_root_reclaim(self.registry_slot, binding)?;
        self.reclaim_key = Some(key);
        if !self.cleanup_step(ledger)? {
            return Ok(false);
        }
        self.phase = Phase::Reclaimed;
        Ok(true)
    }

    pub(super) fn rollback_step(
        &mut self,
        ledger: &mut Ledger<'_>,
        reservation: &owner_context::RuntimeReservation,
    ) -> Result<bool, SvcError> {
        if reservation.slot() != self.registry_slot
            || reservation.actor() != self.actor
            || reservation.incarnation() != self.incarnation
        {
            return Err(SvcError::Stale);
        }
        super::runtime_registry::reserved(reservation)?;
        if self.phase == Phase::Reclaimed {
            return Ok(true);
        }
        if !matches!(
            self.phase,
            Phase::Preparing | Phase::Sealed | Phase::RollingBack
        ) {
            return Err(SvcError::Stale);
        }
        if self.phase != Phase::RollingBack {
            self.phase = Phase::RollingBack;
            self.cursor = 0;
        }
        // A RESERVED registration has never authorized entry or a root read.
        // Internal links can therefore be removed without fabricating an ACK.
        if !self.cleanup_step(ledger)? {
            return Ok(false);
        }
        super::runtime_registry::root_rolled_back(reservation)?;
        self.phase = Phase::Reclaimed;
        Ok(true)
    }

    pub(super) fn retired(&self) -> Result<RootRetired, SvcError> {
        if self.phase != Phase::Reclaimed || self.reclaim_key.is_none() {
            return Err(SvcError::Busy);
        }
        Ok(RootRetired {
            binding: self.token.ok_or(SvcError::Stale)?.binding,
            slot: self.registry_slot,
            epoch: self.epoch,
        })
    }

    pub(super) fn take_charge(&mut self) -> Result<Option<vm::RootDataCharge>, SvcError> {
        if self.phase != Phase::Reclaimed {
            return Err(SvcError::Busy);
        }
        Ok(self.charge.take())
    }

    /// A rejected refund keeps the original non-copyable responsibility in
    /// this reclaimed lease so the next bounded turn can retry it.
    pub(super) fn return_charge(
        &mut self,
        charge: vm::RootDataCharge,
    ) -> Result<(), (vm::RootDataCharge, SvcError)> {
        if self.phase != Phase::Reclaimed
            || self.charge.is_some()
            || !charge.matches(self.key, Self::data_pages())
        {
            return Err((charge, SvcError::Stale));
        }
        self.charge = Some(charge);
        Ok(())
    }
}

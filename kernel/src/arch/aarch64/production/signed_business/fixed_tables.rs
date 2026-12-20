//! The five permanent tables belonging to one signed business Backing.
//!
//! Canonical static proofs establish permanent physical ownership. The exact
//! Backing whitelist and member offsets separately establish table purpose;
//! an arbitrary Arena page is never sufficient authority for this editor.
use super::*;
use crate::machine::{
    kernel_address::PageAliases,
    table_window::{self, Entry},
};
use cyxia_kernel_core::frame_meta_v0199::{Ledger, StaticClass, StaticPage};

const TABLES: usize = 5;
const ENTRIES: usize = PAGE / core::mem::size_of::<u64>();
// These indices bind each proof to an exact member, rather than accepting an
// interchangeable bag of statically pinned Arena pages.
const ROOT: usize = 0;
const IMAGE_MIDDLE: usize = 1;
const STACK_MIDDLE: usize = 2;
const OFFSETS: [usize; TABLES] = [
    core::mem::offset_of!(Backing, root),
    core::mem::offset_of!(Backing, image_middle),
    core::mem::offset_of!(Backing, stack_middle),
    core::mem::offset_of!(Backing, image_leaf),
    core::mem::offset_of!(Backing, stack_leaf),
];
const _: () = assert!(ENTRIES == 512);

#[derive(Clone, Copy)]
pub(super) struct Binding {
    pub(super) actor: Identity,
    // FILE_SERVICE generation is an independently confirmed role generation,
    // so the business publication epoch is retained separately.
    pub(super) epoch: u64,
    pub(super) slot: usize,
    pub(super) asid: u8,
}

pub(super) struct Staging {
    storage: *mut Backing,
    binding: Binding,
    pages: [StaticPage; TABLES],
}

#[derive(Clone, Copy)]
pub(super) struct Root {
    storage: *mut Backing,
    binding: Binding,
    pages: [StaticPage; TABLES],
    image_index: u16,
    stack_index: u16,
}

fn known_backing(storage: *mut Backing, binding: Binding) -> bool {
    let Some(_) = unified_slots::record_of(binding.slot) else {
        return false;
    };
    if binding.epoch == 0
        || binding.epoch == CLOSED
        || binding.actor.generation == 0
    {
        return false;
    }
    for index in 0..BUSINESS_RECORDS {
        if storage == backing(index) {
            let slot = record_slot(index);
            return binding.slot == slot
                && binding.actor.id
                    == unified_slots::thread_id(slot, BUSINESS_THREAD_ID_BASE)
                        .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                && binding.actor.generation == binding.epoch
                && binding.asid
                    == unified_slots::asid(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT));
        }
    }
    #[cfg(cyxia_business_task_services)]
    if storage == addr_of_mut!(task_services::CHILD_BACKING) {
        return binding.slot == GROUP_CPU
            && binding.actor.id == task_services::CHILD_ID
            && binding.actor.generation == binding.epoch
            && binding.asid == task_services::CHILD_ASID;
    }
    #[cfg(cyxia_file_owner_package)]
    if storage == file_owner::backing() {
        return binding.slot == file_owner::CPU
            && binding.actor.id == cyxia_kernel_core::security::file_auth_v3::FILE_SERVICE_ROLE
            && binding.asid == file_owner::ASID;
    }
    false
}

fn addresses(storage: *mut Backing) -> [u64; TABLES] {
    OFFSETS.map(|offset| pa(storage.cast::<u8>().wrapping_add(offset)).0)
}

fn descriptor(address: u64, writable: bool) -> Result<u64, SvcError> {
    let permissions = PagePermissions::new(writable, false).map_err(|_| SvcError::Invalid)?;
    mmu::encode_leaf(PhysAddr(address), permissions, mmu::MemoryAttr::Normal)
        .map_err(|_| SvcError::Invalid)
}

fn check_pages(
    storage: *mut Backing,
    binding: Binding,
    pages: &[StaticPage; TABLES],
    ledger: &Ledger<'_>,
    writable: bool,
) -> Result<[u64; TABLES], SvcError> {
    if !known_backing(storage, binding) {
        return Err(SvcError::Unauthorized);
    }
    let physical = addresses(storage);
    for index in 0..TABLES {
        if ledger.validate_static_page(pages[index])? != physical[index] {
            return Err(SvcError::Stale);
        }
        // SAFETY: the canonical proof bounds this exact permanent page. Every
        // extant direct/relocated alias must have the same exact permission.
        if unsafe { PageAliases::for_page(physical[index]).read() }
            != Some(descriptor(physical[index], writable)?)
        {
            return Err(SvcError::Unauthorized);
        }
    }
    Ok(physical)
}

fn staging_context() -> Result<(), SvcError> {
    if cpu::registered_slot() != Some(0)
        || EPOCH.load(Ordering::Acquire) != 0
        || PUBLISHED.load(Ordering::Acquire) != 0
    {
        return Err(SvcError::Unauthorized);
    }
    Ok(())
}

impl Staging {
    pub(super) fn prepare(
        storage: *mut Backing,
        binding: Binding,
        ledger: &Ledger<'_>,
    ) -> Result<Self, SvcError> {
        staging_context()?;
        if !known_backing(storage, binding) {
            return Err(SvcError::Unauthorized);
        }
        let physical = addresses(storage);
        let pages = [
            ledger.static_page(physical[0], StaticClass::Arena)?,
            ledger.static_page(physical[1], StaticClass::Arena)?,
            ledger.static_page(physical[2], StaticClass::Arena)?,
            ledger.static_page(physical[3], StaticClass::Arena)?,
            ledger.static_page(physical[4], StaticClass::Arena)?,
        ];
        check_pages(storage, binding, &pages, ledger, true)?;
        // Preflight every table before the caller creates any mutable image,
        // stack or table reference. A failed/repeated stage cannot write into
        // an already sealed Backing or continue a partially encoded table.
        for offset in OFFSETS {
            let page = storage.cast::<u8>().wrapping_add(offset).cast::<u64>();
            for index in 0..ENTRIES {
                // SAFETY: this is an exact registered Backing member; no user
                // root has been published and CPU0 is the sole staging writer.
                if unsafe { page.add(index).read_volatile() } != 0 {
                    return Err(SvcError::Conflict);
                }
            }
        }
        Ok(Self {
            storage,
            binding,
            pages,
        })
    }

    pub(super) fn seal(self, ledger: &Ledger<'_>) -> Result<Root, SvcError> {
        staging_context()?;
        let physical = check_pages(self.storage, self.binding, &self.pages, ledger, true)?;
        let root = self
            .storage
            .cast::<u8>()
            .wrapping_add(OFFSETS[ROOT])
            .cast::<u64>();
        let mut image_index = None;
        let mut stack_index = None;
        for index in 0..ENTRIES {
            // SAFETY: CPU0 still owns these unpublished, fully encoded tables.
            let value = unsafe { root.add(index).read_volatile() };
            if value == physical[IMAGE_MIDDLE] | 3 && image_index.is_none() {
                image_index = Some(index as u16);
            } else if value == physical[STACK_MIDDLE] | 3 && stack_index.is_none() {
                stack_index = Some(index as u16);
            } else if value != 0 {
                return Err(SvcError::Conflict);
            }
        }
        let image_index = image_index.ok_or(SvcError::Conflict)?;
        let stack_index = stack_index.ok_or(SvcError::Conflict)?;
        let readonly = [
            descriptor(physical[0], false)?,
            descriptor(physical[1], false)?,
            descriptor(physical[2], false)?,
            descriptor(physical[3], false)?,
            descriptor(physical[4], false)?,
        ];
        // All five pairs are preflighted before the first write. Break both
        // aliases, complete the shared invalidation, then publish all five RO
        // descriptors and complete it again before handing out the token.
        for address in physical {
            unsafe { PageAliases::for_page(address).write(0) };
        }
        tlbi();
        for (address, value) in physical.into_iter().zip(readonly) {
            unsafe { PageAliases::for_page(address).write(value) };
        }
        tlbi();
        let result = Root {
            storage: self.storage,
            binding: self.binding,
            pages: self.pages,
            image_index,
            stack_index,
        };
        result.validate_ready(ledger)?;
        Ok(result)
    }
}

impl Root {
    /// Only the ordinary root for this exact backing can supply the worker
    /// identity. A child or FILE root may share the slot, never the backing.
    pub(super) fn business_actor(self, slot: usize, epoch: u64) -> Option<Identity> {
        if unified_slots::record_of(slot).is_none() {
            return None;
        }
        let record = business_record(slot);
        if self.binding.slot != slot
            || self.binding.epoch != epoch
            || self.storage != backing(record)
            || !known_backing(self.storage, self.binding)
        {
            return None;
        }
        Some(self.binding.actor)
    }

    pub(super) fn address(self) -> u64 {
        addresses(self.storage)[ROOT]
    }

    pub(super) fn asid(self) -> u8 {
        self.binding.asid
    }

    pub(super) fn slot(self) -> usize {
        self.binding.slot
    }

    pub(super) fn epoch(self) -> u64 {
        self.binding.epoch
    }

    pub(super) fn bound_to(
        self,
        storage: *mut Backing,
        actor: Identity,
        slot: usize,
        asid: u8,
    ) -> bool {
        self.storage == storage
            && self.binding.actor == actor
            && self.binding.slot == slot
            && self.binding.asid == asid
    }

    fn context(&self) -> Result<(), SvcError> {
        let epoch = EPOCH.load(Ordering::Acquire);
        let published = PUBLISHED.load(Ordering::Acquire);
        #[cfg(cyxia_business_task_services)]
        if let Some(registered) =
            task_services::owner_context::registered_binding(self.binding.actor)?
        {
            // The seal slot identifies the original static Backing only. A
            // registered VM's current execution location comes from its live
            // owner activation, including CPU0 or a migrated owner.
            if !registered.matches(self.binding.actor, self.address(), u16::from(self.asid())) {
                return Err(SvcError::Stale);
            }
            if !(task_services::owner_context::staging() && (epoch == 0 || epoch == CLOSED)) {
                let (current, _, _) = task_services::owner_context::authorize(self.binding.actor)?;
                if current != registered {
                    return Err(SvcError::Stale);
                }
            }
            return Ok(());
        }
        #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-native-fork-vm-trial")))]
        if task_services::parallel::fixed_child_finalizer(self.binding.actor, self.storage,
            self.binding.slot, self.binding.asid) {
            return Ok(());
        }
        // A live pool root is authorized by the current assignment, not by
        // a stale copy of its original construction slot. Close keeps this
        // exact assignment for clearing the retired translation root.
        #[cfg(cyxia_mobile_roots)]
        if published != 0 {
            let slot = cpu::registered_slot().ok_or(SvcError::Unauthorized)?;
            return (unified_slots::record_of(slot).is_some()
                && pool::home(slot) == self.binding.slot
                && published == self.binding.epoch
                && (epoch == published || epoch == CLOSED)
                && self.business_actor(self.binding.slot, published) == Some(self.binding.actor))
                .then_some(())
                .ok_or(SvcError::Unauthorized);
        }
        let allowed = match cpu::registered_slot() {
            // CPU0 is the staging owner before publication, and it now also
            // owns the explicit business record 3 after publication. Keep the
            // former staging rule and add the same exact binding/epoch rule
            // used by the worker records for the live/CLOSED CPU0 root.
            // Admission close does not discard cleanup debt.
            Some(0) => {
                published == 0 && (epoch == 0 || epoch == CLOSED)
                    || (self.binding.slot == 0
                        && published == self.binding.epoch
                        && (epoch == self.binding.epoch || epoch == CLOSED))
            }
            Some(slot) => {
                slot == self.binding.slot
                    && published == self.binding.epoch
                    && (epoch == self.binding.epoch || epoch == CLOSED)
            }
            None => false,
        };
        if !allowed {
            return Err(SvcError::Unauthorized);
        }
        Ok(())
    }

    pub(super) fn validate(&self, ledger: &Ledger<'_>) -> Result<(), SvcError> {
        self.context()?;
        check_pages(self.storage, self.binding, &self.pages, ledger, false)?;
        Ok(())
    }

    pub(super) fn validate_ready(&self, ledger: &Ledger<'_>) -> Result<(), SvcError> {
        self.validate(ledger)?;
        let physical = addresses(self.storage);
        let root = self
            .storage
            .cast::<u8>()
            .wrapping_add(OFFSETS[ROOT])
            .cast::<u64>();
        // A cleared root cannot be re-entered with a stale copied token.
        if unsafe { root.add(self.image_index as usize).read_volatile() }
            != physical[IMAGE_MIDDLE] | 3
            || unsafe { root.add(self.stack_index as usize).read_volatile() }
                != physical[STACK_MIDDLE] | 3
        {
            return Err(SvcError::Stale);
        }
        Ok(())
    }

    pub(super) fn validate_for_enter(&self, ledger: &Ledger<'_>) -> Result<(), SvcError> {
        #[cfg(all(feature = "v0303-group-parallel-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-native-fork-vm-trial")))]
        if task_services::parallel::fixed_child_finalizer(self.binding.actor, self.storage,
            self.binding.slot, self.binding.asid) {
            return Err(SvcError::Unauthorized);
        }
        // Cleanup remains legal after close, but a new EL0 turn requires the
        // current registered owner activation and an open publication epoch.
        if EPOCH.load(Ordering::Acquire) != self.binding.epoch
            || PUBLISHED.load(Ordering::Acquire) != self.binding.epoch
        {
            return Err(SvcError::Unauthorized);
        }
        // context() uses the exact registry for enrolled VM owners and the
        // original fixed-role context for roots outside that registry.
        self.validate_ready(ledger)
    }

    pub(super) fn with_entry<R>(
        &self,
        ledger: &Ledger<'_>,
        index: usize,
        operation: impl FnOnce(&mut Entry<'_>) -> Result<R, SvcError>,
    ) -> Result<R, SvcError> {
        self.validate(ledger)?;
        // SAFETY: all five exact-purpose permanent proofs were revalidated in
        // this immutable ledger borrow. It prevents any safe callback from
        // claiming the table as DMA while its write window remains open.
        // Only the bounded Entry is writable; no pointer escapes.
        unsafe { table_window::with_static_entry(self.address(), index, operation) }
    }

    pub(super) fn clear(&self, ledger: &Ledger<'_>) -> Result<(), SvcError> {
        self.validate(ledger)?;
        let root = self
            .storage
            .cast::<u8>()
            .wrapping_add(OFFSETS[ROOT])
            .cast::<u64>();
        let result = (|| {
            for index in 0..ENTRIES {
                // The RO read is bounded; normally only the two immutable
                // image/stack links remain after dynamic subtree retirement.
                let value = unsafe { root.add(index).read_volatile() };
                if value != 0 {
                    unsafe {
                        table_window::with_static_entry(self.address(), index, |entry| {
                            entry.compare_replace(value, 0)
                        })
                    }?;
                }
            }
            Ok(())
        })();
        // Even an interrupted clear completes its actual ASID invalidation
        // before reporting the error; callers preserve debt and fail closed.
        invalidate_user_asid(self.asid());
        result
    }
}

/// Opt-in write-protection migration for the remaining static control tables
/// (F03 §2.2.1: no long-lived RW direct alias of a page-table page).
///
/// This is a CANDIDATE mechanism. It is compiled only under the explicit
/// `v0303-control-table-trial` feature; the default build closure is unchanged.
/// It seals the runtime-immutable bootstrap control pages and provides the
/// exact-purpose geometry plus protected-edit path for the `role_loader` fixed
/// control tables. It grants no FrameMeta, allocation or reclamation authority.
///
/// Scope boundary (registered, not silently resolved): the RAM-mapping L3 array
/// (`ram_l3`) and the KASLR mirror L3 are deliberately NOT sealed live here,
/// because every `PageAliases::write`/`direct_leaf` PTE store is itself a write
/// into `ram_l3`. The geometry, protected-edit path and one-shot seal candidate
/// for `ram_l3` are provided below (`ram_mapping_pages`/`ram_mapping_entry`/
/// `with_ram_mapping_entry`/`seal_ram_mapping_with_anchors`), but enabling the
/// seal first requires migrating every runtime PTE writer (in
/// `kernel_address.rs`/`role_loader.rs`/`task_vm.rs`, outside this work package)
/// onto the protected window. The KASLR mirror L3 stays blocked on that same
/// PTE-write path. Likewise the `role_loader` table *content* writes must be
/// migrated to `with_role_root_entry` before `role_pages` may be sealed live.
#[cfg(feature = "v0303-control-table-trial")]
// Candidate mechanism awaiting the post-boot CPU0 call-site wiring and the
// role_loader/kernel_address/task_vm PTE-write-path migration (outside WP-05).
#[allow(dead_code)]
pub(super) mod control {
    use super::*;
    use cyxia_platform_virt::{KERNEL_POOL_END, RAM_BASE, RAM_MIB, USER_RAM_END};

    /// low_l1, identity_l2, identity_l3, dev_l2, ram_l2. These bootstrap pages
    /// are fully encoded before MMU enablement and have no runtime writer:
    /// low_l1/identity_* are retired when TTBR0 switches to `empty_l1`, and
    /// dev_l2/ram_l2 are immutable after boot. `ram_l3` is excluded (see above).
    const BOOT_PAGES: usize = 5;
    const ROLE_TABLE_PAGES: usize = 3;
    /// Direct-map L3 array page count. Bound to the same platform constant the
    /// boot template uses (`ram_table_count = RAM_MIB / 2` in `arch/aarch64/
    /// mod.rs`); each L3 page maps 2 MiB of the high RAM alias. The compile-time
    /// cross-checks bind this candidate to the exact boot reservation geometry.
    const RAM_L3_PAGES: usize = (RAM_MIB / 2) as usize;
    const _: () = assert!(RAM_MIB % 2 == 0);
    const _: () = assert!(
        RAM_L3_PAGES as u64 * 2 * 1024 * 1024 == USER_RAM_END - RAM_BASE,
        "ram_l3 candidate geometry diverges from the boot direct-map span"
    );

    /// Exported boot-linker anchors. The remaining control pages are derived at
    /// the fixed `entry.S` layout offsets and re-validated, never assumed.
    #[derive(Clone, Copy)]
    pub(in super::super) struct BootAnchors {
        pub(in super::super) low_l1: u64,
        pub(in super::super) ram_l3: u64,
        pub(in super::super) ro_end: u64,
    }

    impl BootAnchors {
        /// Production constructor reading the fixed boot reservation symbols.
        /// Host evidence supplies explicit anchors instead (linker selection is
        /// a seam); this constructor is compile-proven for the native target.
        pub(in super::super) fn from_linker() -> Self {
            unsafe extern "C" {
                static low_l1: u8;
                static ram_l3: u8;
                static __window_tables_ro_end: u8;
            }
            Self {
                low_l1: core::ptr::addr_of!(low_l1) as u64,
                ram_l3: core::ptr::addr_of!(ram_l3) as u64,
                ro_end: core::ptr::addr_of!(__window_tables_ro_end) as u64,
            }
        }
    }

    /// Every sealed page must be a complete, aligned, distinct page inside the
    /// static boot reservation, below the ordinary pool. A physical address or
    /// range alone is never authority; the caller binds the exact boot purpose.
    fn validate_static_pages(pages: &[u64]) -> Result<(), SvcError> {
        for (index, &page) in pages.iter().enumerate() {
            if !page.is_multiple_of(PAGE as u64)
                || !(RAM_BASE..KERNEL_POOL_END).contains(&page)
                || page
                    .checked_add(PAGE as u64)
                    .is_none_or(|end| end > KERNEL_POOL_END)
                || pages[..index].contains(&page)
            {
                return Err(SvcError::Unauthorized);
            }
        }
        Ok(())
    }

    /// Derive and validate the five runtime-immutable bootstrap control pages.
    pub(in super::super) fn boot_pages(anchors: BootAnchors) -> Result<[u64; BOOT_PAGES], SvcError> {
        let BootAnchors {
            low_l1,
            ram_l3,
            ro_end,
        } = anchors;
        let identity_l2 = low_l1.checked_add(PAGE as u64).ok_or(SvcError::Invalid)?;
        let identity_l3 = low_l1
            .checked_add(2 * PAGE as u64)
            .ok_or(SvcError::Invalid)?;
        let dev_l2 = ram_l3
            .checked_sub(2 * PAGE as u64)
            .ok_or(SvcError::Invalid)?;
        let ram_l2 = ram_l3.checked_sub(PAGE as u64).ok_or(SvcError::Invalid)?;
        // The device table sits exactly at the end of the boot RO window range;
        // this cross-check binds the derived layout to the exported reservation.
        if dev_l2 != ro_end {
            return Err(SvcError::Unauthorized);
        }
        let pages = [low_l1, identity_l2, identity_l3, dev_l2, ram_l2];
        validate_static_pages(&pages)?;
        Ok(pages)
    }

    /// One-way break -> broadcast invalidate -> make RO -> broadcast invalidate
    /// for a validated static control-page set. The RW preflight is also the
    /// one-shot guard: an already-sealed (RO) set fails preflight without
    /// touching any alias. All aliases are preflighted and all RO descriptors
    /// computed before the first write, so a rejected seal leaves no partial
    /// state. A post-publish mismatch returns `Stale`; the caller retains the
    /// obligation and fails closed (panic/fatal is fail-stop, not rollback).
    pub(in super::super) fn seal_pages<const N: usize>(pages: &[u64; N]) -> Result<(), SvcError> {
        validate_static_pages(pages)?;
        let mut readonly = [0u64; N];
        for (index, &page) in pages.iter().enumerate() {
            // SAFETY: the caller binds these exact permanent boot/control pages
            // and excludes concurrent alias writers; both aliases must match.
            if unsafe { PageAliases::for_page(page).read() } != Some(descriptor(page, true)?) {
                return Err(SvcError::Unauthorized);
            }
            readonly[index] = descriptor(page, false)?;
        }
        for &page in pages.iter() {
            // SAFETY: preflighted above; break every alias before any make.
            unsafe { PageAliases::for_page(page).write(0) };
        }
        tlbi();
        for (&page, value) in pages.iter().zip(readonly) {
            // SAFETY: the break completed its broadcast invalidation.
            unsafe { PageAliases::for_page(page).write(value) };
        }
        tlbi();
        for &page in pages.iter() {
            // SAFETY: bounded read of the just-published RO alias pair.
            if unsafe { PageAliases::for_page(page).read() } != Some(descriptor(page, false)?) {
                return Err(SvcError::Stale);
            }
        }
        Ok(())
    }

    /// CPU0-only one-shot seal of the bootstrap control pages from explicit
    /// anchors. Host evidence calls this directly; production uses `BootSeal`.
    pub(in super::super) fn seal_boot_with_anchors(anchors: BootAnchors) -> Result<(), SvcError> {
        if cpu::registered_slot() != Some(0) {
            return Err(SvcError::Unauthorized);
        }
        let pages = boot_pages(anchors)?;
        seal_pages(&pages)
    }

    /// Production entry: seal the runtime-immutable bootstrap control tables.
    /// The recommended call site is the post-boot CPU0 control init (outside
    /// this work package's write surface); until wired it is a compile-proven
    /// candidate and does not alter any default or existing trial closure.
    pub(in super::super) struct BootSeal;

    impl BootSeal {
        pub(in super::super) fn seal() -> Result<(), SvcError> {
            seal_boot_with_anchors(BootAnchors::from_linker())
        }
    }

    /// Derive the three fixed control pages (root/mid/leaf) of one `role_loader`
    /// role from the exact `TABLES` base. The whole array must stay inside the
    /// static boot reservation. This is the identity contract the migrated
    /// `role_loader` write path will use; it grants no ownership by itself.
    pub(in super::super) fn role_table_pages(
        tables_pa: u64,
        role: usize,
        roles: usize,
    ) -> Result<[u64; ROLE_TABLE_PAGES], SvcError> {
        if roles == 0 || role >= roles || !tables_pa.is_multiple_of(PAGE as u64) {
            return Err(SvcError::Invalid);
        }
        let array_bytes = (roles as u64)
            .checked_mul(ROLE_TABLE_PAGES as u64 * PAGE as u64)
            .ok_or(SvcError::Invalid)?;
        let array_end = tables_pa.checked_add(array_bytes).ok_or(SvcError::Invalid)?;
        if !(RAM_BASE..KERNEL_POOL_END).contains(&tables_pa) || array_end > KERNEL_POOL_END {
            return Err(SvcError::Unauthorized);
        }
        let base = tables_pa
            .checked_add((role as u64) * (ROLE_TABLE_PAGES as u64 * PAGE as u64))
            .ok_or(SvcError::Invalid)?;
        let pages = [
            base,
            base + PAGE as u64,
            base + 2 * PAGE as u64,
        ];
        validate_static_pages(&pages)?;
        Ok(pages)
    }

    /// Protected single-descriptor edit of one `role_loader` role root through
    /// the existing static write window. This is the migration target for the
    /// loader's direct root writes; the caller must hold the exact static
    /// control-table authority and quiescence (no concurrent stage/restart).
    ///
    /// # Safety
    /// The caller proves the exact `role_loader::TABLES` base, role index and
    /// live quiescent generation, excludes every concurrent table/alias writer,
    /// and retains that authority until this returns. The callback obeys the
    /// `table_window::with_static_entry` contract (no reentry, EL0, blocking or
    /// untrusted code); every returning path revokes the window.
    pub(in super::super) unsafe fn with_role_root_entry<R>(
        tables_pa: u64,
        role: usize,
        roles: usize,
        index: usize,
        operation: impl FnOnce(&mut Entry<'_>) -> Result<R, SvcError>,
    ) -> Result<R, SvcError> {
        let pages = role_table_pages(tables_pa, role, roles)?;
        // SAFETY: the caller holds the strict static control-table authority
        // for this exact role root; the window borrows one bounded descriptor.
        unsafe { table_window::with_static_entry(pages[0], index, operation) }
    }

    /// Derive and validate the complete direct-map L3 array (`ram_l3`). The
    /// array starts at the exported `ram_l3` anchor and spans exactly the boot
    /// `ram_table_count` pages; every page must stay inside the static boot
    /// reservation below the ordinary pool. A range alone is never authority.
    pub(in super::super) fn ram_mapping_pages(
        anchors: BootAnchors,
    ) -> Result<[u64; RAM_L3_PAGES], SvcError> {
        let mut pages = [0u64; RAM_L3_PAGES];
        for (index, slot) in pages.iter_mut().enumerate() {
            *slot = anchors
                .ram_l3
                .checked_add(index as u64 * PAGE as u64)
                .ok_or(SvcError::Invalid)?;
        }
        validate_static_pages(&pages)?;
        Ok(pages)
    }

    /// Exact direct-map L3 page and descriptor index for one RAM page. This is
    /// the identity contract the migrated `direct_leaf`/`PageAliases::write`
    /// PTE stores will use; it grants no ownership by itself. The derived page
    /// is re-bound to the validated `ram_l3` array, never assumed from the PA.
    pub(in super::super) fn ram_mapping_entry(
        anchors: BootAnchors,
        physical: u64,
    ) -> Result<(u64, usize), SvcError> {
        if !physical.is_multiple_of(PAGE as u64)
            || !(RAM_BASE..USER_RAM_END).contains(&physical)
        {
            return Err(SvcError::Invalid);
        }
        let entry = ((physical - RAM_BASE) / PAGE as u64) as usize;
        let page = anchors
            .ram_l3
            .checked_add((entry / ENTRIES) as u64 * PAGE as u64)
            .ok_or(SvcError::Invalid)?;
        let array_end = anchors
            .ram_l3
            .checked_add(RAM_L3_PAGES as u64 * PAGE as u64)
            .ok_or(SvcError::Invalid)?;
        if !(anchors.ram_l3..array_end).contains(&page) {
            return Err(SvcError::Unauthorized);
        }
        Ok((page, entry % ENTRIES))
    }

    /// Protected single-PTE edit of the direct-map (RAM-mapping) L3 through the
    /// existing static write window. This is the migration target for the
    /// `direct_leaf` PTE stores; it is only valid AFTER `seal_ram_mapping` made
    /// the array RO (the static window requires RO/NX aliases). The caller must
    /// hold the exact static control-table authority and quiescence.
    ///
    /// # Safety
    /// The caller proves the exact `ram_l3` boot anchor and that the array is
    /// already sealed, excludes every concurrent table/alias writer, and retains
    /// that authority until this returns. The callback obeys the
    /// `table_window::with_static_entry` contract (no reentry, EL0, blocking or
    /// untrusted code); every returning path revokes the window.
    pub(in super::super) unsafe fn with_ram_mapping_entry<R>(
        anchors: BootAnchors,
        physical: u64,
        operation: impl FnOnce(&mut Entry<'_>) -> Result<R, SvcError>,
    ) -> Result<R, SvcError> {
        let (page, index) = ram_mapping_entry(anchors, physical)?;
        // SAFETY: the caller holds the strict static control-table authority
        // for this exact sealed direct-map L3 page; one bounded descriptor.
        unsafe { table_window::with_static_entry(page, index, operation) }
    }

    /// CPU0-only one-shot seal of the direct-map L3 array.
    ///
    /// ORDERING CONTRACT (registered, not silently resolved): this must be the
    /// LAST direct-alias PTE write of the boot. Every runtime PTE writer
    /// (`kernel_address::PageAliases::write`, `role_loader`, `task_vm`
    /// commit/reclaim/seal, `fixed_tables` staging) must already be migrated to
    /// `with_ram_mapping_entry`/`with_role_root_entry` before this is enabled,
    /// because each such store is itself a write into `ram_l3`. Those call sites
    /// are outside WP-05's write surface, so this stays an unwired compile-proven
    /// candidate; no default or existing trial closure calls it. The KASLR
    /// mirror L3 is excluded until that same PTE-write path is migrated.
    pub(in super::super) fn seal_ram_mapping_with_anchors(
        anchors: BootAnchors,
    ) -> Result<(), SvcError> {
        if cpu::registered_slot() != Some(0) {
            return Err(SvcError::Unauthorized);
        }
        let pages = ram_mapping_pages(anchors)?;
        seal_pages(&pages)
    }
}

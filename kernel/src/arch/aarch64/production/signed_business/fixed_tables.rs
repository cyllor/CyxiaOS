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
    if binding.epoch == 0
        || binding.epoch == CLOSED
        || binding.actor.generation == 0
        || !(1..=BUSINESS_CORES).contains(&binding.slot)
    {
        return false;
    }
    for index in 0..BUSINESS_CORES {
        if storage == backing(index) {
            let slot = index + 1;
            return binding.slot == slot
                && binding.actor.id == BUSINESS_THREAD_ID_BASE + slot as u64
                && binding.actor.generation == binding.epoch
                && binding.asid == 0xB0 + slot as u8;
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
        let allowed = match cpu::registered_slot() {
            // Admission close does not discard CPU0's existing cleanup debt.
            Some(0) => published == 0 && (epoch == 0 || epoch == CLOSED),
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

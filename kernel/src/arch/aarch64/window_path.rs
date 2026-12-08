//! Exact boot-owned TTBR1 path shared by the copy and table-edit windows.
//!
//! The root and middle table keep only read-only, execute-never RAM aliases.
//! The leaf control table still has an exact writable, execute-never alias:
//! closing that last editing authority requires a separate maintenance path.
//! This validator observes that boundary; it does not manufacture frame or
//! table ownership, and it must not be treated as proof that every table is RO.

use core::ptr;
use cyxia_arch_aarch64::mmu;
use cyxia_contracts::{PagePermissions, PhysAddr};
use cyxia_kernel_core::security::{Error, memory::PAGE_SIZE};
use cyxia_platform_virt::{KERNEL_POOL_END, RAM_BASE};

use super::kernel_address::PageAliases;

pub(super) const COPY_SLOT: usize = 0;
pub(super) const TABLE_SLOT: usize = 1;
const ROOT_INDEX: usize = 258;
const MIDDLE_INDEX: usize = 0;
const ENTRIES: usize = PAGE_SIZE as usize / core::mem::size_of::<u64>();
const _: () = {
    assert!(PAGE_SIZE == 4096 && ENTRIES == 512);
    assert!(COPY_SLOT != TABLE_SLOT && TABLE_SLOT < ENTRIES);
    assert!(RAM_BASE.is_multiple_of(PAGE_SIZE));
    assert!(KERNEL_POOL_END.is_multiple_of(PAGE_SIZE));
    assert!(KERNEL_POOL_END < 1 << 48);
};

unsafe extern "C" {
    static high_l1: u8;
    static __copy_window_l2: u8;
    static __copy_window_l3: u8;
    #[cfg(any(cyxia_business_package, cyxia_file_owner_package))]
    static __copy_secondary_l1: u8;
    #[cfg(any(cyxia_business_package, cyxia_file_owner_package))]
    static __copy_secondary_l2: u8;
    #[cfg(any(cyxia_business_package, cyxia_file_owner_package))]
    static __copy_secondary_l3: u8;
}

#[derive(Clone, Copy)]
pub(super) struct Path {
    root: u64,
    middle: u64,
    leaf: u64,
}

pub(super) fn for_cpu(slot: usize) -> Option<Path> {
    let (root, middle, leaf) = match slot {
        0 => (
            ptr::addr_of!(high_l1) as u64,
            ptr::addr_of!(__copy_window_l2) as u64,
            ptr::addr_of!(__copy_window_l3) as u64,
        ),
        #[cfg(any(cyxia_business_package, cyxia_file_owner_package))]
        1..=super::SECONDARY_COPY_WINDOWS => {
            let offset = (slot as u64 - 1) * PAGE_SIZE;
            (
                ptr::addr_of!(__copy_secondary_l1) as u64 + offset,
                ptr::addr_of!(__copy_secondary_l2) as u64 + offset,
                ptr::addr_of!(__copy_secondary_l3) as u64 + offset,
            )
        }
        _ => return None,
    };
    Some(Path { root, middle, leaf })
}

impl Path {
    pub(super) fn root(self) -> u64 {
        self.root
    }

    fn validate_pages(self) -> Result<(), Error> {
        if [self.root, self.middle, self.leaf].into_iter().any(|page| {
            !page.is_multiple_of(PAGE_SIZE) || !(RAM_BASE..KERNEL_POOL_END).contains(&page)
        }) || self.root == self.middle
            || self.root == self.leaf
            || self.middle == self.leaf
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn validate_aliases(self, aliases: [Option<u64>; 3]) -> Result<(), Error> {
        self.validate_pages()?;
        for ((physical, write), observed) in
            [(self.root, false), (self.middle, false), (self.leaf, true)]
                .into_iter()
                .zip(aliases)
        {
            let permissions = PagePermissions::new(write, false).map_err(|_| Error::Invalid)?;
            let expected =
                mmu::encode_leaf(PhysAddr(physical), permissions, mmu::MemoryAttr::Normal)
                    .map_err(|_| Error::Invalid)?;
            if observed != Some(expected) {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }

    fn validate_links(self, root_word: u64, middle_word: u64) -> Result<(), Error> {
        self.validate_pages()?;
        if root_word != (self.middle | 3) || middle_word != (self.leaf | 3) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Return a descriptor address without opening a window or granting a
    /// lease. The caller may dereference it only after validating this path.
    pub(super) fn entry(self, index: usize) -> Result<*mut u64, Error> {
        self.validate_pages()?;
        if index >= ENTRIES {
            return Err(Error::Invalid);
        }
        Ok(ptr::without_provenance_mut(
            (super::HIGH + self.leaf + index as u64 * 8) as usize,
        ))
    }

    /// # Safety
    /// The caller selected this CPU's boot-pinned path, checked the current
    /// TTBR0 empty root and exact TTBR1 with kernel ASID 0, and masks DAIF.
    /// No concurrent writer may change its parent links or supported aliases.
    /// The local CPU alone owns the mutable leaf descriptors. The boot RAM
    /// alias tables themselves remain mapped and stable during these reads.
    pub(super) unsafe fn validate(self) -> Result<(), Error> {
        self.validate_pages()?;
        // Validate every supported alias before reading the control pages.
        // PageAliases also rejects a mismatching relocated-image alias.
        self.validate_aliases(unsafe {
            [
                PageAliases::for_page(self.root).read(),
                PageAliases::for_page(self.middle).read(),
                PageAliases::for_page(self.leaf).read(),
            ]
        })?;
        let root = ptr::without_provenance::<u64>((super::HIGH + self.root) as usize);
        let middle = ptr::without_provenance::<u64>((super::HIGH + self.middle) as usize);
        // SAFETY: both complete boot-pinned pages have exact readable RO/NX
        // aliases, and these fixed indices fit a single translation table.
        self.validate_links(unsafe { root.add(ROOT_INDEX).read_volatile() }, unsafe {
            middle.add(MIDDLE_INDEX).read_volatile()
        })
    }
}

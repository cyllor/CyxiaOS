//! Exact boot-owned normal, bridge and maintenance translation paths.
//!
//! Every control page has only RO/NX ordinary aliases. The maintenance root
//! alone adds one non-global RW/NX alias of this CPU's normal window leaf.
//! Its root and ancestors are themselves read-only and never self-mapped.

use core::ptr;
use cyxia_arch_aarch64::mmu;
use cyxia_contracts::{PagePermissions, PhysAddr};
use cyxia_kernel_core::security::{Error, memory::PAGE_SIZE};
use cyxia_platform_virt::{KERNEL_POOL_END, RAM_BASE};

use super::kernel_address::PageAliases;

pub(super) const COPY_SLOT: usize = 0;
pub(super) const TABLE_SLOT: usize = 1;
pub(super) const MAINTENANCE_VA: u64 = super::HIGH + 0xc000_0000;
const ROOT_INDEX: usize = 258;
const MAINTENANCE_ROOT_INDEX: usize = 259;
const MIDDLE_INDEX: usize = 0;
const ENTRIES: usize = PAGE_SIZE as usize / core::mem::size_of::<u64>();
// After the short prefixes the common root spans each have 252 words,
// and each child has 504. Keep whole groups on both sides of the links.
const ROOT_START: usize = 6;
const ROOT_GROUP: usize = 12;
const CHILD_START: usize = 8;
const CHILD_GROUP: usize = 56;
const NON_GLOBAL: u64 = 1 << 11;
#[cfg(any(cyxia_business_package, cyxia_file_owner_package))]
const MAINTENANCE_WINDOWS: usize = super::SECONDARY_COPY_WINDOWS + 1;
#[cfg(not(any(cyxia_business_package, cyxia_file_owner_package)))]
const MAINTENANCE_WINDOWS: usize = 1;
const _: () = {
    assert!(PAGE_SIZE == 4096 && ENTRIES == 512);
    assert!(super::HIGH.is_multiple_of(PAGE_SIZE));
    assert!(super::HIGH <= u64::MAX - KERNEL_POOL_END);
    assert!(core::mem::size_of::<u128>() == 2 * core::mem::size_of::<u64>());
    assert!(core::mem::align_of::<u128>() <= 16);
    assert!(COPY_SLOT == 0 && TABLE_SLOT == 1);
    assert!(TABLE_SLOT < ROOT_INDEX && MAINTENANCE_ROOT_INDEX == ROOT_INDEX + 1);
    assert!(MAINTENANCE_ROOT_INDEX < ENTRIES);
    assert!((TABLE_SLOT + 1).is_multiple_of(2));
    assert!((MAINTENANCE_ROOT_INDEX + 1).is_multiple_of(2));
    assert!(TABLE_SLOT < ROOT_START && ROOT_START.is_multiple_of(2));
    assert!(TABLE_SLOT < CHILD_START && CHILD_START.is_multiple_of(2));
    assert!(ROOT_GROUP.is_multiple_of(2) && CHILD_GROUP.is_multiple_of(2));
    assert!((ROOT_INDEX - ROOT_START).is_multiple_of(ROOT_GROUP));
    assert!(ROOT_INDEX - ROOT_START == ENTRIES - (MAINTENANCE_ROOT_INDEX + 1));
    assert!((ENTRIES - CHILD_START).is_multiple_of(CHILD_GROUP));
    assert!(RAM_BASE.is_multiple_of(PAGE_SIZE));
    assert!(KERNEL_POOL_END.is_multiple_of(PAGE_SIZE));
    assert!(RAM_BASE < KERNEL_POOL_END);
    assert!(KERNEL_POOL_END < 1 << 48);
    assert!((MAINTENANCE_VA >> 30) & 511 == MAINTENANCE_ROOT_INDEX as u64);
    assert!((MAINTENANCE_VA >> 21) & 511 == 0);
    assert!((MAINTENANCE_VA >> 12) & 511 == 0);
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
    static __window_bridge_l1: u8;
    static __window_bridge_l1_end: u8;
    static __window_maintenance_l1: u8;
    static __window_maintenance_l1_end: u8;
    static __window_maintenance_l2: u8;
    static __window_maintenance_l2_end: u8;
    static __window_maintenance_l3: u8;
    static __window_maintenance_l3_end: u8;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Path {
    root: u64,
    middle: u64,
    leaf: u64,
    bridge: u64,
    maintenance: u64,
    maintenance_middle: u64,
    maintenance_leaf: u64,
}

/// The seven boot addresses and the descriptors they must have for this
/// lease. Never retain an observed descriptor or an authorization result.
pub(super) struct CheckedGeometry {
    path: Path,
    leaf: *const u64,
    expected_aliases: [u64; 7],
    expected_edit_leaf: u64,
}

/// A single observation of the live words after a full path check. This
/// neither caches their values nor grants access across a transition.
pub(super) struct CheckedSlots(*const u64);

impl CheckedSlots {
    /// # Safety
    /// Consume immediately in the same masked, pinned normal context, with
    /// no intervening exchange or callback since `CheckedGeometry::checked_slots`.
    pub(super) unsafe fn matches(self, index: usize, expected: u64) -> bool {
        if index > TABLE_SLOT {
            return false;
        }
        // SAFETY: COPY_SLOT and TABLE_SLOT are exactly 0 and 1. Both words
        // are within the just-validated leaf; observe them independently.
        unsafe {
            self.0.wrapping_add(index).read_volatile() == expected
                && self.0.wrapping_add(index ^ 1).read_volatile() == 0
        }
    }
}

// Both PAN preflight and the complete path lookup must use the same
// boot-owned normal root for this registered CPU.
fn normal_pages(slot: usize) -> Option<(u64, u64, u64)> {
    Some(match slot {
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
    })
}

/// Only an expected TTBR1 value. The maintenance owner independently
/// obtains and validates the full path before publishing any descriptor.
pub(super) fn root_for_cpu(slot: usize) -> Option<u64> {
    normal_pages(slot).map(|(root, _, _)| root)
}

pub(super) fn for_cpu(slot: usize) -> Option<Path> {
    let (root, middle, leaf) = normal_pages(slot)?;
    let arrays = [
        (
            ptr::addr_of!(__window_bridge_l1) as u64,
            ptr::addr_of!(__window_bridge_l1_end) as u64,
        ),
        (
            ptr::addr_of!(__window_maintenance_l1) as u64,
            ptr::addr_of!(__window_maintenance_l1_end) as u64,
        ),
        (
            ptr::addr_of!(__window_maintenance_l2) as u64,
            ptr::addr_of!(__window_maintenance_l2_end) as u64,
        ),
        (
            ptr::addr_of!(__window_maintenance_l3) as u64,
            ptr::addr_of!(__window_maintenance_l3_end) as u64,
        ),
    ];
    if arrays.iter().any(|&(start, end)| {
        !start.is_multiple_of(PAGE_SIZE)
            || end.checked_sub(start) != Some(MAINTENANCE_WINDOWS as u64 * PAGE_SIZE)
    }) {
        return None;
    }
    let offset = slot as u64 * PAGE_SIZE;
    Some(Path {
        root,
        middle,
        leaf,
        bridge: arrays[0].0 + offset,
        maintenance: arrays[1].0 + offset,
        maintenance_middle: arrays[2].0 + offset,
        maintenance_leaf: arrays[3].0 + offset,
    })
}

impl Path {
    pub(super) fn root(self) -> u64 {
        self.root
    }
    pub(super) fn bridge(self) -> u64 {
        self.bridge
    }
    pub(super) fn maintenance(self) -> u64 {
        self.maintenance
    }

    fn pages(self) -> [u64; 7] {
        [
            self.root,
            self.middle,
            self.leaf,
            self.bridge,
            self.maintenance,
            self.maintenance_middle,
            self.maintenance_leaf,
        ]
    }

    fn validate_pages(self) -> Result<(), Error> {
        let pages = self.pages();
        // Check all seven extents and all 21 pairs before accessing any
        // alias. Comparing the start to the last valid page avoids adding
        // PAGE_SIZE to a potentially invalid physical address.
        let mut invalid = false;
        for (index, &page) in pages.iter().enumerate() {
            invalid |= !page.is_multiple_of(PAGE_SIZE);
            invalid |= !(RAM_BASE..=KERNEL_POOL_END - PAGE_SIZE).contains(&page);
            for &prior in &pages[..index] {
                invalid |= prior == page;
            }
        }
        if invalid {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    }

    fn validate_links(self, root_word: u64, middle_word: u64) -> Result<(), Error> {
        if root_word != (self.middle | 3) || middle_word != (self.leaf | 3) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn validate_root_words(
        self,
        index: usize,
        normal: u64,
        bridge: u64,
        maintenance: u64,
    ) -> Result<(), Error> {
        let valid = match index {
            ROOT_INDEX => normal == (self.middle | 3) && bridge == 0 && maintenance == 0,
            MAINTENANCE_ROOT_INDEX => {
                normal == 0 && bridge == 0 && maintenance == (self.maintenance_middle | 3)
            }
            0..ENTRIES => normal == bridge && normal == maintenance,
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// Read-only access to a normal control descriptor. This pointer grants
    /// neither a writable alias nor permission to switch translation roots.
    pub(super) fn entry(self, index: usize) -> Result<*const u64, Error> {
        self.validate_pages()?;
        if index >= ENTRIES {
            return Err(Error::Invalid);
        }
        Ok(ptr::without_provenance(
            (super::HIGH + self.leaf + index as u64 * 8) as usize,
        ))
    }

    pub(super) fn checked_geometry(self) -> Result<CheckedGeometry, Error> {
        // entry checks bounds, alignment and all 21 pairs before any
        // dereference. The immutable addresses cannot change in a lease.
        let leaf = self.entry(COPY_SLOT)?;
        let ro = PagePermissions::new(false, false).map_err(|_| Error::Invalid)?;
        let rw = PagePermissions::new(true, false).map_err(|_| Error::Invalid)?;
        let descriptor = |physical, permissions| {
            mmu::encode_leaf(PhysAddr(physical), permissions, mmu::MemoryAttr::Normal)
                .map_err(|_| Error::Invalid)
        };
        let mut expected_aliases = [0; 7];
        for (expected, physical) in expected_aliases.iter_mut().zip(self.pages()) {
            *expected = descriptor(physical, ro)?;
        }
        Ok(CheckedGeometry {
            path: self,
            leaf,
            expected_aliases,
            expected_edit_leaf: descriptor(self.leaf, rw)? | NON_GLOBAL,
        })
    }

    #[cfg(test)]
    pub(super) unsafe fn validate(self) -> Result<(), Error> {
        // Exercise the same geometry and live checks in the host observers.
        unsafe { self.checked_geometry()?.checked_slots() }.map(drop)
    }
}

impl CheckedGeometry {
    pub(super) fn path(&self) -> Path {
        self.path
    }

    /// # Safety
    /// The caller selected the registered CPU's normal boot root, checked an
    /// empty TTBR0 and kernel ASID/CnP zero, and masked DAIF. The static control
    /// pages and all common RAM/device/KASLR subtrees remain pinned and owned.
    /// Only this CPU may edit its two normal leaf slots via the maintenance
    /// round trip. No shared ancestor or ordinary alias writer may race here.
    /// Consume the result before any exchange or callback.
    #[cfg_attr(
        all(target_arch = "aarch64", not(debug_assertions)),
        unsafe(link_section = ".text.window_scan")
    )]
    #[inline(never)]
    pub(super) unsafe fn checked_slots(&self) -> Result<CheckedSlots, Error> {
        let path = self.path;
        let leaf = self.leaf;
        let mut aliases_match = true;
        for (&physical, &expected) in path.pages().iter().zip(&self.expected_aliases) {
            // SAFETY: all extents were checked before the first load. Read
            // both live aliases again, including after the callback.
            let observed = unsafe { PageAliases::for_page(physical).read() };
            aliases_match &= observed == Some(expected);
        }
        if !aliases_match {
            return Err(Error::Unauthorized);
        }
        let pointer = |physical| ptr::without_provenance::<u64>((super::HIGH + physical) as usize);
        let root = pointer(path.root);
        let middle = pointer(path.middle);
        let bridge = pointer(path.bridge);
        let maintenance = pointer(path.maintenance);
        let maintenance_middle = pointer(path.maintenance_middle);
        let maintenance_leaf = pointer(path.maintenance_leaf);
        path.validate_links(
            unsafe { root.wrapping_add(ROOT_INDEX).read_volatile() },
            unsafe { middle.wrapping_add(MIDDLE_INDEX).read_volatile() },
        )?;
        // Only the roots have special links at 258/259. The four child
        // pages have a common all-zero suffix after the two live slots.
        for index in [COPY_SLOT, TABLE_SLOT, ROOT_INDEX, MAINTENANCE_ROOT_INDEX] {
            // SAFETY: all seven complete static pages have exact RO/NX aliases;
            // every index is bounded and all supported mappings were checked.
            unsafe {
                path.validate_root_words(
                    index,
                    root.wrapping_add(index).read_volatile(),
                    bridge.wrapping_add(index).read_volatile(),
                    maintenance.wrapping_add(index).read_volatile(),
                )?;
                if index > TABLE_SLOT {
                    continue;
                }
                let normal_child = if index == 0 { path.leaf | 3 } else { 0 };
                let maintenance_child = if index == 0 {
                    path.maintenance_leaf | 3
                } else {
                    0
                };
                let maintenance_mapping = if index == 0 {
                    self.expected_edit_leaf
                } else {
                    0
                };
                if middle.wrapping_add(index).read_volatile() != normal_child
                    || maintenance_middle.wrapping_add(index).read_volatile() != maintenance_child
                    || maintenance_leaf.wrapping_add(index).read_volatile() != maintenance_mapping
                {
                    return Err(Error::Unauthorized);
                }
            }
        }
        // SAFETY: the bounds and group widths above ensure that every
        // range contains complete pairs without crossing a special link.
        // Every pair is 16-byte aligned, wholly inside a pinned Normal
        // page and comprises two initialized words. The owner excludes
        // writers across the scan. No atomic 128-bit access is required.
        let pair = |page: *const u64, index: usize| unsafe {
            page.wrapping_add(index).cast::<u128>().read_volatile()
        };
        let root_difference = move |index| {
            let normal = pair(root, index);
            (normal ^ pair(bridge, index)) | (normal ^ pair(maintenance, index))
        };
        // OR the differences at each position to prevent cancellation.
        // Peel two pairs so the same fixed group fits both root spans.
        let mut mismatch = 0u128;
        for index in (TABLE_SLOT + 1..ROOT_START).step_by(2) {
            mismatch |= root_difference(index);
        }
        // Share the unrolled loop across both 252-word spans. Carry
        // differences forward, never a previous validation result.
        #[inline(never)]
        #[cfg_attr(
            all(target_arch = "aarch64", not(debug_assertions)),
            unsafe(link_section = ".text.window_scan")
        )]
        fn scan_roots(
            first: usize,
            mut mismatch: u128,
            difference: impl Fn(usize) -> u128,
        ) -> u128 {
            for group in (0..ROOT_INDEX - ROOT_START).step_by(ROOT_GROUP) {
                for offset in (0..ROOT_GROUP).step_by(2) {
                    mismatch |= difference(first + group + offset);
                }
            }
            mismatch
        }
        mismatch = scan_roots(ROOT_START, mismatch, root_difference);
        mismatch = scan_roots(MAINTENANCE_ROOT_INDEX + 1, mismatch, root_difference);
        // Each child suffix includes 258/259. After the first three pairs,
        // nine groups of seven cache lines cover the rest through word 511.
        for page in [middle, maintenance_middle, maintenance_leaf, leaf] {
            for index in (TABLE_SLOT + 1..CHILD_START).step_by(2) {
                mismatch |= pair(page, index);
            }
            for first in (CHILD_START..ENTRIES).step_by(CHILD_GROUP) {
                for offset in (0..CHILD_GROUP).step_by(2) {
                    mismatch |= pair(page, first + offset);
                }
            }
        }
        if mismatch != 0 {
            return Err(Error::Unauthorized);
        }
        Ok(CheckedSlots(leaf))
    }
}

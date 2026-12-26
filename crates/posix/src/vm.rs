//! Bounded private user mappings, with no hardware or allocation-policy dependency.
//!
//! Each `Vm` describes process-local backing slots and one bounded user virtual window
//! (8 MiB normally, 16 MiB with `large-memory`, 48 MiB for the ARM
//! Wayland trial, 64 MiB with `full-os`, 80 MiB for Fusion Internet). The kernel
//! resolves each live slot to exclusively owned physical backing; the virtual
//! capacity does not reserve that much RAM. Slots are never physical addresses.
//! Allocations default to RW/NX;
//! per-page permissions may become NONE or R/NX. Immutable shared snapshots also
//! retain a permanent write ceiling. The kernel must enforce the metadata in PTEs;
//! permissions do not change physical ownership or grant accounting.
//!
//! The kernel owns the physical pages, generation checks, AI admission and publication:
//! 1. Validate an AI memory grant before calling `allocate`.
//! 2. Zero every returned physical slot before making any returned PTE user-accessible.
//! 3. On `unmap`, revoke all returned PTEs and complete TLB invalidation before clearing
//!    physical memory, releasing its grant, reusing slots or calling `allocate` again.
//! 4. Perform the same revocation before replacing this metadata when a process exits.
//!
//! Returned batches are snapshots, not generation-checked authority. The kernel must
//! serialize these operations with user execution and guard against stale receipts.
use crate::Errno;
pub mod cow;
mod free_ranges;
use free_ranges::FreeRanges;

#[cfg(not(feature = "large-memory"))]
pub const BASE: u64 = if cfg!(feature = "browser-wayland-session") {
    cyxia_contracts::user_layout::ImageProfile::FullOsV3
        .layout()
        .heap_base
} else {
    0x200000
};
#[cfg(all(feature = "large-memory", not(feature = "full-os")))]
pub const BASE: u64 = 0x04000000;
#[cfg(feature = "full-os")]
pub const BASE: u64 = cyxia_contracts::user_layout::ImageProfile::FullOsV3
    .layout()
    .heap_base;
// Fusion has room for eight additional 2 MiB translation tables per
// desktop process. Only the VA span grows. PAGE_COUNT still caps owned
// frames, grants, physical slot indices and the boot profile.
pub const VIRTUAL_PAGES: usize = PAGE_COUNT
    + if cfg!(feature = "fusion-chromium-internet") {
        4096
    } else {
        0
    };
const _: () = assert!(VIRTUAL_PAGES < u16::MAX as usize && VIRTUAL_PAGES.is_multiple_of(512));
pub const END: u64 = BASE + (VIRTUAL_PAGES * PAGE_SIZE) as u64;
pub const PAGE_SIZE: usize = 4096;
#[cfg(not(feature = "large-memory"))]
pub const PAGE_COUNT: usize = if cfg!(feature = "browser-wayland-session") {
    48 * 1024 * 1024 / PAGE_SIZE
} else {
    2048
};
#[cfg(all(feature = "large-memory", not(feature = "full-os")))]
pub const PAGE_COUNT: usize = 4096;
#[cfg(feature = "full-os")]
pub const PAGE_COUNT: usize = cyxia_contracts::user_layout::ImageProfile::FullOsV3
    .layout()
    .heap_pages;
const _: () = assert!(PAGE_COUNT < u16::MAX as usize && PAGE_COUNT.is_multiple_of(512));
const UNMAPPED: u16 = u16::MAX;
const SLOT_WORD_BITS: usize = u64::BITS as usize;
const SLOT_WORDS: usize = PAGE_COUNT / SLOT_WORD_BITS;

/// Validate an immutable-file snapshot and return the bytes in its mapped pages.
/// The caller zeroes whole pages before copying and applies the final permissions.
pub fn immutable_snapshot_bytes(
    file_len: usize,
    offset: u64,
    len: usize,
    protection: u8,
    shared: bool,
) -> Result<usize, Errno> {
    if len == 0 || !offset.is_multiple_of(PAGE_SIZE as u64) || protection > 3 {
        return Err(Errno::Inval);
    }
    if shared && protection & 2 != 0 {
        return Err(Errno::Access);
    }
    if protection == 2 {
        return Err(Errno::Inval);
    }
    let offset = usize::try_from(offset).map_err(|_| Errno::Inval)?;
    let rounded = len.checked_add(PAGE_SIZE - 1).ok_or(Errno::Inval)? & !(PAGE_SIZE - 1);
    let remaining = file_len
        .checked_sub(offset)
        .filter(|&n| n != 0)
        .ok_or(Errno::Inval)?;
    // The final partial file page is accessible and zero-padded. A complete
    // page beyond EOF would require SIGBUS support, so refuse it up front.
    let pages = rounded / PAGE_SIZE;
    if pages > remaining.div_ceil(PAGE_SIZE) {
        return Err(Errno::Inval);
    }
    if pages > PAGE_COUNT {
        return Err(Errno::Nomem);
    }
    Ok(remaining.min(rounded))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// One user page and the backing slot reserved exclusively for it.
pub struct Page {
    pub address: u64,
    pub slot: usize,
}

#[derive(Debug, PartialEq, Eq)]
/// Compact snapshot of a newly reserved or removed virtual range.
pub struct PageBatch {
    start: u64,
    count: usize,
    slots: [u16; PAGE_COUNT],
}

impl PageBatch {
    /// Reusable caller-owned output. Kernel callers keep this in pinned metadata
    /// rather than returning up to 32 KiB of slot indices through an exception stack.
    pub const fn new() -> Self {
        Self {
            start: 0,
            count: 0,
            slots: [UNMAPPED; PAGE_COUNT],
        }
    }

    pub const fn start(&self) -> u64 {
        self.start
    }

    pub const fn page_count(&self) -> usize {
        self.count
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = Page> + '_ {
        self.slots[..self.count]
            .iter()
            .enumerate()
            .map(|(i, slot)| Page {
                address: self.start + (i * PAGE_SIZE) as u64,
                slot: usize::from(*slot),
            })
    }
}

impl Default for PageBatch {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// One part of a fully validated user copy, contained in a single backing page.
pub struct Fragment {
    pub address: u64,
    pub slot: usize,
    pub offset: usize,
    pub len: usize,
}

/// Borrows the metadata so a validated range cannot be changed during iteration.
pub struct Fragments<'a> {
    vm: &'a Vm,
    next: u64,
    end: u64,
}

impl Iterator for Fragments<'_> {
    type Item = Fragment;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.end {
            return None;
        }
        let relative = (self.next - BASE) as usize;
        let offset = relative % PAGE_SIZE;
        let len = (self.end - self.next).min((PAGE_SIZE - offset) as u64) as usize;
        let fragment = Fragment {
            address: self.next,
            slot: usize::from(self.vm.slots[relative / PAGE_SIZE]),
            offset,
            len,
        };
        self.next += len as u64;
        Some(fragment)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = if self.next == self.end {
            0
        } else {
            ((self.end - 1 - BASE) / PAGE_SIZE as u64 - (self.next - BASE) / PAGE_SIZE as u64 + 1)
                as usize
        };
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for Fragments<'_> {}
impl core::iter::FusedIterator for Fragments<'_> {}

/// Metadata for one process's externally owned, exclusively backed live slots.
pub struct Vm {
    slots: [u16; VIRTUAL_PAGES],
    protections: [u8; VIRTUAL_PAGES],
    may_write: [bool; VIRTUAL_PAGES],
    physical_in_use: [u64; SLOT_WORDS],
    // All words below this cursor are full. Unmapping can reopen any word.
    first_free_word: usize,
    virtual_free: FreeRanges,
    used: usize,
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl Vm {
    pub const fn new() -> Self {
        Self {
            slots: [UNMAPPED; VIRTUAL_PAGES],
            protections: [0; VIRTUAL_PAGES],
            may_write: [false; VIRTUAL_PAGES],
            physical_in_use: [0; SLOT_WORDS],
            first_free_word: 0,
            virtual_free: FreeRanges::new(),
            used: 0,
        }
    }

    pub const fn used(&self) -> usize {
        self.used
    }

    pub const fn free(&self) -> usize {
        PAGE_COUNT - self.used
    }

    /// Largest contiguous unallocated virtual range, in pages. Physical free
    /// capacity alone cannot explain whether a contiguous mmap can succeed.
    pub fn largest_free_run(&self) -> usize {
        self.virtual_free.longest()
    }

    /// Atomically change already allocated pages to NONE (0), R (1), or RW (3).
    ///
    /// `start` must be page aligned, and the nonzero byte length covers its final
    /// partial page. Every covered page must be allocated; a hole leaves the entire
    /// range unchanged. A write upgrade touching any sealed page also leaves all
    /// pages unchanged. Execute permission is never supported. The caller must stop
    /// user execution, update its PTEs and finish TLB synchronization before resuming.
    pub fn protect(&mut self, start: u64, len_bytes: usize, protection: u8) -> Result<(), Errno> {
        if !matches!(protection, 0 | 1 | 3)
            || !start.is_multiple_of(PAGE_SIZE as u64)
            || len_bytes == 0
            || !(BASE..END).contains(&start)
        {
            return Err(Errno::Inval);
        }
        let length = u64::try_from(len_bytes).map_err(|_| Errno::Inval)?;
        let end = start.checked_add(length).ok_or(Errno::Inval)?;
        if end > END {
            return Err(Errno::Inval);
        }
        self.validate(start, len_bytes)?;
        let first = ((start - BASE) / PAGE_SIZE as u64) as usize;
        let last = ((end - 1 - BASE) / PAGE_SIZE as u64) as usize;
        if protection & 2 != 0 && self.may_write[first..=last].contains(&false) {
            return Err(Errno::Access);
        }
        self.protections[first..=last].fill(protection);
        Ok(())
    }

    /// Set pages read-only and permanently deny write upgrades until unmap.
    /// Validation is failure-atomic, including holes and the final partial page.
    /// The caller must apply read-only PTEs before resuming user execution.
    pub fn seal_readonly(&mut self, start: u64, len_bytes: usize) -> Result<(), Errno> {
        self.protect(start, len_bytes, 1)?;
        let first = ((start - BASE) / PAGE_SIZE as u64) as usize;
        let pages = len_bytes.div_ceil(PAGE_SIZE);
        self.may_write[first..first + pages].fill(false);
        Ok(())
    }

    /// Return the allocated page's permissions, even when its current value is NONE.
    pub fn permissions(&self, address: u64) -> Result<u8, Errno> {
        self.validate(address, 1)?;
        Ok(self.protections[((address - BASE) / PAGE_SIZE as u64) as usize])
    }

    /// Copy a forked range's access and permanent write-seal policy. Both VMs
    /// must already own independent backing at these virtual addresses. This
    /// changes metadata only; the owner must update its unpublished PTEs before
    /// the child can run. A hole in either range leaves all policy unchanged.
    pub fn inherit_protections(
        &mut self,
        source: &Self,
        start: u64,
        pages: usize,
    ) -> Result<(), Errno> {
        if !start.is_multiple_of(PAGE_SIZE as u64) || pages == 0 {
            return Err(Errno::Inval);
        }
        let bytes = pages.checked_mul(PAGE_SIZE).ok_or(Errno::Inval)?;
        self.validate(start, bytes)?;
        source.validate(start, bytes)?;
        let first = ((start - BASE) / PAGE_SIZE as u64) as usize;
        let range = first..first + pages;
        self.protections[range.clone()].copy_from_slice(&source.protections[range.clone()]);
        self.may_write[range.clone()].copy_from_slice(&source.may_write[range]);
        Ok(())
    }

    /// Check allocation and every page's permission before any user copy occurs.
    /// NONE denies both operations; R denies writing. Zero-length policy is left
    /// to the syscall adapter, as with `validate` and `fragments`.
    pub fn validate_access(&self, address: u64, len: usize, write: bool) -> Result<(), Errno> {
        self.validate(address, len)?;
        let first = ((address - BASE) / PAGE_SIZE as u64) as usize;
        // validate proved this addition cannot overflow and remains in the window.
        let last = ((address + len as u64 - 1 - BASE) / PAGE_SIZE as u64) as usize;
        let required = if write { 3 } else { 1 };
        if self.protections[first..=last]
            .iter()
            .any(|permission| permission & required != required)
        {
            return Err(Errno::Fault);
        }
        Ok(())
    }

    /// Reserve first-fit virtual pages using arbitrary free physical slots.
    ///
    /// Call only after external AI admission. Nothing becomes hardware-accessible
    /// here: the caller must zero the slots before publishing user page tables.
    /// An error leaves every mapping and capacity counter unchanged.
    pub fn allocate(&mut self, page_count: usize) -> Result<PageBatch, Errno> {
        let mut batch = PageBatch::new();
        self.allocate_into(page_count, &mut batch)?;
        Ok(batch)
    }

    /// Same transaction as `allocate`, using caller-owned scratch storage. On any
    /// error the output is empty, so a reused batch cannot expose stale receipts.
    pub fn allocate_into(&mut self, page_count: usize, batch: &mut PageBatch) -> Result<(), Errno> {
        batch.count = 0;
        batch.start = 0;
        if page_count == 0 {
            return Err(Errno::Inval);
        }
        if page_count > self.free() {
            return Err(Errno::Nomem);
        }
        let first = self
            .virtual_free
            .first_fit(&self.slots, page_count)
            .ok_or(Errno::Nomem)?;
        self.reserve_at(first, page_count, batch)
    }

    #[cfg(feature = "fusion-chromium-internet")]
    pub fn allocate_heap_into(&mut self, pages: usize, batch: &mut PageBatch) -> Result<(), Errno> {
        // Keep long-lived small allocations away from transient image buffers.
        // Both directions search the entire heap. No partition or extra grant.
        const LARGE: usize = (512 * 1024) / PAGE_SIZE;
        if pages < LARGE {
            return self.allocate_into(pages, batch);
        }
        batch.count = 0;
        batch.start = 0;
        if pages > self.free() {
            return Err(Errno::Nomem);
        }
        let first = self
            .virtual_free
            .last_fit(&self.slots, pages)
            .ok_or(Errno::Nomem)?;
        self.reserve_at(first, pages, batch)
    }

    /// Reserve an exact, previously unmapped virtual range for eager fork.
    /// This never replaces live mappings (it is not MAP_FIXED). Allocation and
    /// page-policy metadata remain unchanged on error; scratch is emptied.
    pub fn allocate_at_into(
        &mut self,
        start: u64,
        page_count: usize,
        batch: &mut PageBatch,
    ) -> Result<(), Errno> {
        batch.count = 0;
        batch.start = 0;
        if page_count == 0
            || !start.is_multiple_of(PAGE_SIZE as u64)
            || !(BASE..END).contains(&start)
        {
            return Err(Errno::Inval);
        }
        let first = ((start - BASE) / PAGE_SIZE as u64) as usize;
        if page_count > VIRTUAL_PAGES - first {
            return Err(Errno::Inval);
        }
        if self.slots[first..first + page_count]
            .iter()
            .any(|&s| s != UNMAPPED)
        {
            return Err(Errno::Busy);
        }
        if page_count > self.free() {
            return Err(Errno::Nomem);
        }
        self.reserve_at(first, page_count, batch)
    }

    fn reserve_at(
        &mut self,
        first: usize,
        page_count: usize,
        batch: &mut PageBatch,
    ) -> Result<(), Errno> {
        let mut selected = 0;
        'select: for (word, &in_use) in self
            .physical_in_use
            .iter()
            .enumerate()
            .skip(self.first_free_word)
        {
            let mut free = !in_use;
            while free != 0 {
                let slot = word * SLOT_WORD_BITS + free.trailing_zeros() as usize;
                batch.slots[selected] = slot as u16;
                selected += 1;
                if selected == page_count {
                    break 'select;
                }
                free &= free - 1;
            }
        }
        // Keep this method failure-atomic even if internal accounting changes later.
        if selected != page_count {
            return Err(Errno::Nomem);
        }
        self.slots[first..first + page_count].copy_from_slice(&batch.slots[..page_count]);
        self.protections[first..first + page_count].fill(3);
        self.may_write[first..first + page_count].fill(true);
        for &slot in &batch.slots[..page_count] {
            let slot = usize::from(slot);
            self.physical_in_use[slot / SLOT_WORD_BITS] |= 1 << (slot % SLOT_WORD_BITS);
        }
        let last_word = usize::from(batch.slots[page_count - 1]) / SLOT_WORD_BITS;
        self.first_free_word = last_word + usize::from(self.physical_in_use[last_word] == u64::MAX);
        self.virtual_free.refresh(&self.slots, first, page_count);
        self.used += page_count;
        batch.start = BASE + (first * PAGE_SIZE) as u64;
        batch.count = page_count;
        Ok(())
    }

    /// Remove a complete page range after validating every page, including holes.
    ///
    /// The result lists pages requiring hardware revocation. Metadata slots become
    /// available immediately, so the caller must complete PTE/TLB revocation and
    /// physical clearing before any new allocation or user execution. This method
    /// never clears memory or releases the caller's AI grant.
    pub fn unmap(&mut self, start: u64, page_count: usize) -> Result<PageBatch, Errno> {
        let mut batch = PageBatch::new();
        self.unmap_into(start, page_count, &mut batch)?;
        Ok(batch)
    }

    /// Caller-owned form of `unmap`; failure clears the output without changing
    /// any mapping. The same revocation and serialization contract applies.
    pub fn unmap_into(
        &mut self,
        start: u64,
        page_count: usize,
        batch: &mut PageBatch,
    ) -> Result<(), Errno> {
        batch.count = 0;
        batch.start = 0;
        if page_count == 0
            || page_count > PAGE_COUNT
            || !start.is_multiple_of(PAGE_SIZE as u64)
            || !(BASE..END).contains(&start)
        {
            return Err(Errno::Inval);
        }
        let first = ((start - BASE) / PAGE_SIZE as u64) as usize;
        if page_count > VIRTUAL_PAGES - first {
            return Err(Errno::Inval);
        }
        let range = first..first + page_count;
        if self.slots[range.clone()].contains(&UNMAPPED) {
            return Err(Errno::Fault);
        }
        batch.slots[..page_count].copy_from_slice(&self.slots[range.clone()]);
        self.slots[range.clone()].fill(UNMAPPED);
        self.protections[range.clone()].fill(0);
        self.may_write[range].fill(false);
        for &slot in &batch.slots[..page_count] {
            let slot = usize::from(slot);
            let word = slot / SLOT_WORD_BITS;
            self.physical_in_use[word] &= !(1 << (slot % SLOT_WORD_BITS));
            self.first_free_word = self.first_free_word.min(word);
        }
        self.virtual_free.refresh(&self.slots, first, page_count);
        self.used -= page_count;
        batch.start = start;
        batch.count = page_count;
        Ok(())
    }

    /// Validate allocation of a nonempty byte range, without checking permissions.
    ///
    /// Copies may start or end within a page. Unlike allocations and unmaps, their
    /// addresses do not need page alignment. Physical clearing/revocation may access
    /// NONE pages. User copy paths must additionally call `validate_access`.
    pub fn validate(&self, address: u64, len: usize) -> Result<(), Errno> {
        if len == 0 || !(BASE..END).contains(&address) {
            return Err(Errno::Fault);
        }
        let byte_count = u64::try_from(len).map_err(|_| Errno::Fault)?;
        let end = address.checked_add(byte_count).ok_or(Errno::Fault)?;
        if end > END {
            return Err(Errno::Fault);
        }
        let first = ((address - BASE) / PAGE_SIZE as u64) as usize;
        let last = ((end - 1 - BASE) / PAGE_SIZE as u64) as usize;
        if self.slots[first..=last].contains(&UNMAPPED) {
            return Err(Errno::Fault);
        }
        Ok(())
    }

    /// Validate allocation before exposing page-contained physical fragments.
    /// This deliberately permits NONE pages for physical maintenance; user copy
    /// paths must additionally call `validate_access` before obtaining fragments.
    pub fn fragments(&self, address: u64, len: usize) -> Result<Fragments<'_>, Errno> {
        self.validate(address, len)?;
        Ok(Fragments {
            vm: self,
            next: address,
            end: address + len as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn immutable_shared_pages_reject_write_upgrade_atomically() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        let middle = BASE + PAGE_SIZE as u64;
        vm.seal_readonly(middle, PAGE_SIZE).unwrap();
        assert_eq!(vm.validate_access(middle, 1, false), Ok(()));
        assert_eq!(vm.validate_access(middle, 1, true), Err(Errno::Fault));
        vm.protect(BASE, PAGE_SIZE, 0).unwrap();
        assert_eq!(vm.protect(BASE, 3 * PAGE_SIZE, 3), Err(Errno::Access));
        assert_eq!(vm.permissions(BASE), Ok(0));
        assert_eq!(vm.permissions(middle), Ok(1));
        assert_eq!(vm.permissions(middle + PAGE_SIZE as u64), Ok(3));
        vm.protect(middle, PAGE_SIZE, 0).unwrap();
        assert_eq!(vm.protect(middle, PAGE_SIZE, 3), Err(Errno::Access));
        assert_eq!(vm.permissions(middle), Ok(0));
        vm.protect(middle, PAGE_SIZE, 1).unwrap();
        assert_eq!(vm.validate_access(middle, 1, false), Ok(()));
    }

    #[test]
    fn immutable_seal_failure_preserves_writable_neighbors() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.unmap(BASE + PAGE_SIZE as u64, 1).unwrap();
        assert_eq!(vm.seal_readonly(BASE, 3 * PAGE_SIZE), Err(Errno::Fault));
        assert_eq!(vm.permissions(BASE), Ok(3));
        vm.protect(BASE, PAGE_SIZE, 0).unwrap();
        assert_eq!(vm.protect(BASE, PAGE_SIZE, 3), Ok(()));
        assert_eq!(vm.seal_readonly(BASE + 1, 1), Err(Errno::Inval));
        assert_eq!(vm.seal_readonly(BASE, 0), Err(Errno::Inval));
        assert_eq!(vm.seal_readonly(BASE, usize::MAX), Err(Errno::Inval));
    }

    #[test]
    fn immutable_seal_covers_partial_last_page_and_resets_on_reuse() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.seal_readonly(BASE, PAGE_SIZE + 1).unwrap();
        assert_eq!(
            vm.protect(BASE + PAGE_SIZE as u64, PAGE_SIZE, 3),
            Err(Errno::Access)
        );
        assert_eq!(vm.permissions(BASE + 2 * PAGE_SIZE as u64), Ok(3));
        vm.unmap(BASE, 2).unwrap();
        assert_eq!(vm.allocate(2).unwrap().start(), BASE);
        assert_eq!(vm.validate_access(BASE, 2 * PAGE_SIZE, true), Ok(()));
        vm.protect(BASE, 2 * PAGE_SIZE, 1).unwrap();
        assert_eq!(vm.protect(BASE, 2 * PAGE_SIZE, 3), Ok(()));
    }

    #[test]
    fn immutable_snapshot_includes_file_bytes_through_the_final_mapped_page() {
        for shared in [false, true] {
            assert_eq!(immutable_snapshot_bytes(9000, 0, 1, 1, shared), Ok(4096));
            assert_eq!(immutable_snapshot_bytes(9000, 4096, 1, 1, shared), Ok(4096));
            assert_eq!(immutable_snapshot_bytes(9000, 8192, 1, 1, shared), Ok(808));
            assert_eq!(
                immutable_snapshot_bytes(9000, 8192, 4096, 0, shared),
                Ok(808)
            );
            assert_eq!(immutable_snapshot_bytes(4096, 0, 4096, 1, shared), Ok(4096));
        }
        assert_eq!(
            immutable_snapshot_bytes(9000, 4096, 8192, 3, false),
            Ok(4904)
        );
    }

    #[test]
    fn immutable_snapshot_rejects_invalid_ranges_and_shared_writes() {
        for (size, offset, len) in [
            (9000, 0, 0),
            (9000, 1, 1),
            (0, 0, 1),
            (4096, 4096, 1),
            (9000, 12288, 1),
            (9000, 8192, 4097),
            (4096, 0, 4097),
            (9000, u64::MAX - 4095, 1),
            (9000, 0, usize::MAX),
        ] {
            assert_eq!(
                immutable_snapshot_bytes(size, offset, len, 1, true),
                Err(Errno::Inval)
            );
        }
        for protection in [2, 4, 5, 7, 255] {
            assert_eq!(
                immutable_snapshot_bytes(4096, 0, 1, protection, false),
                Err(Errno::Inval)
            );
        }
        assert_eq!(
            immutable_snapshot_bytes(4096, 0, 1, 3, true),
            Err(Errno::Access)
        );
        assert_eq!(
            immutable_snapshot_bytes(4096, 0, 1, 2, true),
            Err(Errno::Access)
        );
        assert_eq!(
            immutable_snapshot_bytes(usize::MAX, 0, PAGE_COUNT * PAGE_SIZE + 1, 1, true),
            Err(Errno::Nomem)
        );
    }

    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn fusion_virtual_headroom_never_creates_a_physical_grant() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        vm.allocate_heap_into(769, &mut batch).unwrap();
        let high = batch.start();
        assert!(high >= BASE + (PAGE_COUNT * PAGE_SIZE) as u64);
        vm.seal_readonly(high, 769 * PAGE_SIZE).unwrap();
        assert_eq!(vm.validate_access(END - 1, 1, true), Err(Errno::Fault));
        let mut child = Vm::new();
        child.allocate_at_into(high, 769, &mut batch).unwrap();
        child.inherit_protections(&vm, high, 769).unwrap();
        assert_eq!(child.protect(high, PAGE_SIZE, 3), Err(Errno::Access));
        vm.allocate_into(PAGE_COUNT - 769, &mut batch).unwrap();
        assert_eq!(vm.free(), 0);
        assert_eq!(vm.largest_free_run(), 4096);
        assert_eq!(vm.allocate_heap_into(128, &mut batch), Err(Errno::Nomem));
        assert_eq!(batch.page_count(), 0);
        vm.unmap_into(high, 769, &mut batch).unwrap();
        assert_eq!(vm.validate(high, 1), Err(Errno::Fault));
        vm.allocate_heap_into(769, &mut batch).unwrap();
        assert_eq!(batch.start(), high);
    }

    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn fusion_reverse_search_matches_a_linear_scan_through_fragmentation() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        for i in (0..VIRTUAL_PAGES).step_by(419) {
            vm.allocate_at_into(BASE + (i * PAGE_SIZE) as u64, 1, &mut batch)
                .unwrap();
        }
        for n in [1, 17, 63, 64, 65, 128, 129, 417, 418, 419, PAGE_COUNT] {
            let mut run = 0;
            let expected = vm.slots.iter().rposition(|&v| {
                run = if v == UNMAPPED { run + 1 } else { 0 };
                run == n
            });
            assert_eq!(vm.virtual_free.last_fit(&vm.slots, n), expected);
        }
        let free = vm.free();
        assert_eq!(vm.allocate_heap_into(419, &mut batch), Err(Errno::Nomem));
        assert_eq!(batch.page_count(), 0);
        assert_eq!(vm.free(), free);
        vm.allocate_heap_into(418, &mut batch).unwrap();
        let address = batch.start();
        vm.unmap_into(address, 418, &mut batch).unwrap();
        vm.allocate_heap_into(418, &mut batch).unwrap();
        assert_eq!(batch.start(), address);
    }

    #[cfg(feature = "fusion-chromium-internet")]
    #[test]
    fn fusion_resize_retains_a_run_for_the_next_surface() {
        // Synthetic free-range shape matching the failed 769-page mmap.
        for separate in [false, true] {
            let mut vm = Vm::new();
            let mut batch = PageBatch::new();
            let mut surfaces = [0; 3];
            let mut remaining = PAGE_COUNT - 2331;
            while remaining > 0 {
                let n = remaining.min(32);
                vm.allocate_heap_into(n, &mut batch).unwrap();
                remaining -= n;
            }
            for start in &mut surfaces {
                if separate {
                    vm.allocate_heap_into(763, &mut batch).unwrap();
                } else {
                    vm.allocate_into(763, &mut batch).unwrap();
                }
                *start = batch.start();
                vm.allocate_heap_into(1, &mut batch).unwrap();
            }
            for start in surfaces {
                vm.unmap_into(start, 763, &mut batch).unwrap();
            }
            assert_eq!(vm.free(), 2328);
            if separate {
                vm.allocate_heap_into(769, &mut batch).unwrap();
                assert_eq!(batch.start(), END - 769 * PAGE_SIZE as u64);
            } else {
                // A first-fit layout still has the original holes, but now
                // can fall through to the unmapped virtual extension.
                assert_eq!(vm.largest_free_run(), VIRTUAL_PAGES - PAGE_COUNT + 39);
                vm.allocate_into(769, &mut batch).unwrap();
                assert_eq!(batch.start(), BASE + ((PAGE_COUNT - 39) * PAGE_SIZE) as u64);
            }
        }
    }

    #[test]
    fn largest_free_run_distinguishes_fragmentation_from_free_capacity() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        vm.allocate_into(PAGE_COUNT, &mut batch).unwrap();
        assert_eq!(vm.largest_free_run(), VIRTUAL_PAGES - PAGE_COUNT);
        assert_eq!(vm.free(), 0);
        vm.unmap_into(BASE, 3, &mut batch).unwrap();
        vm.unmap_into(BASE + 8 * PAGE_SIZE as u64, 5, &mut batch)
            .unwrap();
        assert_eq!(vm.free(), 8);
        assert_eq!(vm.largest_free_run(), 5.max(VIRTUAL_PAGES - PAGE_COUNT));
        vm.allocate_into(4, &mut batch).unwrap();
        assert_eq!(vm.largest_free_run(), 3.max(VIRTUAL_PAGES - PAGE_COUNT));
        vm.protect(BASE + 3 * PAGE_SIZE as u64, 5 * PAGE_SIZE, 0)
            .unwrap();
        assert_eq!(vm.largest_free_run(), 3.max(VIRTUAL_PAGES - PAGE_COUNT)); // PROT_NONE still owns its pages.
        vm.unmap_into(BASE + 3 * PAGE_SIZE as u64, 5, &mut batch)
            .unwrap();
        assert_eq!(vm.largest_free_run(), 8.max(VIRTUAL_PAGES - PAGE_COUNT));
    }

    #[test]
    #[cfg(feature = "full-os")]
    fn full_os_heap_crosses_32_mib_for_the_observed_515_page_request() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        vm.allocate_into(8192, &mut batch).unwrap();
        vm.allocate_into(515, &mut batch).unwrap();
        assert_eq!(batch.start(), BASE + 8192 * PAGE_SIZE as u64);
        assert_eq!(vm.used(), 8192 + 515);
        assert_eq!(
            vm.validate_access(batch.start(), 515 * PAGE_SIZE, true),
            Ok(())
        );
        assert_eq!((BASE, PAGE_COUNT), (0x0c00_0000, 16384));
        assert_eq!(
            END,
            if cfg!(feature = "fusion-chromium-internet") {
                0x1100_0000
            } else {
                0x1000_0000
            }
        );
        vm.unmap_into(BASE, 8192 + 515, &mut batch).unwrap();
        assert_eq!(vm.used(), 0);
        assert_eq!(vm.largest_free_run(), VIRTUAL_PAGES);
    }

    #[test]
    #[cfg(feature = "full-os")]
    fn full_os_heap_crosses_old_capacity_and_reclaims_protected_tail() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        vm.allocate_into(4096, &mut batch).unwrap();
        vm.allocate_into(1024, &mut batch).unwrap();
        let tail = batch.start();
        assert_eq!(vm.used(), 5120);
        vm.protect(tail, 1024 * PAGE_SIZE, 0).unwrap();
        assert_eq!(vm.validate_access(tail, 1, false), Err(Errno::Fault));
        assert_eq!(vm.validate_access(BASE, PAGE_SIZE, true), Ok(()));
        vm.unmap_into(tail, 1024, &mut batch).unwrap();
        vm.allocate_into(PAGE_COUNT - 4096, &mut batch).unwrap();
        assert_eq!(batch.start(), tail);
        let last = batch.iter().last().unwrap();
        assert_eq!(vm.validate_access(last.address, PAGE_SIZE, true), Ok(()));
        assert_eq!(
            vm.validate_access(last.address + PAGE_SIZE as u64, 1, false),
            Err(Errno::Fault)
        );
        assert_eq!(vm.allocate_into(1, &mut batch), Err(Errno::Nomem));
        vm.unmap_into(BASE, PAGE_COUNT, &mut batch).unwrap();
        assert_eq!(vm.used(), 0);
        vm.allocate_into(PAGE_COUNT, &mut batch).unwrap();
        assert_eq!(
            vm.validate_access(tail, (PAGE_COUNT - 4096) * PAGE_SIZE, true),
            Ok(())
        );
    }

    #[test]
    fn reusable_batch_clears_stale_receipts_and_preserves_mappings_on_failure() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        vm.allocate_into(2, &mut batch).unwrap();
        assert_eq!(batch.start(), BASE);
        assert_eq!(batch.page_count(), 2);
        assert_eq!(vm.allocate_into(PAGE_COUNT, &mut batch), Err(Errno::Nomem));
        assert_eq!(batch.iter().count(), 0);
        assert_eq!(vm.used(), 2);
        assert_eq!(vm.unmap_into(BASE, 3, &mut batch), Err(Errno::Fault));
        assert_eq!(batch.page_count(), 0);
        assert_eq!(vm.validate(BASE, 2 * PAGE_SIZE), Ok(()));
        vm.unmap_into(BASE, 2, &mut batch).unwrap();
        assert_eq!(
            batch.iter().map(|page| page.slot).collect::<Vec<_>>(),
            [0, 1]
        );
        vm.allocate_into(PAGE_COUNT, &mut batch).unwrap();
        assert_eq!(batch.page_count(), PAGE_COUNT);
        assert_eq!(
            batch.iter().last().unwrap().address,
            BASE + ((PAGE_COUNT - 1) * PAGE_SIZE) as u64
        );
        vm.unmap_into(BASE, PAGE_COUNT, &mut batch).unwrap();
        assert_eq!(vm.free(), PAGE_COUNT);
    }

    #[test]
    fn protected_reservation_can_activate_one_page_without_exposing_its_neighbor() {
        let mut vm = Vm::new();
        vm.allocate(2).unwrap();
        assert_eq!(vm.permissions(BASE), Ok(3));
        assert_eq!(vm.validate_access(BASE, 2 * PAGE_SIZE, true), Ok(()));
        vm.protect(BASE, 2 * PAGE_SIZE, 0).unwrap();
        assert_eq!(vm.validate_access(BASE, 1, false), Err(Errno::Fault));
        assert_eq!(vm.validate_access(BASE, 1, true), Err(Errno::Fault));
        assert_eq!(vm.validate(BASE, 2 * PAGE_SIZE), Ok(()));
        assert_eq!(vm.fragments(BASE, 2 * PAGE_SIZE).unwrap().count(), 2);
        let second = BASE + PAGE_SIZE as u64;
        vm.protect(second, PAGE_SIZE, 1).unwrap();
        assert_eq!(vm.validate_access(second, PAGE_SIZE, false), Ok(()));
        assert_eq!(
            vm.validate_access(second, PAGE_SIZE, true),
            Err(Errno::Fault)
        );
        vm.protect(second, PAGE_SIZE, 3).unwrap();
        assert_eq!(vm.validate_access(second, PAGE_SIZE, true), Ok(()));
        assert_eq!(vm.validate_access(BASE, 1, false), Err(Errno::Fault));
        assert_eq!(vm.used(), 2);
    }

    #[test]
    fn access_checks_every_page_before_allowing_a_cross_page_copy() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.protect(BASE + PAGE_SIZE as u64, PAGE_SIZE, 1).unwrap();
        assert_eq!(vm.validate_access(BASE, PAGE_SIZE + 1, false), Ok(()));
        assert_eq!(
            vm.validate_access(BASE, PAGE_SIZE + 1, true),
            Err(Errno::Fault)
        );
        vm.protect(BASE + PAGE_SIZE as u64, PAGE_SIZE, 0).unwrap();
        assert_eq!(
            vm.validate_access(BASE, 3 * PAGE_SIZE, false),
            Err(Errno::Fault)
        );
        assert_eq!(vm.validate_access(BASE, PAGE_SIZE, true), Ok(()));
        assert_eq!(vm.validate_access(BASE, 0, false), Err(Errno::Fault));
        assert_eq!(vm.validate_access(u64::MAX, 2, false), Err(Errno::Fault));
    }

    #[test]
    fn protecting_a_range_with_a_hole_is_failure_atomic() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.protect(BASE, PAGE_SIZE, 0).unwrap();
        vm.unmap(BASE + PAGE_SIZE as u64, 1).unwrap();
        assert_eq!(vm.protect(BASE, 3 * PAGE_SIZE, 1), Err(Errno::Fault));
        assert_eq!(vm.permissions(BASE), Ok(0));
        assert_eq!(vm.permissions(BASE + PAGE_SIZE as u64), Err(Errno::Fault));
        assert_eq!(vm.permissions(BASE + 2 * PAGE_SIZE as u64), Ok(3));
        assert_eq!(vm.used(), 2);
    }

    #[test]
    fn invalid_protection_alignment_and_overflow_do_not_change_permissions() {
        let mut vm = Vm::new();
        vm.allocate(PAGE_COUNT).unwrap();
        for (start, len, protection) in [
            (BASE + 1, PAGE_SIZE, 0),
            (BASE, 0, 0),
            (BASE, usize::MAX, 0),
            (END - PAGE_SIZE as u64, PAGE_SIZE + 1, 0),
            (u64::MAX - 4095, PAGE_SIZE, 0),
            (BASE, PAGE_SIZE, 2),
            (BASE, PAGE_SIZE, 4),
            (BASE, PAGE_SIZE, 7),
            (BASE, PAGE_SIZE, u8::MAX),
        ] {
            assert_eq!(vm.protect(start, len, protection), Err(Errno::Inval));
            assert_eq!(
                vm.validate_access(BASE, PAGE_COUNT * PAGE_SIZE, true),
                Ok(())
            );
        }
    }

    #[test]
    fn protection_length_covers_the_final_partial_page() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.protect(BASE, PAGE_SIZE + 1, 1).unwrap();
        assert_eq!(vm.permissions(BASE + 2 * PAGE_SIZE as u64 - 1), Ok(1));
        assert_eq!(vm.permissions(BASE + 2 * PAGE_SIZE as u64), Ok(3));
    }

    #[test]
    fn no_access_pages_can_be_unmapped_and_reused_with_default_rw_permissions() {
        let mut vm = Vm::new();
        vm.allocate(2).unwrap();
        vm.protect(BASE, 2 * PAGE_SIZE, 0).unwrap();
        assert_eq!(vm.unmap(BASE, 2).unwrap().page_count(), 2);
        assert_eq!(vm.permissions(BASE), Err(Errno::Fault));
        assert_eq!(vm.permissions(END), Err(Errno::Fault));
        assert_eq!(vm.allocate(2).unwrap().start(), BASE);
        assert_eq!(vm.permissions(BASE), Ok(3));
        assert_eq!(vm.validate_access(BASE, 2 * PAGE_SIZE, true), Ok(()));
    }

    #[test]
    fn allocate_returns_pinned_slot_plan_and_accounts_capacity() {
        let mut vm = Vm::new();
        assert_eq!(vm.used(), 0);
        assert_eq!(vm.free(), PAGE_COUNT);
        let batch = vm.allocate(2).unwrap();
        assert_eq!(batch.start(), BASE);
        assert_eq!(batch.page_count(), 2);
        assert_eq!(batch.iter().len(), 2);
        assert_eq!(
            batch.iter().collect::<Vec<_>>(),
            [
                Page {
                    address: BASE,
                    slot: 0
                },
                Page {
                    address: BASE + PAGE_SIZE as u64,
                    slot: 1
                },
            ]
        );
        assert_eq!(vm.used(), 2);
        assert_eq!(vm.free(), PAGE_COUNT - 2);
    }

    #[test]
    fn zero_oversize_and_exhausted_allocations_do_not_change_metadata() {
        let mut vm = Vm::new();
        assert_eq!(vm.allocate(0), Err(Errno::Inval));
        assert_eq!(vm.allocate(PAGE_COUNT + 1), Err(Errno::Nomem));
        assert_eq!(vm.allocate(usize::MAX), Err(Errno::Nomem));
        assert_eq!(vm.used(), 0);
        vm.allocate(PAGE_COUNT).unwrap();
        let before = vm.slots;
        assert_eq!(vm.allocate(1), Err(Errno::Nomem));
        assert_eq!(vm.slots, before);
        assert_eq!(vm.free(), 0);
    }

    #[test]
    fn virtual_first_fit_can_use_discontiguous_physical_slots() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.unmap(BASE, 1).unwrap();
        vm.unmap(BASE + 2 * PAGE_SIZE as u64, 1).unwrap();
        let batch = vm.allocate(2).unwrap();
        assert_eq!(batch.start(), BASE + 2 * PAGE_SIZE as u64);
        assert_eq!(batch.iter().map(|p| p.slot).collect::<Vec<_>>(), [0, 2]);
        let first_hole = vm.allocate(1).unwrap();
        assert_eq!(first_hole.start(), BASE);
        assert_eq!(first_hole.iter().next().unwrap().slot, 3);
    }

    #[test]
    fn fragmented_virtual_space_refuses_a_run_without_changing_any_mapping() {
        let mut vm = Vm::new();
        vm.allocate(PAGE_COUNT).unwrap();
        for i in (0..PAGE_COUNT).step_by(2) {
            vm.unmap(BASE + (i * PAGE_SIZE) as u64, 1).unwrap();
        }
        assert_eq!(vm.free(), PAGE_COUNT / 2);
        let mut batch = PageBatch::new();
        for i in (PAGE_COUNT..VIRTUAL_PAGES).step_by(2) {
            vm.allocate_at_into(BASE + (i * PAGE_SIZE) as u64, 1, &mut batch)
                .unwrap();
        }
        let before = vm.slots;
        let physical_before = vm.physical_in_use;
        assert_eq!(vm.allocate(2), Err(Errno::Nomem));
        assert_eq!(vm.slots, before);
        assert_eq!(vm.physical_in_use, physical_before);
    }

    #[test]
    fn unmap_reports_slots_and_makes_range_inaccessible() {
        let mut vm = Vm::new();
        vm.allocate(4).unwrap();
        let removed = vm.unmap(BASE + PAGE_SIZE as u64, 2).unwrap();
        assert_eq!(removed.start(), BASE + PAGE_SIZE as u64);
        assert_eq!(removed.page_count(), 2);
        assert_eq!(removed.iter().map(|p| p.slot).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(vm.used(), 2);
        assert_eq!(vm.validate(BASE, PAGE_SIZE), Ok(()));
        assert_eq!(vm.validate(BASE + PAGE_SIZE as u64, 1), Err(Errno::Fault));
        assert_eq!(vm.validate(BASE + 3 * PAGE_SIZE as u64, PAGE_SIZE), Ok(()));
    }

    #[test]
    fn unmap_hole_is_atomic_even_after_a_valid_prefix() {
        let mut vm = Vm::new();
        vm.allocate(4).unwrap();
        vm.unmap(BASE + 2 * PAGE_SIZE as u64, 1).unwrap();
        let before = vm.slots;
        let physical_before = vm.physical_in_use;
        assert_eq!(vm.unmap(BASE, 4), Err(Errno::Fault));
        assert_eq!(vm.slots, before);
        assert_eq!(vm.physical_in_use, physical_before);
        assert_eq!(vm.used(), 3);
    }

    #[test]
    fn unmap_rejects_invalid_alignment_count_bounds_and_overflow_atomically() {
        let mut vm = Vm::new();
        vm.allocate(PAGE_COUNT).unwrap();
        let before = vm.slots;
        for (address, count) in [
            (BASE, 0),
            (BASE + 1, 1),
            (BASE - PAGE_SIZE as u64, 1),
            (END, 1),
            (END - PAGE_SIZE as u64, 2),
            (BASE, usize::MAX),
            (u64::MAX - (PAGE_SIZE - 1) as u64, 1),
        ] {
            assert_eq!(vm.unmap(address, count), Err(Errno::Inval));
            assert_eq!(vm.slots, before);
            assert_eq!(vm.used(), PAGE_COUNT);
        }
    }

    #[test]
    fn validated_fragments_cover_exact_cross_page_range() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        let start = BASE + PAGE_SIZE as u64 - 2;
        let fragments = vm
            .fragments(start, PAGE_SIZE + 5)
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(
            fragments,
            [
                Fragment {
                    address: start,
                    slot: 0,
                    offset: PAGE_SIZE - 2,
                    len: 2
                },
                Fragment {
                    address: BASE + PAGE_SIZE as u64,
                    slot: 1,
                    offset: 0,
                    len: PAGE_SIZE
                },
                Fragment {
                    address: BASE + 2 * PAGE_SIZE as u64,
                    slot: 2,
                    offset: 0,
                    len: 3
                },
            ]
        );
        assert_eq!(
            fragments.iter().map(|f| f.len).sum::<usize>(),
            PAGE_SIZE + 5
        );
    }

    #[test]
    fn fragments_validate_whole_copy_before_exposing_any_prefix() {
        let mut vm = Vm::new();
        vm.allocate(3).unwrap();
        vm.unmap(BASE + PAGE_SIZE as u64, 1).unwrap();
        assert!(matches!(
            vm.fragments(BASE, PAGE_SIZE + 1),
            Err(Errno::Fault)
        ));
        assert!(matches!(
            vm.fragments(BASE, PAGE_SIZE * 3),
            Err(Errno::Fault)
        ));
        assert_eq!(vm.validate(BASE, PAGE_SIZE), Ok(()));
    }

    #[test]
    fn validation_rejects_zero_length_outside_window_and_wrapping_ranges() {
        let mut vm = Vm::new();
        vm.allocate(PAGE_COUNT).unwrap();
        for (address, len) in [
            (BASE, 0),
            (BASE - 1, 1),
            (END, 1),
            (END - 1, 2),
            (BASE, usize::MAX),
            (u64::MAX, 2),
        ] {
            assert_eq!(vm.validate(address, len), Err(Errno::Fault));
        }
        assert_eq!(vm.validate(BASE, PAGE_COUNT * PAGE_SIZE), Ok(()));
        assert_eq!(
            vm.validate(BASE + (PAGE_COUNT * PAGE_SIZE) as u64 - 1, 1),
            Ok(())
        );
    }

    #[test]
    fn last_page_and_iterator_end_are_exact() {
        let mut vm = Vm::new();
        let mut batch = PageBatch::new();
        vm.allocate_at_into(
            END - (PAGE_COUNT * PAGE_SIZE) as u64,
            PAGE_COUNT,
            &mut batch,
        )
        .unwrap();
        let mut fragments = vm.fragments(END - 1, 1).unwrap();
        assert_eq!(
            fragments.next(),
            Some(Fragment {
                address: END - 1,
                slot: PAGE_COUNT - 1,
                offset: PAGE_SIZE - 1,
                len: 1,
            })
        );
        assert_eq!(fragments.next(), None);
        assert_eq!(fragments.next(), None);
    }

    #[test]
    fn repeated_reclamation_never_aliases_physical_slots() {
        let mut vm = Vm::new();
        for cycle in 0..32 {
            while let Ok(batch) = vm.allocate(1 + cycle % 5) {
                assert!(batch.iter().all(|p| p.slot < PAGE_COUNT));
            }
            assert!(vm.used() > 0);
            let mut seen = [false; PAGE_COUNT];
            for &slot in &vm.slots {
                if slot != UNMAPPED {
                    assert!(!seen[usize::from(slot)]);
                    seen[usize::from(slot)] = true;
                }
            }
            for (slot, used) in seen.iter().enumerate() {
                let mask = 1 << (slot % SLOT_WORD_BITS);
                assert_eq!(*used, vm.physical_in_use[slot / SLOT_WORD_BITS] & mask != 0);
            }
            assert_eq!(seen.iter().filter(|used| **used).count(), vm.used());
            for i in 0..PAGE_COUNT {
                if vm.slots[i] != UNMAPPED {
                    vm.unmap(BASE + (i * PAGE_SIZE) as u64, 1).unwrap();
                }
            }
            assert_eq!(vm.used(), 0);
            assert_eq!(vm.free(), PAGE_COUNT);
        }
    }
}

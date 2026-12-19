//! Fixed-capacity virtual ownership and sparse backing metadata.
//!
//! These data structures are embedded in the existing native VM owner. They
//! neither allocate frames nor authorize mappings, revoke PTEs, issue TLB
//! acknowledgements, or replace FrameMeta. The owner must perform those checks
//! and effects before committing a precomputed removal. Page keys are local
//! metadata identities, not capabilities.
use super::super::Error;
use core::ops::Range;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Run {
    start: u64,
    end: u64,
}

/// One non-reused reservation descriptor and its remaining live extents.
///
/// All stored extents are relative to the immutable original start. They are
/// sorted, disjoint, nonempty half-open page ranges. A completely released
/// reservation retains its original identity and dimensions for old receipts.
/// Space is O(RUNS), independent of the number of virtually reserved pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualReservation<const RUNS: usize> {
    start_page: u64,
    page_count: u64,
    active_page_count: u64,
    runs: [Option<Run>; RUNS],
}

impl<const RUNS: usize> VirtualReservation<RUNS> {
    pub fn new(start_page: u64, pages: u64) -> Result<Self, Error> {
        if pages == 0 || start_page.checked_add(pages).is_none() {
            return Err(Error::Invalid);
        }
        if RUNS == 0 {
            return Err(Error::Capacity);
        }
        let mut runs = [None; RUNS];
        runs[0] = Some(Run {
            start: 0,
            end: pages,
        });
        Ok(Self {
            start_page,
            page_count: pages,
            active_page_count: pages,
            runs,
        })
    }

    pub const fn start(&self) -> u64 {
        self.start_page
    }

    pub const fn pages(&self) -> u64 {
        self.page_count
    }

    pub const fn active_pages(&self) -> u64 {
        self.active_page_count
    }

    /// Bounded completion obligations depend on live extents, not VA size.
    pub fn live_runs(&self) -> usize {
        self.runs.iter().filter(|run| run.is_some()).count()
    }

    /// Clear only the interval metadata after the native owner has proved all
    /// PTE/TLB/frame responsibilities ended. This is not physical retirement.
    /// The original reservation identity and dimensions remain unchanged.
    pub fn retired(&self) -> Self {
        let mut retired = *self;
        retired.active_page_count = 0;
        retired.runs = [None; RUNS];
        retired
    }

    pub fn owns(&self, absolute_page: u64) -> bool {
        absolute_page
            .checked_sub(self.start_page)
            .is_some_and(|page| {
                self.runs
                    .iter()
                    .flatten()
                    .any(|run| run.start <= page && page < run.end)
            })
    }

    pub fn overlaps(&self, absolute_start: u64, pages: u64) -> Result<bool, Error> {
        if pages == 0 {
            return Err(Error::Invalid);
        }
        let end = absolute_start.checked_add(pages).ok_or(Error::Invalid)?;
        Ok(self.runs.iter().flatten().any(|run| {
            // Both sums lie within the checked original reservation.
            absolute_start < self.start_page + run.end && self.start_page + run.start < end
        }))
    }

    /// Validate byte alignment and return a live range relative to the anchor.
    pub fn range(
        &self,
        offset_bytes: u64,
        pages: u64,
        page_bytes: u64,
    ) -> Result<Range<u64>, Error> {
        if !page_bytes.is_power_of_two() || !offset_bytes.is_multiple_of(page_bytes) || pages == 0 {
            return Err(Error::Invalid);
        }
        let first = offset_bytes / page_bytes;
        let end = first.checked_add(pages).ok_or(Error::Invalid)?;
        let range = first..end;
        self.check_live_range(&range)?;
        Ok(range)
    }

    fn check_live_range(&self, range: &Range<u64>) -> Result<(), Error> {
        if range.start >= range.end || range.end > self.page_count {
            return Err(Error::Invalid);
        }
        // Removal never creates adjacent runs, so complete coverage means
        // containment within one run. Crossing a previously released hole is
        // stale even when both endpoints still belong to this reservation.
        if self
            .runs
            .iter()
            .flatten()
            .any(|run| run.start <= range.start && range.end <= run.end)
        {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }

    /// Precompute the complete post-removal metadata without changing `self`.
    ///
    /// The native owner must retain this candidate while physical revocation
    /// is pending and publish it only after the original effects and recovery
    /// obligations are complete. A successful result is not revocation proof.
    /// Splitting capacity is checked here, before any hardware side effect.
    pub fn removed(&self, range: Range<u64>) -> Result<Self, Error> {
        self.check_live_range(&range)?;
        let mut next = *self;
        next.runs = [None; RUNS];
        let mut used = 0;
        let mut append = |run: Run| -> Result<(), Error> {
            if used == RUNS {
                return Err(Error::Capacity);
            }
            next.runs[used] = Some(run);
            used += 1;
            Ok(())
        };
        for run in self.runs.iter().flatten().copied() {
            if range.end <= run.start || range.start >= run.end {
                append(run)?;
            } else {
                if run.start < range.start {
                    append(Run {
                        start: run.start,
                        end: range.start,
                    })?;
                }
                if range.end < run.end {
                    append(Run {
                        start: range.end,
                        end: run.end,
                    })?;
                }
            }
        }
        next.active_page_count = self
            .active_page_count
            .checked_sub(range.end - range.start)
            .ok_or(Error::Invalid)?;
        Ok(next)
    }
}

/// Maximum bounded draw attempts for the ASLR candidate. Mirrors the native
/// placement selector bound; work never scales with the virtual page count.
pub const MAX_ASLR_ATTEMPTS: usize = 16;
/// Minimum pairwise-distinct draws among the considered attempts. An empty or
/// stuck entropy source fails closed instead of yielding a deterministic base.
/// This is a CANDIDATE policy floor, not a frozen BrowserProfile value.
pub const MIN_ASLR_DISTINCT_DRAWS: usize = 2;
/// Minimum aligned placement slots for the ASLR candidate (at least one bit of
/// placement freedom). A window that exactly fits the extent has zero entropy
/// and must not claim randomization.
pub const MIN_ASLR_SLOTS: u64 = 2;

/// Uniform slot index with incomplete-group rejection, mirroring the native
/// placement selector so every admitted slot has the same probability.
fn aslr_slot(word: u64, count: u64) -> Option<u64> {
    let index = word % count;
    (word - index <= u64::MAX - (count - 1)).then_some(index)
}

/// Bounded ASLR candidate over a page window (CANDIDATE, BA-01/BR-22).
///
/// Uniformly samples an `alignment_pages`-aligned base whose complete
/// `needed_pages` extent fits `[0, window_pages)` and collides with no live run.
/// For R descriptor slots each attempt scans at most R * RUNS run slots, with at
/// most `MAX_ASLR_ATTEMPTS` attempts; work is bounded by metadata capacity, not
/// virtual page count. This performs no mapping, commitment or randomization of
/// physical frames, and is not an approved BrowserProfile policy.
///
/// Fail-closed (never a deterministic fallback to `first_fit`):
/// * invalid geometry (zero window/need/alignment, region outside window) ->
///   `Invalid`;
/// * no space (`needed_pages > window_pages`) -> `Exhausted`;
/// * fewer than `MIN_ASLR_SLOTS` aligned slots (zero placement entropy) ->
///   `Exhausted`;
/// * empty draws or fewer than `MIN_ASLR_DISTINCT_DRAWS` distinct words among
///   the considered attempts (insufficient source entropy) -> `Exhausted`;
/// * every attempt rejected (incomplete rejection group or live collision) ->
///   `Exhausted`.
pub fn randomized_fit<const RUNS: usize>(
    window_pages: u64,
    needed_pages: u64,
    alignment_pages: u64,
    draws: &[[u8; 8]],
    regions: &[Option<VirtualReservation<RUNS>>],
) -> Result<u64, Error> {
    if window_pages == 0 || needed_pages == 0 || alignment_pages == 0 {
        return Err(Error::Invalid);
    }
    if needed_pages > window_pages {
        return Err(Error::Exhausted);
    }
    for region in regions.iter().flatten() {
        if region.start_page + region.page_count > window_pages {
            return Err(Error::Invalid);
        }
    }
    let slots = (window_pages - needed_pages) / alignment_pages + 1;
    if slots < MIN_ASLR_SLOTS {
        return Err(Error::Exhausted);
    }
    // Bounded entropy floor over the considered draws (<= 120 comparisons).
    let mut words = [0u64; MAX_ASLR_ATTEMPTS];
    let mut count = 0usize;
    for draw in draws.iter().take(MAX_ASLR_ATTEMPTS) {
        words[count] = u64::from_le_bytes(*draw);
        count += 1;
    }
    if count == 0 {
        return Err(Error::Exhausted);
    }
    let mut distinct = 0usize;
    for i in 0..count {
        let mut duplicate = false;
        for j in 0..i {
            if words[i] == words[j] {
                duplicate = true;
                break;
            }
        }
        if !duplicate {
            distinct += 1;
        }
    }
    if distinct < MIN_ASLR_DISTINCT_DRAWS {
        return Err(Error::Exhausted);
    }
    for word in words.iter().take(count) {
        let Some(index) = aslr_slot(*word, slots) else {
            continue;
        };
        // index <= slots - 1, so base + needed_pages <= window_pages.
        let base = index * alignment_pages;
        let end = base + needed_pages;
        let mut collision = false;
        for region in regions.iter().flatten() {
            for run in region.runs.iter().flatten() {
                // Both sums lie within the checked original reservation.
                let start = region.start_page + run.start;
                let stop = region.start_page + run.end;
                if base < stop && start < end {
                    collision = true;
                    break;
                }
            }
            if collision {
                break;
            }
        }
        if !collision {
            return Ok(base);
        }
    }
    Err(Error::Exhausted)
}

/// Bounded random placement within one authenticated class of a larger VM.
/// Require two *different free bases* among the bounded draws, so that even
/// fragmentation leaving only one slot cannot silently select a fixed base.
/// Work is bounded by MAX_ASLR_ATTEMPTS times live descriptors times RUNS.
pub fn randomized_fit_regions<'a, const RUNS: usize>(
    window_pages: u64,
    allowed: Range<u64>,
    needed_pages: u64,
    alignment: u64,
    draws: &[[u8; 8]],
    regions: impl Iterator<Item = &'a VirtualReservation<RUNS>> + Clone,
) -> Result<u64, Error> {
    if allowed.start >= allowed.end
        || allowed.end > window_pages
        || needed_pages == 0
        || !alignment.is_power_of_two()
        || regions
            .clone()
            .any(|r| r.start_page + r.page_count > window_pages)
    {
        return Err(Error::Invalid);
    }
    let first = allowed
        .start
        .checked_next_multiple_of(alignment)
        .ok_or(Error::Exhausted)?;
    let last = allowed
        .end
        .checked_sub(needed_pages)
        .ok_or(Error::Exhausted)?;
    let slots = last.checked_sub(first).ok_or(Error::Exhausted)? / alignment + 1;
    if slots < MIN_ASLR_SLOTS {
        return Err(Error::Exhausted);
    }
    let mut selected = None;
    for draw in draws.iter().take(MAX_ASLR_ATTEMPTS) {
        let Some(index) = aslr_slot(u64::from_le_bytes(*draw), slots) else {
            continue;
        };
        let base = first + index * alignment;
        if selected == Some(base) {
            continue;
        }
        let mut free = true;
        for region in regions.clone() {
            if region.overlaps(base, needed_pages)? {
                free = false;
                break;
            }
        }
        if free {
            if let Some(first_free) = selected {
                return Ok(first_free);
            }
            selected = Some(base);
        }
    }
    Err(Error::Exhausted)
}

/// Find the first page-aligned hole in `[0, window_pages)`.
///
/// On collision the candidate jumps to an extent's end. For R descriptor slots
/// and L live extents, each round scans at most R descriptor slots and R * RUNS
/// run slots, with at most L + 1 rounds. Work is bounded by metadata capacity,
/// not virtual page count. This performs no randomization or mapping and is
/// explicitly NOT ASLR; use `randomized_fit` for the fail-closed ASLR candidate.
pub fn first_fit<const RUNS: usize>(
    window_pages: u64,
    needed_pages: u64,
    regions: &[Option<VirtualReservation<RUNS>>],
) -> Result<u64, Error> {
    first_fit_regions(window_pages, needed_pages, regions.iter().flatten())
}

/// Search a scoped region view without copying its entire descriptor array.
/// The iterator is over the caller's already authenticated reservations and
/// remains unchanged for this read-only search.
pub fn first_fit_regions<'a, const RUNS: usize>(
    window_pages: u64,
    needed_pages: u64,
    regions: impl Iterator<Item = &'a VirtualReservation<RUNS>> + Clone,
) -> Result<u64, Error> {
    first_fit_aligned_regions(window_pages, 0..window_pages, needed_pages, 1, regions)
}

/// Search only the active process class window. Offsets and alignment are
/// in pages relative to an aligned aperture base. No page-wise scan is
/// permitted: each unsuccessful iteration skips at least one live run.
pub fn first_fit_aligned_regions<'a, const RUNS: usize>(
    window_pages: u64,
    allowed: Range<u64>,
    needed_pages: u64,
    alignment: u64,
    regions: impl Iterator<Item = &'a VirtualReservation<RUNS>> + Clone,
) -> Result<u64, Error> {
    if allowed.start >= allowed.end
        || allowed.end > window_pages
        || needed_pages == 0
        || !alignment.is_power_of_two()
    {
        return Err(Error::Invalid);
    }
    if needed_pages > allowed.end - allowed.start {
        return Err(Error::Exhausted);
    }
    for region in regions.clone() {
        if region.start_page + region.page_count > window_pages {
            return Err(Error::Invalid);
        }
    }
    let mut candidate = allowed.start;
    loop {
        candidate = candidate
            .checked_next_multiple_of(alignment)
            .ok_or(Error::Exhausted)?;
        let end = candidate
            .checked_add(needed_pages)
            .filter(|&end| end <= allowed.end)
            .ok_or(Error::Exhausted)?;
        let mut next = candidate;
        for region in regions.clone() {
            for run in region.runs.iter().flatten() {
                let start = region.start_page + run.start;
                let stop = region.start_page + run.end;
                if candidate < stop && start < end {
                    next = next.max(stop);
                }
            }
        }
        if next == candidate {
            return Ok(candidate);
        }
        candidate = next;
    }
}

// The native arena and browser profiles bound the stored scope/region key
// independently of the page offset. Preflight and insert use the same checked
// conversion; reads widen retained keys before comparing the original input.
// The V4 image keeps its existing narrower region form, including when it is
// combined with the arena. No FrameMeta/owner/generation value is compressed.
#[cfg(feature = "v0303-browser-image-trial")]
type SparseRegionKey = u16;
#[cfg(all(
    any(
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    ),
    not(feature = "v0303-browser-image-trial")
))]
type SparseRegionKey = u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Opaque row representation used by native in-place initialization. Its
/// fields remain private: keys and values enter only through SparsePages.
pub struct PageEntry<T: Copy> {
    // The 39-bit native arena/browser trial has fewer than 2^27 pages per
    // address space and at most three 64-region scopes. Keys outside either
    // field must fail before admission, never wrap or alias.
    #[cfg(any(
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    ))]
    region: SparseRegionKey,
    #[cfg(not(any(
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    )))]
    region: usize,
    #[cfg(any(
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    ))]
    page: u32,
    #[cfg(not(any(
        feature = "v0303-browser-runtime-trial",
        feature = "v0303-group-arena-trial"
    )))]
    page: u64,
    value: T,
}

impl<T: Copy> PageEntry<T> {
    fn key(&self) -> (usize, u64) {
        #[cfg(any(
            feature = "v0303-browser-runtime-trial",
            feature = "v0303-group-arena-trial"
        ))]
        return (self.region as usize, u64::from(self.page));
        #[cfg(not(any(
            feature = "v0303-browser-runtime-trial",
            feature = "v0303-group-arena-trial"
        )))]
        (self.region, self.page)
    }
}

/// Local backing state for at most N pages, separate from virtual extents.
///
/// Keys include a reservation slot and an anchor-relative page so reusing a
/// freed VA in another reservation cannot inherit the old reservation's row.
/// The embedding owner validates identity/generation and range ownership. A
/// stored value may contain both a physical commitment and an owned mapping;
/// this container neither merges those responsibilities nor counts frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct SparsePages<T: Copy, const N: usize> {
    entries: [Option<PageEntry<T>>; N],
}

impl<T: Copy, const N: usize> Default for SparsePages<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> SparsePages<T, N> {
    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    pub fn free_capacity(&self) -> usize {
        N - self.len()
    }

    pub fn get(&self, region: usize, page: u64) -> Option<&T> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.key() == (region, page))
            .map(|entry| &entry.value)
    }

    pub fn get_mut(&mut self, region: usize, page: u64) -> Option<&mut T> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.key() == (region, page))
            .map(|entry| &mut entry.value)
    }

    /// Preflight one page range without iterating over its virtual pages.
    /// Existing rows in the same reservation/range already occupy capacity.
    pub fn can_insert_range(&self, region: usize, range: Range<u64>) -> Result<(), Error> {
        if range.start >= range.end {
            return Err(Error::Invalid);
        }
        #[cfg(any(
            feature = "v0303-browser-runtime-trial",
            feature = "v0303-group-arena-trial"
        ))]
        if SparseRegionKey::try_from(region).is_err() || u32::try_from(range.end - 1).is_err() {
            return Err(Error::Capacity);
        }
        let (mut used, mut existing) = (0usize, 0usize);
        for entry in self.entries.iter().flatten() {
            used += 1;
            let (slot, page) = entry.key();
            if slot == region && range.contains(&page) {
                existing += 1;
            }
        }
        let existing = u64::try_from(existing).map_err(|_| Error::Capacity)?;
        let available = u64::try_from(N - used).map_err(|_| Error::Capacity)?;
        let required = (range.end - range.start)
            .checked_sub(existing)
            .ok_or(Error::Invalid)?;
        if required > available {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    /// Insert a new key; never silently discard a previous backing value.
    pub fn insert(&mut self, region: usize, page: u64, value: T) -> Result<(), Error> {
        let mut empty = None;
        for (index, entry) in self.entries.iter().enumerate() {
            match entry {
                Some(entry) if entry.key() == (region, page) => return Err(Error::Conflict),
                None if empty.is_none() => empty = Some(index),
                _ => {}
            }
        }
        let slot = empty.ok_or(Error::Capacity)?;
        #[cfg(any(
            feature = "v0303-browser-runtime-trial",
            feature = "v0303-group-arena-trial"
        ))]
        let (region, page) = (
            SparseRegionKey::try_from(region).map_err(|_| Error::Capacity)?,
            u32::try_from(page).map_err(|_| Error::Capacity)?,
        );
        self.entries[slot] = Some(PageEntry {
            region,
            page,
            value,
        });
        Ok(())
    }

    /// Explicit replacement returns the old value to its native owner.
    pub fn upsert(&mut self, region: usize, page: u64, value: T) -> Result<Option<T>, Error> {
        let mut empty = None;
        for (index, entry) in self.entries.iter_mut().enumerate() {
            match entry {
                Some(entry) if entry.key() == (region, page) => {
                    return Ok(Some(core::mem::replace(&mut entry.value, value)));
                }
                None if empty.is_none() => empty = Some(index),
                _ => {}
            }
        }
        let slot = empty.ok_or(Error::Capacity)?;
        #[cfg(any(
            feature = "v0303-browser-runtime-trial",
            feature = "v0303-group-arena-trial"
        ))]
        let (region, page) = (
            SparseRegionKey::try_from(region).map_err(|_| Error::Capacity)?,
            u32::try_from(page).map_err(|_| Error::Capacity)?,
        );
        self.entries[slot] = Some(PageEntry {
            region,
            page,
            value,
        });
        Ok(None)
    }

    pub fn remove(&mut self, region: usize, page: u64) -> Option<T> {
        self.entries
            .iter_mut()
            .find(|entry| entry.is_some_and(|entry| entry.key() == (region, page)))
            .and_then(Option::take)
            .map(|entry| entry.value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, u64, &T)> {
        self.entries.iter().flatten().map(|entry| {
            let (region, page) = entry.key();
            (region, page, &entry.value)
        })
    }

    /// Scan a bounded metadata window, including empty slots in its bound.
    /// Owners retain the next slot across turns instead of rescanning an
    /// unbounded number of sparse entries to collect a fixed PTE batch.
    pub fn slot_window(
        &self,
        start: usize,
        length: usize,
    ) -> Result<impl Iterator<Item = (usize, u64, &T)>, Error> {
        let end = start
            .checked_add(length)
            .filter(|end| *end <= N)
            .ok_or(Error::Invalid)?;
        Ok(self.entries[start..end].iter().flatten().map(|entry| {
            let (region, page) = entry.key();
            (region, page, &entry.value)
        }))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, u64, &mut T)> {
        self.entries.iter_mut().flatten().map(|entry| {
            let (region, page) = entry.key();
            (region, page, &mut entry.value)
        })
    }
}

// Draft addition to security/memory/virtual_ranges.rs. Not built or installed.
// The scope is an index namespace, not authorization. Native VmPool validates
// AddressSpaceKey, actor and OwnerBinding while holding its existing gate.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SparsePageScope {
    first: usize,
    regions: usize,
}

impl SparsePageScope {
    pub fn for_slot(slot: usize, regions: usize) -> Result<Self, Error> {
        if regions == 0 {
            return Err(Error::Invalid);
        }
        let first = slot.checked_mul(regions).ok_or(Error::Capacity)?;
        first.checked_add(regions).ok_or(Error::Capacity)?;
        Ok(Self { first, regions })
    }

    fn encode(self, region: usize) -> Result<usize, Error> {
        if region >= self.regions {
            return Err(Error::Invalid);
        }
        self.first.checked_add(region).ok_or(Error::Capacity)
    }

    fn decode(self, region: usize) -> Option<usize> {
        region
            .checked_sub(self.first)
            .filter(|value| *value < self.regions)
    }
}

/// One temporary exclusive projection of the existing single backing array.
/// It cannot coexist with another mutable projection of that array in safe
/// Rust. No per-page owner array or second allocator is introduced.
pub struct ScopedSparsePages<'a, T: Copy, const N: usize> {
    pages: &'a mut SparsePages<T, N>,
    scope: SparsePageScope,
    reserved_elsewhere: usize,
}

impl<T: Copy, const N: usize> SparsePages<T, N> {
    pub fn scoped(&mut self, scope: SparsePageScope) -> ScopedSparsePages<'_, T, N> {
        ScopedSparsePages {
            pages: self,
            scope,
            reserved_elsewhere: 0,
        }
    }
    pub fn scoped_reserving(
        &mut self,
        scope: SparsePageScope,
        reserved_elsewhere: usize,
    ) -> Result<ScopedSparsePages<'_, T, N>, Error> {
        if reserved_elsewhere != 0 && reserved_elsewhere > self.free_capacity() {
            return Err(Error::Capacity);
        }
        Ok(ScopedSparsePages {
            pages: self,
            scope,
            reserved_elsewhere,
        })
    }

    /// Pool retirement checks the raw namespace, including a row whose region
    /// descriptor was incorrectly removed. A caller-provided empty count is
    /// not enough to permit AddressSpaceKey generation/slot reuse.
    pub fn scope_is_empty(&self, scope: SparsePageScope) -> bool {
        self.iter()
            .all(|(region, _, _)| scope.decode(region).is_none())
    }
}

impl<T: Copy, const N: usize> ScopedSparsePages<'_, T, N> {
    pub fn len(&self) -> usize {
        self.iter().count()
    }
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
    // Capacity is shared across all address spaces, not a copied allowance.
    pub fn free_capacity(&self) -> usize {
        self.pages.free_capacity() - self.reserved_elsewhere
    }

    pub fn get(&self, region: usize, page: u64) -> Option<&T> {
        self.pages.get(self.scope.encode(region).ok()?, page)
    }
    pub fn get_mut(&mut self, region: usize, page: u64) -> Option<&mut T> {
        self.pages.get_mut(self.scope.encode(region).ok()?, page)
    }
    pub fn can_insert_range(&self, region: usize, range: Range<u64>) -> Result<(), Error> {
        let region = self.scope.encode(region)?;
        if self.reserved_elsewhere == 0 {
            return self.pages.can_insert_range(region, range);
        }
        self.pages.can_insert_range(region, range.clone())?;
        let present = self
            .pages
            .iter()
            .filter(|(r, page, _)| *r == region && range.contains(page))
            .count() as u64;
        if range
            .end
            .checked_sub(range.start)
            .and_then(|n| n.checked_sub(present))
            .is_none_or(|missing| missing > self.free_capacity() as u64)
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn insertion_region(&self, region: usize) -> Result<usize, Error> {
        self.scope.encode(region).map_err(|error| {
            // Preserve the original insertion error order: a missing key in
            // a full projection is Capacity even when its local region is
            // invalid. Valid regions do not need this extra capacity scan.
            if self.free_capacity() == 0 {
                Error::Capacity
            } else {
                error
            }
        })
    }

    pub fn insert(&mut self, region: usize, page: u64, value: T) -> Result<(), Error> {
        if self.reserved_elsewhere == 0 {
            return self
                .pages
                .insert(self.insertion_region(region)?, page, value);
        }
        if self.get(region, page).is_none() && self.free_capacity() == 0 {
            return Err(Error::Capacity);
        }
        self.pages.insert(self.scope.encode(region)?, page, value)
    }
    pub fn upsert(&mut self, region: usize, page: u64, value: T) -> Result<Option<T>, Error> {
        if self.reserved_elsewhere == 0 {
            return self
                .pages
                .upsert(self.insertion_region(region)?, page, value);
        }
        if self.get(region, page).is_none() && self.free_capacity() == 0 {
            return Err(Error::Capacity);
        }
        self.pages.upsert(self.scope.encode(region)?, page, value)
    }
    pub fn remove(&mut self, region: usize, page: u64) -> Option<T> {
        self.pages.remove(self.scope.encode(region).ok()?, page)
    }
    pub fn iter(&self) -> impl Iterator<Item = (usize, u64, &T)> {
        let scope = self.scope;
        self.pages.iter().filter_map(move |(region, page, value)| {
            scope.decode(region).map(|region| (region, page, value))
        })
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, u64, &mut T)> {
        let scope = self.scope;
        self.pages
            .iter_mut()
            .filter_map(move |(region, page, value)| {
                scope.decode(region).map(|region| (region, page, value))
            })
    }
    /// Bound work by physical metadata slots, including foreign/empty rows.
    /// This is not `iter().skip(start).take(length)`.
    pub fn slot_window(
        &self,
        start: usize,
        length: usize,
    ) -> Result<impl Iterator<Item = (usize, u64, &T)>, Error> {
        let scope = self.scope;
        Ok(self
            .pages
            .slot_window(start, length)?
            .filter_map(move |(region, page, value)| {
                scope.decode(region).map(|region| (region, page, value))
            }))
    }
}

#[cfg(test)]
mod tests;

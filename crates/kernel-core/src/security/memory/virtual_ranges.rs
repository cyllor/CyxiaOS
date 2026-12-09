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

/// Find the first page-aligned hole in `[0, window_pages)`.
///
/// On collision the candidate jumps to an extent's end. For R descriptor slots
/// and L live extents, each round scans at most R descriptor slots and R * RUNS
/// run slots, with at most L + 1 rounds. Work is bounded by metadata capacity,
/// not virtual page count. This performs no randomization or mapping.
pub fn first_fit<const RUNS: usize>(
    window_pages: u64,
    needed_pages: u64,
    regions: &[Option<VirtualReservation<RUNS>>],
) -> Result<u64, Error> {
    if window_pages == 0 || needed_pages == 0 {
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
    let mut candidate = 0u64;
    loop {
        let end = candidate
            .checked_add(needed_pages)
            .filter(|&end| end <= window_pages)
            .ok_or(Error::Exhausted)?;
        let mut next = candidate;
        for region in regions.iter().flatten() {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PageEntry<T: Copy> {
    region: usize,
    page: u64,
    value: T,
}

/// Local backing state for at most N pages, separate from virtual extents.
///
/// Keys include a reservation slot and an anchor-relative page so reusing a
/// freed VA in another reservation cannot inherit the old reservation's row.
/// The embedding owner validates identity/generation and range ownership. A
/// stored value may contain both a physical commitment and an owned mapping;
/// this container neither merges those responsibilities nor counts frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
            .find(|entry| entry.region == region && entry.page == page)
            .map(|entry| &entry.value)
    }

    pub fn get_mut(&mut self, region: usize, page: u64) -> Option<&mut T> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.region == region && entry.page == page)
            .map(|entry| &mut entry.value)
    }

    /// Preflight one page range without iterating over its virtual pages.
    /// Existing rows in the same reservation/range already occupy capacity.
    pub fn can_insert_range(&self, region: usize, range: Range<u64>) -> Result<(), Error> {
        if range.start >= range.end {
            return Err(Error::Invalid);
        }
        let existing = self
            .entries
            .iter()
            .flatten()
            .filter(|entry| entry.region == region && range.contains(&entry.page))
            .count();
        let existing = u64::try_from(existing).map_err(|_| Error::Capacity)?;
        let available = u64::try_from(self.free_capacity()).map_err(|_| Error::Capacity)?;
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
        if self.get(region, page).is_some() {
            return Err(Error::Conflict);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Error::Capacity)?;
        *slot = Some(PageEntry {
            region,
            page,
            value,
        });
        Ok(())
    }

    /// Explicit replacement returns the old value to its native owner.
    pub fn upsert(&mut self, region: usize, page: u64, value: T) -> Result<Option<T>, Error> {
        if let Some(current) = self.get_mut(region, page) {
            return Ok(Some(core::mem::replace(current, value)));
        }
        self.insert(region, page, value)?;
        Ok(None)
    }

    pub fn remove(&mut self, region: usize, page: u64) -> Option<T> {
        self.entries
            .iter_mut()
            .find(|entry| entry.is_some_and(|entry| entry.region == region && entry.page == page))
            .and_then(Option::take)
            .map(|entry| entry.value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, u64, &T)> {
        self.entries
            .iter()
            .flatten()
            .map(|entry| (entry.region, entry.page, &entry.value))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, u64, &mut T)> {
        self.entries
            .iter_mut()
            .flatten()
            .map(|entry| (entry.region, entry.page, &mut entry.value))
    }
}

#[cfg(test)]
mod tests;

//! Immutable coverage of the installed ordinary RAM direct map.
//! This is not an allocation or ownership ledger.
use cyxia_contracts::{MemoryRegion, RegionKind};

const PAGE: u64 = 4096;
const MAX_RAM_REGIONS: usize = 8;
const MAX_GUARDS: usize = 3 * cyxia_contracts::CPU_CAPACITY;

#[derive(Clone, Copy)]
pub(crate) struct Coverage {
    ram: [(u64, u64); MAX_RAM_REGIONS],
    ram_count: usize,
    guards: [(u64, u64); MAX_GUARDS],
    guard_count: usize,
    limit: u64,
}

impl Coverage {
    pub(crate) fn from_boot_regions(
        regions: &[MemoryRegion],
        guards: &[(u64, u64)],
        limit: u64,
    ) -> Option<Self> {
        if limit == 0
            || !limit.is_multiple_of(PAGE)
            || regions.is_empty()
            || regions.len() > MAX_RAM_REGIONS
            || guards.len() > MAX_GUARDS
        {
            return None;
        }
        let mut out = Self {
            ram: [(0, 0); MAX_RAM_REGIONS],
            ram_count: regions.len(),
            guards: [(0, 0); MAX_GUARDS],
            guard_count: guards.len(),
            limit,
        };
        let mut previous_end = 0;
        for (index, region) in regions.iter().enumerate() {
            let start = region.start.0;
            let end = start.checked_add(region.len)?;
            if region.kind != RegionKind::Ram
                || start >= end
                || end > limit
                || start < previous_end
                || !start.is_multiple_of(PAGE)
                || !end.is_multiple_of(PAGE)
            {
                return None;
            }
            out.ram[index] = (start, end);
            previous_end = end;
        }
        for (index, &(start, end)) in guards.iter().enumerate() {
            if start < PAGE
                || start >= end
                || !start.is_multiple_of(PAGE)
                || !end.is_multiple_of(PAGE)
                || !out.ram_covers(start, end)
                || guards[..index].iter().any(|&(a, b)| start < b && a < end)
            {
                return None;
            }
            out.guards[index] = (start, end);
        }
        Some(out)
    }

    fn ram_covers(&self, start: u64, end: u64) -> bool {
        let mut cursor = start;
        for &(a, b) in &self.ram[..self.ram_count] {
            if b <= cursor {
                continue;
            }
            if a > cursor {
                return false;
            }
            if end <= b {
                return true;
            }
            cursor = b;
        }
        false
    }

    pub(crate) fn contains(&self, start: u64, length: u64) -> bool {
        let Some(end) = start.checked_add(length) else {
            return false;
        };
        start >= PAGE
            && length != 0
            && end <= self.limit
            && self.ram_covers(start, end)
            && !self.guards[..self.guard_count]
                .iter()
                .any(|&(a, b)| start < b && a < end)
    }
}

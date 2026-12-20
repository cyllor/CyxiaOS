//! Explicit business CPU-slot record map (V0.30.3 C3 default slice).
//!
//! This module is the single place that resolves a dense CPU slot (the
//! boot-order execution index reported by `cpu::slot()`) to a fixed
//! business-table record. Every caller uses the explicit `BusinessRecord`
//! table rather than `slot - 1` / `index + 1` arithmetic; a slot with no
//! record returns `None` and fails closed.
//!
//! The default AArch64 signed path has four fixed records,
//! `RECORD_SLOTS = [1, 2, 3, 0]`: records 0..2 are the three fixed RT worker
//! CPUs and record 3 is the CPU0 GENERAL record. `BUSINESS_CORES = 3` remains
//! only the fixed RT worker count; it is not a record count or a capacity.
//! Record 3's TID is `base + 4 = 0x104` (never the ordinary group TID
//! `0x100`) and its ASID is `0xB0` (outside the worker slot ASIDs
//! `0xB1..0xB3`, the child `0xB4` and the FILE owner `0xB5`).
//!
//! The table is structure only. It grants no scheduling authority: every
//! turn revalidates `A = online ∩ healthy ∩ admitted`, affinity, generation,
//! unique ownership and budget.
#![forbid(unsafe_code)]

/// One explicit business record: dense CPU slot plus its stable identity.
///
/// `tid_offset` is added to `BUSINESS_THREAD_ID_BASE`; offset zero is the
/// ordinary group thread id and is never a business-record identity.
/// `asid` is the 16-bit ASID's low byte used by that record's pinned root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BusinessRecord {
    pub(super) slot: usize,
    pub(super) tid_offset: u64,
    pub(super) asid: u8,
}

/// Fixed record order: worker records first, the CPU0 GENERAL record last.
pub(super) const RECORD_SLOTS: [usize; 4] = [1, 2, 3, 0];

/// Number of fixed business records described by [`RECORD_SLOTS`].
pub(super) const RECORD_COUNT: usize = RECORD_SLOTS.len();

pub(super) const RECORDS: [BusinessRecord; 4] = [
    BusinessRecord {
        slot: 1,
        tid_offset: 1,
        asid: 0xB1,
    },
    BusinessRecord {
        slot: 2,
        tid_offset: 2,
        asid: 0xB2,
    },
    BusinessRecord {
        slot: 3,
        tid_offset: 3,
        asid: 0xB3,
    },
    // CPU0 is an ordinary GENERAL record with an explicit identity. Its TID
    // must not be the group/base id (offset zero); 0xB0 is not owned by a
    // worker, the group child, or the FILE owner.
    BusinessRecord {
        slot: 0,
        tid_offset: 4,
        asid: 0xB0,
    },
];

// The two tables are views of the same data. Keep them from drifting without
// iterators (this module is also compiled by a standalone host harness).
const _: () = {
    let mut index = 0;
    while index < RECORD_COUNT {
        assert!(RECORDS[index].slot == RECORD_SLOTS[index]);
        index += 1;
    }
};

// No duplicate slot/identity, and no business record may alias the group TID
// (offset zero). ASIDs stay distinct from each other; child/FILE owners are
// checked by the owning module when those packages exist.
const _: () = {
    let mut index = 0;
    while index < RECORD_COUNT {
        assert!(RECORDS[index].tid_offset != 0);
        let mut other = index + 1;
        while other < RECORD_COUNT {
            assert!(RECORDS[index].slot != RECORDS[other].slot);
            assert!(RECORDS[index].tid_offset != RECORDS[other].tid_offset);
            assert!(RECORDS[index].asid != RECORDS[other].asid);
            other += 1;
        }
        index += 1;
    }
};

/// Bit mask of every explicit business record slot. This is a record
/// membership mask, not the legacy `BUSINESS_MASK` authorization profile and
/// not CPU admission authority.
pub(super) const RECORD_MASK: u64 = {
    let mut mask = 0u64;
    let mut index = 0;
    while index < RECORD_COUNT {
        mask |= 1u64 << RECORDS[index].slot;
        index += 1;
    }
    mask
};

/// Resolve a dense CPU slot to its fixed business record index.
pub(super) const fn record_of(slot: usize) -> Option<usize> {
    let mut index = 0;
    while index < RECORD_COUNT {
        if RECORDS[index].slot == slot {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// CPU slot owning a fixed business record index.
pub(super) const fn slot_of(record: usize) -> Option<usize> {
    if record < RECORD_COUNT {
        Some(RECORDS[record].slot)
    } else {
        None
    }
}

/// Business thread id for a dense CPU slot.
///
/// The value is derived from the explicit record table, not from an
/// unvalidated arithmetic stride. `base` is `BUSINESS_THREAD_ID_BASE`; an id
/// equal to the base (the ordinary group thread id) is refused.
pub(super) const fn thread_id(slot: usize, base: u64) -> Option<u64> {
    let record = match record_of(slot) {
        Some(record) => record,
        None => return None,
    };
    let offset = RECORDS[record].tid_offset;
    if offset == 0 {
        return None;
    }
    match base.checked_add(offset) {
        Some(id) if id != base => Some(id),
        _ => None,
    }
}

/// Stable low-byte ASID for a dense CPU slot.
pub(super) const fn asid(slot: usize) -> Option<u8> {
    match record_of(slot) {
        Some(record) => Some(RECORDS[record].asid),
        None => None,
    }
}

/// One observation of the protected, pinned signed roster. The dispatch
/// permit and scheduler credit are still required after selecting a CPU.
pub(super) struct Qualification {
    pub(super) online: u64,
    pub(super) healthy: u64,
    pub(super) prepared: u64,
    pub(super) enabled: u64,
    pub(super) published: u64,
    pub(super) retired: u64,
    pub(super) stopped: u64,
}

impl Qualification {
    pub(super) fn admitted(&self, epoch: u64, general: bool) -> u64 {
        if epoch == 0 || epoch == u64::MAX || self.published != epoch {
            return 0;
        }
        let allowed = if general {
            RECORD_MASK
        } else {
            RECORD_MASK & !1
        };
        self.online
            & self.healthy
            & self.prepared
            & self.enabled
            & allowed
            & !(self.stopped | self.retired)
    }
}

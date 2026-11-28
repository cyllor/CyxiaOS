//! SecurityAudit v2 DENY counters owned by the protected dispatcher.
//!
//! Group slots come from the EL1 group registry. Callers never supply a
//! reason index, and accounting never consumes a durable audit slot.

use super::Error;
use crate::control_plane::control_rpc_v1::Error as AbiError;

pub mod window;

pub const DENY_REASON_COUNT: usize = 32;
const GROUP_SLOTS: usize = 16;
const LAST_ABI_ERROR: u64 = (AbiError::Io as i64).unsigned_abs();
const UNKNOWN_REASON: usize = DENY_REASON_COUNT - 1;

#[repr(C)]
pub struct DenialRow {
    counters: [u64; DENY_REASON_COUNT],
    overflow: u32,
    reserved: u32,
}

impl DenialRow {
    const EMPTY: Self = Self {
        counters: [0; DENY_REASON_COUNT],
        overflow: 0,
        reserved: 0,
    };

    fn record(&mut self, status: i64) {
        if status >= 0 {
            return;
        }
        let code = status.unsigned_abs();
        let reason = if code <= LAST_ABI_ERROR {
            code as usize
        } else {
            UNKNOWN_REASON
        };
        let count = &mut self.counters[reason];
        if let Some(next) = count.checked_add(1) {
            *count = next;
        } else {
            self.overflow |= 1 << reason;
        }
    }

    pub fn counters(&self) -> &[u64; DENY_REASON_COUNT] {
        &self.counters
    }

    pub fn overflow(&self) -> u32 {
        self.overflow
    }
}

/// Only the serialized protected owner writes a table or reads out rows.
#[repr(C)]
pub struct DenialCounters {
    system: DenialRow,
    groups: [DenialRow; GROUP_SLOTS],
}

impl DenialCounters {
    pub const fn new() -> Self {
        Self {
            system: DenialRow::EMPTY,
            groups: [const { DenialRow::EMPTY }; GROUP_SLOTS],
        }
    }

    pub fn record_system(&mut self, status: i64) {
        self.system.record(status);
    }

    pub fn record_group(&mut self, slot: usize, status: i64) -> Result<(), Error> {
        self.groups
            .get_mut(slot)
            .ok_or(Error::Invalid)?
            .record(status);
        Ok(())
    }

    pub fn system(&self) -> &DenialRow {
        &self.system
    }

    pub fn group(&self, slot: usize) -> Option<&DenialRow> {
        self.groups.get(slot)
    }
}

impl Default for DenialCounters {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_abi_denials_and_the_unknown_index_receive_counts() {
        let mut counters = DenialCounters::new();
        for status in -16..=-1 {
            counters.record_system(status);
        }
        for status in [0, 4, -17, -30, -31, i64::MIN] {
            counters.record_system(status);
        }
        let row = counters.system();
        assert_eq!(row.counters()[0], 0);
        assert_eq!(row.counters()[1..=16], [1; 16]);
        assert_eq!(row.counters()[17..31], [0; 14]);
        assert_eq!(row.counters()[31], 4);
        assert_eq!(row.overflow(), 0);
        assert_eq!(core::mem::size_of::<DenialCounters>(), 17 * 264);
    }

    #[test]
    fn namespaces_and_sticky_saturation_preserve_other_rows() {
        let mut counters = DenialCounters::new();
        counters.groups[15].counters[16] = u64::MAX - 1;
        counters.record_group(15, -16).unwrap();
        assert_eq!(counters.group(15).unwrap().overflow(), 0);
        counters.record_group(15, -16).unwrap();
        counters.record_group(15, -16).unwrap();
        assert_eq!(counters.group(15).unwrap().counters()[16], u64::MAX);
        assert_eq!(counters.group(15).unwrap().overflow(), 1 << 16);
        assert_eq!(counters.record_group(16, -1), Err(Error::Invalid));
        assert!(counters.group(16).is_none());
        assert_eq!(counters.system().counters()[16], 0);
        assert_eq!(counters.group(0).unwrap().counters()[16], 0);
    }
}

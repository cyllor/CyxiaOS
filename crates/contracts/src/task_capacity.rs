//! F02 ordinary task storage and immutable deployment limits.
//!
//! This contract describes counts, never spendable CPU or creation authority.
//! Each owner still requires its own registration, grant and retirement checks.
//! Independent recovery slots are outside the ordinary task queue.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskCapacity {
    groups: u8,
    threads: u8,
    pending: u8,
}

impl TaskCapacity {
    /// Physical arrays in this implementation. Scheduler occupancy uses one
    /// bit per thread. D02 stores queued and live obligations in one table.
    pub const STORAGE: Self = Self {
        groups: 16,
        threads: u64::BITS as u8,
        pending: 64,
    };

    /// Preserve all existing slots on the reference deployment.
    pub const REFERENCE: Self = Self::STORAGE;

    /// Select an active prefix before creating any owner. Check the source
    /// widths before narrowing so large inputs cannot wrap into valid limits.
    pub const fn new(groups: usize, threads: usize, pending: usize) -> Option<Self> {
        if groups == 0
            || groups > Self::STORAGE.groups()
            || threads == 0
            || threads > Self::STORAGE.threads()
            || pending == 0
            || pending > Self::STORAGE.pending()
        {
            return None;
        }
        Some(Self {
            groups: groups as u8,
            threads: threads as u8,
            pending: pending as u8,
        })
    }

    pub const fn groups(self) -> usize {
        self.groups as usize
    }

    pub const fn threads(self) -> usize {
        self.threads as usize
    }

    pub const fn pending(self) -> usize {
        self.pending as usize
    }

    /// Full receipt rows for D02. Unconfirmed terminal rows also consume
    /// this capacity, so the live and queued ceilings need not be reachable.
    pub const fn retained_receipts(self) -> usize {
        self.threads() + self.pending()
    }
}

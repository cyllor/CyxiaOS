//! Validated D02 creation-admission capacity profile.
//!
//! D02 keeps fixed, allocation-free receipt, caller-history and retired-actor
//! storage. `D02Limits` names the active portion of that storage together with
//! the creation-token window and default token budget. Every field must be
//! nonzero and within the compile-time storage ceiling. Capacities that share
//! storage must agree: queued and occupied threads each need a receipt row,
//! and a per-group thread cap cannot exceed the owner-wide thread cap.
//!
//! `D02Profile` is the proof that those checks ran. Only a `D02Profile` can be
//! installed in an `Owner`. `D02Limits::LEGACY` reproduces the historical
//! 100 ms window, 64 threads, 64 pending, 16 groups, 8 threads per group and
//! 128 retained receipts. `D02Limits::MAX` lets the owner-wide thread, pending
//! and per-group caps use the full 128-row receipt storage (the legacy 64 is
//! not an architectural thread cap), while group, receipt, caller-history and
//! retired-actor storage remain at their compile-time fixed-array ceilings.
use super::{Error, d02_owner_v0199 as owner};
use cyxia_contracts::{CPU_ACCOUNTING_WINDOW_NS, task_capacity::TaskCapacity};

/// Largest accepted creation-token window and policy-change cooldown. This is
/// the existing one-second policy-change accounting window.
pub const MAX_WINDOW_NS: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct D02Limits {
    /// Creation-token refill window and policy-change cooldown.
    pub window_ns: u64,
    /// Maximum occupied threads (created live or UNKNOWN) across this owner.
    pub max_threads: usize,
    /// Maximum simultaneously queued (not yet started) requests.
    pub max_pending: usize,
    /// Maximum registered task groups.
    pub max_groups: usize,
    /// Maximum occupied threads attached to one group.
    pub max_group_threads: usize,
    /// Maximum cumulative retained constructor receipts (all states).
    pub max_retained_receipts: usize,
    /// Maximum caller-frontier summary slots.
    pub max_history_callers: usize,
    /// Maximum retired actor-generation summary slots.
    pub max_retired_task_identities: usize,
    /// Creation tokens available in a fresh window before an accepted
    /// `SpawnTokens` policy. Must be a value `ActionV2::SpawnTokens` accepts.
    pub default_group_tokens: u16,
}

impl D02Limits {
    /// Exact historical D02 configuration. `Owner::empty()` installs this.
    pub const LEGACY: Self = Self::for_capacity(TaskCapacity::REFERENCE);

    /// Use the same finite task configuration as the scheduler. The ordinary
    /// creation policy also caps each group, even on a larger deployment.
    const fn for_capacity(capacity: TaskCapacity) -> Self {
        const GROUP_THREAD_LIMIT: usize = 8;
        let threads = capacity.threads();
        Self {
            window_ns: CPU_ACCOUNTING_WINDOW_NS,
            max_threads: threads,
            max_pending: capacity.pending(),
            max_groups: capacity.groups(),
            max_group_threads: if threads < GROUP_THREAD_LIMIT {
                threads
            } else {
                GROUP_THREAD_LIMIT
            },
            max_retained_receipts: capacity.retained_receipts(),
            max_history_callers: capacity.groups(),
            max_retired_task_identities: threads,
            default_group_tokens: 2,
        }
    }

    /// Hard ceiling backed by the fixed in-place storage. Thread, pending and
    /// per-group caps may use all 128 receipt rows; group, receipt, history
    /// and retired-actor capacities stop at their legacy fixed-array sizes.
    pub const MAX: Self = Self {
        window_ns: MAX_WINDOW_NS,
        max_threads: owner::MAX_RETAINED_RECEIPTS,
        max_pending: owner::MAX_RETAINED_RECEIPTS,
        max_groups: owner::MAX_GROUPS,
        max_group_threads: owner::MAX_RETAINED_RECEIPTS,
        max_retained_receipts: owner::MAX_RETAINED_RECEIPTS,
        max_history_callers: owner::MAX_HISTORY_CALLERS,
        max_retired_task_identities: owner::MAX_RETIRED_TASK_IDENTITIES,
        default_group_tokens: 8,
    };

    /// Validate zero, ceiling and cross-capacity consistency constraints.
    pub const fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        if self.window_ns == 0 || self.window_ns > MAX_WINDOW_NS {
            return Err(Error::Invalid);
        }
        if self.max_threads == 0 || self.max_threads > max.max_threads {
            return Err(Error::Invalid);
        }
        if self.max_pending == 0 || self.max_pending > max.max_pending {
            return Err(Error::Invalid);
        }
        if self.max_groups == 0 || self.max_groups > max.max_groups {
            return Err(Error::Invalid);
        }
        if self.max_group_threads == 0 || self.max_group_threads > max.max_group_threads {
            return Err(Error::Invalid);
        }
        if self.max_retained_receipts == 0 || self.max_retained_receipts > max.max_retained_receipts
        {
            return Err(Error::Invalid);
        }
        if self.max_history_callers == 0 || self.max_history_callers > max.max_history_callers {
            return Err(Error::Invalid);
        }
        if self.max_retired_task_identities == 0
            || self.max_retired_task_identities > max.max_retired_task_identities
        {
            return Err(Error::Invalid);
        }
        if !matches!(self.default_group_tokens, 1 | 2 | 4 | 8) {
            return Err(Error::Invalid);
        }
        // Every occupied or queued request owns one receipt row. A group cap
        // above the owner-wide cap could never be reached and is inconsistent.
        if self.max_threads > self.max_retained_receipts
            || self.max_pending > self.max_retained_receipts
            || self.max_group_threads > self.max_threads
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Summary metadata bytes for the configured history capacities. The
    /// legacy value is exactly `HISTORY_METADATA_BYTES` (3,456 bytes on the
    /// 64-bit target).
    pub const fn history_metadata_bytes(self) -> usize {
        self.max_history_callers * owner::CALLER_HISTORY_ROW_BYTES
            + self.max_retired_task_identities * owner::RETIRED_TASK_FENCE_ROW_BYTES
    }
}

impl Default for D02Limits {
    fn default() -> Self {
        Self::LEGACY
    }
}

/// Proof that a `D02Limits` passed every zero, ceiling and consistency check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct D02Profile(D02Limits);

impl D02Profile {
    pub const LEGACY: Self = Self::for_capacity(TaskCapacity::REFERENCE);

    /// The checked task counts bound both active and history rows. Ordinary
    /// limits can never exceed the storage used by this owner incarnation.
    pub const fn for_capacity(capacity: TaskCapacity) -> Self {
        Self(D02Limits::for_capacity(capacity))
    }

    /// Ordinary groups in the shared scheduler compete for the same live
    /// registry. The scheduler still enforces placement and CPU commitments,
    /// and D02 retains token windows, UNKNOWN effects and unconfirmed receipts.
    /// Explicit per-group profiles and the legacy constructor are unchanged.
    pub const fn shared_scheduler(capacity: TaskCapacity) -> Self {
        Self(D02Limits {
            max_group_threads: capacity.threads(),
            ..D02Limits::for_capacity(capacity)
        })
    }

    pub const fn new(limits: D02Limits) -> Result<Self, Error> {
        match limits.validate() {
            Ok(()) => Ok(Self(limits)),
            Err(error) => Err(error),
        }
    }

    pub const fn limits(self) -> D02Limits {
        self.0
    }

    pub const fn history_metadata_bytes(self) -> usize {
        self.0.history_metadata_bytes()
    }
}

impl Default for D02Profile {
    fn default() -> Self {
        Self::LEGACY
    }
}

impl TryFrom<D02Limits> for D02Profile {
    type Error = Error;

    fn try_from(limits: D02Limits) -> Result<Self, Self::Error> {
        Self::new(limits)
    }
}

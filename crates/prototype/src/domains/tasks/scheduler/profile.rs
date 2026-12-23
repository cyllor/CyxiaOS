//! Validated scheduling-window and per-business-core budget profile.
//!
//! The legacy design rule (V0.20 §3) is a relationship, not four unrelated
//! constants: each business core commits at most 90 ms of work inside an
//! aligned 100 ms window, leaving 10 ms for IRQ / unattributed kernel work /
//! necessary maintenance, while control work has its own 70 ms ceiling in
//! that same window. A custom window must therefore carry a coherent reserve
//! and control ceiling with it.
//!
//! Both types keep their fields private and there is no runtime setter. A
//! [`Scheduler`](super::Scheduler) is built with one already-validated
//! [`SchedulingProfile`], so every window roll, admission bound, dispatch
//! stop bound and control reservation uses the same checked relationship for
//! the scheduler's whole lifetime.

use crate::domains::{Error, WINDOW_NS};

/// 10% of the legacy 100 ms window, kept as the default reserve.
const LEGACY_IRQ_MAINTENANCE_RESERVE_NS: u64 = WINDOW_NS / 10;
/// 70% of the legacy 100 ms window, kept as the default control ceiling.
const LEGACY_CONTROL_BUDGET_NS: u64 = WINDOW_NS * 7 / 10;

/// The checked per-window budget limits shared by every business core.
///
/// A `BudgetProfile` is only half of the relationship: it names the explicit
/// reserve and control ceiling, while [`SchedulingProfile`] binds them to one
/// window and proves that the implied business budget stays positive and
/// covers the control ceiling. Zero reserve and zero control limits are
/// rejected here because they are never a valid budget; window-relative
/// contradictions are rejected by [`SchedulingProfile::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetProfile {
    irq_maintenance_reserve_ns: u64,
    control_budget_ns: u64,
}

impl BudgetProfile {
    /// Legacy budget pair: 10 ms IRQ/maintenance reserve and 70 ms control
    /// ceiling out of the legacy 100 ms window.
    pub const LEGACY: Self = Self {
        irq_maintenance_reserve_ns: LEGACY_IRQ_MAINTENANCE_RESERVE_NS,
        control_budget_ns: LEGACY_CONTROL_BUDGET_NS,
    };

    /// Construct explicit non-zero budget limits.
    ///
    /// The caller must still bind this pair to a window through
    /// [`SchedulingProfile::new`], which rejects a reserve that consumes the
    /// whole window or a control ceiling above the shared business ceiling.
    pub const fn new(
        irq_maintenance_reserve_ns: u64,
        control_budget_ns: u64,
    ) -> Result<Self, Error> {
        if irq_maintenance_reserve_ns == 0 || control_budget_ns == 0 {
            Err(Error::Range)
        } else {
            Ok(Self {
                irq_maintenance_reserve_ns,
                control_budget_ns,
            })
        }
    }

    /// Per-core CPU-time reserve for IRQ / unattributed kernel work /
    /// necessary maintenance in each aligned window.
    pub const fn irq_maintenance_reserve_ns(self) -> u64 {
        self.irq_maintenance_reserve_ns
    }

    /// Per-core control CPU-time ceiling in each aligned window.
    pub const fn control_budget_ns(self) -> u64 {
        self.control_budget_ns
    }
}

impl Default for BudgetProfile {
    fn default() -> Self {
        Self::LEGACY
    }
}

/// One validated aligned scheduling window together with its budget
/// relationship.
///
/// The scheduler accepts only this type, so the derived business ceiling
/// (`window - reserve`), the control ceiling and the fairness-recovery wait
/// (`window`) can never be paired inconsistently or changed after
/// construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulingProfile {
    window_ns: u64,
    budget: BudgetProfile,
    pool_budget_ns: u64,
}

impl SchedulingProfile {
    /// Legacy profile: 100 ms window, 10 ms IRQ/maintenance reserve, 90 ms
    /// business ceiling and 70 ms control ceiling. All legacy public
    /// scheduler constants and [`Scheduler::new`](super::Scheduler::new)
    /// resolve to this value.
    pub const LEGACY: Self = Self {
        window_ns: WINDOW_NS,
        budget: BudgetProfile::LEGACY,
        // The legacy API spans the full u64 CPU mask.
        pool_budget_ns: (WINDOW_NS - LEGACY_IRQ_MAINTENANCE_RESERVE_NS).saturating_mul(64),
    };

    /// REF-A53-QEMU-4 deployment. The shared limit is fixed at admission.
    /// Changing visibility, affinity or CPU count never replenishes it.
    pub const REFERENCE: Self = {
        // These are deployment grants. They do not scale with an observed
        // CPU count or inherit the legacy constructor's percentage policy.
        let Ok(budget) = BudgetProfile::new(10_000_000, 70_000_000) else {
            panic!("invalid reference reserve")
        };
        let Ok(profile) = Self::new(WINDOW_NS, budget) else {
            panic!("invalid reference window")
        };
        let Ok(pool) = profile.with_pool_budget_ns(360_000_000) else {
            panic!("invalid REF-A53-QEMU-4 scheduler profile")
        };
        pool
    };

    /// A parent allocation may tighten an existing limit, never expand it.
    pub const fn with_pool_budget_ns(self, pool_budget_ns: u64) -> Result<Self, Error> {
        if pool_budget_ns == 0 || pool_budget_ns > self.pool_budget_ns {
            return Err(Error::Range);
        }
        Ok(Self {
            pool_budget_ns,
            ..self
        })
    }

    /// One physical debit ceiling across all CPUs in the aligned window.
    pub const fn pool_budget_ns(self) -> u64 {
        self.pool_budget_ns
    }

    /// Validate an explicit window and budget pair.
    ///
    /// Accepted only when:
    /// - `window_ns > 0`;
    /// - `0 < irq_maintenance_reserve_ns < window_ns`, so the derived
    ///   business budget `window_ns - reserve` is positive;
    /// - `0 < control_budget_ns <= business_budget`, because a control turn
    ///   shares the same physical business ceiling.
    ///
    /// Zero reserve, zero control and contradictory relations return
    /// [`Error::Range`]. The ratio helper [`SchedulingProfile::from_window_ns`]
    /// returns [`Error::Overflow`] when a derived budget cannot be represented.
    pub const fn new(window_ns: u64, budget: BudgetProfile) -> Result<Self, Error> {
        if window_ns == 0 || budget.irq_maintenance_reserve_ns >= window_ns {
            return Err(Error::Range);
        }
        let business_budget_ns = window_ns - budget.irq_maintenance_reserve_ns;
        if budget.control_budget_ns > business_budget_ns {
            return Err(Error::Range);
        }
        Ok(Self {
            window_ns,
            budget,
            pool_budget_ns: business_budget_ns.saturating_mul(64),
        })
    }

    /// Derive the legacy proportions for a custom window: a 1/10 reserve and
    /// a 7/10 control ceiling. The control multiplication is checked so an
    /// unrepresentable derived budget is rejected with [`Error::Overflow`]
    /// rather than silently truncated.
    pub const fn from_window_ns(window_ns: u64) -> Result<Self, Error> {
        let Some(scaled_control) = window_ns.checked_mul(7) else {
            return Err(Error::Overflow);
        };
        let budget = match BudgetProfile::new(window_ns / 10, scaled_control / 10) {
            Ok(budget) => budget,
            Err(error) => return Err(error),
        };
        Self::new(window_ns, budget)
    }

    /// Length of one aligned scheduling window in nanoseconds.
    pub const fn window_ns(self) -> u64 {
        self.window_ns
    }

    /// The validated reserve / control budget pair.
    pub const fn budget(self) -> BudgetProfile {
        self.budget
    }

    /// Per-core CPU-time reserve for IRQ / unattributed kernel work /
    /// necessary maintenance in each aligned window.
    pub const fn irq_maintenance_reserve_ns(self) -> u64 {
        self.budget.irq_maintenance_reserve_ns
    }

    /// Hard per-window business commitment ceiling: the window minus the
    /// explicit IRQ/maintenance reserve.
    pub const fn business_budget_ns(self) -> u64 {
        self.window_ns - self.budget.irq_maintenance_reserve_ns
    }

    /// Per-core control CPU-time ceiling in each aligned window.
    pub const fn control_budget_ns(self) -> u64 {
        self.budget.control_budget_ns
    }

    /// A runnable thread is promoted to fair recovery after one aligned
    /// window of waiting.
    pub const fn fair_wait_ns(self) -> u64 {
        self.window_ns
    }
}

impl Default for SchedulingProfile {
    fn default() -> Self {
        Self::LEGACY
    }
}

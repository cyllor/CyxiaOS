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
//!
//! Two quantities live in a `SchedulingProfile` and must not be confused:
//! `business_budget_ns` is a *per-CPU* scheduling ceiling for one window,
//! while `parent_budget_ns` is the single aggregate CPU-time grant for the
//! deployment, consumed across whichever CPUs actually execute. Adding up
//! per-CPU ceilings (for example `4 * 90 ms`) never mints that aggregate
//! grant. The legacy-compatible [`SchedulingProfile::new`] and
//! [`SchedulingProfile::from_window_ns`] constructors still fill the
//! aggregate with the historical 64-slot `business_budget_ns() * 64`
//! derivation for existing callers; [`SchedulingProfile::new_with_parent_budget`]
//! is the explicit entry whose aggregate is a caller-supplied parent-domain
//! total instead of a per-core multiple. [`DeploymentSchedulingBudget`] is
//! the deployment-level entry: it takes the parent total together with the
//! CPU count, the parallel permits and the per-CPU supply and checks the
//! window / reserve / control relationship before deriving a profile.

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

/// Explicit, caller-supplied deployment-level scheduling budget.
///
/// A `SchedulingProfile` alone cannot tell a checked deployment budget from a
/// hand-written tuple: its parent total and its per-CPU ceiling are two free
/// scalars. This type adds the deployment facts a caller has to state before
/// a profile may be derived:
///
/// - one window length and one shared per-CPU IRQ/maintenance reserve;
/// - the deployment's per-CPU business supply and its control ceiling;
/// - the number of CPUs the deployment covers and the number of parallel
///   permits it declares;
/// - the single parent-domain total across those CPUs.
///
/// Construction checks that the implied per-CPU business ceiling matches
/// *both* the window and the deployment supply. The present `SchedulingProfile`
/// shape has one shared ceiling for every CPU, namely `window - reserve`, so a
/// deployment whose per-CPU supply is smaller than that cannot be represented
/// and is rejected instead of being rounded up to the scheduler ceiling. The
/// control ceiling must fit inside the same per-CPU supply. The parent total
/// must be non-zero and may not exceed the checked sum of the per-CPU supplies;
/// it is never computed as `per_cpu * cpu_count`, and equality is allowed but
/// not assumed. `cpu_count` is limited to the 64 mask slots of `CpuLayout`, and
/// `parallel_permits` must be in `1..=cpu_count`.
///
/// `cpu_count` and `parallel_permits` are deployment declarations. The
/// derived `SchedulingProfile` has no separate global permit field and the
/// scheduler still allows at most one dispatch per CPU; a deployment that
/// needs a tighter global permit bound must enforce it at its own admission
/// path. This type only checks that the declared bound is not above the
/// declared CPU count.
///
/// All values remain caller-supplied candidate inputs. This type is not an
/// authority proof, not a measured supply lower bound (`C_W^lo`), not a window
/// identity and not a ledger. It only makes the arithmetic relationship that
/// the scheduler already enforces explicit and checked at construction time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentSchedulingBudget {
    window_ns: u64,
    per_cpu_supply_ns: u64,
    irq_maintenance_reserve_ns: u64,
    control_budget_ns: u64,
    parent_budget_ns: u64,
    cpu_count: u16,
    parallel_permits: u16,
}

impl DeploymentSchedulingBudget {
    /// Build a checked deployment budget from explicit fields.
    ///
    /// Returns [`Error::Range`] for a zero limit, a CPU count outside
    /// `1..=64`, parallel permits outside `1..=cpu_count`, a per-CPU supply
    /// that is not `window - reserve`, a control ceiling above that supply, or
    /// a parent total above the checked sum of the per-CPU supplies.
    /// [`Error::Overflow`] means the per-CPU supply times the CPU count is not
    /// representable in `u64`; the comparison is made on the checked value so
    /// an overflowing sum can never admit a large parent total.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        window_ns: u64,
        per_cpu_supply_ns: u64,
        irq_maintenance_reserve_ns: u64,
        control_budget_ns: u64,
        parent_budget_ns: u64,
        cpu_count: u16,
        parallel_permits: u16,
    ) -> Result<Self, Error> {
        if window_ns == 0
            || per_cpu_supply_ns == 0
            || irq_maintenance_reserve_ns == 0
            || control_budget_ns == 0
            || parent_budget_ns == 0
            || cpu_count == 0
            || cpu_count > 64
            || parallel_permits == 0
            || parallel_permits > cpu_count
        {
            return Err(Error::Range);
        }
        // The present profile carries one shared `window - reserve` ceiling
        // for every CPU. A deployment that promises less per CPU cannot be
        // represented, so fail closed rather than silently granting more.
        let Some(implied_supply_ns) = window_ns.checked_sub(irq_maintenance_reserve_ns) else {
            return Err(Error::Range);
        };
        if implied_supply_ns != per_cpu_supply_ns || control_budget_ns > per_cpu_supply_ns {
            return Err(Error::Range);
        }
        let Some(total_supply_ns) = per_cpu_supply_ns.checked_mul(cpu_count as u64) else {
            return Err(Error::Overflow);
        };
        if parent_budget_ns > total_supply_ns {
            return Err(Error::Range);
        }
        Ok(Self {
            window_ns,
            per_cpu_supply_ns,
            irq_maintenance_reserve_ns,
            control_budget_ns,
            parent_budget_ns,
            cpu_count,
            parallel_permits,
        })
    }

    /// Aligned window length in nanoseconds.
    pub const fn window_ns(self) -> u64 {
        self.window_ns
    }

    /// Deployment-supplied per-CPU business ceiling for one window.
    pub const fn per_cpu_supply_ns(self) -> u64 {
        self.per_cpu_supply_ns
    }

    /// Shared per-CPU IRQ/maintenance reserve for one window.
    pub const fn irq_maintenance_reserve_ns(self) -> u64 {
        self.irq_maintenance_reserve_ns
    }

    /// Shared per-CPU control ceiling for one window.
    pub const fn control_budget_ns(self) -> u64 {
        self.control_budget_ns
    }

    /// Single parent-domain total across every CPU in the window.
    pub const fn parent_budget_ns(self) -> u64 {
        self.parent_budget_ns
    }

    /// Number of CPUs covered by this deployment budget.
    pub const fn cpu_count(self) -> u16 {
        self.cpu_count
    }

    /// Parallel permits declared by the deployment.
    ///
    /// The derived `SchedulingProfile` does not carry this field; the
    /// scheduler's own one-dispatch-per-CPU rule still applies.
    pub const fn parallel_permits(self) -> u16 {
        self.parallel_permits
    }

    /// The checked sum of the per-CPU supplies (`per_cpu_supply * cpu_count`).
    ///
    /// This is an upper bound for the parent total, not the parent total
    /// itself; the parent is a separate input supplied to [`Self::new`].
    pub const fn total_supply_ns(self) -> u64 {
        // `new` already checked this multiplication.
        self.per_cpu_supply_ns * self.cpu_count as u64
    }

    /// Derive the validated scheduler profile from this deployment budget.
    ///
    /// The derived profile keeps the explicit parent total unchanged; it is
    /// never recomputed from the per-CPU ceiling. Callers that need a
    /// different parent total must construct a new deployment budget.
    pub const fn scheduling_profile(self) -> Result<SchedulingProfile, Error> {
        let Ok(budget) =
            BudgetProfile::new(self.irq_maintenance_reserve_ns, self.control_budget_ns)
        else {
            return Err(Error::Range);
        };
        SchedulingProfile::new_with_parent_budget(self.window_ns, budget, self.parent_budget_ns)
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
    /// Legacy compatibility profile: 100 ms window, 10 ms IRQ/maintenance
    /// reserve, 90 ms business ceiling and 70 ms control ceiling. All legacy
    /// public scheduler constants and
    /// [`Scheduler::new`](super::Scheduler::new) resolve to this value. Its
    /// aggregate is the historical 64-slot `business * 64`, not an explicit
    /// parent-domain grant.
    pub const LEGACY: Self = Self {
        window_ns: WINDOW_NS,
        budget: BudgetProfile::LEGACY,
        // The legacy API spans the full u64 CPU mask.
        pool_budget_ns: (WINDOW_NS - LEGACY_IRQ_MAINTENANCE_RESERVE_NS).saturating_mul(64),
    };

    /// REF-A53-QEMU-4 reference candidate, kept for existing tests and
    /// compatibility. The shared limit is fixed at admission and changing
    /// visibility, affinity or CPU count never replenishes it.
    ///
    /// The fixed 360 ms aggregate equals `4 * 90 ms` only because the
    /// reference topology has four CPUs. It is not a rule that per-CPU
    /// ceilings add up to a parent grant; new callers must supply their
    /// aggregate through [`SchedulingProfile::new_with_parent_budget`].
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

    /// The single parent-domain CPU-time total across all CPUs in one aligned
    /// window. This is the same quantity exposed by
    /// [`SchedulingProfile::pool_budget_ns`]; the name states that it is a
    /// grant, never a per-CPU ceiling that can be summed by the caller.
    pub const fn parent_budget_ns(self) -> u64 {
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

    /// Validate a window/budget pair and take the single aggregate CPU-time
    /// grant explicitly from the caller.
    ///
    /// `parent_budget_ns` is one total over all CPUs that execute under this
    /// scheduler in an aligned window. It is never derived from
    /// [`SchedulingProfile::business_budget_ns`] or from the CPU count; a
    /// caller that only knows per-CPU ceilings has no parent grant yet.
    /// Per-CPU ceilings continue to bound each CPU's own dispatch, while every
    /// new admission, control reservation, completion reserve and dispatch
    /// enlargement is additionally checked against this one aggregate. For
    /// the total itself only zero is rejected; the finite deployment value is
    /// the caller's contract and is not restated here.
    pub const fn new_with_parent_budget(
        window_ns: u64,
        budget: BudgetProfile,
        parent_budget_ns: u64,
    ) -> Result<Self, Error> {
        if parent_budget_ns == 0 {
            return Err(Error::Range);
        }
        match Self::new(window_ns, budget) {
            Ok(profile) => Ok(Self {
                window_ns: profile.window_ns,
                budget: profile.budget,
                pool_budget_ns: parent_budget_ns,
            }),
            Err(error) => Err(error),
        }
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

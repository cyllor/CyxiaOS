//! Candidate-only F11 field-20 "business commitment ratio" capacity ledger.
//!
//! This is a pure, host-testable accounting model. It does not publish a
//! snapshot, change an ABI or promote a gate. The current field-20 producer
//! (`kernel/src/runtime/tasks/domain_tasks.rs::common_metrics`) and its
//! `prototype_runtime/native.rs` caller left the default AArch64 compile graph
//! when the `unified-runtime` feature was retired in commit `3d8c367e`; the
//! v1.3 `RawFeatures.common` channel also has no per-field presence bit for
//! `common[4]` (the real field 20 slot). This model is therefore a candidate
//! only: the exact production wiring blocker is recorded in
//! `docs/implementation/v040-r13-metric-round15-20261226.md`.
//!
//! Design anchors: `docs/design/v0.30.3/分册/F11_AI控制平面与策略闭环.md:117,120`
//! (business occupancy / commitment ratio denominator must come from the real
//! ledger, be integrated over healthy/online intervals, and be missing rather
//! than a fabricated 1000 when the denominator is zero) and
//! `docs/design/v0.4/r7.10/modules/F11_AI_Control.md`.
//!
//! # Modelled invariants
//!
//! * Capacity is the per-CPU business ceiling integrated over the elapsed part
//!   of the aligned scheduler window:
//!   `Σ elapsed_ns × eligible_count × business_budget_ns / window_ns`.
//!   It is never the instantaneous `eligible_count × business_budget_ns`
//!   product and no fixed milli-core value appears here.
//! * The caller supplies `business ∩ healthy ∩ online ∩ !draining ∩
//!   !quarantined` as the eligible mask. A mask change within one topology
//!   epoch, an older epoch, or a backwards clock fails closed.
//! * Windows are aligned like `Scheduler` (`now / window_ns`). Capacity never
//!   crosses a window boundary; skipped windows add nothing.
//! * A topology-epoch change inside a window discards that window's mixed
//!   denominator. Readings are `Missing(TopologyChanged)` until the next
//!   aligned window; that window is attributed only to the new epoch.
//! * Zero integrated capacity is `Missing(ZeroCapacity)` — never the old
//!   `0`/`1000` fabrication. `new_commitments_allowed` is false whenever the
//!   denominator is missing.
//! * All arithmetic is checked `u128`; the permille value uses the exact
//!   rational accumulated denominator, not a rounded intermediate capacity.

use crate::domains::Error;

/// Version of this pure candidate model (not a wire or ABI version).
pub const BUSINESS_CAPACITY_MODEL_VERSION: u16 = 1;

/// Why field 20 has no numeric value. Absence is neither 0 nor 1000 permille.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusinessCapacityGap {
    /// No observation has reached the ledger yet.
    NoObservation,
    /// The topology epoch changed inside this aligned window, so the window
    /// would mix two denominators. It is discarded; the next window is valid.
    TopologyChanged,
    /// No positive eligible CPU time has been integrated in this window.
    ZeroCapacity,
    /// The same topology epoch arrived with a different eligible mask. The
    /// ledger fails closed until a newer epoch is observed.
    EpochConflict,
    /// The exact wide-integer numerator could not be represented.
    ArithmeticOverflow,
}

/// Field-20 value in permille, or an explicit missing reading.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusinessCommitmentRatio {
    Permille(u16),
    Missing(BusinessCapacityGap),
}

impl BusinessCommitmentRatio {
    /// Numeric value only when the denominator exists and is non-zero.
    pub const fn value(self) -> Option<u16> {
        match self {
            Self::Permille(value) => Some(value),
            Self::Missing(_) => None,
        }
    }
}

/// Small state machine for the field-20 denominator.
///
/// The caller must call [`Self::observe`] on every layout publish and on the
/// snapshot read. Between two observations the previous `(topology_epoch,
/// eligible_mask)` is assumed to have held; a real transition must be observed
/// at its timestamp so the split is attributed correctly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BusinessCapacityLedger {
    window_ns: u64,
    per_cpu_budget_ns: u64,
    seen: bool,
    topology_epoch: u64,
    eligible_mask: u64,
    window: u64,
    last_ns: u64,
    /// Exact `Σ elapsed_ns × eligible_count × per_cpu_budget_ns` for the
    /// current aligned window. Dividing by `window_ns` yields capacity ns.
    integrated_scaled_ns: u128,
    /// Aligned window whose denominator would mix two topology epochs.
    mixed_window: Option<u64>,
    /// Epoch that arrived with a mask different from the one already seen.
    conflict_epoch: Option<u64>,
}

impl BusinessCapacityLedger {
    /// Checked constructor for a configuration pair.
    ///
    /// `per_cpu_budget_ns` is the validated per-CPU business ceiling of one
    /// window (`SchedulingProfile::business_budget_ns`), never an aggregate.
    pub const fn try_new(window_ns: u64, per_cpu_budget_ns: u64) -> Result<Self, Error> {
        if window_ns == 0 || per_cpu_budget_ns == 0 || per_cpu_budget_ns > window_ns {
            return Err(Error::Range);
        }
        Ok(Self {
            window_ns,
            per_cpu_budget_ns,
            seen: false,
            topology_epoch: 0,
            eligible_mask: 0,
            window: 0,
            last_ns: 0,
            integrated_scaled_ns: 0,
            mixed_window: None,
            conflict_epoch: None,
        })
    }

    /// Infallible form for a profile that is already validated.
    pub const fn new(window_ns: u64, per_cpu_budget_ns: u64) -> Self {
        match Self::try_new(window_ns, per_cpu_budget_ns) {
            Ok(ledger) => ledger,
            Err(_) => panic!("invalid business capacity ledger geometry"),
        }
    }

    pub const fn window_ns(&self) -> u64 {
        self.window_ns
    }

    pub const fn per_cpu_budget_ns(&self) -> u64 {
        self.per_cpu_budget_ns
    }

    pub const fn window_index(&self) -> u64 {
        self.window
    }

    pub const fn topology_epoch(&self) -> u64 {
        self.topology_epoch
    }

    /// Feed one timestamped observation of the eligible business CPU set.
    ///
    /// `topology_epoch` is the layout/core generation and `eligible_mask` is
    /// the caller's `business ∩ healthy ∩ online ∩ !draining ∩ !quarantined`
    /// mask. Epoch generations must be non-zero and non-decreasing.
    pub fn observe(
        &mut self,
        at_ns: u64,
        topology_epoch: u64,
        eligible_mask: u64,
    ) -> Result<(), Error> {
        if topology_epoch == 0 {
            return Err(Error::Range);
        }
        if !self.seen {
            self.seen = true;
            self.topology_epoch = topology_epoch;
            self.eligible_mask = eligible_mask;
            self.window = at_ns / self.window_ns;
            self.last_ns = at_ns;
            self.integrated_scaled_ns = 0;
            self.mixed_window = None;
            self.conflict_epoch = None;
            return Ok(());
        }
        if at_ns < self.last_ns {
            return Err(Error::Stale);
        }
        if topology_epoch < self.topology_epoch {
            return Err(Error::Stale);
        }
        if topology_epoch != self.topology_epoch {
            // The new epoch starts at `at_ns`. A window already in progress
            // would mix denominators, so it stays missing; an epoch change
            // exactly on an aligned boundary starts a clean new window.
            self.topology_epoch = topology_epoch;
            self.eligible_mask = eligible_mask;
            self.window = at_ns / self.window_ns;
            self.last_ns = at_ns;
            self.integrated_scaled_ns = 0;
            self.conflict_epoch = None;
            self.mixed_window = if at_ns % self.window_ns == 0 {
                None
            } else {
                Some(self.window)
            };
            return Ok(());
        }
        if self.conflict_epoch == Some(topology_epoch) {
            return Err(Error::Conflict);
        }
        if eligible_mask != self.eligible_mask {
            // A layout publish must bump the topology epoch when the mask
            // changes. Reject the contradiction and stay closed until a new
            // epoch is observed.
            self.conflict_epoch = Some(topology_epoch);
            self.integrated_scaled_ns = 0;
            self.last_ns = at_ns;
            return Err(Error::Conflict);
        }
        let next_window = at_ns / self.window_ns;
        if next_window == self.window {
            self.integrate(at_ns - self.last_ns)?;
            self.last_ns = at_ns;
            return Ok(());
        }
        // Close the old window at its boundary, then attribute only the new
        // window's elapsed prefix to the new window. Any skipped window adds
        // nothing.
        let boundary = self
            .window
            .checked_add(1)
            .ok_or(Error::Overflow)?
            .checked_mul(self.window_ns)
            .ok_or(Error::Overflow)?;
        if boundary > self.last_ns {
            self.integrate(boundary - self.last_ns)?;
        }
        self.window = next_window;
        self.integrated_scaled_ns = 0;
        self.mixed_window = None;
        let start = next_window
            .checked_mul(self.window_ns)
            .ok_or(Error::Overflow)?;
        self.integrate(at_ns - start)?;
        self.last_ns = at_ns;
        Ok(())
    }

    fn integrate(&mut self, elapsed_ns: u64) -> Result<(), Error> {
        let amount = u128::from(elapsed_ns)
            .checked_mul(u128::from(self.eligible_mask.count_ones()))
            .and_then(|value| value.checked_mul(u128::from(self.per_cpu_budget_ns)))
            .ok_or(Error::Overflow)?;
        self.integrated_scaled_ns = self
            .integrated_scaled_ns
            .checked_add(amount)
            .ok_or(Error::Overflow)?;
        Ok(())
    }

    /// Why no numeric field-20 value exists, or `None` when one does.
    pub fn gap(&self) -> Option<BusinessCapacityGap> {
        if !self.seen {
            return Some(BusinessCapacityGap::NoObservation);
        }
        if self.conflict_epoch == Some(self.topology_epoch) {
            return Some(BusinessCapacityGap::EpochConflict);
        }
        if self.mixed_window == Some(self.window) {
            return Some(BusinessCapacityGap::TopologyChanged);
        }
        // The exact denominator is `integrated_scaled_ns / window_ns`. Below
        // one whole nanosecond of integrated capacity the integer capacity is
        // zero, so it is missing as well.
        if self.integrated_scaled_ns < u128::from(self.window_ns) {
            return Some(BusinessCapacityGap::ZeroCapacity);
        }
        None
    }

    /// Integrated admissible business capacity (ns) for this window so far.
    ///
    /// `None` means the denominator is missing or zero. The value is floored
    /// to whole nanoseconds; `commitment_ratio` uses the exact rational
    /// denominator and does not inherit that floor.
    pub fn admissible_capacity_ns(&self) -> Option<u128> {
        if self.gap().is_some() {
            return None;
        }
        Some(self.integrated_scaled_ns / u128::from(self.window_ns))
    }

    /// Field 20: `floor(1000 × committed_ns / integrated admissible capacity)`.
    ///
    /// A missing denominator never yields a numeric value, in particular it
    /// cannot become the old fabricated 1000 milli-core. Values are capped at
    /// the field's H=1000 saturation bound.
    pub fn commitment_ratio(&self, committed_ns: u64) -> BusinessCommitmentRatio {
        if let Some(gap) = self.gap() {
            return BusinessCommitmentRatio::Missing(gap);
        }
        let Some(numerator) = u128::from(committed_ns)
            .checked_mul(1000)
            .and_then(|value| value.checked_mul(u128::from(self.window_ns)))
        else {
            return BusinessCommitmentRatio::Missing(BusinessCapacityGap::ArithmeticOverflow);
        };
        let permille = numerator / self.integrated_scaled_ns;
        BusinessCommitmentRatio::Permille(permille.min(1000) as u16)
    }

    /// Admission gate for this scope: false for every missing denominator,
    /// including the zero-capacity and topology-mixed windows.
    pub fn new_commitments_allowed(&self) -> bool {
        self.gap().is_none()
    }
}

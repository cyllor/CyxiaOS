//! Default-off A09/W09 candidate: gate the F02-01 paired completion supply on
//! the A09 unified-CPU eligibility observation.
//!
//! Compiled only with the explicitly chosen `unified-cpu-pool` Cargo feature.
//! No native caller and no change to the default scheduler path, its fixed
//! CPU handling or any budget ledger. This is a host/model candidate adapter;
//! it does not capture a hardware stop or establish G1-IF-01.
//!
//! # What this adapter does not add
//!
//! * No second ledger and no new quota. The business slice and its
//!   independently prepaid completion allowance remain the same two debits of
//!   the one `Scheduler` physical ledger, issued atomically by
//!   `dispatch_with_completion_reserve` and settled by the exact original
//!   `Dispatch`. The caller supplies every numeric value (slice, completion
//!   reserve, headroom, cadence); there is no built-in 89 ms / 1 ms allocation.
//! * No synthetic stop fact. The caller still passes the trusted
//!   `ExecutionStop` through the existing exact-dispatch
//!   `confirm_dispatch_stopped` callback, then settles the original business
//!   receipt before the separately measured completion receipt.
//! * No CPU-id authority. `CpuId` is an opaque locator and CPU 0 is an
//!   ordinary eligible CPU. The caller must supply the exact
//!   slot <-> opaque-CPU-id <-> CPU-generation binding from its protected
//!   topology adapter; this candidate does not infer it from `CpuLayout`, a
//!   CPU number, a mask bit or a scheduler slot.
//!
//! The eligibility check is the admission gate for a **new** paired grant.
//! Once the paired grant was admitted, a later observation change does not
//! revoke the already-admitted obligation: the business stop proof and the
//! prepaid completion interval retain their original exact identity. A new
//! dispatch after settlement must authorize again.

use cyxia_kernel_core::security::unified_cpu::{
    CpuAffinity, CpuEligibilityRequest, CpuId, EligibleCpu, IsaFeatures, PartitionAccess,
};
use cyxia_kernel_core::security::unified_cpu_observation::{
    EligibilityObservation, ObservationDenial, ObservationEpochs,
};

use super::{
    BusinessReceipt, CompletionReceipt, CompletionSupply, CompletionTurn, CpuLayout, Dispatch,
    Error as SchedulerError, ExecutionStop, Scheduler,
};

/// Exact placement binding between one scheduler slot and one opaque unified
/// CPU instance. The caller gets this from its protected topology adapter;
/// neither a dense mask nor a scheduler slot can be converted into it here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedCompletionBinding {
    slot: usize,
    cpu: CpuId,
    cpu_generation: u64,
}

impl UnifiedCompletionBinding {
    /// Adopt a caller-supplied slot <-> CPU instance mapping. Construction is
    /// evidence of placement only and grants no eligibility.
    pub const fn new(slot: usize, cpu: CpuId, cpu_generation: u64) -> Self {
        Self {
            slot,
            cpu,
            cpu_generation,
        }
    }

    /// Dense scheduler slot used for this dispatch and its original CPU.
    pub const fn slot(self) -> usize {
        self.slot
    }

    /// Opaque unified CPU locator. CPU 0 is not special.
    pub const fn cpu(self) -> CpuId {
        self.cpu
    }

    /// Exact CPU instance generation supplied by the protected topology.
    pub const fn cpu_generation(self) -> u64 {
        self.cpu_generation
    }
}

/// Why the unified eligibility-constrained completion admission was refused.
///
/// A scheduler refusal after the eligibility gate reports the scheduler's own
/// error unchanged so a budget/RT/identity failure is not mistaken for a
/// stale qualification observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedCompletionError {
    /// The current observation refused this CPU before any scheduler debit.
    Eligibility(ObservationDenial),
    /// The existing scheduler path refused the paired grant.
    Scheduler(SchedulerError),
}

impl From<SchedulerError> for UnifiedCompletionError {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

impl UnifiedCompletionError {
    /// The eligibility denial when the adapter refused before touching the
    /// scheduler; `None` for a scheduler-side refusal.
    pub const fn eligibility_denial(self) -> Option<ObservationDenial> {
        match self {
            Self::Eligibility(denial) => Some(denial),
            Self::Scheduler(_) => None,
        }
    }
}

/// A paired business + prepaid completion grant whose original dispatch was
/// admitted through the current unified eligibility observation for this exact
/// CPU instance.
///
/// The wrapper adds no accounting of its own: every dispatch, stop
/// confirmation, completion start and receipt settlement call is forwarded to
/// the existing `CompletionSupply` / `Scheduler` sequence. `begin_completion`
/// and `settle` always use the bound slot, never a caller-supplied CPU, so an
/// eligible CPU cannot have its completion work charged to another CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedCompletionSupply {
    supply: CompletionSupply,
    binding: UnifiedCompletionBinding,
    eligible: EligibleCpu,
}

impl UnifiedCompletionSupply {
    /// Authorize the exact CPU instance against the current observation and
    /// only then ask the real scheduler for the paired grant.
    ///
    /// `Ok(None)` is the scheduler's ordinary capacity/RT fallback with no
    /// debit or reservation left behind; the caller may use the legacy path
    /// then. `Err(UnifiedCompletionError::Eligibility(_))` guarantees the
    /// scheduler was not touched. No numeric profile value is implicit here:
    /// `maximum_ns`, `headroom_ns` and `completion_ns` come from the caller's
    /// deployment contract and are measured against the one scheduler ledger.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve(
        scheduler: &mut Scheduler,
        binding: UnifiedCompletionBinding,
        observation: &EligibilityObservation<'_>,
        current: ObservationEpochs,
        required_features: IsaFeatures,
        affinity: CpuAffinity<'_>,
        partitions: PartitionAccess<'_>,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
        headroom_ns: u64,
        completion_ns: u64,
    ) -> Result<Option<Self>, UnifiedCompletionError> {
        let request = CpuEligibilityRequest {
            cpu: binding.cpu,
            profile_generation: observation.profile_generation(),
            cpu_generation: binding.cpu_generation,
            required_features,
            affinity,
            partitions,
        };
        let eligible = observation
            .authorize(current, request)
            .map_err(UnifiedCompletionError::Eligibility)?;
        // `authorize` echoes the exact record it accepted. Keep the binding
        // invariant explicit instead of trusting a caller-side mapping.
        if eligible.cpu() != binding.cpu
            || eligible.cpu_generation() != binding.cpu_generation
            || eligible.profile_generation() != observation.profile_generation()
        {
            return Err(UnifiedCompletionError::Eligibility(
                ObservationDenial::NotDeclared,
            ));
        }
        match CompletionSupply::reserve(
            scheduler,
            binding.slot,
            layout,
            now,
            maximum_ns,
            headroom_ns,
            completion_ns,
        )? {
            Some(supply) => Ok(Some(Self {
                supply,
                binding,
                eligible,
            })),
            None => Ok(None),
        }
    }

    /// The exact original business dispatch to carry to the stop proof.
    pub const fn dispatch(&self) -> Dispatch {
        self.supply.dispatch()
    }

    /// Forward the trusted exact-dispatch stop observation. The callback must
    /// compare the observed `Dispatch` with [`Self::dispatch`] and return only
    /// `Returned` or `NotEntered`; elapsed time, IRQ delivery or an observation
    /// change is not a stop proof.
    pub fn confirm_stop(
        &self,
        scheduler: &mut Scheduler,
        verify_stop: impl FnOnce(Dispatch) -> Result<ExecutionStop, SchedulerError>,
    ) -> Result<(), SchedulerError> {
        self.supply.confirm_stop(scheduler, verify_stop)
    }

    /// Execution is proven stopped while the original accounting receipt may
    /// still be unpaid (`active()` continues to show that debt).
    pub fn is_stopped(&self, scheduler: &Scheduler) -> Result<bool, SchedulerError> {
        self.supply.is_stopped(scheduler)
    }

    /// Begin the one prepaid completion turn on the bound original CPU. The
    /// caller cannot supply a different execution CPU.
    pub fn begin_completion(
        &self,
        scheduler: &mut Scheduler,
        layout: CpuLayout,
        now: u64,
    ) -> Result<CompletionTurn, SchedulerError> {
        self.supply
            .begin_completion(scheduler, self.binding.slot, layout, now)
    }

    /// Charge the independently measured business interval first, then the
    /// separately measured completion interval. This is the existing
    /// `CompletionSupply::settle` ordering on the bound CPU; no time or debt is
    /// merged between the two receipts.
    pub fn settle(
        &self,
        scheduler: &mut Scheduler,
        turn: CompletionTurn,
        business: BusinessReceipt,
        completion: CompletionReceipt,
    ) -> Result<(), SchedulerError> {
        self.supply
            .settle(scheduler, self.binding.slot, turn, business, completion)
    }

    /// Exact placement binding used for this grant.
    pub const fn binding(&self) -> UnifiedCompletionBinding {
        self.binding
    }

    /// Eligibility evidence evaluated at this dispatch admission.
    pub const fn eligible(&self) -> EligibleCpu {
        self.eligible
    }
}

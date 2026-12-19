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
//!   ordinary eligible CPU.
//! * No caller-fabricated admission evidence. A new paired grant is admitted
//!   only through [`ProtectedCompletionAdmission`], whose fields are private
//!   and whose constructor is crate-private (the same protected-token model as
//!   the kernel-core `ProtectedEligibilitySnapshot`). The public
//!   `EligibilityObservation` remains a host/model value and cannot be passed
//!   to `reserve`.
//!
//! # Same-source placement
//!
//! The protected admission token carries both the eligibility observation and
//! the protected topology's `slot <-> CpuId <-> cpu_generation` bindings. The
//! caller names only the opaque `CpuId`; the scheduler slot and CPU generation
//! are resolved from that one token. A CPU with no entry, an ambiguous token
//! (duplicate slot or locator) or an entry whose generation does not match the
//! observation is refused before the scheduler is touched. There is currently
//! no production protected topology producer (`ObservationGap`), so this
//! token has no external constructor and cannot be minted by a task, wire
//! record or AI decision.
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

/// Exact placement entry between one scheduler slot and one opaque unified
/// CPU instance. It is inert data: it grants no eligibility and is only
/// consumed after being captured into a crate-private
/// [`ProtectedCompletionAdmission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedCompletionBinding {
    slot: usize,
    cpu: CpuId,
    cpu_generation: u64,
}

impl UnifiedCompletionBinding {
    /// Candidate value constructor. Consuming a binding still requires the
    /// crate-private protected admission token; this type alone authorizes
    /// nothing.
    #[allow(dead_code)] // Minted by the protected adapter once integrated.
    pub(crate) const fn new(slot: usize, cpu: CpuId, cpu_generation: u64) -> Self {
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

/// Why a protected placement token could not name one scheduler slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementDenial {
    /// The protected topology token has no binding for the requested CPU.
    NotBound,
    /// Two entries claim the same slot or locator; the token is ambiguous.
    Ambiguous,
    /// A binding carries CPU generation zero.
    InvalidGeneration,
    /// The scheduler's dense CPU index does not fit its `u16` locator.
    SlotOutOfRange,
}

/// A captured, protected admission token for one completion dispatch.
///
/// Both the eligibility view and the `slot <-> CpuId <-> cpu_generation`
/// bindings come from the same captured token. Host code, a task, a wire
/// record or an AI decision cannot construct it from a public
/// `EligibilityObservation`; only the crate-internal protected adapter can.
/// This models the protected boundary; a real protected topology source is
/// still an open `ObservationGap` and no production constructor exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectedCompletionAdmission<'a> {
    observation: EligibilityObservation<'a>,
    bindings: &'a [UnifiedCompletionBinding],
}

impl<'a> ProtectedCompletionAdmission<'a> {
    /// Only the protected topology adapter may mint this token, after it
    /// captured both the observation records and the slot bindings from
    /// protected state.
    #[allow(dead_code)] // Constructed by the protected adapter once integrated.
    pub(crate) const fn from_protected_adapter(
        observation: EligibilityObservation<'a>,
        bindings: &'a [UnifiedCompletionBinding],
    ) -> Self {
        Self {
            observation,
            bindings,
        }
    }

    /// Resolve the exact CPU instance from the protected binding table. Every
    /// entry is validated, not only the selected one, so a malformed or
    /// ambiguous token fails closed before any authorization or debit.
    fn binding_for(&self, cpu: CpuId) -> Result<UnifiedCompletionBinding, PlacementDenial> {
        let mut selected = None;
        for (index, binding) in self.bindings.iter().enumerate() {
            if binding.cpu_generation == 0 {
                return Err(PlacementDenial::InvalidGeneration);
            }
            if binding.slot > usize::from(u16::MAX) {
                return Err(PlacementDenial::SlotOutOfRange);
            }
            if self.bindings[..index]
                .iter()
                .any(|prior| prior.cpu == binding.cpu || prior.slot == binding.slot)
            {
                return Err(PlacementDenial::Ambiguous);
            }
            if binding.cpu == cpu {
                selected = Some(*binding);
            }
        }
        selected.ok_or(PlacementDenial::NotBound)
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
    /// The protected placement token does not name one valid scheduler slot.
    Placement(PlacementDenial),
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
    /// scheduler; `None` for a placement or scheduler-side refusal.
    pub const fn eligibility_denial(self) -> Option<ObservationDenial> {
        match self {
            Self::Eligibility(denial) => Some(denial),
            Self::Placement(_) | Self::Scheduler(_) => None,
        }
    }
}

/// A paired business + prepaid completion grant whose original dispatch was
/// admitted through the protected unified admission token for this exact CPU
/// instance.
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
    /// Authorize the exact CPU instance from the protected admission token and
    /// only then ask the real scheduler for the paired grant.
    ///
    /// `current_profile_generation` is an explicit *current* input; it is
    /// never back-filled from the captured observation, so an old observation
    /// with a stale profile generation is refused by the model's
    /// `StaleProfileGeneration` gate. `cpu` is the opaque locator requested by
    /// the caller; the scheduler slot and CPU generation come from the
    /// protected token's binding table, not from separate caller arguments.
    ///
    /// `Ok(None)` is the scheduler's ordinary capacity/RT fallback with no
    /// debit or reservation left behind; the caller may use the legacy path
    /// then. `Err(UnifiedCompletionError::Eligibility(_))` and
    /// `Err(UnifiedCompletionError::Placement(_))` guarantee the scheduler
    /// was not touched. No numeric profile value is implicit here:
    /// `maximum_ns`, `headroom_ns` and `completion_ns` come from the caller's
    /// deployment contract and are measured against the one scheduler ledger.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve(
        scheduler: &mut Scheduler,
        admission: &ProtectedCompletionAdmission<'_>,
        cpu: CpuId,
        current_profile_generation: u64,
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
        let binding = admission
            .binding_for(cpu)
            .map_err(UnifiedCompletionError::Placement)?;
        let request = CpuEligibilityRequest {
            cpu: binding.cpu,
            profile_generation: current_profile_generation,
            cpu_generation: binding.cpu_generation,
            required_features,
            affinity,
            partitions,
        };
        let eligible = admission
            .observation
            .authorize(current, request)
            .map_err(UnifiedCompletionError::Eligibility)?;
        // `authorize` echoes the exact record it accepted. Keep the binding
        // invariant explicit instead of trusting a caller-side mapping.
        if eligible.cpu() != binding.cpu
            || eligible.cpu_generation() != binding.cpu_generation
            || eligible.profile_generation() != current_profile_generation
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
            Some(supply) => {
                // The scheduler sets `Dispatch::cpu` from the bound slot's
                // admitted `ThreadSpec::cpu` and `Dispatch::core_generation`
                // from the layout. Both were checked above; keep the identity
                // explicit so a scheduler side drift cannot publish a grant
                // whose accounting slot differs from the protected binding.
                let dispatch = supply.dispatch();
                debug_assert_eq!(usize::from(dispatch.cpu), binding.slot);
                debug_assert_eq!(dispatch.core_generation, layout.generation);
                Ok(Some(Self {
                    supply,
                    binding,
                    eligible,
                }))
            }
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

#[cfg(test)]
mod tests;

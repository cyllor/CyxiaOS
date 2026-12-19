//! Default-off A09/W02 candidate: bind the pure `CpuRef` / `OwnerEpoch` /
//! `StopProof` custody types to the production scheduler's final dispatch,
//! settle and relocation boundary.
//!
//! This module is compiled only with the explicitly chosen `unified-cpu-pool`
//! Cargo feature. The default scheduler path, its per-CPU budget arithmetic,
//! `busy` rules, CPU0 handling and the default `Cpu0BudgetLedger` are unchanged.
//! These are host-model candidate methods with no native caller; they do not
//! capture a hardware stop or establish G1-IF-01.
//!
//! `Scheduler` retains one `OwnerState` per admitted thread slot. Its monotonic
//! dispatch sequence and owner epoch therefore survive across dispatches and
//! migrations instead of being rebuilt on every grant. The public `OwnerState`
//! constructor and independent `DispatchIdentity` construction allocate a
//! process-unique instance tag, so repeating the descriptive fields (thread,
//! epoch, sequence, CPU) cannot recreate a live identity or validate a foreign
//! proof.
//!
//! A `StoppedDispatch` can only be minted by consuming the unique
//! `DispatchHandle` returned with a scheduler grant. Settlement and migration
//! operate on it through `&mut StoppedDispatch`: every rejection leaves the
//! token's proof and owner snapshot untouched, and the scheduler owner custody
//! in place. The ordinary accounting and relocation transitions are first run
//! on an accounting-only snapshot; the real scheduler and owner are changed
//! only after both transitions succeed. On success the one-shot proof is
//! consumed, so one physical stop is committed at most once.

use super::{CpuLayout, Dispatch, Error as SchedulerError, ExecutionStop, RunState, Scheduler};
use cyxia_kernel_core::control_plane::Identity;
pub(crate) use cyxia_kernel_core::unified_cpu_pool::OwnerState;
use cyxia_kernel_core::unified_cpu_pool::{
    CpuRef, DispatchHandle, DispatchIdentity, Error as OwnerError, OwnerEpoch, OwnerIdentity,
    StopOutcome, StopProof, validate_current_cpu,
};

/// Failure of a candidate owner-bound scheduler transition. Scheduler and
/// owner failures stay distinct so a budget refusal cannot be mistaken for a
/// stale generation or stop proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerWiringError {
    Scheduler(SchedulerError),
    Owner(OwnerError),
    /// The scheduler's exact dispatch thread / CPU generation does not match
    /// the owner custody carried by the token.
    StaleBinding,
}

impl From<SchedulerError> for OwnerWiringError {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

impl From<OwnerError> for OwnerWiringError {
    fn from(error: OwnerError) -> Self {
        Self::Owner(error)
    }
}

/// Independently measured stop receipt for one scheduler dispatch. It is a
/// candidate-side bundle; the accounting itself stays in `settle_dispatch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopReceipt {
    pub actual_ns: u64,
    pub state: RunState,
    pub finished_ns: u64,
    pub ran_workload: bool,
}

/// A scheduler grant paired with the one owner custody and dispatch handle
/// for that exact dispatch. Not `Clone`: `stop` consumes it and mints the only
/// usable `StopProof`. The `OwnerState` itself remains held by the scheduler.
#[derive(Debug)]
pub struct OwnedDispatch {
    dispatch: Dispatch,
    handle: DispatchHandle,
    owner: OwnerIdentity,
}

impl OwnedDispatch {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn owner(&self) -> OwnerIdentity {
        self.owner
    }

    /// The exact in-flight dispatch identity, including its instance tag.
    pub const fn identity(&self) -> DispatchIdentity {
        self.handle.identity()
    }

    /// Record the trusted adapter's stop observation for this exact dispatch.
    /// A timeout, IRQ delivery or changed topology is not a stop observation
    /// and has no `ExecutionStop` variant.
    pub fn stop(self, outcome: ExecutionStop) -> StoppedDispatch {
        let outcome = match outcome {
            ExecutionStop::NotEntered => StopOutcome::NotEntered,
            ExecutionStop::Returned => StopOutcome::Returned,
        };
        let identity = self.handle.identity();
        StoppedDispatch {
            dispatch: self.dispatch,
            identity,
            proof: Some(self.handle.stop(outcome)),
            owner: self.owner,
        }
    }
}

/// A stopped scheduler dispatch with its exact, single-use stop proof and the
/// owner snapshot of that same dispatch. The proof is `Some` until a
/// successful settlement or migration consumes it; every rejected transition
/// leaves it intact for a corrected retry.
#[derive(Debug)]
pub struct StoppedDispatch {
    dispatch: Dispatch,
    identity: DispatchIdentity,
    proof: Option<StopProof>,
    owner: OwnerIdentity,
}

impl StoppedDispatch {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn identity(&self) -> DispatchIdentity {
        self.identity
    }

    pub fn proof(&self) -> Option<&StopProof> {
        self.proof.as_ref()
    }

    pub const fn owner(&self) -> OwnerIdentity {
        self.owner
    }

    /// True once a settlement or migration has consumed the proof.
    pub const fn is_consumed(&self) -> bool {
        self.proof.is_none()
    }
}

/// Owner custody returned after the exact proof settled the scheduler grant.
/// Custody remains in the scheduler so the next dispatch keeps the same owner
/// instance, sequence and epoch.
#[derive(Debug)]
pub struct SettledDispatch {
    dispatch: Dispatch,
    identity: DispatchIdentity,
    owner: OwnerIdentity,
    outcome: StopOutcome,
}

impl SettledDispatch {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn identity(&self) -> DispatchIdentity {
        self.identity
    }

    pub const fn owner(&self) -> OwnerIdentity {
        self.owner
    }

    pub const fn outcome(&self) -> StopOutcome {
        self.outcome
    }
}

/// Result of the candidate settlement that also committed an owner migration.
#[derive(Debug)]
pub struct SettledMigration {
    dispatch: Dispatch,
    identity: DispatchIdentity,
    custody: OwnerIdentity,
    outcome: StopOutcome,
}

impl SettledMigration {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn identity(&self) -> DispatchIdentity {
        self.identity
    }

    pub const fn owner(&self) -> OwnerIdentity {
        self.custody
    }

    pub const fn custody(&self) -> OwnerIdentity {
        self.custody
    }

    pub const fn outcome(&self) -> StopOutcome {
        self.outcome
    }
}

fn binding(dispatch: &Dispatch) -> Result<(Identity, CpuRef), OwnerWiringError> {
    let thread = Identity {
        id: dispatch.thread.id,
        generation: dispatch.thread.generation,
    };
    if !thread.valid() {
        return Err(OwnerWiringError::Owner(OwnerError::InvalidThread));
    }
    let cpu = CpuRef::from_u64(u64::from(dispatch.cpu), dispatch.core_generation)?;
    Ok((thread, cpu))
}

/// Require the scheduler-retained owner custody to describe exactly this
/// scheduler grant and require the stop proof to match the owner's in-flight
/// dispatch.
fn validate_stopped(
    owner: &OwnerState,
    dispatch: &Dispatch,
    proof: &StopProof,
) -> Result<StopOutcome, OwnerWiringError> {
    let (thread, cpu) = binding(dispatch)?;
    if owner.thread() != thread || owner.cpu() != cpu {
        return Err(OwnerWiringError::StaleBinding);
    }
    let in_flight = owner.in_flight().ok_or(OwnerError::NoInFlight)?;
    if in_flight.thread() != thread || in_flight.cpu() != cpu {
        return Err(OwnerWiringError::StaleBinding);
    }
    Ok(owner.identity().validate_stop(in_flight, proof)?)
}

/// A proved `NotEntered` stop must not claim any measured execution or
/// workload. The ordinary scheduler only performs this check when a paired
/// completion debt exists; the candidate token carries the stop outcome for
/// every dispatch, so it enforces the same rule unconditionally.
fn validate_receipt(outcome: StopOutcome, receipt: &StopReceipt) -> Result<(), OwnerWiringError> {
    if outcome == StopOutcome::NotEntered && (receipt.actual_ns != 0 || receipt.ran_workload) {
        Err(SchedulerError::Conflict.into())
    } else {
        Ok(())
    }
}

impl Scheduler {
    /// Candidate form of the ordinary `dispatch` path under the explicit
    /// `unified-cpu-pool` feature. It runs the existing selection, charging and
    /// accounting unchanged, then returns the grant paired with the
    /// scheduler-retained owner custody and its one-shot dispatch handle.
    ///
    /// The handle pins exactly this dispatch's selected CPU id and
    /// `core_generation`; CPU0 and sparse ids use the same path. The owner
    /// state persists in the scheduler per thread slot: `owner_epoch` must
    /// match the retained owner epoch (a rollback or skip is refused), the
    /// CPU generation must be the retained one, and the dispatch sequence
    /// advances monotonically across dispatch/settle/migration. A fresh owner
    /// is created with the supplied epoch only when no owner exists for this
    /// thread identity. The caller must not use the ordinary settle path for
    /// a grant issued here if it wants the owner custody transition.
    pub fn dispatch_owned(
        &mut self,
        cpu: usize,
        layout: CpuLayout,
        now: u64,
        maximum_ns: u64,
        headroom_ns: u64,
        owner_epoch: OwnerEpoch,
    ) -> Result<Option<OwnedDispatch>, OwnerWiringError> {
        let Some(dispatch) =
            self.dispatch_with_window_headroom(cpu, layout, now, maximum_ns, headroom_ns)?
        else {
            return Ok(None);
        };
        let (thread, cpu_ref) = match binding(&dispatch) {
            Ok(binding) => binding,
            Err(error) => {
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(error);
            }
        };
        let slot = match self.thread(dispatch.thread) {
            Ok(slot) => slot,
            Err(error) => {
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(error.into());
            }
        };
        let existing = self.owners[slot].as_ref().and_then(|owner| {
            (owner.thread() == thread)
                .then(|| (owner.owner_epoch(), owner.cpu(), owner.is_stopped()))
        });
        let created = existing.is_none();
        if created {
            match OwnerState::new(thread, cpu_ref, owner_epoch) {
                Ok(owner) => self.owners[slot] = Some(owner),
                Err(error) => {
                    let _ = self.cancel_unstarted(dispatch, now);
                    return Err(error.into());
                }
            }
        } else {
            let (retained_epoch, retained_cpu, stopped) =
                existing.ok_or_else(|| OwnerError::NoInFlight)?;
            if retained_epoch != owner_epoch {
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(OwnerError::StaleOwner.into());
            }
            if let Err(error) = validate_current_cpu(retained_cpu, cpu_ref) {
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(error.into());
            }
            if !stopped {
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(OwnerError::Busy.into());
            }
        }
        let handle = match self.owners[slot]
            .as_mut()
            .expect("owner just installed")
            .start_dispatch(cpu_ref)
        {
            Ok(handle) => handle,
            Err(error) => {
                let _ = self.cancel_unstarted(dispatch, now);
                if created {
                    self.owners[slot] = None;
                }
                return Err(error.into());
            }
        };
        let owner = self.owners[slot]
            .as_ref()
            .expect("owner just installed")
            .identity();
        if handle.identity().thread() != thread
            || handle.identity().cpu() != cpu_ref
            || self.active(cpu) != Some(dispatch)
        {
            let proof = handle.stop(StopOutcome::NotEntered);
            let _ = self.owners[slot]
                .as_mut()
                .expect("owner just installed")
                .commit_stop(proof);
            let _ = self.cancel_unstarted(dispatch, now);
            if created {
                self.owners[slot] = None;
            }
            return Err(OwnerWiringError::StaleBinding);
        }
        Ok(Some(OwnedDispatch {
            dispatch,
            handle,
            owner,
        }))
    }

    /// Candidate final settlement through the ordinary accounting transition.
    /// Only the exact stop proof minted for this grant's handle is accepted.
    /// All receipt and scheduler-accounting checks run on an accounting
    /// snapshot first, so a rejection leaves the scheduler and the
    /// `StoppedDispatch` token unchanged: the caller may correct the receipt
    /// and retry with the same proof. On success the proof is consumed and
    /// the owner custody stays with the scheduler for the next dispatch.
    pub fn settle_owned(
        &mut self,
        stopped: &mut StoppedDispatch,
        receipt: StopReceipt,
    ) -> Result<SettledDispatch, OwnerWiringError> {
        let dispatch = stopped.dispatch;
        let identity = stopped.identity;
        let slot = self.thread(dispatch.thread)?;
        let proof = stopped.proof.as_ref().ok_or(OwnerError::NoInFlight)?;
        let owner = self.owners[slot].as_ref().ok_or(OwnerError::NoInFlight)?;
        if owner.identity() != stopped.owner || owner.in_flight() != Some(identity) {
            return Err(OwnerWiringError::StaleBinding);
        }
        let outcome = validate_stopped(owner, &dispatch, proof)?;
        validate_receipt(outcome, &receipt)?;
        let mut preflight = self.accounting_snapshot();
        preflight.settle_dispatch(
            dispatch,
            receipt.actual_ns,
            receipt.state,
            receipt.finished_ns,
            receipt.ran_workload,
        )?;
        self.settle_dispatch(
            dispatch,
            receipt.actual_ns,
            receipt.state,
            receipt.finished_ns,
            receipt.ran_workload,
        )?;
        let proof = stopped.proof.take().ok_or(OwnerError::NoInFlight)?;
        let owner = self.owners[slot].as_mut().ok_or(OwnerError::NoInFlight)?;
        let committed = owner.commit_stop(proof)?;
        debug_assert_eq!(committed, outcome);
        Ok(SettledDispatch {
            dispatch,
            identity,
            owner: owner.identity(),
            outcome,
        })
    }

    /// Candidate stop→settle→relocate transition. Accounting stays inside the
    /// existing `settle_dispatch`; placement stays inside the existing
    /// `relocate`; only after both succeed is the same single-use `StopProof`
    /// consumed by `OwnerState::commit_migration`, which swaps the exact CPU
    /// generation and advances `owner_epoch` once. `source_now` is the current
    /// authoritative reference for the source CPU and must equal the dispatch
    /// instance whose stop proof this is (a generation-7 dispatch is refused
    /// when the source is now generation 8). `target_now` is the current
    /// authoritative reference for the target and must equal `target` derived
    /// from `layout.generation`.
    ///
    /// The complete settle and relocation path is preflighted on an accounting
    /// snapshot before any real mutation, and owner epoch exhaustion is
    /// checked up front. A rejection (stale source, busy target, insufficient
    /// destination budget, exhausted epoch, invalid receipt, ...) leaves the
    /// scheduler placement, accounting, owner epoch and the `StoppedDispatch`
    /// proof untouched for a corrected retry.
    pub fn settle_and_relocate_owned(
        &mut self,
        stopped: &mut StoppedDispatch,
        receipt: StopReceipt,
        target_cpu: usize,
        layout: CpuLayout,
        source_now: CpuRef,
        target_now: CpuRef,
        now: u64,
    ) -> Result<SettledMigration, OwnerWiringError> {
        let dispatch = stopped.dispatch;
        let identity = stopped.identity;
        let slot = self.thread(dispatch.thread)?;
        let proof = stopped.proof.as_ref().ok_or(OwnerError::NoInFlight)?;
        let owner = self.owners[slot].as_ref().ok_or(OwnerError::NoInFlight)?;
        if owner.identity() != stopped.owner || owner.in_flight() != Some(identity) {
            return Err(OwnerWiringError::StaleBinding);
        }
        let outcome = validate_stopped(owner, &dispatch, proof)?;
        validate_receipt(outcome, &receipt)?;
        let (_, source) = binding(&dispatch)?;
        validate_current_cpu(source, source_now)?;
        if source_now.cpu_generation().get() != layout.generation {
            return Err(OwnerError::StaleCpu.into());
        }
        if owner.cpu() != source {
            return Err(OwnerWiringError::StaleBinding);
        }
        owner.revalidate(source_now)?;
        let target = CpuRef::from_u64(target_cpu as u64, layout.generation)?;
        validate_current_cpu(target, target_now)?;
        if target == source {
            return Err(OwnerError::SameCpu.into());
        }
        if !layout.permits(target_cpu) {
            return Err(SchedulerError::Auth.into());
        }
        if receipt.state == RunState::Exited {
            return Err(SchedulerError::Stale.into());
        }
        let next_epoch = owner.owner_epoch().checked_next()?;
        if receipt.finished_ns > now {
            return Err(SchedulerError::Range.into());
        }
        if now < self.last_now_ns() {
            return Err(SchedulerError::Stale.into());
        }
        let mut preflight = self.accounting_snapshot();
        preflight.settle_dispatch(
            dispatch,
            receipt.actual_ns,
            receipt.state,
            receipt.finished_ns,
            receipt.ran_workload,
        )?;
        preflight.relocate(dispatch.thread, target_cpu, layout, now)?;
        self.settle_dispatch(
            dispatch,
            receipt.actual_ns,
            receipt.state,
            receipt.finished_ns,
            receipt.ran_workload,
        )?;
        self.relocate(dispatch.thread, target_cpu, layout, now)?;
        let proof = stopped.proof.take().ok_or(OwnerError::NoInFlight)?;
        let owner = self.owners[slot].as_mut().ok_or(OwnerError::NoInFlight)?;
        owner.commit_migration(proof, target, target_now)?;
        debug_assert_eq!(owner.owner_epoch(), next_epoch);
        Ok(SettledMigration {
            dispatch,
            identity,
            custody: owner.identity(),
            outcome,
        })
    }
}

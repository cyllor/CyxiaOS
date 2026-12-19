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
//! A `StoppedDispatch` can only be minted by consuming the unique
//! `DispatchHandle` returned with a scheduler grant. Its private `StopProof`
//! is therefore bound to exactly the scheduler `Dispatch`'s thread, CPU id,
//! CPU generation, owner epoch and owner dispatch sequence. The owner custody
//! travels inside the same linear token: accounting and relocation transitions
//! accept the token by value, so one physical stop is consumed at most once.

use super::{CpuLayout, Dispatch, Error as SchedulerError, ExecutionStop, RunState, Scheduler};
use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::unified_cpu_pool::{
    CpuRef, DispatchHandle, Error as OwnerError, OwnerEpoch, OwnerIdentity, OwnerState,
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
/// usable `StopProof`.
#[derive(Debug)]
pub struct OwnedDispatch {
    dispatch: Dispatch,
    handle: DispatchHandle,
    owner: OwnerState,
}

impl OwnedDispatch {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn owner(&self) -> &OwnerState {
        &self.owner
    }

    /// Record the trusted adapter's stop observation for this exact dispatch.
    /// A timeout, IRQ delivery or changed topology is not a stop observation
    /// and has no `ExecutionStop` variant.
    pub fn stop(self, outcome: ExecutionStop) -> StoppedDispatch {
        let outcome = match outcome {
            ExecutionStop::NotEntered => StopOutcome::NotEntered,
            ExecutionStop::Returned => StopOutcome::Returned,
        };
        StoppedDispatch {
            dispatch: self.dispatch,
            proof: self.handle.stop(outcome),
            owner: self.owner,
        }
    }
}

/// A stopped scheduler dispatch with its exact, single-use stop proof and the
/// owner custody of that same dispatch.
#[derive(Debug)]
pub struct StoppedDispatch {
    dispatch: Dispatch,
    proof: StopProof,
    owner: OwnerState,
}

impl StoppedDispatch {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn proof(&self) -> &StopProof {
        &self.proof
    }

    pub const fn owner(&self) -> &OwnerState {
        &self.owner
    }
}

/// Owner custody returned after the exact proof settled the scheduler grant.
#[derive(Debug)]
pub struct SettledDispatch {
    owner: OwnerState,
}

impl SettledDispatch {
    pub const fn owner(&self) -> &OwnerState {
        &self.owner
    }

    pub fn into_owner(self) -> OwnerState {
        self.owner
    }
}

/// Result of the candidate settlement that also committed an owner migration.
#[derive(Debug)]
pub struct SettledMigration {
    dispatch: Dispatch,
    custody: OwnerState,
}

impl SettledMigration {
    pub const fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    pub const fn owner(&self) -> OwnerIdentity {
        self.custody.identity()
    }

    pub const fn custody(&self) -> &OwnerState {
        &self.custody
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

/// Require the token's owner custody to describe exactly this scheduler grant
/// and require the stop proof to match the owner's in-flight dispatch.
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

impl Scheduler {
    /// Candidate form of the ordinary `dispatch` path under the explicit
    /// `unified-cpu-pool` feature. It runs the existing selection, charging and
    /// accounting unchanged, then returns the grant paired with an owner
    /// custody at `owner_epoch` and its one-shot dispatch handle.
    ///
    /// The handle pins exactly this dispatch's selected CPU id and
    /// `core_generation`; CPU0 and sparse ids use the same path. The caller
    /// must not use the ordinary settle path for a grant issued here if it
    /// wants the owner custody transition.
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
        let mut owner = match OwnerState::new(thread, cpu_ref, owner_epoch) {
            Ok(owner) => owner,
            Err(error) => {
                // The scheduler installed a reservation but no owner handle
                // exists, so no task body could enter. Cancel with the exact
                // dispatcher-stopped receipt rather than leave a dangling
                // active credit.
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(error.into());
            }
        };
        let handle = match owner.start_dispatch(cpu_ref) {
            Ok(handle) => handle,
            Err(error) => {
                let _ = self.cancel_unstarted(dispatch, now);
                return Err(error.into());
            }
        };
        if handle.identity().thread() != thread
            || handle.identity().cpu() != cpu_ref
            || self.active(cpu) != Some(dispatch)
        {
            let _ = self.cancel_unstarted(dispatch, now);
            return Err(OwnerWiringError::StaleBinding);
        }
        Ok(Some(OwnedDispatch {
            dispatch,
            handle,
            owner,
        }))
    }

    /// Candidate final settlement through the ordinary accounting transition.
    /// Only the exact stop proof minted for this grant's handle is accepted;
    /// the proof is consumed at the owner boundary after the scheduler charge
    /// succeeds. On a scheduler accounting error the single-use token is
    /// spent and the scheduler's own active grant/receipt remains unchanged;
    /// the caller cannot retry the owner transition with that token.
    pub fn settle_owned(
        &mut self,
        stopped: StoppedDispatch,
        receipt: StopReceipt,
    ) -> Result<SettledDispatch, OwnerWiringError> {
        let StoppedDispatch {
            dispatch,
            proof,
            mut owner,
        } = stopped;
        validate_stopped(&owner, &dispatch, &proof)?;
        self.settle_dispatch(
            dispatch,
            receipt.actual_ns,
            receipt.state,
            receipt.finished_ns,
            receipt.ran_workload,
        )?;
        owner.commit_stop(proof)?;
        Ok(SettledDispatch { owner })
    }

    /// Candidate stop→settle→relocate transition. Accounting stays inside the
    /// existing `settle_dispatch`; placement stays inside the existing
    /// `relocate`; only after both succeed is the same single-use `StopProof`
    /// consumed by `OwnerState::commit_migration`, which swaps the exact CPU
    /// generation and advances `owner_epoch` once. `target_now` is the current
    /// authoritative reference for the target and must equal `target` derived
    /// from `layout.generation`. A rejected validation changes neither the
    /// scheduler placement nor the owner. If the later `relocate` step refuses
    /// after the settle charge (for example destination capacity), the source
    /// receipt is accounted, the placement and owner epoch did not change, and
    /// the single-use token is spent; this is not a retryable transaction.
    pub fn settle_and_relocate_owned(
        &mut self,
        stopped: StoppedDispatch,
        receipt: StopReceipt,
        target_cpu: usize,
        layout: CpuLayout,
        target_now: CpuRef,
        now: u64,
    ) -> Result<SettledMigration, OwnerWiringError> {
        let StoppedDispatch {
            dispatch,
            proof,
            mut owner,
        } = stopped;
        let StopReceipt {
            actual_ns,
            state,
            finished_ns,
            ran_workload,
        } = receipt;
        let _ = validate_stopped(&owner, &dispatch, &proof)?;
        let (_, source) = binding(&dispatch)?;
        let target = CpuRef::from_u64(target_cpu as u64, layout.generation)?;
        validate_current_cpu(target, target_now)?;
        if target == source {
            return Err(OwnerError::SameCpu.into());
        }
        if !layout.permits(target_cpu) {
            return Err(SchedulerError::Auth.into());
        }
        if state == RunState::Exited {
            return Err(SchedulerError::Stale.into());
        }
        owner.revalidate(source)?;
        if finished_ns > now {
            return Err(SchedulerError::Range.into());
        }
        if now < self.last_now_ns() {
            return Err(SchedulerError::Stale.into());
        }
        self.settle_dispatch(dispatch, actual_ns, state, finished_ns, ran_workload)?;
        self.relocate(dispatch.thread, target_cpu, layout, now)?;
        owner.commit_migration(proof, target, target_now)?;
        Ok(SettledMigration {
            dispatch,
            custody: owner,
        })
    }
}

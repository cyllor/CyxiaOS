//! F10/F08 adapter for a selected CPU supply control group. The F08 registry
//! and the planner's per-step guarantees must come from their actual owners.
//! This code does not register devices, execute commands or infer telemetry.
use super::{DegradationReason, EnergyPolicyError, ModeAuthority, ModeRequest, ModeState};
use crate::security::device_query_v040::{
    DeviceDenial, DeviceIoModel, MAX_POWER_MEMBERS, PowerApplyReceipt, PowerApplyRequest,
    PowerApplyStatus, PowerMemberReadback,
};

/// F12 supply lower bound for one affected contract at every successive
/// transition step. Unknown cells do not establish the floor. The planner
/// supplies the bounds after accounting for sharing, reservations and peaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransitionSupply {
    pub contract_key: u64,
    pub required_ns: u64,
    pub guaranteed_ns: [Option<u64>; MAX_POWER_MEMBERS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupError {
    Policy(EnergyPolicyError),
    Device(DeviceDenial),
    Protected,
    IncompleteSupply,
    Stale,
}

impl From<EnergyPolicyError> for GroupError {
    fn from(error: EnergyPolicyError) -> Self {
        Self::Policy(error)
    }
}

impl From<DeviceDenial> for GroupError {
    fn from(error: DeviceDenial) -> Self {
        Self::Device(error)
    }
}

/// Single serialized owner. Borrowing the F08 registry excludes overlapping
/// transactions, including groups whose independence was not established.
/// A pending intent pins the request and the complete admitted contract set.
pub struct GroupPower<'a> {
    state: ModeState,
    devices: &'a mut DeviceIoModel,
    pending: Option<PowerApplyRequest>,
    obligation: Option<u64>,
    last_transition: (u64, u64),
    observed_ns: u64,
    suspended: bool,
    late: bool,
}

impl<'a> GroupPower<'a> {
    pub fn new(state: ModeState, devices: &'a mut DeviceIoModel) -> Self {
        Self {
            state,
            devices,
            pending: None,
            obligation: None,
            last_transition: (0, 0),
            observed_ns: 0,
            suspended: false,
            late: false,
        }
    }

    pub fn state(&self) -> &ModeState {
        &self.state
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    fn protected(&self) -> bool {
        self.pending.is_some() || self.late || self.devices.power_obligation_count() != 0
    }

    pub fn set_suspended(&mut self, suspended: bool) -> Result<(), GroupError> {
        if self.protected() || suspended == self.suspended {
            return Err(GroupError::Protected);
        }
        self.suspended = suspended;
        Ok(())
    }

    pub fn admit_obligation(&mut self, key: u64) -> Result<(), GroupError> {
        if self.protected() || self.suspended {
            return Err(GroupError::Protected);
        }
        self.state.admit_obligation(key)?;
        Ok(())
    }

    /// Bind a mode request to one registered group and one immutable F08
    /// request. This adapter selects scopes naming the group and a common
    /// principal. Device, configuration and authorization epochs stay distinct.
    pub fn prepare(
        &mut self,
        owner: &ModeAuthority,
        intent: ModeRequest,
        apply: PowerApplyRequest,
        contracts: &[TransitionSupply],
        now_ns: u64,
    ) -> Result<(), GroupError> {
        if self.pending.is_some() || self.suspended || self.devices.power_obligation_count() != 0 {
            return Err(GroupError::Protected);
        }
        intent.validate(owner, now_ns)?;
        let transition = (apply.control_epoch, apply.transition_epoch);
        if now_ns < self.observed_ns
            || transition <= self.last_transition
            || self.state.desired().is_some_and(|previous| {
                previous.scope != intent.scope || previous.request_key == intent.request_key
            })
        {
            return Err(GroupError::Stale);
        }
        if apply.group_id != owner.scope.raw() || apply.authority.principal != owner.owner.id {
            return Err(GroupError::Policy(EnergyPolicyError::AuthorityMismatch));
        }
        let members = self.devices.check_power_request(&apply)?;
        if contracts.len() != usize::from(apply.affected_contracts)
            || contracts.len() != self.state.accepted_obligation_count()
        {
            return Err(GroupError::IncompleteSupply);
        }
        for (index, contract) in contracts.iter().enumerate() {
            if contract.required_ns == 0
                || self
                    .state
                    .accepted_obligation(contract.contract_key)
                    .is_none()
                || contracts[..index]
                    .iter()
                    .any(|other| other.contract_key == contract.contract_key)
                || contract.guaranteed_ns[..members]
                    .iter()
                    .any(|supply| supply.is_none_or(|ns| ns < contract.required_ns))
            {
                return Err(GroupError::IncompleteSupply);
            }
        }
        self.state.submit(intent, owner, now_ns)?;
        self.state.owner_commit(owner, now_ns)?;
        self.last_transition = transition;
        self.pending = Some(apply);
        self.observed_ns = now_ns;
        Ok(())
    }

    /// Consume only owner readbacks for the prepared request. A failed or
    /// incomplete readback keeps new admissions closed. A late receipt may
    /// settle prior work but cannot authorize new work under an expired plan.
    pub fn readback(
        &mut self,
        owner: &ModeAuthority,
        observed_request: &PowerApplyRequest,
        members: &[PowerMemberReadback],
        now_ns: u64,
    ) -> Result<PowerApplyReceipt, GroupError> {
        let apply = self.pending.ok_or(GroupError::Stale)?;
        if *observed_request != apply || now_ns < self.observed_ns {
            return Err(GroupError::Stale);
        }
        let committed = self.state.committed().ok_or(GroupError::Stale)?;
        // Validate owner and admission epoch before the F08 call can retire
        // an old obligation. Publish the staged state only on full success.
        let mut candidate = self.state;
        let late = now_ns >= committed.expires_at_ns;
        candidate.owner_readback(
            owner,
            committed.mode,
            late.then_some(DegradationReason::LateReadback),
        )?;
        let receipt = match self.obligation {
            None => self.devices.apply_power_readback(&apply, members)?,
            Some(key) => self
                .devices
                .reconcile_power_readback(&apply, key, members)?,
        };
        self.observed_ns = now_ns;
        self.obligation = receipt.obligation_ref;
        if receipt.status == PowerApplyStatus::Applied {
            self.state = candidate;
            self.pending = None;
            self.late = late;
        } else {
            self.state.degradation = Some(DegradationReason::TransitionIncomplete);
        }
        Ok(receipt)
    }
}

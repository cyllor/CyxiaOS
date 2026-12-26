//! Read-only join of a control owner's accepted work and F14 observations.
//! The F14 security scope need not be the F08 hardware group identifier.
//! Only the current configuration owner binds an explicit pair.
use super::{
    ConfigOwnerRef, DegradationReason, GroupError, GroupPower, MeasurementWindow, ModeAuthority,
    ModeState, PolicyMode, PowerThermalKind, PowerThermalQuery, PowerThermalRead,
    PowerThermalSample, Quality, SensorId,
};
use crate::control_plane::cost_observation_v040::MeasurementStatus;
use crate::security::{
    device_query_v040::PowerApplyStatus,
    edge_experience_v040::{
        EdgeExperienceView, ProbeKind, ProbeSet, RequestKey, RequestProgress, Selection,
        TerminalKind, TimeDelta, Timestamp,
    },
};

#[derive(Clone, Copy)]
pub(super) struct RequestBinding {
    owner: ConfigOwnerRef,
    key: RequestKey,
    contract: u64,
    offered: Timestamp,
    admitted: Timestamp,
    probes: ProbeSet,
    sensor: Option<SensorId>,
}

/// A sample from the bound sensor and a current read in the request's
/// time domain. The sensor window is a domain total, never task energy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnergyObservation {
    pub sample: PowerThermalSample,
    pub now: Timestamp,
}

/// Observation for one admitted request. No capability, device identity,
/// or control ticket is exported. These facts confer no admission credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeExperience {
    pub admitted_mode: Option<PolicyMode>,
    pub desired: Option<PolicyMode>,
    pub committed: Option<PolicyMode>,
    pub last_effective: Option<PolicyMode>,
    pub degradation: Option<DegradationReason>,
    pub transition: Option<(u64, u64)>,
    pub readback: Option<PowerApplyStatus>,
    pub protected: bool,
    pub progress: RequestProgress,
    pub terminal: Option<TerminalKind>,
    pub confirmed_empty: bool,
    pub missing: bool,
    pub first_byte: Option<TimeDelta>,
    pub correct_completion: Option<TimeDelta>,
    pub domain_energy: PowerThermalRead,
}

impl ModeExperience {
    fn interval_status(&self, interval: Option<TimeDelta>) -> MeasurementStatus {
        match interval {
            Some(TimeDelta::Ordered { .. }) => MeasurementStatus::Present,
            None if !self.missing && self.terminal.is_none() => MeasurementStatus::NotRun,
            _ => MeasurementStatus::NotMeasurable,
        }
    }

    pub fn first_byte_status(&self) -> MeasurementStatus {
        self.interval_status(self.first_byte)
    }

    pub fn correct_completion_status(&self) -> MeasurementStatus {
        self.interval_status(self.correct_completion)
    }

    pub fn energy_status(&self) -> MeasurementStatus {
        match self.domain_energy {
            PowerThermalRead::Present(_) => MeasurementStatus::Present,
            _ if !self.missing && self.terminal.is_none() => MeasurementStatus::NotRun,
            _ => MeasurementStatus::NotMeasurable,
        }
    }
}

impl GroupPower<'_> {
    /// Attach an already admitted F14 request, never infer a contract
    /// from a numeric request id. The attachment cannot create new work.
    pub fn bind_request(
        &mut self,
        owner: &ModeAuthority,
        contract: u64,
        view: &EdgeExperienceView,
        key: RequestKey,
        sensor: Option<SensorId>,
    ) -> Result<(), GroupError> {
        let mode = self.state.effective().ok_or(GroupError::Stale)?;
        ModeState::check_capability(owner)?;
        ModeState::check_record_authority(mode, owner)?;
        let row = view
            .observation(key)
            .map_err(|_| GroupError::RequestBinding)?;
        let admitted = row.admitted.ok_or(GroupError::RequestBinding)?;
        if self.suspended()
            || self.protected()
            || self.state.accepted_obligation(contract).is_none()
            || view.selection() != Selection::Selected
            || sensor.is_some_and(|sensor| !sensor.is_valid())
            || row.terminal.is_some()
            || row.censored
            || self
                .requests
                .iter()
                .flatten()
                .any(|item| item.key == key || item.contract == contract)
        {
            return Err(GroupError::RequestBinding);
        }
        let slot = self
            .requests
            .iter_mut()
            .find(|item| item.is_none())
            .ok_or(GroupError::RequestBinding)?;
        *slot = Some(RequestBinding {
            owner: owner.owner,
            key,
            contract,
            offered: row.offered,
            admitted,
            probes: view.probes(),
            sensor,
        });
        Ok(())
    }

    /// Read progress even while a control transition is protected. A missing
    /// probe or loss suppresses latency claims without hiding the actual
    /// terminal outcome. A failed power change cannot be reported as savings.
    pub fn request_status(
        &self,
        view: &EdgeExperienceView,
        key: RequestKey,
        energy: Option<EnergyObservation>,
    ) -> Result<ModeExperience, GroupError> {
        let binding = self
            .requests
            .iter()
            .flatten()
            .find(|item| item.key == key)
            .ok_or(GroupError::RequestBinding)?;
        let row = view
            .observation(key)
            .map_err(|_| GroupError::RequestBinding)?;
        let accepted = self
            .state
            .accepted_obligation(binding.contract)
            .ok_or(GroupError::Stale)?;
        if view.selection() != Selection::Selected
            || view.probes() != binding.probes
            || row.offered != binding.offered
            || row.admitted != Some(binding.admitted)
            || self.state.effective().map(|mode| mode.owner) != Some(binding.owner)
            || self.state.committed().map(|mode| mode.owner) != Some(binding.owner)
        {
            return Err(GroupError::RequestBinding);
        }
        let missing =
            row.measurement_missing || row.censored || view.counts().observation_lost != 0;
        let measured = |probe| {
            !missing
                && binding.probes.binding(ProbeKind::Arrival).is_some()
                && binding.probes.binding(probe).is_some()
        };
        let first_byte = row
            .first_valid_byte
            .filter(|_| measured(ProbeKind::FirstValidByte))
            .map(|stamp| row.offered.delta_to(stamp));
        let terminal = row.terminal.map(|outcome| outcome.kind);
        let completion = row
            .terminal
            .filter(|_| measured(ProbeKind::TerminalOutcome))
            .map(|outcome| row.offered.delta_to(outcome.at));
        let domain_energy = match (binding.sensor, energy, row.terminal, completion) {
            (None, _, _, _) | (_, None, _, _) => PowerThermalRead::NotMeasurable,
            (Some(sensor), Some(read), Some(end), Some(TimeDelta::Ordered { .. }))
                if read.sample.quality == Quality::Measured
                    && matches!(end.at.delta_to(read.now), TimeDelta::Ordered { .. }) =>
            {
                PowerThermalQuery {
                    sensor,
                    kind: PowerThermalKind::Energy,
                    window: MeasurementWindow::new(row.offered.ns, end.at.ns),
                    now_ns: read.now.ns,
                }
                .read(Some(read.sample))
            }
            _ => PowerThermalRead::Unknown,
        };
        Ok(ModeExperience {
            admitted_mode: accepted.admitted_mode,
            desired: self.state.desired().map(|mode| mode.mode),
            committed: self.state.committed().map(|mode| mode.mode),
            last_effective: self.state.effective().map(|mode| mode.mode),
            degradation: self.state.degradation(),
            transition: (self.last_transition != (0, 0)).then_some(self.last_transition),
            readback: self.latest,
            protected: self.protected() || self.suspended(),
            progress: row.progress,
            terminal,
            confirmed_empty: row.zero_output,
            missing,
            first_byte,
            correct_completion: completion.filter(|_| terminal == Some(TerminalKind::Success)),
            domain_energy,
        })
    }
}

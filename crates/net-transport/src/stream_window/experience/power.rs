//! Attach an accepted F10 contract to the existing F07 → F14 publication.
//! Failed transport or observer publication never yields a power report.
use super::{
    ConnectionPool, EdgeExperienceView, ObservationError, OutputObservation, StreamRef,
    StreamWindow,
};
use cyxia_kernel_core::control_plane::energy_policy_v040::{
    EnergyObservation, GroupPower, ModeExperience,
};

impl<const SLOTS: usize, const CHUNKS: usize> StreamWindow<SLOTS, CHUNKS> {
    /// Publish the protocol owner's outcome once, then obtain a read-only
    /// projection from the bound control owner. Further queries use
    /// GroupPower::request_status directly, without replaying delivery.
    pub fn observe_power_output<const CONNECTIONS: usize>(
        &self,
        stream: StreamRef,
        pool: &ConnectionPool<CONNECTIONS>,
        obs: OutputObservation,
        view: &mut EdgeExperienceView,
        power: &GroupPower<'_>,
        energy: Option<EnergyObservation>,
    ) -> Result<ModeExperience, ObservationError> {
        // Check the request, subject generation and probe bindings before
        // mutating F14. Publishing the outcome changes none of those fields.
        power
            .request_status(view, obs.key, None)
            .map_err(|_| ObservationError::Binding)?;
        self.observe_output(stream, pool, obs, view)?;
        power
            .request_status(view, obs.key, energy)
            .map_err(|_| ObservationError::Binding)
    }
}

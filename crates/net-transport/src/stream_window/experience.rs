//! Optional F07 → F14 projection for a single output-only response. Only
//! trusted callers that already own the request and the subject generation
//! may bind the view. No payload or connection authority is exported.
use super::{StreamRef, StreamWindow};
use crate::connection_pool::{ConnectionKey, ConnectionPool};
use cyxia_kernel_core::security::edge_experience_v040::{
    ClockDomain, ClockQuality, EdgeExperienceView, RequestKey, TerminalKind, Timestamp, ViewError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputObservation {
    pub key: RequestKey,
    pub connection: ConnectionKey,
    pub clock: ClockDomain,
    pub quality: ClockQuality,
    /// The protocol owner's outcome. Never inferred from a FIN or an ACK.
    pub outcome: TerminalKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationError {
    Binding,
    Incomplete,
    View(ViewError),
}

impl<const SLOTS: usize, const CHUNKS: usize> StreamWindow<SLOTS, CHUNKS> {
    /// This projection uses the connection's security domain as view scope.
    /// All delivery stamps must originate in the declared clock domain.
    pub fn observe_output<const CONNECTIONS: usize>(
        &self,
        stream: StreamRef,
        pool: &ConnectionPool<CONNECTIONS>,
        obs: OutputObservation,
        view: &mut EdgeExperienceView,
    ) -> Result<(), ObservationError> {
        if stream.key().request_key != obs.key.request.raw()
            || obs.key.view.subject.id != u64::from(obs.connection.subject)
            || obs.key.view.scope != obs.connection.security_domain
            || pool
                .validate_current(stream.connection(), obs.connection)
                .is_err()
        {
            return Err(ObservationError::Binding);
        }
        let index = self
            .find_index(stream)
            .map_err(|_| ObservationError::Binding)?;
        let slot = self.streams[index]
            .as_ref()
            .ok_or(ObservationError::Binding)?;
        if !slot.terminal_reported || slot.unknown_count() != 0 {
            return Err(ObservationError::Incomplete);
        }
        let timestamp = |ns| Timestamp::new(ns, obs.clock, obs.quality);
        let terminal = slot
            .delivery
            .terminal_ns
            .ok_or(ObservationError::Incomplete)?;
        view.record_byte_stream_outcome(
            obs.key,
            obs.outcome,
            timestamp(terminal),
            slot.delivery.bytes,
            slot.delivery.first_output_ns.map(timestamp),
        )
        .map_err(ObservationError::View)
    }
}

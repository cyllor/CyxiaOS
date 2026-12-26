//! Optional F07 → F14 projection for a single output-only response. Only
//! trusted callers that already own the request and the subject generation
//! may bind the view. No payload or connection authority is exported.
pub mod power;

use super::{Delivery, Error, Poll, StreamRef, StreamWindow};
use crate::connection_pool::{ConnectionKey, ConnectionPool};
use cyxia_kernel_core::security::edge_experience_v040::{
    ClockDomain, ClockQuality, EdgeExperienceView, RequestKey, RequestProgress, TerminalKind,
    Timestamp, ViewError,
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

/// A trusted protocol owner binds one output stream to one request. It
/// supplies the clock for the whole stream and the subject generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputBinding {
    pub stream: StreamRef,
    pub key: RequestKey,
    pub connection: ConnectionKey,
}

/// Keep the domain and quality of each measured edge alongside Delivery's
/// nanoseconds. A later ACK, or a retry of the view, cannot improve them.
#[derive(Clone, Copy, Default)]
pub(super) struct OutputTiming {
    first: Option<(ClockDomain, ClockQuality)>,
    terminal: Option<(ClockDomain, ClockQuality)>,
}

impl OutputTiming {
    fn first_byte(self, delivery: Delivery) -> Option<Timestamp> {
        let (clock, quality) = self.first?;
        Some(Timestamp::new(delivery.first_output_ns?, clock, quality))
    }
}

impl OutputBinding {
    fn current<const N: usize>(&self, pool: &ConnectionPool<N>) -> bool {
        self.key.is_valid()
            && self.stream.key().request_key == self.key.request.raw()
            && self.key.view.subject.id == u64::from(self.connection.subject)
            && self.key.view.scope == self.connection.security_domain
            && pool
                .validate_current(self.stream.connection(), self.connection)
                .is_ok()
    }

    fn publish(
        &self,
        view: &mut EdgeExperienceView,
        timing: OutputTiming,
        delivery: Delivery,
        progress: RequestProgress,
    ) -> Result<(), ViewError> {
        let live = view.observation(self.key)?;
        if live.terminal.is_some() {
            return Err(ViewError::TerminalRecorded);
        }
        if live.censored {
            return Err(ViewError::AlreadyCensored);
        }
        if delivery.bytes > 0 {
            if let Some(first) = timing.first_byte(delivery) {
                match live.first_valid_byte {
                    Some(old) if old != first => return Err(ViewError::ConflictingOutput),
                    None => view.record_first_valid_byte(self.key, first)?,
                    Some(_) => {}
                }
            } else {
                // An earlier untimed delivery cannot be dated by a later ACK.
                view.record_measurement_missing(self.key)?;
            }
        }
        if live.progress != RequestProgress::Cancelling {
            view.record_progress(self.key, progress)?;
        }
        Ok(())
    }
}

/// The transport result is authoritative. A failed observation must never
/// cause a committed chunk to be retried at the sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedDelivery {
    pub poll: Poll,
    pub observation: Result<(), ObservationError>,
}

impl<const SLOTS: usize, const CHUNKS: usize> StreamWindow<SLOTS, CHUNKS> {
    /// Record first accepted output as soon as it reaches the consumer.
    /// A protocol marker only closes transport. The trusted owner reports
    /// the separate business outcome with observe_output.
    pub fn deliver_observed_to<const CONNECTIONS: usize>(
        &mut self,
        binding: OutputBinding,
        pool: &ConnectionPool<CONNECTIONS>,
        at: Timestamp,
        view: &mut EdgeExperienceView,
        sink: impl FnOnce(Poll) -> Result<(), Error>,
    ) -> Result<ObservedDelivery, Error> {
        if !binding.current(pool) {
            return Err(Error::Stale);
        }
        let index = self.find_index(binding.stream)?;
        let poll = self.deliver_to(binding.stream, at.ns, sink)?;
        // Even loss of observation state after commit cannot replay the sink.
        let Some(slot) = self.streams[index].as_mut() else {
            return Ok(ObservedDelivery {
                poll,
                observation: Err(ObservationError::Incomplete),
            });
        };
        match poll {
            Poll::Chunk(chunk) if chunk.len > 0 && chunk.len == slot.delivery.bytes => {
                slot.timing.first = Some((at.clock, at.quality));
            }
            Poll::Terminal { .. } => slot.timing.terminal = Some((at.clock, at.quality)),
            _ => {}
        }
        let progress = if slot.unknown_count() != 0 {
            RequestProgress::Unknown
        } else if matches!(poll, Poll::Chunk(_)) {
            RequestProgress::Running
        } else {
            RequestProgress::Waiting
        };
        let observation = binding
            .publish(view, slot.timing, slot.delivery, progress)
            .map_err(ObservationError::View);
        Ok(ObservedDelivery { poll, observation })
    }

    /// This projection uses the connection's security domain as view scope.
    /// All delivery stamps must originate in the declared clock domain.
    pub fn observe_output<const CONNECTIONS: usize>(
        &self,
        stream: StreamRef,
        pool: &ConnectionPool<CONNECTIONS>,
        obs: OutputObservation,
        view: &mut EdgeExperienceView,
    ) -> Result<(), ObservationError> {
        let binding = OutputBinding {
            stream,
            key: obs.key,
            connection: obs.connection,
        };
        if !binding.current(pool) {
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
        // Plain deliver_to callers supply the time basis at finalization.
        // For observed deliveries the original endpoint evidence wins.
        let stamp = |ns, recorded: Option<(ClockDomain, ClockQuality)>| {
            let (clock, quality) = recorded.unwrap_or((obs.clock, obs.quality));
            Timestamp::new(ns, clock, quality)
        };
        let terminal = slot
            .delivery
            .terminal_ns
            .ok_or(ObservationError::Incomplete)?;
        view.record_byte_stream_outcome(
            obs.key,
            obs.outcome,
            stamp(terminal, slot.timing.terminal),
            slot.delivery.bytes,
            slot.delivery
                .first_output_ns
                .map(|ns| stamp(ns, slot.timing.first)),
        )
        .map_err(ObservationError::View)
    }
}

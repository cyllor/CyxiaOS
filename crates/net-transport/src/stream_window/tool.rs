//! Opt-in, trusted tool-owner bridge. One pre-authorized outbound frame
//! occupies seq 0. Reply chunks start at 1. TCP acceptance is a local fact
//! only. A single F05 store serializes the original business key across
//! windows, including timeouts and replacement connections.
//!
//! The owner must verify the peer, produce the protected frame, and check
//! provenance, recipient and purpose in the send grant. This adapter grants
//! no network rights. F05's in-memory store alone cannot prove disk persistence
//! or authenticate external evidence across a reboot.
use super::{Chunk, ChunkRecord, Error, StreamRef, StreamWindow, charge};
use crate::{
    connection_pool::{ConnectionKey, ConnectionPool},
    device::Port,
    tcp::{self, Tcp},
};
#[cfg(feature = "tool-file-effects")]
use cyxia_ai_fs::effect_receipt::FileBinding;
use cyxia_ai_fs::effect_receipt::{
    EffectDigest, EffectKey, EffectReceiptStore, EvidenceKind, Knowledge, ReceiptCaller,
    ReceiptOutcome, ReceiptRef, ServiceRef, TransportRef,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EffectRequest<'a> {
    pub stream: StreamRef,
    pub transport: TransportRef,
    pub deadline_ns: u64,
    /// Frozen frame from the authenticated protocol owner.
    pub wire: &'a [u8],
}

/// Derived by the trusted owner for this exact immutable request at send time.
/// The digest covers the canonical request, independently of TLS framing.
#[derive(Clone, Copy)]
pub struct EffectGrant {
    pub connection: ConnectionKey,
    pub caller: ReceiptCaller,
    pub service: ServiceRef,
    pub digest: EffectDigest,
    pub now_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStatus {
    /// The whole frame entered TCP. The business outcome remains UNKNOWN.
    Queued,
    /// The frame might have entered TCP. Reconcile, never repeat the call.
    Unknown,
    /// A retained original was found. No bytes were enqueued.
    Duplicate,
}

/// The trusted protocol owner admits this specific reply prefix. The
/// original stream supplies the immutable deadline and effect identity.
#[derive(Clone, Copy)]
pub struct ReplyAdmission {
    pub stream: StreamRef,
    pub connection: ConnectionKey,
    pub submit_id: u64,
    pub seq: u64,
    pub now_ns: u64,
}

/// The minimal link from the bounded transport ring to the F05 owner.
/// Neither the frame nor a second copy of the evidence is retained.
#[derive(Clone, Copy)]
pub(super) struct Binding {
    caller: ReceiptCaller,
    service: ServiceRef,
    held: ReceiptRef,
    terminal: Option<Knowledge>,
}

impl<const S: usize, const C: usize> StreamWindow<S, C> {
    /// Recheck the live pool, actual TCP peer, scope and F05 binding before
    /// the first enqueue. Exclusive borrows serialize the gate and send.
    pub fn send_effect<const N: usize, P: Port>(
        &mut self,
        tcp: &mut Tcp<'_, P>,
        pool: &ConnectionPool<N>,
        receipts: &mut EffectReceiptStore,
        request: EffectRequest<'_>,
        authorize: impl FnOnce(EffectRequest<'_>) -> Option<EffectGrant>,
    ) -> Result<SendStatus, Error> {
        let grant = authorize(request).ok_or(Error::Closed)?;
        self.send_checked(
            tcp,
            pool,
            receipts,
            request,
            grant,
            #[cfg(feature = "tool-file-effects")]
            None,
        )
    }

    /// Authorize this frozen frame against the original mounted FILE binding.
    /// The trusted service recomputes the canonical digest and checks the
    /// principal, service and object generations at the actual send gate.
    /// A recovered FILE row alone cannot grant a fresh send opportunity.
    #[cfg(feature = "tool-file-effects")]
    pub fn send_file_effect<const N: usize, P: Port>(
        &mut self,
        tcp: &mut Tcp<'_, P>,
        pool: &ConnectionPool<N>,
        receipts: &mut EffectReceiptStore,
        request: EffectRequest<'_>,
        authorize: impl FnOnce(EffectRequest<'_>) -> Option<(EffectGrant, FileBinding)>,
    ) -> Result<SendStatus, Error> {
        let (grant, binding) = authorize(request).ok_or(Error::Closed)?;
        self.send_checked(tcp, pool, receipts, request, grant, Some(binding))
    }

    fn send_checked<const N: usize, P: Port>(
        &mut self,
        tcp: &mut Tcp<'_, P>,
        pool: &ConnectionPool<N>,
        receipts: &mut EffectReceiptStore,
        request: EffectRequest<'_>,
        grant: EffectGrant,
        #[cfg(feature = "tool-file-effects")] binding: Option<FileBinding>,
    ) -> Result<SendStatus, Error> {
        let stream = request.stream;
        let index = self.find_index(stream)?;
        pool.validate_current(stream.connection, grant.connection)
            .map_err(|_| Error::Closed)?;
        if grant.caller.principal.0 != u64::from(grant.connection.subject)
            || request.transport.0 == 0
            || stream.key.effect_key == 0
            || request.wire.is_empty()
        {
            return Err(Error::Conflict);
        }
        let len = u64::try_from(request.wire.len()).map_err(|_| Error::Credit)?;
        let chunk = Chunk {
            digest: grant.digest.0,
            len,
            terminal: false,
        };
        let outcome = receipts
            .query(grant.caller, EffectKey(stream.key.effect_key), grant.digest)
            .map_err(|_| Error::Stale)?;
        // The ordinary adapter cannot downgrade a FILE-backed request to
        // just its short digest reference. Match the full mounted identity.
        #[cfg(feature = "tool-file-effects")]
        if receipts
            .file_binding(grant.caller, &outcome.receipt)
            .map_err(|_| Error::Stale)?
            != binding
        {
            return Err(Error::Conflict);
        }
        if outcome.service != grant.service {
            return Err(Error::Conflict);
        }
        if outcome.knowledge == Knowledge::Prepared {
            return Err(Error::Pending);
        }
        if outcome.transport_ref != request.transport {
            return Err(Error::Conflict);
        }
        if let Some((holder, i)) = self.find_submit_id(request.transport.0) {
            let record = self.streams[holder]
                .as_ref()
                .and_then(|s| s.records[i])
                .ok_or(Error::Stale)?;
            let bound = record.effect.ok_or(Error::Conflict)?;
            if holder != index
                || record.chunk != chunk
                || bound.caller != grant.caller
                || bound.service != grant.service
                || outcome.receipt.receipt_id != bound.held.receipt_id
            {
                return Err(Error::Conflict);
            }
            if record.deadline_ns != request.deadline_ns {
                return Err(Error::Stale);
            }
            return Ok(SendStatus::Duplicate);
        }
        // A different stream/window can never reissue an UNKNOWN action.
        if outcome.knowledge != Knowledge::Bound
            || !outcome.evidence.is_some_and(|e| {
                e.kind == EvidenceKind::DurableBound
                    && e.id != 0
                    && e.generation == grant.caller.view_generation
            })
        {
            return Err(Error::Pending);
        }
        let slot = self.streams[index].as_mut().ok_or(Error::Stale)?;
        if !slot.accepting || slot.next_seq != 0 {
            return Err(Error::Closed);
        }
        if grant.now_ns >= request.deadline_ns {
            return Err(Error::Deadline);
        }
        let send_used = charge(slot.send_used, len, slot.limits.send_credit)?;
        let entry = slot.records.first_mut().ok_or(Error::Capacity)?;
        tcp.check_tool_send(stream.connection, grant.connection, request.wire.len())
            .map_err(|e| {
                if e == tcp::Error::WouldBlock {
                    Error::Credit
                } else {
                    Error::Closed
                }
            })?;

        // Preflight has succeeded. Consume the sole send opportunity before
        // any bytes can escape. Even a failed/partial socket enqueue leaves
        // the original F05 receipt and this ring record pinned for query.
        let held = receipts
            .mark_unknown(grant.caller, &outcome.receipt, grant.digest)
            .map_err(|_| Error::Stale)?;
        *entry = Some(ChunkRecord {
            seq: 0,
            submit_id: request.transport.0,
            chunk,
            deadline_ns: request.deadline_ns,
            // This is an outbound frame, never a downstream output byte.
            delivered: true,
            unknown: true,
            unknown_reported: false,
            effect: Some(Binding {
                caller: grant.caller,
                service: grant.service,
                held: held.receipt,
                terminal: None,
            }),
        });
        #[cfg(feature = "tool-file-effects")]
        {
            slot.file = binding;
        }
        slot.send_used = send_used;
        slot.next_seq = 1;
        slot.poll_seq = 1;
        Ok(match tcp.send_exact(request.wire) {
            Ok(()) => SendStatus::Queued,
            Err(_) => SendStatus::Unknown,
        })
    }

    /// Admit one actual TCP prefix into the owner's buffer and bounded
    /// reply window. The trusted protocol owner must authenticate the prefix
    /// and return its digest reference without publishing it. No TCP cursor
    /// advances on stale authority, denied input, a full window, or timeout.
    /// A data prefix alone can never complete the external effect.
    pub fn receive_tool_reply<const N: usize, P: Port>(
        &mut self,
        tcp: &mut Tcp<'_, P>,
        pool: &ConnectionPool<N>,
        reply: ReplyAdmission,
        output: &mut [u8],
        inspect: impl FnOnce(&[u8]) -> Result<u64, Error>,
    ) -> Result<usize, Error> {
        let stream = reply.stream;
        let index = self.find_index(stream)?;
        pool.validate_current(stream.connection, reply.connection)
            .map_err(|_| Error::Closed)?;
        let slot = self.streams[index].as_ref().ok_or(Error::Stale)?;
        let request = slot
            .records
            .first()
            .copied()
            .flatten()
            .ok_or(Error::Stale)?;
        if !slot.accepting || request.effect.is_none() || !request.unknown {
            return Err(Error::Closed);
        }
        if reply.seq != slot.next_seq
            || reply.submit_id == 0
            || self.find_submit_id(reply.submit_id).is_some()
        {
            return Err(Error::Conflict);
        }
        if output.is_empty() {
            return Err(Error::Credit);
        }
        if reply.now_ns >= request.deadline_ns {
            return Err(Error::Deadline);
        }
        if slot
            .delivery
            .last_ack_ns
            .or(slot.delivery.first_packet_ns)
            .is_some_and(|last| reply.now_ns < last)
        {
            return Err(Error::Stale);
        }
        tcp.offer_tool_bytes(stream.connection, reply.connection, output.len(), |bytes| {
            let chunk = Chunk {
                digest: inspect(bytes)?,
                len: bytes.len() as u64,
                terminal: false,
            };
            self.submit(
                stream,
                stream.connection,
                stream.key,
                reply.submit_id,
                reply.seq,
                chunk,
                request.deadline_ns,
                reply.now_ns,
            )?;
            output[..bytes.len()].copy_from_slice(bytes);
            Ok(())
        })
        .map_err(|error| match error {
            tcp::Error::WouldBlock => Error::Pending,
            _ => Error::Closed,
        })?
    }

    /// Restore custody of an original FILE-bound UNKNOWN into a fresh,
    /// read-only stream. The current query grant is independently checked.
    /// No socket, payload, new deadline or send opportunity is involved.
    #[cfg(feature = "tool-file-effects")]
    pub fn recover_file_effect<const N: usize>(
        &mut self,
        pool: &ConnectionPool<N>,
        receipts: &EffectReceiptStore,
        stream: StreamRef,
        grant: EffectGrant,
        binding: FileBinding,
    ) -> Result<super::UnknownReceipt, Error> {
        let index = self.find_index(stream)?;
        pool.validate_current(stream.connection, grant.connection)
            .map_err(|_| Error::Closed)?;
        let outcome = receipts
            .query(grant.caller, EffectKey(stream.key.effect_key), grant.digest)
            .map_err(|_| Error::Stale)?;
        if grant.caller.principal.0 != u64::from(grant.connection.subject)
            || outcome.service != grant.service
            || outcome.transport_ref.0 != binding.effect.transport_ref
            || receipts
                .file_binding(grant.caller, &outcome.receipt)
                .map_err(|_| Error::Stale)?
                != Some(binding)
        {
            return Err(Error::Conflict);
        }
        if outcome.knowledge != Knowledge::Unknown
            || !outcome.evidence.is_some_and(|e| {
                e.kind == EvidenceKind::DurableBound
                    && e.id == binding.receipt.commit_lsn
                    && e.generation == grant.caller.view_generation
            })
        {
            return Err(Error::Pending);
        }
        let submit_id = outcome.transport_ref.0;
        let receipt = super::UnknownReceipt {
            reference: super::ChunkRef { stream, seq: 0 },
            submit_id,
            effect_key: stream.key.effect_key,
        };
        if let Some((holder, record)) = self.find_submit_id(submit_id) {
            let slot = self.streams[holder].as_ref().ok_or(Error::Stale)?;
            if holder == index
                && !slot.accepting
                && slot.file == Some(binding)
                && slot.records[record].is_some_and(|r| {
                    r.deadline_ns == 0
                        && r.unknown
                        && r.effect
                            .is_some_and(|b| b.caller == grant.caller && b.held == outcome.receipt)
                })
            {
                return Ok(receipt);
            }
            return Err(Error::Conflict);
        }
        let slot = self.streams[index].as_mut().ok_or(Error::Stale)?;
        if !slot.accepting || slot.next_seq != 0 {
            return Err(Error::Closed);
        }
        let entry = slot.records.first_mut().ok_or(Error::Capacity)?;
        *entry = Some(ChunkRecord {
            seq: 0,
            submit_id,
            chunk: Chunk {
                digest: grant.digest.0,
                len: 0,
                terminal: false,
            },
            deadline_ns: 0,
            delivered: true,
            unknown: true,
            unknown_reported: false,
            effect: Some(Binding {
                caller: grant.caller,
                service: grant.service,
                held: outcome.receipt,
                terminal: None,
            }),
        });
        slot.file = Some(binding);
        slot.accepting = false;
        slot.next_seq = 1;
        slot.poll_seq = 1;
        Ok(receipt)
    }

    /// Close the last attached lease only when no stream, UNKNOWN result,
    /// staged reset, TCP backlog or native TX lease is outstanding.
    pub fn release_drained_tcp<const N: usize, P: Port>(
        &self,
        pool: &mut ConnectionPool<N>,
        ticket: crate::connection_pool::ConnectionTicket,
        tcp: &Tcp<'_, P>,
    ) -> Result<(), Error> {
        if !self.is_drained(ticket)
            || self
                .streams
                .iter()
                .flatten()
                .any(|slot| slot.id.connection == ticket)
        {
            return Err(Error::Pending);
        }
        let admitted = tcp.stopped_tool_binding(ticket).ok_or(Error::Pending)?;
        pool.retire_socket(ticket, admitted)
            .map_err(|_| Error::Pending)
    }

    /// Original-key reconciliation survives connection closure. A terminal
    /// result must be accepted by the downstream owner before losing its pin.
    /// A prefix is delivered as Partial. No socket or resend path is involved.
    pub fn reconcile_effect(
        &mut self,
        receipts: &EffectReceiptStore,
        stream: StreamRef,
        transport: TransportRef,
        caller: ReceiptCaller,
        sink: impl FnOnce(ReceiptOutcome) -> Result<(), Error>,
    ) -> Result<Knowledge, Error> {
        let index = self.find_index(stream)?;
        let slot = self.streams[index].as_mut().ok_or(Error::Stale)?;
        let record = slot
            .records
            .first_mut()
            .and_then(Option::as_mut)
            .ok_or(Error::Stale)?;
        let bound = record.effect.as_mut().ok_or(Error::Stale)?;
        if transport.0 != record.submit_id || caller != bound.caller {
            return Err(Error::Conflict);
        }
        if let Some(terminal) = bound.terminal {
            return Ok(terminal);
        }
        let outcome = receipts
            .reconcile(
                caller.principal,
                bound.held.key,
                EffectDigest(record.chunk.digest),
            )
            .map_err(|_| Error::Stale)?;
        if outcome.service != bound.service
            || outcome.transport_ref != transport
            || outcome.receipt.receipt_id != bound.held.receipt_id
            || outcome.receipt.view_generation != bound.held.view_generation
        {
            return Err(Error::Conflict);
        }
        #[cfg(feature = "tool-file-effects")]
        if slot.file.is_some()
            && receipts
                .file_binding(caller, &outcome.receipt)
                .map_err(|_| Error::Stale)?
                != slot.file
        {
            return Err(Error::Conflict);
        }
        if !outcome.knowledge.is_terminal()
            || outcome.evidence.is_none()
            || outcome.receipt.state_generation <= bound.held.state_generation
        {
            return Err(Error::Pending);
        }
        sink(outcome)?;
        bound.terminal = Some(outcome.knowledge);
        record.unknown = false;
        Ok(outcome.knowledge)
    }
}

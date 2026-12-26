//! Bounded F07 StreamSubmit / StreamPoll / ConnectionDrain state.
//!
//! This module is a no-heap state machine for the per-stream part of F07-D2
//! and F07-D3. It models a stream identity, a strictly adjacent per-stream
//! sequence, bounded send/receive credits, bounded accepted-chunk records,
//! terminal facts and connection draining.
//!
//! The optional tool adapter rechecks the protocol owner's data grant and
//! F05 binding at a native TCP send. The base window has no F13 authority,
//! F12 resource ledger or clock and never infers a remote business
//! commitment from a transport fact. The owner supplies the digest and length
//! independent of any particular hash algorithm or machine layout. No interface, ABI, syscall, profile
//! parameter or gate result is claimed by this module.
//!
//! `StreamSubmit` carries its original absolute F09 deadline as two trusted
//! monotonic nanosecond inputs (`deadline_ns`, `now_ns`); this module has no
//! timer and reports no timeout event. A new submission whose deadline is not
//! after `now_ns` is refused as [`Error::Deadline`] without changing any
//! state. An already accepted seq replays its original `ChunkRef` only when
//! the chunk AND deadline match; a later deadline for the same seq is
//! `Stale`, so a retry can never refresh the original budget. Accepted facts
//! stay pollable and duplicate-replayable after the deadline; expiry never
//! turns a partial/unknown transport fact into a terminal one.
//!
//! [`StreamWindow::open_checked`] re-reads the live [`ConnectionPool`] state
//! (`Open` only) so a pool revocation (`Draining`) or a released ticket
//! (`Stale`) cannot open a new stream through this window. The plain
//! [`StreamWindow::open`] keeps only this window's own drain tombstones; a
//! caller that revokes the pool must use the checked entry point (or call
//! [`StreamWindow::drain_connection`]) before opening another stream.
//!
//! Every submission also carries a per-request `submit_id`, unique among the
//! records this window still retains. It is bound to one stream generation,
//! `StreamKey` (request/effect key), seq, chunk summary and absolute
//! deadline. Repeating the same `submit_id` with that same binding is
//! `Submitted::Duplicate` and changes nothing; reusing it with another chunk
//! summary, seq, effect key or stream generation is [`Error::Conflict`], as
//! is a new `submit_id` for an already accepted seq. A changed deadline for
//! the original binding remains `Stale`, so a retry cannot refresh the
//! budget.
//!
//! [`StreamWindow::mark_unknown`] records a caller-declared send timeout or
//! lost result as a retained business-outcome UNKNOWN receipt: not success
//! and not a terminal fact. UNKNOWN does not refund the charged send/receive
//! credit and does not restore a retry; only the original `submit_id` and
//! summary replay as `Duplicate`. [`StreamWindow::poll`] reports a retained
//! receipt once (`Poll::Unknown`) after its chunk fact and before any
//! terminal fact. `DrainProgress::pending_unknowns` counts every retained
//! UNKNOWN receipt whether reported or not, `is_complete` stays false while
//! one remains, and [`StreamWindow::reclaim`] stays `Pending`. No API in
//! the generic window resolves UNKNOWN. With tool-effects, only an original
//! F05 terminal receipt acknowledged by the result owner can release its pin.
//!
//! `send_credit` is an admission budget per stream generation: accepting a
//! chunk charges it, but this slice does not model a remote acknowledgement
//! that would replenish it. `recv_credit` is the bounded delivery window:
//! `StreamPoll` returns delivered bytes to it. Both are checked with
//! `checked_add`; a failed check is `Error::Credit`, not a partial mutation.

#![forbid(unsafe_code)]

#[cfg(feature = "edge-observation")]
pub mod experience;
#[cfg(feature = "tool-effects")]
pub mod tool;

use crate::connection_pool::{ConnectionPool, ConnectionState, ConnectionTicket};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A stream/uplink table or accepted-chunk ring has no room.
    Capacity,
    /// The stream identity/generation, supplied binding, seq or digest does
    /// not name one of this stream's recorded facts.
    Stale,
    /// New submissions are closed by a terminal chunk, close or drain.
    Closed,
    /// Accepting the chunk would exceed the send or receive credit.
    Credit,
    /// A checked stream-generation or per-stream sequence increment overflowed.
    Exhausted,
    /// The supplied absolute deadline is not after the supplied trusted F09
    /// `now_ns`; no new submission was accepted and no state changed.
    Deadline,
    /// A retained submission already owns this `submit_id` with another
    /// effect key, stream generation, seq or chunk summary, or an accepted
    /// seq already names another `submit_id`.
    Conflict,
    /// A stream cannot be reclaimed while it is open or still has pending facts.
    Pending,
}

/// The original request identity and external-effect identity for one stream.
/// A stream generation is never valid for a different pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamKey {
    pub request_key: u64,
    pub effect_key: u64,
}

/// Bounded byte budgets declared when a stream generation is opened.
///
/// These are model inputs, not frozen P-F07-02 profile values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamLimits {
    /// Lifetime admission credit for this stream generation.
    pub send_credit: u64,
    /// Bounded buffered bytes that `StreamPoll` returns to the credit.
    pub recv_credit: u64,
}

/// Opaque identity of one stream generation. It carries the complete binding:
/// connection ticket, independent stream generation and request/effect key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamRef {
    connection: ConnectionTicket,
    generation: u64,
    key: StreamKey,
}

impl StreamRef {
    pub const fn connection(&self) -> ConnectionTicket {
        self.connection
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn key(&self) -> StreamKey {
        self.key
    }
}

/// Opaque accepted-chunk summary. `terminal` records a separate terminal fact
/// only when its chunk is accepted; a data-only chunk can never imply success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub digest: u64,
    pub len: u64,
    pub terminal: bool,
}

/// Stable reference returned by the first accept and by later idempotent
/// retries. The stream generation is part of its identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    stream: StreamRef,
    seq: u64,
}

impl ChunkRef {
    pub const fn stream(&self) -> StreamRef {
        self.stream
    }

    pub const fn seq(&self) -> u64 {
        self.seq
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// This seq was next and its bounded record was created.
    Accepted(ChunkRef),
    /// A retained seq had the identical summary; no state or credit changed.
    Duplicate(ChunkRef),
}

/// One already-accepted data fact in delivery order. The terminal marker is
/// reported separately after every preceding data fact is delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkFact {
    pub reference: ChunkRef,
    pub digest: u64,
    pub len: u64,
}

/// Retained business-outcome UNKNOWN receipt for one accepted submission. It
/// is neither success nor a terminal fact. `effect_key` and `submit_id` are
/// the original per-request identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownReceipt {
    pub reference: ChunkRef,
    pub submit_id: u64,
    pub effect_key: u64,
}

/// A poll either returns an existing accepted fact or explicitly says that no
/// next fact is currently recorded. `Pending` is not a terminal result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    Chunk(ChunkFact),
    /// One retained UNKNOWN receipt, reported once per record after its chunk
    /// fact and before any terminal fact. It is not success.
    Unknown(UnknownReceipt),
    Terminal {
        final_seq: u64,
    },
    Pending {
        next_seq: u64,
    },
}

/// Facts accepted by the downstream owner. A zero-length marker does not
/// count as a first byte. The legacy untimed poll leaves timestamps absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delivery {
    pub bytes: u64,
    /// First accepted input fact, including an empty protocol marker.
    pub first_packet_ns: Option<u64>,
    pub first_output_ns: Option<u64>,
    pub terminal_ns: Option<u64>,
    pub last_ack_ns: Option<u64>,
}

/// Counts only facts still owed by streams on the drained connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainProgress {
    pub pending_streams: usize,
    pub pending_chunks: usize,
    pub pending_terminals: usize,
    /// Retained UNKNOWN receipts, reported through `poll` or not.
    pub pending_unknowns: usize,
}

impl DrainProgress {
    pub const fn is_complete(&self) -> bool {
        self.pending_streams == 0
            && self.pending_chunks == 0
            && self.pending_terminals == 0
            && self.pending_unknowns == 0
    }
}

#[derive(Clone, Copy)]
struct ChunkRecord {
    seq: u64,
    submit_id: u64,
    chunk: Chunk,
    /// Absolute F09 deadline supplied with the accepted submission. It is
    /// compared on duplicate replay so a retry cannot refresh the deadline.
    deadline_ns: u64,
    delivered: bool,
    /// UNKNOWN pins a send until a bound F05 terminal result is reconciled.
    /// An unbound generic loss report must remain pending.
    unknown: bool,
    /// Whether `poll` already reported the UNKNOWN receipt for this record.
    unknown_reported: bool,
    #[cfg(feature = "tool-effects")]
    effect: Option<tool::Binding>,
}

#[derive(Clone, Copy)]
struct StreamSlot<const CHUNKS: usize> {
    id: StreamRef,
    limits: StreamLimits,
    next_seq: u64,
    poll_seq: u64,
    send_used: u64,
    recv_used: u64,
    accepting: bool,
    terminal_seq: Option<u64>,
    terminal_reported: bool,
    delivery: Delivery,
    #[cfg(feature = "edge-observation")]
    timing: experience::OutputTiming,
    // One immutable FILE identity per tool stream, independent of the number
    // of reply slots and never copied into every inbound chunk.
    #[cfg(feature = "tool-file-effects")]
    file: Option<cyxia_ai_fs::effect_receipt::FileBinding>,
    /// Delivery permits ring reuse only if no UNKNOWN receipt pins the slot.
    records: [Option<ChunkRecord>; CHUNKS],
}

impl<const CHUNKS: usize> StreamSlot<CHUNKS> {
    fn pending_counts(&self) -> (usize, usize) {
        let chunks = self
            .records
            .iter()
            .flatten()
            .filter(|record| !record.delivered)
            .count();
        let terminal = if self.terminal_seq.is_some() && !self.terminal_reported {
            1
        } else {
            0
        };
        (chunks, terminal)
    }

    fn unknown_count(&self) -> usize {
        self.records
            .iter()
            .flatten()
            .filter(|record| record.unknown)
            .count()
    }
}

fn charge(used: u64, amount: u64, limit: u64) -> Result<u64, Error> {
    used.checked_add(amount)
        .filter(|next| *next <= limit)
        .ok_or(Error::Credit)
}

/// Fixed-capacity per-stream state for one owner. `SLOTS` bounds distinct
/// stream generations and drained-connection tombstones; `CHUNKS` bounds the
/// accepted/dedup ring per live stream.
pub struct StreamWindow<const SLOTS: usize, const CHUNKS: usize> {
    streams: [Option<StreamSlot<CHUNKS>>; SLOTS],
    drained: [Option<ConnectionTicket>; SLOTS],
    next_generation: u64,
}

impl<const SLOTS: usize, const CHUNKS: usize> Default for StreamWindow<SLOTS, CHUNKS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize, const CHUNKS: usize> StreamWindow<SLOTS, CHUNKS> {
    pub const fn new() -> Self {
        Self {
            streams: [None; SLOTS],
            drained: [None; SLOTS],
            next_generation: 0,
        }
    }

    fn is_drained(&self, connection: ConnectionTicket) -> bool {
        self.drained.iter().flatten().any(|ticket| {
            ticket.slot() == connection.slot() && ticket.generation() >= connection.generation()
        })
    }

    fn find_index(&self, stream: StreamRef) -> Result<usize, Error> {
        self.streams
            .iter()
            .position(|slot| matches!(slot, Some(slot) if slot.id == stream))
            .ok_or(Error::Stale)
    }

    /// The first retained record that owns this request-level `submit_id`.
    /// Returns (stream slot, record slot) so a conflicting reuse can be told
    /// apart from the original binding.
    fn find_submit_id(&self, submit_id: u64) -> Option<(usize, usize)> {
        for (stream_index, slot) in self.streams.iter().enumerate() {
            let Some(slot) = slot else {
                continue;
            };
            for (record_index, record) in slot.records.iter().enumerate() {
                if matches!(record, Some(record) if record.submit_id == submit_id) {
                    return Some((stream_index, record_index));
                }
            }
        }
        None
    }

    /// Open one independent stream generation bound to the exact connection
    /// ticket, request key and effect key. A drained connection accepts no new
    /// stream. Capacity or generation overflow rejects without consuming a
    /// generation.
    pub fn open(
        &mut self,
        connection: ConnectionTicket,
        key: StreamKey,
        limits: StreamLimits,
    ) -> Result<StreamRef, Error> {
        if self.is_drained(connection) {
            return Err(Error::Closed);
        }
        let stream_index = self
            .streams
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let generation = self
            .next_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let id = StreamRef {
            connection,
            generation,
            key,
        };
        self.next_generation = generation;
        self.streams[stream_index] = Some(StreamSlot {
            id,
            limits,
            next_seq: 0,
            poll_seq: 0,
            send_used: 0,
            recv_used: 0,
            accepting: true,
            terminal_seq: None,
            terminal_reported: false,
            delivery: Delivery::default(),
            #[cfg(feature = "edge-observation")]
            timing: experience::OutputTiming::default(),
            #[cfg(feature = "tool-file-effects")]
            file: None,
            records: [None; CHUNKS],
        });
        Ok(id)
    }

    /// Open a stream only while the connection ticket is still `Open` in the
    /// live connection pool. A revoked (`Draining`) ticket is `Closed`; a
    /// released or never-issued ticket is `Stale`. This is a sequential
    /// re-read, not a lock: the caller that owns both values must serialize
    /// them, and every real send must still re-check current authorization.
    pub fn open_checked<const CONNECTIONS: usize>(
        &mut self,
        pool: &ConnectionPool<CONNECTIONS>,
        connection: ConnectionTicket,
        key: StreamKey,
        limits: StreamLimits,
    ) -> Result<StreamRef, Error> {
        match pool.state(connection) {
            Ok(ConnectionState::Open) => self.open(connection, key, limits),
            Ok(ConnectionState::Draining) => Err(Error::Closed),
            Err(_) => Err(Error::Stale),
        }
    }

    /// `StreamSubmit` model. The caller repeats the bound connection and
    /// request/effect key. For a fresh submit_id a mismatch is stale and cannot
    /// touch the slot; when the submit_id is already retained, a changed
    /// binding is `Conflict`.
    ///
    /// `submit_id` is the per-request identity. While its record is retained,
    /// reusing it with the same stream generation, effect key, seq, chunk
    /// summary and deadline is a duplicate, even after close, and returns the
    /// original `ChunkRef`. Reusing it with another summary, seq, effect key
    /// or stream generation is `Conflict`, as is a new submit_id for an
    /// already accepted seq. A gap is stale; a changed deadline is `Stale`.
    /// `seq` is independent per stream generation and must equal `next_seq`.
    /// `deadline_ns` is the original absolute F09 deadline and `now_ns` is the
    /// trusted monotonic clock at admission; `now_ns >= deadline_ns` refuses
    /// a new submission. A repeat of an accepted seq with another deadline is
    /// not a duplicate: it is `Stale`, so a retry cannot extend the budget.
    pub fn submit(
        &mut self,
        stream: StreamRef,
        connection: ConnectionTicket,
        key: StreamKey,
        submit_id: u64,
        seq: u64,
        chunk: Chunk,
        deadline_ns: u64,
        now_ns: u64,
    ) -> Result<Submitted, Error> {
        let index = self.find_index(stream)?;
        let binding_ok = {
            let slot = self.streams[index].as_ref().ok_or(Error::Stale)?;
            slot.id.connection == connection && slot.id.key == key
        };
        if let Some((holder, record_index)) = self.find_submit_id(submit_id) {
            if holder != index || !binding_ok {
                return Err(Error::Conflict);
            }
            let record = self.streams[holder]
                .as_ref()
                .and_then(|slot| slot.records[record_index])
                .ok_or(Error::Stale)?;
            if record.seq != seq || record.chunk != chunk {
                return Err(Error::Conflict);
            }
            if record.deadline_ns != deadline_ns {
                return Err(Error::Stale);
            }
            return Ok(Submitted::Duplicate(ChunkRef { stream, seq }));
        }
        let slot = self.streams[index].as_mut().ok_or(Error::Stale)?;
        if !binding_ok {
            return Err(Error::Stale);
        }
        if slot
            .records
            .iter()
            .flatten()
            .any(|record| record.seq == seq)
        {
            return Err(Error::Conflict);
        }
        if seq != slot.next_seq {
            return Err(Error::Stale);
        }
        if !slot.accepting {
            return Err(Error::Closed);
        }
        if now_ns >= deadline_ns {
            return Err(Error::Deadline);
        }
        let following_seq = slot.next_seq.checked_add(1).ok_or(Error::Exhausted)?;
        let next_send = charge(slot.send_used, chunk.len, slot.limits.send_credit)?;
        let next_recv = charge(slot.recv_used, chunk.len, slot.limits.recv_credit)?;
        if CHUNKS == 0 {
            return Err(Error::Capacity);
        }
        // Sequence zero remains the tool's original receipt even while the
        // other slots turn over. A one-entry window has no reply capacity.
        #[cfg(feature = "tool-effects")]
        let reserved = usize::from(slot.records[0].is_some_and(|r| r.effect.is_some()));
        #[cfg(not(feature = "tool-effects"))]
        let reserved = 0;
        if reserved == CHUNKS {
            return Err(Error::Capacity);
        }
        let record_index =
            reserved + ((seq - reserved as u64) % (CHUNKS - reserved) as u64) as usize;
        if let Some(record) = slot.records[record_index]
            && (!record.delivered || record.unknown)
        {
            return Err(Error::Capacity);
        }

        slot.records[record_index] = Some(ChunkRecord {
            seq,
            submit_id,
            chunk,
            deadline_ns,
            delivered: false,
            unknown: false,
            unknown_reported: false,
            #[cfg(feature = "tool-effects")]
            effect: None,
        });
        slot.next_seq = following_seq;
        slot.delivery.first_packet_ns.get_or_insert(now_ns);
        slot.send_used = next_send;
        slot.recv_used = next_recv;
        if chunk.terminal {
            slot.terminal_seq = Some(seq);
            slot.accepting = false;
        }
        Ok(Submitted::Accepted(ChunkRef { stream, seq }))
    }

    /// Record that the business outcome of one accepted submission is UNKNOWN
    /// (for example a send timeout or a lost result). This is a
    /// caller-declared outcome, not a timer: nothing is sent and no
    /// success/terminal fact is created.
    ///
    /// The receipt is retained on the original accepted record. Send and
    /// receive credit stay charged, the record stays bound to its
    /// `submit_id`, and only the original binding still replays as
    /// `Duplicate`: UNKNOWN never permits a fresh retry of that seq.
    /// Repeating the call returns the same receipt. It is never cleared in
    /// this slice; `poll` reports it once between the chunk fact and any
    /// terminal fact, `drain_connection` counts it in `pending_unknowns`, and
    /// `reclaim` stays `Pending` while it exists.
    pub fn mark_unknown(
        &mut self,
        stream: StreamRef,
        submit_id: u64,
    ) -> Result<UnknownReceipt, Error> {
        let index = self.find_index(stream)?;
        let slot = self.streams[index].as_mut().ok_or(Error::Stale)?;
        let effect_key = slot.id.key.effect_key;
        let record = slot
            .records
            .iter_mut()
            .flatten()
            .find(|record| record.submit_id == submit_id)
            .ok_or(Error::Stale)?;
        #[cfg(feature = "tool-effects")]
        if record.effect.is_some() && !record.unknown {
            return Err(Error::Conflict);
        }
        record.unknown = true;
        Ok(UnknownReceipt {
            reference: ChunkRef {
                stream,
                seq: record.seq,
            },
            submit_id,
            effect_key,
        })
    }

    /// `StreamPoll` model. Only an accepted data fact, or a terminal fact
    /// accepted with a chunk, can be returned. An empty poll is explicitly
    /// `Pending`; it never fabricates terminal success. Accepted facts remain
    /// pollable after close or `ConnectionDrain`. A retained UNKNOWN receipt
    /// is returned once (`Poll::Unknown`, lowest seq first) after its chunk
    /// fact and before any terminal fact; it is never reported as success.
    pub fn poll(&mut self, stream: StreamRef) -> Result<Poll, Error> {
        self.deliver(stream, None, |_| Ok(()))
    }

    pub fn delivery(&self, stream: StreamRef) -> Result<Delivery, Error> {
        let index = self.find_index(stream)?;
        Ok(self.streams[index].as_ref().ok_or(Error::Stale)?.delivery)
    }

    /// Offer one ready fact to the downstream completion owner. Its bounded
    /// enqueue must return an error without publishing on backpressure.
    /// The fact, receive credit and delivery times then remain unchanged.
    /// A pending poll never calls the sink.
    pub fn deliver_to(
        &mut self,
        stream: StreamRef,
        now_ns: u64,
        sink: impl FnOnce(Poll) -> Result<(), Error>,
    ) -> Result<Poll, Error> {
        self.deliver(stream, Some(now_ns), sink)
    }

    fn deliver(
        &mut self,
        stream: StreamRef,
        stamp: Option<u64>,
        sink: impl FnOnce(Poll) -> Result<(), Error>,
    ) -> Result<Poll, Error> {
        let index = self.find_index(stream)?;
        let slot = self.streams[index].as_mut().ok_or(Error::Stale)?;
        let seq = slot.poll_seq;
        if let (Some(now), Some(last)) = (
            stamp,
            slot.delivery.last_ack_ns.or(slot.delivery.first_packet_ns),
        ) && now < last
        {
            return Err(Error::Stale);
        }
        let fact = if let Some(record) = slot
            .records
            .iter_mut()
            .flatten()
            .find(|record| record.seq == seq)
        {
            let next_seq = seq.checked_add(1).ok_or(Error::Exhausted)?;
            let next_recv = slot
                .recv_used
                .checked_sub(record.chunk.len)
                .ok_or(Error::Exhausted)?;
            let bytes = slot
                .delivery
                .bytes
                .checked_add(record.chunk.len)
                .ok_or(Error::Exhausted)?;
            let fact = Poll::Chunk(ChunkFact {
                reference: ChunkRef { stream, seq },
                digest: record.chunk.digest,
                len: record.chunk.len,
            });
            sink(fact)?;
            record.delivered = true;
            slot.poll_seq = next_seq;
            slot.recv_used = next_recv;
            if slot.delivery.bytes == 0 && bytes != 0 {
                slot.delivery.first_output_ns = stamp;
            }
            slot.delivery.bytes = bytes;
            fact
        } else if let Some(record) = slot
            .records
            .iter_mut()
            .flatten()
            .filter(|record| record.unknown && !record.unknown_reported)
            .min_by_key(|record| record.seq)
        {
            let fact = Poll::Unknown(UnknownReceipt {
                reference: ChunkRef {
                    stream,
                    seq: record.seq,
                },
                submit_id: record.submit_id,
                effect_key: slot.id.key.effect_key,
            });
            sink(fact)?;
            record.unknown_reported = true;
            fact
        } else if let Some(final_seq) = slot.terminal_seq
            && slot.poll_seq > final_seq
            && !slot.terminal_reported
        {
            let fact = Poll::Terminal { final_seq };
            sink(fact)?;
            slot.terminal_reported = true;
            slot.delivery.terminal_ns = stamp;
            fact
        } else {
            return Ok(Poll::Pending { next_seq: seq });
        };
        slot.delivery.last_ack_ns = stamp.or(slot.delivery.last_ack_ns);
        Ok(fact)
    }

    /// Stop new submissions on this stream generation. Already accepted
    /// chunks and any accepted terminal fact remain deliverable.
    pub fn close_stream(&mut self, stream: StreamRef) -> Result<(), Error> {
        let index = self.find_index(stream)?;
        self.streams[index].as_mut().ok_or(Error::Stale)?.accepting = false;
        Ok(())
    }

    /// `ConnectionDrain` model. A first drain records a tombstone and closes
    /// new submissions/openings for this exact ticket; accepted facts remain.
    /// Repeated drains are idempotent and return the current pending counts.
    /// Retained UNKNOWN receipts are counted in `pending_unknowns` (and their
    /// streams in `pending_streams`) whether or not `poll` reported them, so
    /// `is_complete` never hides an unresolved business outcome.
    /// The generation watermark per pool slot prevents stale resurrection
    /// without consuming another tombstone each time a slot is recycled.
    pub fn drain_connection(
        &mut self,
        connection: ConnectionTicket,
    ) -> Result<DrainProgress, Error> {
        if !self.is_drained(connection) {
            let tombstone = self
                .drained
                .iter()
                .position(|prior| prior.is_some_and(|ticket| ticket.slot() == connection.slot()))
                .or_else(|| self.drained.iter().position(Option::is_none))
                .ok_or(Error::Capacity)?;
            self.drained[tombstone] = Some(connection);
        }
        for slot in self.streams.iter_mut().flatten() {
            if slot.id.connection == connection {
                slot.accepting = false;
            }
        }
        let mut progress = DrainProgress {
            pending_streams: 0,
            pending_chunks: 0,
            pending_terminals: 0,
            pending_unknowns: 0,
        };
        for slot in self.streams.iter().flatten() {
            if slot.id.connection != connection {
                continue;
            }
            let (chunks, terminals) = slot.pending_counts();
            let unknowns = slot.unknown_count();
            progress.pending_chunks += chunks;
            progress.pending_terminals += terminals;
            progress.pending_unknowns += unknowns;
            if chunks != 0 || terminals != 0 || unknowns != 0 {
                progress.pending_streams += 1;
            }
        }
        Ok(progress)
    }

    /// Stop reuse and new stream work without spending data-window credit.
    /// The pool and window belong to the same serialized protocol owner.
    pub fn drain_checked<const N: usize>(
        &mut self,
        pool: &mut ConnectionPool<N>,
        ticket: ConnectionTicket,
    ) -> Result<DrainProgress, Error> {
        pool.begin_drain(ticket).map_err(|_| Error::Stale)?;
        self.drain_connection(ticket)
    }

    /// Release the protocol owner's last logical lease only after each
    /// stream has been reclaimed. Physical socket and DMA custody stay with
    /// their respective owners and require independent stop witnesses.
    pub fn release_drained<const N: usize>(
        &mut self,
        pool: &mut ConnectionPool<N>,
        ticket: ConnectionTicket,
    ) -> Result<(), Error> {
        if pool.state(ticket).map_err(|_| Error::Stale)? != ConnectionState::Draining
            || !self.is_drained(ticket)
            || pool.references(ticket).map_err(|_| Error::Stale)? != 1
            || self
                .streams
                .iter()
                .flatten()
                .any(|slot| slot.id.connection == ticket)
        {
            return Err(Error::Pending);
        }
        pool.release(ticket).map_err(|_| Error::Stale)
    }

    /// Release a closed, fully delivered generation and its dedup history.
    /// Old `StreamRef`s become stale; a later open receives a fresh
    /// generation, so late chunks cannot name or mutate the new stream.
    pub fn reclaim(&mut self, stream: StreamRef) -> Result<(), Error> {
        let index = self.find_index(stream)?;
        let slot = self.streams[index].as_ref().ok_or(Error::Stale)?;
        if slot.accepting || slot.pending_counts() != (0, 0) || slot.unknown_count() != 0 {
            return Err(Error::Pending);
        }
        self.streams[index] = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_pool::{ConnectionKey, ConnectionPool};

    fn ticket() -> ConnectionTicket {
        let mut pool: ConnectionPool<1> = ConnectionPool::new();
        pool.acquire(ConnectionKey {
            security_domain: 1,
            subject: 2,
            protocol: 6,
            address: [127, 0, 0, 1],
            port: 9,
            trust_generation: 1,
            authorization_generation: 1,
            network: 1,
        })
        .unwrap()
        .ticket
    }

    fn key() -> StreamKey {
        StreamKey {
            request_key: 3,
            effect_key: 4,
        }
    }

    fn limits() -> StreamLimits {
        StreamLimits {
            send_credit: u64::MAX,
            recv_credit: u64::MAX,
        }
    }

    fn chunk() -> Chunk {
        Chunk {
            digest: 5,
            len: 1,
            terminal: false,
        }
    }

    #[test]
    fn stream_generation_overflow_is_checked_without_consuming_a_slot() {
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        window.next_generation = u64::MAX;
        assert_eq!(
            window.open(ticket(), key(), limits()),
            Err(Error::Exhausted)
        );
        assert!(window.streams[0].is_none());
        assert_eq!(window.next_generation, u64::MAX);
    }

    #[test]
    fn stream_sequence_overflow_is_checked_without_credit_or_slot_mutation() {
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        let connection = ticket();
        let stream = window.open(connection, key(), limits()).unwrap();
        window.streams[0].as_mut().unwrap().next_seq = u64::MAX;
        assert_eq!(
            window.submit(stream, connection, key(), 1, u64::MAX, chunk(), u64::MAX, 0),
            Err(Error::Exhausted)
        );
        let slot = window.streams[0].as_ref().unwrap();
        assert_eq!(slot.next_seq, u64::MAX);
        assert_eq!(slot.send_used, 0);
        assert_eq!(slot.recv_used, 0);
        assert!(slot.records.iter().all(Option::is_none));
    }

    #[test]
    fn credit_addition_overflow_is_rejected_as_credit_without_mutation() {
        let mut window: StreamWindow<1, 2> = StreamWindow::new();
        let connection = ticket();
        let stream = window
            .open(
                connection,
                key(),
                StreamLimits {
                    send_credit: u64::MAX,
                    recv_credit: u64::MAX,
                },
            )
            .unwrap();
        let full = Chunk {
            digest: 1,
            len: u64::MAX,
            terminal: false,
        };
        assert!(matches!(
            window.submit(stream, connection, key(), 1, 0, full, u64::MAX, 0),
            Ok(Submitted::Accepted(_))
        ));
        assert_eq!(
            window.submit(stream, connection, key(), 2, 1, chunk(), u64::MAX, 0),
            Err(Error::Credit)
        );
        let slot = window.streams[0].as_ref().unwrap();
        assert_eq!(slot.next_seq, 1);
        assert_eq!(slot.send_used, u64::MAX);
    }
}

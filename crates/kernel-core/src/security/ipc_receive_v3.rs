//! Ordinary native IPC receive v3 (§2.2.2): one reserved receive per
//! authenticated endpoint generation, with exact frozen bytes and ACK.
//! Queue entries are copied by the protected owner after authenticating
//! the actual send cap. Never expose sender identity from user payload.
//! Serialized owner calls reserve/copy/finish under its lock protocol;
//! copyout occurs with no queue lock held, and rechecks the pinned span.
use crate::control_plane::{Identity, control_rpc_v1::Error};
pub const PAYLOAD_BYTES: usize = 512;
pub const HEADER_BYTES: usize = 40;
pub const FRAME_BYTES: usize = 552;
pub const RECV_SLOT_BYTES: usize = 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub id: u64,
    pub generation: u64,
    pub receiver: Identity,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    bytes: [u8; FRAME_BYTES],
    len: u16,
}
impl Message {
    pub fn copied(
        sender: Identity,
        request_id: u64,
        endpoint_generation: u64,
        payload: &[u8],
    ) -> Result<Self, Error> {
        Self::capture(
            sender,
            request_id,
            endpoint_generation,
            payload.len(),
            |out| {
                out.copy_from_slice(payload);
                Ok(())
            },
        )
    }
    fn capture(
        sender: Identity,
        request_id: u64,
        endpoint_generation: u64,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if !sender.valid() || request_id == 0 || endpoint_generation == 0 || length > PAYLOAD_BYTES
        {
            return Err(Error::Format);
        }
        let mut bytes = [0; FRAME_BYTES];
        for (i, v) in [
            sender.id,
            sender.generation,
            request_id,
            endpoint_generation,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        bytes[32..36].copy_from_slice(&(length as u32).to_le_bytes());
        copy(&mut bytes[HEADER_BYTES..HEADER_BYTES + length])?;
        Ok(Self {
            bytes,
            len: (HEADER_BYTES + length) as u16,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
    pub fn sender(&self) -> Identity {
        Identity {
            id: self.u64_at(0),
            generation: self.u64_at(8),
        }
    }
    pub fn request_id(&self) -> u64 {
        self.u64_at(16)
    }
    pub fn endpoint_generation(&self) -> u64 {
        self.u64_at(24)
    }
    fn u64_at(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.bytes[at..at + 8].try_into().unwrap())
    }
}
/// Frozen input for one directional route. Preparing it borrows no queue
/// slot and spends no request key. Only the live endpoint can admit it.
pub struct PreparedSend {
    endpoint: Endpoint,
    message: Message,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveTicket {
    endpoint: Endpoint,
    seq: u64,
    message: Message,
}
impl ReceiveTicket {
    pub fn message(&self) -> &Message {
        &self.message
    }
    /// Native receive sequence carried by this ticket, for the candidate
    /// F04 bridge's read-only mapping. Grants nothing and changes no state.
    pub fn seq(&self) -> u64 {
        self.seq
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Reserved,
    Done,
}
#[derive(Clone, Copy)]
struct Reservation {
    ticket: ReceiveTicket,
    phase: Phase,
}

// Include the occupied/vacant discriminant in the per-endpoint slot.
const RECV_REMAINDER_BYTES: usize = RECV_SLOT_BYTES - core::mem::size_of::<Option<Reservation>>();

#[repr(C)]
struct ReceiveSlot {
    reservation: Option<Reservation>,
    _reserved: [u8; RECV_REMAINDER_BYTES],
}

const _: () = assert!(core::mem::size_of::<ReceiveSlot>() == RECV_SLOT_BYTES);

/// Queue is fixed and separately accounted. Send deduplication survives
/// dequeue through a bounded per-sender stream (one actual send holder in
/// this restricted directional channel); old keys are stale, not requeued.
pub struct DirectionalEndpoint<const N: usize> {
    identity: Endpoint,
    sender: Identity,
    closed: bool,
    queue: [Option<Message>; N],
    head: usize,
    len: usize,
    hi: u64,
    retired: u64,
    receive_slot: ReceiveSlot,
    last_send: Option<Message>,
    send_hi: u64,
}
impl<const N: usize> DirectionalEndpoint<N> {
    pub(crate) const fn unbound() -> Self {
        let none = Identity {
            id: 0,
            generation: 0,
        };
        Self {
            identity: Endpoint {
                id: 0,
                generation: 0,
                receiver: none,
            },
            sender: none,
            closed: true,
            queue: [None; N],
            head: 0,
            len: 0,
            hi: 0,
            retired: 0,
            receive_slot: ReceiveSlot {
                reservation: None,
                _reserved: [0; RECV_REMAINDER_BYTES],
            },
            last_send: None,
            send_hi: 0,
        }
    }
    pub fn new(identity: Endpoint, sender: Identity) -> Result<Self, Error> {
        let mut queue = Self::unbound();
        queue.bind_unbound(identity, sender)?;
        Ok(queue)
    }
    /// Initialize a preallocated, never-bound arena without moving N slots
    /// through the native kernel stack. Fencing does not unbind the arena.
    pub(crate) fn bind_unbound(
        &mut self,
        identity: Endpoint,
        sender: Identity,
    ) -> Result<(), Error> {
        if self.identity.id != 0 {
            return Err(Error::Busy);
        }
        if N == 0
            || N > 128
            || identity.id == 0
            || identity.generation == 0
            || !identity.receiver.valid()
            || !sender.valid()
            || sender == identity.receiver
        {
            return Err(Error::Format);
        }
        self.identity = identity;
        self.sender = sender;
        self.closed = false;
        Ok(())
    }
    fn auth_receive(&self, actor: Identity, generation: u64) -> Result<(), Error> {
        if actor.id != self.identity.receiver.id {
            return Err(Error::Auth);
        }
        if actor != self.identity.receiver || generation != self.identity.generation || self.closed
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Sender id is kernel-authenticated, not parsed from the payload.
    /// Retains the last exact accepted send; older ids never enqueue again.
    /// A native owner may supply additional protected outstanding custody
    /// before calling. Restrict this channel to a single producer.
    pub fn send(
        &mut self,
        actor: Identity,
        generation: u64,
        request: u64,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.send_limited(actor, generation, request, payload, N)
    }
    /// Ordinary policy may only restrict NEW messages, never discard
    /// existing messages or turn a retained exact replay into a new send.
    /// Static control/recovery users continue through send() with N.
    pub(crate) fn send_limited(
        &mut self,
        actor: Identity,
        generation: u64,
        request: u64,
        payload: &[u8],
        limit: usize,
    ) -> Result<(), Error> {
        if limit == 0 || limit > N {
            return Err(Error::Format);
        }
        self.auth_send(actor, generation)?;
        let message = Message::copied(actor, request, generation, payload)?;
        self.enqueue(&message, limit)
    }

    fn auth_send(&self, actor: Identity, generation: u64) -> Result<(), Error> {
        if actor.id != self.sender.id {
            return Err(Error::Auth);
        }
        if actor != self.sender || generation != self.identity.generation || self.closed {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Copy the verified user span directly into the protected frame. The
    /// callback cannot modify its header. Never retain a mapping across a wait.
    pub fn prepare_send(
        &self,
        actor: Identity,
        generation: u64,
        request: u64,
        length: usize,
        copy: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedSend, Error> {
        self.auth_send(actor, generation)?;
        Ok(PreparedSend {
            endpoint: self.identity,
            message: Message::capture(actor, request, generation, length, copy)?,
        })
    }

    /// Revalidate both endpoints on every attempted publication. A parked
    /// sender retains the exact prepared frame on backpressure.
    pub fn send_prepared_wait(
        &mut self,
        actor: Identity,
        prepared: &PreparedSend,
        nonblocking: bool,
        deadline: u64,
        now: u64,
    ) -> Result<bool, Error> {
        self.auth_send(actor, prepared.message.endpoint_generation())?;
        if prepared.endpoint != self.identity || prepared.message.sender() != actor {
            return Err(Error::Stale);
        }
        Self::send_result(
            self.enqueue(&prepared.message, N),
            nonblocking,
            deadline,
            now,
        )
    }

    fn enqueue(&mut self, message: &Message, limit: usize) -> Result<(), Error> {
        let request = message.request_id();
        // Every retained message was accepted before or at send_hi.
        // A strictly newer ID cannot be a replay. Older IDs still need
        // exact custody checks, including a DONE receive awaiting ACK.
        if request <= self.send_hi {
            if let Some(old) = self
                .queue
                .iter()
                .flatten()
                .chain(
                    self.receive_slot
                        .reservation
                        .as_ref()
                        .map(|r| &r.ticket.message),
                )
                .find(|m| m.request_id() == request)
            {
                return if old == message {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                };
            }
            if request == self.send_hi {
                return if self.last_send.as_ref() == Some(message) {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                };
            }
            return Err(Error::Stale);
        }
        if self.len >= limit {
            return Err(Error::Again);
        }
        self.queue[(self.head + self.len) % N] = Some(*message);
        self.len += 1;
        self.send_hi = request;
        self.last_send = Some(*message);
        Ok(())
    }
    /// One scheduler-owned blocking send attempt. `Ok(false)` means the
    /// queue is full and the absolute `deadline` has not been reached: the
    /// adapter may yield its turn and repeat this exact call. `Ok(true)` is
    /// an accepted send (including an exact retained replay). A nonblocking
    /// attempt never yields a wait; a blocking attempt still times out only
    /// when it actually has to wait (`deadline <= now` with a full queue).
    /// No queue state changes on the wait outcome.
    #[allow(clippy::too_many_arguments)]
    pub fn send_wait(
        &mut self,
        actor: Identity,
        generation: u64,
        request: u64,
        payload: &[u8],
        nonblocking: bool,
        deadline: u64,
        now: u64,
    ) -> Result<bool, Error> {
        Self::send_result(
            self.send(actor, generation, request, payload),
            nonblocking,
            deadline,
            now,
        )
    }
    fn send_result(
        result: Result<(), Error>,
        nonblocking: bool,
        deadline: u64,
        now: u64,
    ) -> Result<bool, Error> {
        match result {
            Ok(()) => Ok(true),
            Err(Error::Again) if !nonblocking => {
                if deadline <= now {
                    Err(Error::Timeout)
                } else {
                    Ok(false)
                }
            }
            Err(error) => Err(error),
        }
    }
    pub fn pending(&self) -> usize {
        self.len
    }
    pub fn endpoint(&self) -> Endpoint {
        self.identity
    }
    /// The actual SVC adapter first validates the full user writable span.
    /// No waiting message: do not consume sequence, pin memory or credit.
    /// Credit callback reserves a real completion slot before reservation.
    // Stable wide receive-reservation API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_receive(
        &mut self,
        actor: Identity,
        generation: u64,
        seq: u64,
        reply_cap: usize,
        nonblocking: bool,
        deadline: u64,
        now: u64,
        credit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<ReceiveTicket, Error> {
        self.auth_receive(actor, generation)?;
        if seq == 0 {
            return Err(Error::Format);
        }
        if reply_cap < FRAME_BYTES {
            return Err(Error::Fault);
        }
        if let Some(r) = self.receive_slot.reservation {
            return if r.ticket.seq == seq {
                Ok(r.ticket)
            } else if seq <= self.retired || seq < r.ticket.seq {
                Err(Error::Stale)
            } else if self.hi.checked_add(1) == Some(seq) {
                Err(Error::Busy)
            } else {
                Err(Error::Again)
            };
        }
        if seq <= self.retired {
            return Err(Error::Stale);
        }
        if self.hi.checked_add(1) != Some(seq) {
            return Err(Error::Again);
        }
        let Some(message) = self.queue[self.head] else {
            // Only "no message" times out. A retry that finds the queued
            // head delivers it even when the absolute deadline has passed;
            // the scheduler adapter owns the wait between attempts.
            return if !nonblocking && deadline <= now {
                Err(Error::Timeout)
            } else {
                Err(Error::Again)
            };
        };
        credit()?;
        let ticket = ReceiveTicket {
            endpoint: self.identity,
            seq,
            message,
        };
        self.hi = seq;
        self.receive_slot.reservation = Some(Reservation {
            ticket,
            phase: Phase::Reserved,
        });
        Ok(ticket)
    }
    /// Prove that a failed output preflight still belongs to this live
    /// receiver, before any native ticket or completion credit was acquired.
    /// A sender may already have queued a message during the wait.
    pub(super) fn verify_unreserved_observer(
        &self,
        actor: Identity,
        generation: u64,
        seq: u64,
    ) -> Result<(), Error> {
        self.auth_receive(actor, generation)?;
        if self.receive_slot.reservation.is_some() {
            return Err(Error::Busy);
        }
        if self.hi.checked_add(1) != Some(seq) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// True only when `seq` is the exact next sequence and no message is
    /// queued: a blocking adapter may yield its turn and repeat this call.
    /// A sequence gap, a retired sequence, a held completion and any
    /// authorization or credit refusal are not wait conditions.
    pub fn waits_for_message(&self, seq: u64) -> bool {
        self.receive_slot.reservation.is_none()
            && self.hi.checked_add(1) == Some(seq)
            && self.len == 0
    }
    /// One scheduler-owned blocking receive attempt. `Ok(None)` is the only
    /// wait outcome: the caller and endpoint were authenticated and this
    /// exact next sequence has no queued message yet. The adapter yields its
    /// turn and repeats the same call; `seq`, `hi` and the completion credit
    /// are unchanged. This is a retry classification, not a WaitEnroll:
    /// there is no wait record, wake latch or cancel operation.
    // Stable wide receive-reservation API; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_receive_wait(
        &mut self,
        actor: Identity,
        generation: u64,
        seq: u64,
        reply_cap: usize,
        nonblocking: bool,
        deadline: u64,
        now: u64,
        credit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Option<ReceiveTicket>, Error> {
        match self.reserve_receive(
            actor,
            generation,
            seq,
            reply_cap,
            nonblocking,
            deadline,
            now,
            credit,
        ) {
            Err(Error::Again) if !nonblocking && self.waits_for_message(seq) => Ok(None),
            other => other.map(Some),
        }
    }
    /// Only after actual successful copyout. A fault leaves both the
    /// reservation and queue head intact. Recopying DONE never dequeues.
    pub fn finish_copy(&mut self, ticket: ReceiveTicket, copy_ok: bool) -> Result<usize, Error> {
        if self.closed || ticket.endpoint != self.identity {
            return Err(Error::Stale);
        }
        let r = self.receive_slot.reservation.as_mut().ok_or(Error::Stale)?;
        if r.ticket != ticket {
            return Err(Error::Stale);
        }
        if !copy_ok {
            return Err(Error::Fault);
        }
        if r.phase == Phase::Reserved {
            if self.queue[self.head] != Some(ticket.message) {
                return Err(Error::Conflict);
            }
            self.queue[self.head] = None;
            self.head = (self.head + 1) % N;
            self.len -= 1;
            r.phase = Phase::Done;
        }
        Ok(ticket.message.bytes().len())
    }
    fn is_retired_ack(&self, seq: u64) -> bool {
        seq != 0 && seq == self.retired
    }
    /// Only the exact latest retired ACK may succeed without an active
    /// dequeue batch. This query cannot retire a new DONE or release credit.
    pub(crate) fn ack_retired(
        &self,
        actor: Identity,
        generation: u64,
        seq: u64,
    ) -> Result<(), Error> {
        self.auth_receive(actor, generation)?;
        if self.is_retired_ack(seq) {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    pub fn ack(
        &mut self,
        actor: Identity,
        generation: u64,
        seq: u64,
        release_credit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.auth_receive(actor, generation)?;
        if self.is_retired_ack(seq) {
            return Ok(());
        }
        let r = self.receive_slot.reservation.ok_or(Error::Stale)?;
        if r.ticket.seq != seq {
            return Err(if seq < r.ticket.seq {
                Error::Stale
            } else {
                Error::Again
            });
        }
        if r.phase != Phase::Done {
            return Err(Error::Busy);
        }
        release_credit()?;
        self.retired = seq;
        self.receive_slot.reservation = None;
        Ok(())
    }
    pub fn fence(&mut self) {
        self.closed = true;
    }
    /// Queued messages stay in custody. A reserved or copied head still
    /// belongs to the recovery owner, even after the endpoint is fenced.
    pub(super) fn fenced_without_reservation(&self) -> bool {
        self.closed && self.receive_slot.reservation.is_none()
    }
    /// The actual supervisor proves the stopped holder, pending output
    /// pins and retained obligation. Old endpoints never reopen here.
    /// For Reserved, the old queue head is untouched; Done needs exact
    /// evidence custody. This can be called only by protected recovery.
    pub fn recover_receive(
        &mut self,
        verify: impl FnOnce(ReceiveTicket, bool) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !self.closed {
            return Err(Error::Busy);
        }
        let r = self.receive_slot.reservation.ok_or(Error::Stale)?;
        verify(r.ticket, r.phase == Phase::Done)?;
        self.retired = r.ticket.seq;
        self.receive_slot.reservation = None;
        Ok(())
    }
    /// After recovery has reconciled any retained receive, a closed
    /// endpoint may transfer an exact queued head to the independent
    /// custody owner. No other removal path drops pending payloads.
    pub fn recover_head(
        &mut self,
        verify_custody: impl FnOnce(&Message) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !self.closed || self.receive_slot.reservation.is_some() {
            return Err(Error::Busy);
        }
        let message = self.queue[self.head].as_ref().ok_or(Error::Again)?;
        verify_custody(message)?;
        self.queue[self.head] = None;
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Ok(())
    }
    pub fn drained(&self) -> bool {
        self.closed && self.receive_slot.reservation.is_none() && self.len == 0
    }
}

impl DirectionalEndpoint<1> {
    /// A stopped single-slot owner can reserve custody for the entire route
    /// before releasing anything. A failed transfer leaves the original
    /// receipt and head together, including a newer head behind a DONE copy.
    /// An empty route passes two absent values and never invents an ACK.
    pub fn transfer_fenced(
        &mut self,
        accept: impl FnOnce(Option<(&ReceiveTicket, bool)>, Option<&Message>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !self.closed || self.identity.id == 0 {
            return Err(Error::Busy);
        }
        let held = self
            .receive_slot
            .reservation
            .as_ref()
            .map(|r| (&r.ticket, r.phase == Phase::Done));
        let head = self.queue[0].as_ref();
        if self.len != usize::from(head.is_some()) {
            return Err(Error::Conflict);
        }
        if let Some((ticket, done)) = held
            && (ticket.endpoint != self.identity
                || ticket.seq != self.hi
                || self.retired.checked_add(1) != Some(ticket.seq)
                || (!done && Some(ticket.message()) != head)
                || (done && head.is_some_and(|m| m.request_id() <= ticket.message().request_id())))
        {
            return Err(Error::Conflict);
        }
        for message in head
            .into_iter()
            .chain(held.map(|(ticket, _)| ticket.message()))
        {
            if message.sender() != self.sender
                || message.endpoint_generation() != self.identity.generation
            {
                return Err(Error::Stale);
            }
        }
        accept(held, head)?;
        if let Some((ticket, _)) = held {
            self.retired = ticket.seq;
            self.receive_slot.reservation = None;
        }
        self.queue[0] = None;
        self.len = 0;
        Ok(())
    }
}

/// Wire adapter for native SVC64 0x30/0x31. The architecture caller
/// passes actual saved registers, stable copied input or fully preflighted
/// output, and the exact registered endpoint. Check the real cap table
/// before consuming a queue slot or a receive completion credit.
pub mod svc {
    use super::*;
    use crate::control_plane::role_manifest_v0199::ValidatedRoleManifest;
    use crate::security::{
        cap_record_v3::{CapRecordV3, Label, StaticControlCaps},
        durable_role_epoch_v0199::ConfirmedBootPolicy,
        syscall::Syscall,
        syscall_v3::{ValidatedCall, decode_aarch64_svc_v3},
    };
    #[derive(Clone, Copy)]
    pub struct Caller<'a> {
        pub policy: &'a ConfirmedBootPolicy<'a>,
        pub manifest: &'a ValidatedRoleManifest<'a>,
        pub actor: Identity,
        pub cpu: usize,
        pub abi: u16,
        /// Default-off candidate evidence: epoch presented by the capability
        /// grant. Only compiled/used with `unified-cpu-pool`.
        #[cfg(feature = "unified-cpu-pool")]
        pub authority_epoch: crate::security::unified_cap_publish::AuthorityEpoch,
        /// Current scope authority epoch from an independent protected owner.
        /// The adapter has no such source of its own; a caller without one
        /// must pass `CurrentAuthorityEpoch::Unavailable` (fail closed) and
        /// must never substitute boot_epoch.
        #[cfg(feature = "unified-cpu-pool")]
        pub current_authority_epoch: crate::security::unified_cap_publish::CurrentAuthorityEpoch,
        /// Default-off candidate placement verdict supplied by the separate
        /// G1 eligibility layer; `cpu` is not role authority.
        #[cfg(feature = "unified-cpu-pool")]
        pub placement: crate::control_plane::role_authority_candidate::Placement,
    }
    fn authorize<const M: usize>(
        caps: &StaticControlCaps<M>,
        caller: Caller<'_>,
        cap: u64,
        label: Label,
        ep: Endpoint,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), crate::security::Error>,
    ) -> Result<(), Error> {
        let target = Identity {
            id: ep.id,
            generation: ep.generation,
        };
        #[cfg(feature = "unified-cpu-pool")]
        let checked = {
            // A placement verdict is for the CPU this caller actually runs
            // on; the numeric id itself is never authority.
            if caller.placement.cpu != caller.cpu as u64 {
                Err(crate::security::Error::Unauthorized)
            } else {
                caps.lookup_current_authorized(
                    caller.policy,
                    caller.manifest,
                    caller.actor,
                    caller.placement,
                    caller.authority_epoch,
                    caller.current_authority_epoch,
                    cap,
                    label,
                    target,
                    verify_live,
                )
            }
        };
        #[cfg(not(feature = "unified-cpu-pool"))]
        let checked = caps.lookup_current(
            caller.policy,
            caller.manifest,
            caller.actor,
            caller.cpu,
            cap,
            label,
            target,
            verify_live,
        );
        checked.map(|_| ()).map_err(|e| match e {
            crate::security::Error::Stale => Error::Stale,
            _ => Error::Auth,
        })
    }
    fn call(
        c: Caller<'_>,
        esr: u64,
        regs: &[u64; 31],
        op: Syscall,
    ) -> Result<ValidatedCall, Error> {
        let v = decode_aarch64_svc_v3(c.abi, esr, regs).map_err(|_| Error::Format)?;
        if v.operation != op {
            return Err(Error::Format);
        }
        Ok(v)
    }
    // Stable wide SVC adapter; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn send<const N: usize, const M: usize>(
        q: &mut DirectionalEndpoint<N>,
        caps: &StaticControlCaps<M>,
        caller: Caller<'_>,
        esr: u64,
        regs: &[u64; 31],
        label: Label,
        stable: &[u8],
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), crate::security::Error>,
        now: u64,
        verify_payload: impl FnOnce(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !matches!(
            label,
            Label::AdviceSend | Label::FindingSend | Label::DecisionSend
        ) {
            return Err(Error::Auth);
        }
        let a = call(caller, esr, regs, Syscall::IpcSend)?.args;
        let ep = q.endpoint();
        authorize(caps, caller, a[0], label, ep, verify_live)?;
        if a[2] != stable.len() as u64 {
            return Err(Error::Format);
        }
        if a[5] & 1 == 0 && a[4] <= now {
            return Err(Error::Timeout);
        }
        // Advice/Finding/decision source and sub-schema authorization
        // remain mandatory in their receiving service-specific owner.
        verify_payload(stable)?;
        q.send(caller.actor, ep.generation, a[3], stable)
    }
    /// No pointer dereference or user copy under the queue lock. The
    /// returned ticket is copied outside it, then finish_copy is called.
    // Stable wide SVC adapter; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn receive<const N: usize, const M: usize>(
        q: &mut DirectionalEndpoint<N>,
        caps: &StaticControlCaps<M>,
        caller: Caller<'_>,
        esr: u64,
        regs: &[u64; 31],
        label: Label,
        now: u64,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), crate::security::Error>,
        preflight_output: impl FnOnce(u64, u64) -> Result<(), Error>,
        reserve_credit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<ReceiveTicket, Error> {
        if !matches!(
            label,
            Label::AdviceReceive | Label::FindingReceive | Label::DecisionReceive
        ) {
            return Err(Error::Auth);
        }
        let a = call(caller, esr, regs, Syscall::IpcRecv)?.args;
        if a[4] & 2 != 0 {
            return Err(Error::Format);
        }
        let ep = q.endpoint();
        authorize(caps, caller, a[0], label, ep, verify_live)?;
        preflight_output(a[1], a[2])?;
        let cap = usize::try_from(a[2]).map_err(|_| Error::Format)?;
        q.reserve_receive(
            caller.actor,
            ep.generation,
            a[5],
            cap,
            a[4] & 1 != 0,
            a[3],
            now,
            reserve_credit,
        )
    }
    // Stable wide SVC adapter; regrouping arguments would change the public contract.
    #[allow(clippy::too_many_arguments)]
    pub fn ack<const N: usize, const M: usize>(
        q: &mut DirectionalEndpoint<N>,
        caps: &StaticControlCaps<M>,
        caller: Caller<'_>,
        esr: u64,
        regs: &[u64; 31],
        label: Label,
        verify_live: impl FnOnce(&CapRecordV3) -> Result<(), crate::security::Error>,
        release_credit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !matches!(
            label,
            Label::AdviceReceive | Label::FindingReceive | Label::DecisionReceive
        ) {
            return Err(Error::Auth);
        }
        let a = call(caller, esr, regs, Syscall::IpcRecv)?.args;
        if a[4] != 2 {
            return Err(Error::Format);
        }
        let ep = q.endpoint();
        authorize(caps, caller, a[0], label, ep, verify_live)?;
        q.ack(caller.actor, ep.generation, a[5], release_credit)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_slot_holds_one_maximum_frame_until_matching_ack() {
        let sender = Identity {
            id: 6,
            generation: 2,
        };
        let receiver = Identity {
            id: 2,
            generation: 3,
        };
        let mut endpoint = DirectionalEndpoint::<1>::new(
            Endpoint {
                id: 9,
                generation: 4,
                receiver,
            },
            sender,
        )
        .unwrap();
        assert_eq!(core::mem::size_of_val(&endpoint.receive_slot), 1024);
        let payload = [0x35; 512];
        endpoint.send(sender, 4, 1, &payload).unwrap();
        let ticket = endpoint
            .reserve_receive(receiver, 4, 1, 552, true, 0, 1, || Ok(()))
            .unwrap();
        assert_eq!(&ticket.message().bytes()[40..], &payload);
        assert_eq!(endpoint.finish_copy(ticket, true), Ok(552));
        endpoint.send(sender, 4, 2, &payload).unwrap();
        assert_eq!(
            endpoint.reserve_receive(receiver, 4, 2, 552, true, 0, 2, || panic!()),
            Err(Error::Busy),
        );
        endpoint.ack(receiver, 4, 1, || Ok(())).unwrap();
        let next = endpoint
            .reserve_receive(receiver, 4, 2, 552, true, 0, 2, || Ok(()))
            .unwrap();
        assert_eq!(next.message().request_id(), 2);
    }

    #[test]
    fn new_send_fast_path_preserves_retained_replay_and_full_queue() {
        let sender = Identity {
            id: 6,
            generation: 2,
        };
        let receiver = Identity {
            id: 2,
            generation: 3,
        };
        let mut q = DirectionalEndpoint::<2>::new(
            Endpoint {
                id: 9,
                generation: 4,
                receiver,
            },
            sender,
        )
        .unwrap();
        q.send(sender, 4, 2, b"a").unwrap();
        q.send(sender, 4, 4, b"b").unwrap();
        assert_eq!(q.send(sender, 4, 6, b"c"), Err(Error::Again));
        assert_eq!(q.send(sender, 4, 2, b"a"), Ok(()));
        assert_eq!(q.send(sender, 4, 2, b"x"), Err(Error::Conflict));
        let first = q
            .reserve_receive(receiver, 4, 1, FRAME_BYTES, true, 0, 1, || Ok(()))
            .unwrap();
        q.finish_copy(first, true).unwrap();
        q.send(sender, 4, 6, b"c").unwrap();
        assert_eq!(q.send(sender, 4, 2, b"a"), Ok(()));
        assert_eq!(q.send(sender, 4, 2, b"x"), Err(Error::Conflict));
        assert_eq!(q.send(sender, 4, 3, b"x"), Err(Error::Stale));
        assert_eq!(q.send(sender, 4, 4, b"b"), Ok(()));
        assert_eq!(q.pending(), 2);
        q.ack(receiver, 4, 1, || Ok(())).unwrap();
        assert_eq!(q.send(sender, 4, 2, b"a"), Err(Error::Stale));
        let second = q
            .reserve_receive(receiver, 4, 2, FRAME_BYTES, true, 0, 2, || Ok(()))
            .unwrap();
        assert_eq!(&second.message().bytes()[HEADER_BYTES..], b"b");
        q.finish_copy(second, true).unwrap();
        q.ack(receiver, 4, 2, || Ok(())).unwrap();
        q.send(sender, 4, u64::MAX, b"d").unwrap();
        assert_eq!(q.send(sender, 4, u64::MAX, b"d"), Ok(()));
        assert_eq!(q.send(sender, 4, u64::MAX, b"x"), Err(Error::Conflict));
        assert_eq!(q.send(sender, 4, 0, b"x"), Err(Error::Format));
        let third = q
            .reserve_receive(receiver, 4, 3, FRAME_BYTES, true, 0, 3, || Ok(()))
            .unwrap();
        assert_eq!(&third.message().bytes()[HEADER_BYTES..], b"c");
    }

    #[test]
    fn fault_retry_done_recopy_ack_and_recovery_preserve_exact_queue() {
        let sender = Identity {
            id: 6,
            generation: 2,
        };
        let receiver = Identity {
            id: 2,
            generation: 3,
        };
        let mut q = DirectionalEndpoint::<2>::new(
            Endpoint {
                id: 9,
                generation: 4,
                receiver,
            },
            sender,
        )
        .unwrap();
        assert_eq!(
            q.reserve_receive(receiver, 4, 1, 552, true, 0, 1, || panic!()),
            Err(Error::Again)
        );
        q.send(sender, 4, 1, b"first").unwrap();
        q.send(sender, 4, 2, b"second").unwrap();
        assert_eq!(q.send(sender, 4, 1, b"first"), Ok(()));
        assert_eq!(q.send(sender, 4, 1, b"changed"), Err(Error::Conflict));
        assert_eq!(q.send(sender, 4, 3, b"third"), Err(Error::Again));
        assert_eq!(
            q.reserve_receive(receiver, 4, 1, 551, true, 0, 1, || panic!()),
            Err(Error::Fault)
        );
        let t = q
            .reserve_receive(receiver, 4, 1, 552, true, 0, 1, || Ok(()))
            .unwrap();
        assert_eq!(&t.message().bytes()[40..], b"first");
        assert_eq!(t.message().sender(), sender);
        assert_eq!(q.finish_copy(t, false), Err(Error::Fault));
        assert_eq!(q.pending(), 2);
        assert_eq!(q.ack(receiver, 4, 1, || panic!()), Err(Error::Busy));
        assert_eq!(
            q.reserve_receive(receiver, 4, 1, 552, true, 0, 2, || panic!()),
            Ok(t)
        );
        assert_eq!(q.finish_copy(t, true), Ok(45));
        assert_eq!(q.pending(), 1);
        assert_eq!(q.finish_copy(t, true), Ok(45));
        assert_eq!(q.pending(), 1);
        assert_eq!(q.ack(receiver, 4, 1, || Ok(())), Ok(()));
        assert_eq!(q.ack(receiver, 4, 1, || panic!()), Ok(()));
        assert_eq!(
            q.reserve_receive(receiver, 4, 1, 552, true, 0, 3, || panic!()),
            Err(Error::Stale)
        );
        let t = q
            .reserve_receive(receiver, 4, 2, 552, true, 0, 3, || Ok(()))
            .unwrap();
        assert_eq!(&t.message().bytes()[40..], b"second");
        q.fence();
        assert_eq!(q.finish_copy(t, true), Err(Error::Stale));
        assert_eq!(q.recover_receive(|_, _| Err(Error::Io)), Err(Error::Io));
        q.recover_receive(|retained, done| {
            assert_eq!(retained, t);
            assert!(!done);
            Ok(())
        })
        .unwrap();
        assert_eq!(q.pending(), 1);
        assert!(!q.drained());
        assert_eq!(q.recover_head(|_| Err(Error::Io)), Err(Error::Io));
        q.recover_head(|m| {
            assert_eq!(m.request_id(), 2);
            Ok(())
        })
        .unwrap();
        assert!(q.drained());
    }
}

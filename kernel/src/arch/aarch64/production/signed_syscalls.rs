//! Object capabilities for the exact startup roster. CPU0 owns the roster.
//! A stopped nonblocking call may move its single route under an exclusive
//! grant. The foreground retains just its return marker until worker stop.

use super::{
    E_AUTH, EFAULT, Identity, NativeRole, ROLE_COUNT,
    copy_window::VerifiedSpan,
    now_ns, role_asid,
    role_loader::{registered_role_abi, role_stop_verified},
    signed_resident::SignedCaller,
};
#[cfg(feature = "v040-ipc-wait-bridge-trial")]
use cyxia_kernel_core::security::ipc_wait_bridge_v040::RecvWaitBridge;
#[cfg(feature = "v040-ipc-wait-bridge-trial")]
use cyxia_kernel_core::security::ipc_wait_v040::{TerminalReason, WaitState};
use cyxia_kernel_core::{
    control_plane::control_rpc_v1::Error,
    security::{
        Error as SecurityError, cap_creation_audit_v1 as audit,
        ipc_receive_v3::{
            DirectionalEndpoint, Endpoint, Message, PAYLOAD_BYTES, PreparedSend, ReceiveTicket,
        },
        syscall::{ObjectObservation, Syscall, TASK_QUERY_BY_CAP, query_admission},
        syscall_v3::{
            ABI_VERSION, READ_VECTOR_HEADER_BYTES, READ_VECTOR_REPLY_MAX, READ_VECTOR_REQUEST_MAX,
            READ_VECTOR_RESULT_BYTES, ReadVectorRequest, ValidatedCall,
        },
    },
};

#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
#[path = "signed_syscalls/endpoint_handoff.rs"]
mod endpoint_handoff;
#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
pub(super) use endpoint_handoff::EndpointTurn;
#[cfg(all(
    feature = "v040-role-handoff",
    cyxia_business_package,
    cyxia_startup_catalog
))]
const ENDPOINT_CPUS: usize = super::signed_business::BUSINESS_RECORDS;

const MAX_ROUTES: usize = 8;
const TASK_QUERY_CAP: u32 = 0x100;
const IPC_SEND_CAP: u32 = 0x200;
const IPC_RECV_CAP: u32 = 0x300;
const SYSTEM_GROUP: u32 = 0xffff;
const TASK_INFO_BYTES: usize = 48;
const RUNNING: u16 = 4;
const _: () = assert!(ROLE_COUNT == u8::BITS as usize);
/// Internal yield marker for a blocking native IPC call (flags bit0=0).
/// Never written to x0. The wait bridge retries the stopped context under
/// a new grant. Legacy builds rewind the SVC PC. Real errnos are small negatives.
pub(super) const BLOCKED: i64 = i64::MIN;

/// Supplied only by the verified optional catalog. Bit positions are indices
/// in the fixed signed roster. `ipc_peers` indexes sender, then receiver.
#[derive(Clone, Copy)]
pub(super) struct ObjectGrant {
    pub task_query_mask: u8,
    pub ipc_peers: [u8; ROLE_COUNT],
}

struct Route {
    sender: usize,
    receiver: usize,
    queue: DirectionalEndpoint<1>,
    // This endpoint owns one dedicated completion credit. Reserve and ACK
    // mutate it in the same owner turn that changes the receive slot.
    completion_held: bool,
    custody: RouteCustody,
    // Candidate one-slot wait state for the blocking recv_seq path. It is
    // part of the route, never a second queue or an ABI field.
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    wait: RecvWaitBridge<1, 1>,
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    pending_send: Option<PendingSend>,
}

// The boot roster never reopens a fenced route. A protected slot in the
// same Services charge retains each exact liability after supervisor handoff.
// DONE may coexist with a newer head. RESERVED still names the current head.
#[derive(Default)]
struct RouteCustody {
    receipt: Option<audit::AuditRecord>,
    receive: Option<(ReceiveTicket, bool)>,
    head: Option<Message>,
}

// A zero request denotes a lifecycle withdrawal with no initiating syscall.
// The signed ABI admits only nonzero request IDs. Keep this field private.
fn revocation_record(
    event_id: u64,
    actor: Identity,
    object: Identity,
    epoch: u64,
    capability: u64,
    request: u64,
) -> Result<audit::AuditRecord, Error> {
    let record = audit::AuditRecord {
        event_id,
        actor,
        object,
        scope: audit::AuditScope {
            domain: u64::from(SYSTEM_GROUP),
            scope_id: capability,
        },
        epoch,
        decision: audit::AuditDecision::Allow,
        result: audit::AuditResult::Revoked,
        retention: audit::RetentionClass::Critical,
        detail: audit::AuditDetail {
            raw_payload: request,
        },
    };
    record.is_well_formed().then_some(record).ok_or(Error::Auth)
}

// The fixed sender has at most one stopped SVC. The route owns its bounded
// continuation until that SVC resumes or its holder exits. No user borrow
// or kernel stack survives the yield. The queue remains the only admission
// and deduplication authority.
#[cfg(feature = "v040-ipc-wait-bridge-trial")]
struct PendingSend {
    args: [u64; 6],
    prepared: PreparedSend,
    timed_out: bool,
}

impl Route {
    // Timeouts, mapped completions and a blocked sender's original arguments
    // stay on the foreground timer path. A native unmapped ticket may move.
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    fn can_handoff(&self) -> bool {
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if self.pending_send.is_some() || self.wait.current_receive().is_some() {
            return false;
        }
        self.custody.receipt.is_none()
    }

    // The producer verifies the stopped caller and copies directly into the
    // transport's bounded frame. No borrowed span or user address survives.
    fn capture_send(&self, caller: &SignedCaller, args: [u64; 6]) -> Result<PreparedSend, Error> {
        let count = args[2] as usize;
        self.queue.prepare_send(
            caller.member.actor,
            self.queue.endpoint().generation,
            args[3],
            count,
            |payload| {
                if payload.is_empty() {
                    return Ok(());
                }
                let span = VerifiedSpan::verify_signed_ipc(caller, args[1], count, false)
                    .map_err(|code| {
                        if args[5] == 1 && code == Error::Again as i64 {
                            Error::Again
                        } else {
                            Error::Fault
                        }
                    })?;
                span.copy_in(payload).map_err(|_| Error::Fault)
            },
        )
    }

    fn number(&self) -> u32 {
        route_number(self.sender, self.receiver)
    }

    /// A queued head is sticky until this receiver finishes its copy. The
    /// same owner serializes enrollment, send, timer and role selection, so
    /// there is no gap between checking an empty queue and publishing a wait.
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    fn parked_until(&mut self, now: u64) -> Option<u64> {
        let wait = self.wait.current_receive()?;
        if wait.state != WaitState::Enrolled
            || wait.endpoint_generation != self.queue.endpoint().generation
            || !self.queue.waits_for_message(wait.expected_completion_seq)
        {
            return None;
        }
        if now < wait.absolute_deadline {
            return Some(wait.absolute_deadline);
        }
        let seq = wait.expected_completion_seq;
        self.wait.expire_empty_receive(now);
        if self
            .wait
            .current_receive()
            .is_some_and(|current| current.state == WaitState::Terminal(TerminalReason::TimedOut))
        {
            wait_observation::edge(
                self.receiver,
                self,
                seq,
                now,
                wait_observation::Cause::ReceiveTimeout,
            );
        }
        None
    }

    // Only the original sender can consume a newly vacant slot. Check the
    // deadline before a dequeue too, so a late dequeue cannot erase expiry.
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    fn sender_deadline(&mut self, now: u64) -> Option<u64> {
        let send = self.pending_send.as_mut()?;
        if send.timed_out || self.queue.pending() == 0 {
            return None;
        }
        let deadline = send.args[4];
        if now >= deadline {
            send.timed_out = true;
            let seq = send.args[3];
            wait_observation::edge(
                self.sender,
                self,
                seq,
                now,
                wait_observation::Cause::SendTimeout,
            );
            return None;
        }
        Some(deadline)
    }

    fn fence(&mut self, departed: usize) -> Result<(), Error> {
        self.queue.fence();
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        let _ = departed;
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if departed == self.sender || !self.pending_send.as_ref().is_some_and(|s| s.timed_out) {
            self.pending_send = None;
        }
        // Once credit was taken, recovery owns the ticket and any completion
        // evidence, including a copy that faulted before DONE.
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if !self.completion_held && self.custody.receive.is_none() {
            // A sender exit closes the queue but cannot replace a timeout
            // already selected for a live receiver. Its own exit retires it.
            if departed == self.sender
                && self
                    .wait
                    .current_receive()
                    .is_some_and(|wait| wait.state == WaitState::Terminal(TerminalReason::TimedOut))
            {
                return Ok(());
            }
            self.wait.retire_fenced_receive(&self.queue)?;
        }
        Ok(())
    }

    /// Match the bridge against the transport before the owner handoff.
    /// Keep the original observer for both reserved and completed tickets
    /// in this permanently fenced route. No new terminal or ACK is selected.
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    fn reconcile_wait(
        bridge: &RecvWaitBridge<1, 1>,
        held: Option<(&ReceiveTicket, bool)>,
    ) -> Result<(), Error> {
        let Some(wait) = bridge.current_receive().copied() else {
            return (bridge.model().wait_count() == 0 && bridge.model().completion_count() == 0)
                .then_some(())
                .ok_or(Error::Conflict);
        };
        let Some((ticket, done)) = held else {
            // A live receiver can still collect its already-latched timeout.
            return (wait.state == WaitState::Terminal(TerminalReason::TimedOut)
                && bridge.model().completion_count() == 0)
                .then_some(())
                .ok_or(Error::Conflict);
        };
        let generation = ticket.message().endpoint_generation();
        if wait.endpoint_generation != generation || wait.expected_completion_seq != ticket.seq() {
            return Err(Error::Stale);
        }
        if !done {
            if wait.state != WaitState::Enrolled
                || wait.delivery.is_some()
                || bridge.model().completion_count() != 0
            {
                return Err(Error::Conflict);
            }
            return Ok(());
        }
        let completion = bridge
            .model()
            .completion(generation, ticket.seq())
            .ok_or(Error::Conflict)?;
        if wait.state != WaitState::Terminal(TerminalReason::Completed)
            || !wait.delivery.is_some_and(|d| {
                d.endpoint_generation == generation && d.completion_seq == ticket.seq()
            })
            || completion.acked
            || completion.released_wait != Some(wait.wait_generation)
            || completion.outcome != ticket.message().bytes().len() as u64
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn transferred(&self) -> bool {
        self.queue.drained() && !self.completion_held && self.custody.receipt.is_some()
    }

    /// The metered recovery turn has verified that this exact actor stopped.
    /// Reserve the audit, ticket and queued head together. A refused transfer
    /// keeps the native credit and both endpoint records available to retry.
    fn recover(&mut self, stopped: Identity, event_id: u64) -> Result<bool, Error> {
        if self.custody.receipt.is_some() {
            return self.transferred().then_some(false).ok_or(Error::Conflict);
        }
        let ep = self.queue.endpoint();
        let slot = if stopped == ep.receiver {
            IPC_RECV_CAP
        } else {
            IPC_SEND_CAP
        };
        let capability = (ep.generation << 32) | u64::from(slot + self.number());
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let retained_wait = &self.wait;
        self.queue.transfer_fenced(|held, head| {
            if self.completion_held != held.is_some()
                || self.custody.receive.is_some()
                || self.custody.head.is_some()
            {
                return Err(Error::Conflict);
            }
            #[cfg(feature = "v040-ipc-wait-bridge-trial")]
            Self::reconcile_wait(retained_wait, held)?;
            let request = held
                .map(|(ticket, _)| ticket.message())
                .or(head)
                .map_or(0, Message::request_id);
            let receipt = revocation_record(
                event_id,
                stopped,
                Identity {
                    id: ep.id,
                    generation: ep.generation,
                },
                ep.generation,
                capability,
                request,
            )?;
            self.custody = RouteCustody {
                receipt: Some(receipt),
                receive: held.map(|(ticket, done)| (*ticket, done)),
                head: head.copied(),
            };
            Ok(())
        })?;
        self.completion_held = false;
        Ok(true)
    }
}

/// One latest wait per signed role, read only from a stopped guest. The
/// CPU0 owner supplies the same timestamps it already used for admission
/// and selection. No user address, payload, raw capability or extra timer
/// read is retained. Nothing here can cause a wake, grant or completion.
#[cfg(feature = "v040-ipc-wait-bridge-trial")]
mod wait_observation {
    use super::{BLOCKED, IPC_RECV_CAP, IPC_SEND_CAP, ROLE_COUNT};
    use core::sync::atomic::{AtomicU64, Ordering};

    const WRITING: u64 = 1;
    const PARKED: u64 = 2;
    const ELIGIBLE: u64 = 3;
    const RETRIED: u64 = 4;
    const RETRIED_WITHOUT_SAMPLE: u64 = 5;

    // State, overwritten, boot/endpoint epoch, holder generation, direction,
    // roster route, request seq, deadline, park, first eligibility check,
    // actual SVC retry, returned result. Only RETRIED has all three times.
    type Row = [AtomicU64; 12];
    #[used]
    #[unsafe(export_name = "V040_SIGNED_IPC_WAITS")]
    pub(super) static ROWS: [Row; ROLE_COUNT] =
        [const { [const { AtomicU64::new(0) }; 12] }; ROLE_COUNT];

    // Read in conjunction with ROWS for the same stopped CPU0 producer.
    // State (0 missing, 1 writing, 2 enqueued, 3 dequeued, 4 timed out),
    // ROWS overwrite count, gate sample, peer generation, peer sequence,
    // boot epoch, waiting holder generation, roster route and waiting seq.
    // Gate time is the owner's sample before the queue transition, not
    // an invented wake timestamp. Expiry has no peer. A retained replay
    // does not transition the queue, even if its return value is success.
    #[used]
    #[unsafe(export_name = "V040_SIGNED_IPC_WAIT_EDGES")]
    pub(super) static EDGES: [[AtomicU64; 9]; ROLE_COUNT] =
        [const { [const { AtomicU64::new(0) }; 9] }; ROLE_COUNT];

    pub(super) enum Cause {
        Enqueue(u64, u64),
        Dequeue(u64, u64),
        SendTimeout,
        ReceiveTimeout,
    }

    pub(super) fn edge(index: usize, route: &super::Route, seq: u64, now: u64, cause: Cause) {
        let (direction, state, generation, peer_seq) = match cause {
            Cause::Enqueue(g, s) => (2, 2, g, s),
            Cause::Dequeue(g, s) => (1, 3, g, s),
            Cause::SendTimeout => (1, 4, 0, 0),
            Cause::ReceiveTimeout => (2, 4, 0, 0),
        };
        let row = &ROWS[index];
        let edge = &EDGES[index];
        if row[0].load(Ordering::Relaxed) != PARKED
            || row[2].load(Ordering::Relaxed) != route.queue.endpoint().generation
            || row[4].load(Ordering::Relaxed) != direction
            || row[5].load(Ordering::Relaxed) != u64::from(route.number())
            || row[6].load(Ordering::Relaxed) != seq
            || now < row[8].load(Ordering::Relaxed)
            || edge[0].load(Ordering::Relaxed) != 0
        {
            return;
        }
        edge[0].swap(WRITING, Ordering::AcqRel);
        edge[1].store(row[1].load(Ordering::Relaxed), Ordering::Relaxed);
        edge[2].store(now, Ordering::Relaxed);
        edge[3].store(generation, Ordering::Relaxed);
        edge[4].store(peer_seq, Ordering::Relaxed);
        edge[5].store(row[2].load(Ordering::Relaxed), Ordering::Relaxed);
        edge[6].store(row[3].load(Ordering::Relaxed), Ordering::Relaxed);
        edge[7].store(row[5].load(Ordering::Relaxed), Ordering::Relaxed);
        edge[8].store(seq, Ordering::Relaxed);
        edge[0].store(state, Ordering::Release);
    }

    pub(super) fn eligible(index: usize, now: u64) {
        if let Some(row) = ROWS.get(index)
            && row[0].load(Ordering::Relaxed) == PARKED
        {
            row[9].store(now, Ordering::Relaxed);
            row[0].store(ELIGIBLE, Ordering::Release);
        }
    }

    pub(super) fn observe(
        index: usize,
        epoch: u64,
        generation: u64,
        send: bool,
        args: [u64; 6],
        now: u64,
        result: i64,
    ) {
        let (base, seq, deadline, flags) = if send {
            (IPC_SEND_CAP, args[3], args[4], args[5])
        } else {
            (IPC_RECV_CAP, args[5], args[3], args[4])
        };
        if flags != 0 || args[0] >> 32 != epoch {
            return;
        }
        // Objects::permits already resolved the selector in this namespace.
        let Some(route) = (args[0] as u32).checked_sub(base) else {
            return;
        };
        let key = [
            epoch,
            generation,
            if send { 1 } else { 2 },
            u64::from(route),
            seq,
            deadline,
        ];
        let row = &ROWS[index];
        let state = row[0].load(Ordering::Relaxed);
        let pending = matches!(state, PARKED | ELIGIBLE)
            && row[2..8]
                .iter()
                .zip(key)
                .all(|(v, k)| v.load(Ordering::Relaxed) == k);
        if result == BLOCKED && !pending {
            // One serialized writer. Mark replacement before changing any
            // identity fields, so a stop mid-update is visibly incomplete.
            row[0].swap(WRITING, Ordering::AcqRel);
            EDGES[index][0].store(0, Ordering::Relaxed);
            let lost = row[1].load(Ordering::Relaxed);
            row[1].store(
                lost.saturating_add(u64::from(state != 0)),
                Ordering::Relaxed,
            );
            for (cell, value) in row[2..8].iter().zip(key) {
                cell.store(value, Ordering::Relaxed);
            }
            row[8].store(now, Ordering::Relaxed);
            for cell in &row[9..] {
                cell.store(0, Ordering::Relaxed);
            }
            row[0].store(PARKED, Ordering::Release);
        } else if result != BLOCKED && pending {
            row[10].store(now, Ordering::Relaxed);
            row[11].store(result as u64, Ordering::Relaxed);
            let phase = if state == ELIGIBLE {
                RETRIED
            } else {
                RETRIED_WITHOUT_SAMPLE
            };
            row[0].store(phase, Ordering::Release);
        }
    }
}

#[cfg(feature = "v040-ipc-wait-bridge-trial")]
pub(super) const WAIT_OBSERVATION_BYTES: usize = core::mem::size_of_val(&wait_observation::ROWS)
    + core::mem::size_of_val(&wait_observation::EDGES);
#[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
pub(super) const WAIT_OBSERVATION_BYTES: usize = 0;

pub(super) struct Objects {
    epoch: u64,
    members: [NativeRole; ROLE_COUNT],
    task_query_mask: u8,
    // Exactly one precharged protected receipt for every possible leaf.
    // It is also the denial gate. No ordinary audit queue is needed to stop.
    revoked_task_query: [Option<audit::AuditRecord>; ROLE_COUNT],
    routes: [Option<Route>; MAX_ROUTES],
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    loans: [Option<endpoint_handoff::Loan>; MAX_ROUTES],
}

impl Objects {
    pub(super) fn new(
        grant: Option<ObjectGrant>,
        members: &[NativeRole; ROLE_COUNT],
        boot_epoch: u64,
    ) -> Option<Self> {
        let grant = grant.unwrap_or(ObjectGrant {
            task_query_mask: 0,
            ipc_peers: [0; ROLE_COUNT],
        });
        let route_count: u32 = grant.ipc_peers.iter().map(|row| row.count_ones()).sum();
        if route_count as usize > MAX_ROUTES
            || (route_count != 0 || grant.task_query_mask != 0)
                && (boot_epoch == 0 || boot_epoch > u64::from(u32::MAX))
        {
            return None;
        }

        let mut routes = [const { None }; MAX_ROUTES];
        let mut slot = 0;
        for (sender, peers) in grant.ipc_peers.into_iter().enumerate() {
            if peers & role_bit(sender) != 0 {
                return None;
            }
            for receiver in 0..ROLE_COUNT {
                if peers & role_bit(receiver) == 0 {
                    continue;
                }
                let queue = DirectionalEndpoint::new(
                    Endpoint {
                        id: u64::from(IPC_SEND_CAP + route_number(sender, receiver)),
                        generation: boot_epoch,
                        receiver: members[receiver].actor,
                    },
                    members[sender].actor,
                )
                .ok()?;
                routes[slot] = Some(Route {
                    sender,
                    receiver,
                    queue,
                    completion_held: false,
                    custody: RouteCustody::default(),
                    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
                    wait: RecvWaitBridge::new(boot_epoch),
                    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
                    pending_send: None,
                });
                slot += 1;
            }
        }

        Some(Self {
            epoch: boot_epoch,
            members: *members,
            task_query_mask: grant.task_query_mask,
            revoked_task_query: [None; ROLE_COUNT],
            routes,
            #[cfg(all(
                feature = "v040-role-handoff",
                cyxia_business_package,
                cyxia_startup_catalog
            ))]
            loans: [None; MAX_ROUTES],
        })
    }

    /// Resolve the holder's selector namespace before EL1 examines user
    /// buffers. Full capability and object generations are checked during
    /// dispatch before any copy or resource mutation.
    pub(super) fn permits(&self, index: usize, operation: Syscall, first: u64) -> bool {
        index < ROLE_COUNT
            && match operation {
                Syscall::QueryTask | Syscall::RevokeCap => self.has_task_cap(index, first),
                Syscall::SubmitReadVector => self.task_query_mask & role_bit(index) != 0,
                Syscall::IpcSend => self.route_slot(index, first, true).is_some(),
                Syscall::IpcRecv => self.route_slot(index, first, false).is_some(),
                _ => false,
            }
    }

    pub(super) fn dispatch(&mut self, caller: &SignedCaller, call: ValidatedCall, now: u64) -> i64 {
        let index = caller.index;
        if self.members.get(index) != Some(&caller.member)
            || !caller.registered()
            || !self.permits(index, call.operation, call.args[0])
        {
            return E_AUTH;
        }

        #[cfg(all(
            feature = "v040-role-handoff",
            cyxia_business_package,
            cyxia_startup_catalog
        ))]
        if let Some(result) = self.dispatch_ready_ipc(caller, &call, now) {
            return result;
        }
        let result = match call.operation {
            Syscall::QueryTask => self.query(caller, call.args),
            Syscall::RevokeCap => self.revoke(index, call.args),
            Syscall::IpcSend => self.send(caller, call.args, now),
            Syscall::IpcRecv => self.receive(caller, call.args, now),
            Syscall::SubmitReadVector => self.vector(caller, call.args, now),
            _ => Err(E_AUTH),
        };
        let result = result.unwrap_or_else(|errno| errno);
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if matches!(call.operation, Syscall::IpcSend | Syscall::IpcRecv) {
            wait_observation::observe(
                index,
                self.epoch,
                caller.member.actor.generation,
                call.operation == Syscall::IpcSend,
                call.args,
                now,
                result,
            );
        }
        result
    }

    /// Retain queued messages and receive receipts in the closed endpoint.
    /// Replacement of the role root does not reissue these object grants.
    pub(super) fn retire(&mut self, index: usize) -> Result<(), Error> {
        #[cfg(all(
            feature = "v040-role-handoff",
            cyxia_business_package,
            cyxia_startup_catalog
        ))]
        if self.endpoint_borrowed(index) {
            return Err(Error::Busy);
        }
        let actor = self.members.get(index).ok_or(Error::Stale)?.actor;
        let mut outcome = Ok(());
        if self.task_query_mask & role_bit(index) != 0 && self.revoked_task_query[index].is_none() {
            let cap = (self.epoch << 32) | u64::from(task_slot(index));
            match revocation_record(self.next_event_id(), actor, actor, self.epoch, cap, 0) {
                Ok(record) => self.revoked_task_query[index] = Some(record),
                Err(error) => outcome = Err(error),
            }
        }
        self.task_query_mask &= !role_bit(index);
        for route in self.routes.iter_mut().flatten() {
            if route.sender == index || route.receiver == index {
                // Fence every route even when a previous wait needs repair.
                outcome = outcome.and(route.fence(index));
            }
        }
        outcome
    }

    /// The scheduler's stop proof is distinct from merely fencing a queue.
    /// A restarted role has no grants on the old routes and cannot take an
    /// earlier holder's outstanding ticket.
    pub(super) fn recover_stopped(&mut self, index: usize, old: NativeRole) -> Result<(), Error> {
        #[cfg(all(
            feature = "v040-role-handoff",
            cyxia_business_package,
            cyxia_startup_catalog
        ))]
        if self.endpoint_borrowed(index) {
            return Err(Error::Busy);
        }
        let member = self.members.get(index).ok_or(Error::Stale)?;
        if !role_stop_verified(index, old.actor) {
            return Err(Error::Stale);
        }
        let mut event_id = self.next_event_id();
        let mut related = self
            .routes
            .iter_mut()
            .flatten()
            .filter(|route| route.sender == index || route.receiver == index);
        if *member != old {
            return if member.actor.id == old.actor.id
                && member.actor.generation < old.actor.generation
                && related.all(|route| route.transferred())
            {
                Ok(())
            } else {
                Err(Error::Stale)
            };
        }
        let mut outcome = Ok(());
        for route in related {
            match route.recover(old.actor, event_id) {
                Ok(inserted) => event_id += u64::from(inserted),
                Err(error) => outcome = outcome.and(Err(error)),
            }
        }
        outcome
    }

    /// One stopped SVC per fixed roster role. Both empty receives and full
    /// sends share the resident eligibility check and the same physical timer.
    pub(super) fn receive_parked(&mut self, index: usize, now: u64) -> bool {
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        {
            let parked = self.routes.iter_mut().flatten().any(|route| {
                route.receiver == index && route.parked_until(now).is_some()
                    || route.sender == index && route.sender_deadline(now).is_some()
            });
            if !parked {
                wait_observation::eligible(index, now);
            }
            parked
        }
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        {
            let _ = (index, now);
            false
        }
    }

    /// Refresh all eight bounded routes before sleeping. Due waits become
    /// terminal once and cease contributing a wake, even without role credit.
    pub(super) fn receive_deadline(&mut self, clock: impl FnOnce() -> u64) -> Option<u64> {
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let now = clock();
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        return self
            .routes
            .iter_mut()
            .flatten()
            .filter_map(|r| r.parked_until(now).or_else(|| r.sender_deadline(now)))
            .min();
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        {
            let _ = clock;
            None
        }
    }

    fn has_task_cap(&self, index: usize, capability: u64) -> bool {
        self.task_query_mask & role_bit(index) != 0 && (capability as u32) == task_slot(index)
    }

    fn check_task_cap(&self, index: usize, capability: u64) -> Result<(), i64> {
        if !self.has_task_cap(index, capability) {
            return Err(E_AUTH);
        }
        self.check_epoch(capability)
    }

    fn check_epoch(&self, capability: u64) -> Result<(), i64> {
        if (capability >> 32) != self.epoch {
            return Err(Error::Stale as i64);
        }
        Ok(())
    }

    fn task_info(
        &self,
        index: usize,
        member: NativeRole,
        capability: u64,
        generation: u64,
    ) -> Result<[u8; TASK_INFO_BYTES], i64> {
        self.check_task_cap(index, capability)?;
        if self.revoked_task_query[index].is_some() {
            return Err(Error::Stale as i64);
        }
        let actor = self.members[index].actor;
        query_admission(
            member.actor.id,
            member.actor.generation,
            generation,
            ObjectObservation::Present {
                holder: actor.id,
                holder_generation: actor.generation,
                object_generation: actor.generation,
            },
        )
        .map_err(|error| match error {
            SecurityError::Stale => Error::Stale as i64,
            _ => E_AUTH,
        })?;
        let mut row = [0; TASK_INFO_BYTES];
        row[..8].copy_from_slice(&capability.to_le_bytes());
        row[8..16].copy_from_slice(&actor.generation.to_le_bytes());
        row[16..20].copy_from_slice(&SYSTEM_GROUP.to_le_bytes());
        row[20..22].copy_from_slice(&RUNNING.to_le_bytes());
        // The task is the current caller on CPU0. It has no spawn request.
        Ok(row)
    }

    fn query(&self, caller: &SignedCaller, args: [u64; 6]) -> Result<i64, i64> {
        let row = self.task_info(caller.index, caller.member, args[0], args[1])?;
        let out = VerifiedSpan::verify_signed(caller, args[2], args[3] as usize, true)?;
        finish_output(&out, &row, 0)
    }

    // The fixed boot roster owns one append-only receipt per task leaf
    // and per route. CPU0 orders them independently of user request IDs.
    fn next_event_id(&self) -> u64 {
        let leaves = self.revoked_task_query.iter().flatten().count();
        let routes = self
            .routes
            .iter()
            .flatten()
            .filter(|route| route.custody.receipt.is_some())
            .count();
        (leaves + routes) as u64 + 1
    }

    fn revoke(&mut self, index: usize, args: [u64; 6]) -> Result<i64, i64> {
        self.check_task_cap(index, args[0])?;
        if args[1] != self.epoch || args[2] == 0 {
            return Err(Error::Stale as i64);
        }
        let actor = self.members[index].actor;
        let scope = audit::AuditScope {
            domain: u64::from(SYSTEM_GROUP),
            scope_id: args[0],
        };
        if let Some(record) = &self.revoked_task_query[index] {
            let observer = audit::AuditObserver { actor, scope };
            let fact = record.project_for(&observer).ok_or(Error::Stale as i64)?;
            return if fact.object == actor
                && fact.epoch == self.epoch
                && fact.decision == audit::AuditDecision::Allow
                && fact.result == audit::AuditResult::Revoked
                && record.detail.raw_payload == args[2]
            {
                Ok(0)
            } else {
                Err(Error::Stale as i64)
            };
        }
        let record = revocation_record(
            self.next_event_id(),
            actor,
            actor,
            self.epoch,
            args[0],
            args[2],
        )
        .map_err(|error| error as i64)?;
        self.revoked_task_query[index] = Some(record);
        Ok(0)
    }

    fn route_slot(&self, index: usize, capability: u64, send: bool) -> Option<usize> {
        let base = if send { IPC_SEND_CAP } else { IPC_RECV_CAP };
        for (slot, entry) in self.routes.iter().enumerate() {
            if let Some(route) = entry {
                if (if send { route.sender } else { route.receiver }) == index
                    && (capability as u32) == base + route.number()
                {
                    return Some(slot);
                }
                continue;
            }
            #[cfg(all(
                feature = "v040-role-handoff",
                cyxia_business_package,
                cyxia_startup_catalog
            ))]
            if self.loans[slot].is_some_and(|loan| loan.matches(index, capability as u32, send)) {
                return Some(slot);
            }
        }
        None
    }

    // A missing peer fences all new operations. The receiver may still
    // observe its own prior terminal, without reading any peer data.
    fn route(
        &mut self,
        index: usize,
        capability: u64,
        send: bool,
    ) -> Result<(&mut Route, bool), i64> {
        let slot = self.route_slot(index, capability, send).ok_or(E_AUTH)?;
        self.check_epoch(capability)?;
        #[cfg(all(
            feature = "v040-role-handoff",
            cyxia_business_package,
            cyxia_startup_catalog
        ))]
        if self.loans[slot].is_some() {
            return Err(Error::Busy as i64);
        }
        let route = self.routes[slot].as_mut().ok_or(E_AUTH)?;
        let peer = if send { route.receiver } else { route.sender };
        let member = self.members[peer];
        let root = member.ttbr0_root | (u64::from(role_asid(peer)) << 48);
        let peer_registered = registered_role_abi(peer, member, root) == Some(ABI_VERSION);
        if !peer_registered {
            route.fence(peer).map_err(|error| error as i64)?;
        }
        Ok((route, peer_registered))
    }

    fn send(&mut self, caller: &SignedCaller, args: [u64; 6], now: u64) -> Result<i64, i64> {
        let (route, peer_registered) = self.route(caller.index, args[0], true)?;
        // Bit0 selects nonblocking; the frozen ABI allows no other bit here.
        if args[5] & !1 != 0 {
            return Err(Error::Unsupported as i64);
        }
        let count = args[2] as usize;
        if count > PAYLOAD_BYTES {
            return Err(Error::Format as i64);
        }
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let resumed = if let Some(send) = &route.pending_send {
            if send.args != args {
                return Err(Error::Conflict as i64);
            }
            if route.sender_deadline(now).is_some() {
                return Ok(BLOCKED);
            }
            let pending = route.pending_send.take().ok_or(Error::Conflict as i64)?;
            if pending.timed_out {
                return Err(Error::Timeout as i64);
            }
            Some(pending.prepared)
        } else {
            None
        };
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        let resumed: Option<PreparedSend> = None;
        if !peer_registered {
            return Err(Error::Stale as i64);
        }
        let prepared = match resumed {
            Some(frame) => frame,
            None => route
                .capture_send(caller, args)
                .map_err(|error| error as i64)?,
        };
        // Input copy can cross the deadline. Sample again at the queue
        // gate before publishing a message or arming a full-queue wait.
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let now = if route.wait.current_receive().is_some() || args[5] == 0 {
            now.max(now_ns())
        } else {
            now
        };
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let waiting = route.parked_until(now).is_some();
        let accepted = route
            .queue
            .send_prepared_wait(caller.member.actor, &prepared, args[5] == 1, args[4], now)
            .map_err(|error| error as i64)?;
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if waiting
            && accepted
            && route.queue.pending() != 0
            && let Some(wait) = route.wait.current_receive()
        {
            wait_observation::edge(
                route.receiver,
                route,
                wait.expected_completion_seq,
                now,
                wait_observation::Cause::Enqueue(caller.member.actor.generation, args[3]),
            );
        }
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if !accepted {
            route.pending_send = Some(PendingSend {
                args,
                prepared,
                timed_out: false,
            });
        }
        Ok(if accepted { 0 } else { BLOCKED })
    }

    fn receive(&mut self, caller: &SignedCaller, args: [u64; 6], now: u64) -> Result<i64, i64> {
        let (route, peer_registered) = self.route(caller.index, args[0], false)?;
        let generation = route.queue.endpoint().generation;
        // Only the original blocking attempt can claim this unreserved
        // wait, even after a message arrives. Once a ticket exists, native
        // copy retries and ACK follow the endpoint's normal rules.
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if args[4] & !1 == 0
            && !route.completion_held
            && let Some(wait) = route.wait.current_receive()
            && wait.expected_completion_seq == args[5]
        {
            if args[4] != 0 || wait.absolute_deadline != args[3] {
                return Err(Error::Conflict as i64);
            }
            // Report the original timeout once, even if the sender exited
            // while this role lacked CPU credit. No peer data is accessed.
            if wait.state == WaitState::Terminal(TerminalReason::TimedOut) {
                route
                    .wait
                    .timeout_blocking_recv(generation, args[5], now)
                    .map_err(|error| error as i64)?;
                return Err(Error::Timeout as i64);
            }
        }
        if !peer_registered {
            return Err(Error::Stale as i64);
        }
        let credit = &mut route.completion_held;
        if args[4] == 2 {
            // Prepare the candidate retirement in a private copy, only after
            // the native endpoint has checked its identity and Done phase.
            // Publish it with the native ACK under this same CPU0 owner.
            #[cfg(feature = "v040-ipc-wait-bridge-trial")]
            let mut staged_wait = route.wait;
            route
                .queue
                .ack(caller.member.actor, generation, args[5], || {
                    if !*credit {
                        return Err(Error::Conflict);
                    }
                    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
                    if staged_wait.mapped_wait_ref(generation, args[5]).is_some() {
                        staged_wait.acknowledge_and_retire(generation, args[5])?;
                    }
                    *credit = false;
                    Ok(())
                })
                .map_err(|error| error as i64)?;
            #[cfg(feature = "v040-ipc-wait-bridge-trial")]
            {
                route.wait = staged_wait;
            }
            return Ok(0);
        }
        // Only bit0 selects nonblocking for a receive; bit1 is ACK above.
        if args[4] & !1 != 0 {
            return Err(Error::Unsupported as i64);
        }

        let capacity = args[2] as usize;
        let checked = if args[4] == 1 {
            VerifiedSpan::verify_signed_ipc(caller, args[1], capacity, true)
        } else {
            VerifiedSpan::verify_signed(caller, args[1], capacity, true)
        };
        let out = match checked {
            Err(code) if code == Error::Again as i64 => return Err(code),
            Ok(out) => out,
            Err(error) => {
                // A failed preflight returns to EL0. Only the matching
                // unreserved observer may be withdrawn. A real ticket keeps
                // its completion credit and wait across failed copy retries.
                #[cfg(feature = "v040-ipc-wait-bridge-trial")]
                if !*credit
                    && let Some(wait) = route.wait.current_receive().copied()
                    && wait.expected_completion_seq == args[5]
                    && wait.endpoint_generation == generation
                    && wait.state == WaitState::Enrolled
                {
                    route
                        .wait
                        .withdraw_failed_preflight(&route.queue, caller.member.actor, wait)
                        .map_err(|error| error as i64)?;
                }
                return Err(error);
            }
        };
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let now = if args[4] == 0 && !*credit {
            now.max(now_ns())
        } else {
            now
        };
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let seq = args[5];
        let reserved = route.queue.reserve_receive_wait(
            caller.member.actor,
            generation,
            args[5],
            capacity,
            args[4] & 1 != 0,
            args[3],
            now,
            || {
                if *credit {
                    return Err(Error::Capacity);
                }
                *credit = true;
                Ok(())
            },
        );
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let reserved = match reserved {
            Ok(None) => {
                // First blocking empty-queue attempt (or a retry of the same
                // seq): one bridge wait per native (generation, recv_seq).
                let wait = route
                    .wait
                    .enroll_blocking_recv(generation, seq, args[3], now)
                    .map_err(|error| error as i64)?;
                if wait.state != WaitState::Enrolled {
                    // None is returned only before the deadline with no
                    // completion. A terminal contradicts the native wait
                    // classification: fail closed instead of parking forever.
                    return Err(Error::Conflict as i64);
                }
                return Ok(BLOCKED);
            }
            Err(Error::Timeout) => {
                // Blocking retry after the original deadline with no message.
                // End only this wait generation; native hi/recv_seq and the
                // completion credit remain unchanged.
                if route.wait.mapped_wait_ref(generation, seq).is_some() {
                    route
                        .wait
                        .timeout_blocking_recv(generation, seq, now)
                        .map_err(|error| error as i64)?;
                }
                return Err(Error::Timeout as i64);
            }
            other => other,
        };
        let ticket = match reserved.map_err(|error| error as i64)? {
            Some(ticket) => ticket,
            // Exact next sequence, still no message and before the deadline:
            // no sequence, credit or pin is consumed. The resident repeats
            // this SVC on the role's next admitted turn.
            None => return Ok(BLOCKED),
        };
        let exact = out
            .copy_out_and_check(ticket.message().bytes())
            .unwrap_or(false);
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let waiting = if route.pending_send.is_some() {
            // The slot only becomes vacant at finish_copy, after copyout.
            let sampled = now.max(now_ns());
            route.sender_deadline(sampled).and_then(|_| {
                route
                    .pending_send
                    .as_ref()
                    .map(|send| (send.args[3], sampled))
            })
        } else {
            None
        };
        let copied = route.queue.finish_copy(ticket, exact);
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if let Some((request, sampled)) = waiting
            && copied.is_ok()
            && route.queue.pending() == 0
        {
            wait_observation::edge(
                route.sender,
                route,
                request,
                sampled,
                wait_observation::Cause::Dequeue(caller.member.actor.generation, seq),
            );
        }
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if let Ok(len) = copied
            && route.wait.mapped_wait_ref(generation, seq).is_some()
        {
            // Only actual successful copyout + finish_copy is completion
            // evidence. `len` is this trial's opaque outcome token.
            route
                .wait
                .complete_recv(&ticket, len as u64)
                .map_err(|error| error as i64)?;
        }
        copied.map(|len| len as i64).map_err(|error| error as i64)
    }

    fn vector(&self, caller: &SignedCaller, args: [u64; 6], now: u64) -> Result<i64, i64> {
        let mut input = [0; READ_VECTOR_REQUEST_MAX];
        let input = &mut input[..args[1] as usize];
        let source = VerifiedSpan::verify_signed(caller, args[0], input.len(), false)?;
        let out = VerifiedSpan::verify_signed(caller, args[2], args[3] as usize, true)?;
        source.copy_in(input)?;

        let vector = ReadVectorRequest::decode(input, args[3]).map_err(|_| Error::Format as i64)?;

        let until = args[4];
        let mut output = [0; READ_VECTOR_REPLY_MAX];
        let length = vector.reply_len();
        output[..READ_VECTOR_HEADER_BYTES].copy_from_slice(&vector.reply_header());
        for (row, item) in output[READ_VECTOR_HEADER_BYTES..length]
            .chunks_exact_mut(READ_VECTOR_RESULT_BYTES)
            .zip(vector.items())
        {
            row[..8].copy_from_slice(&item.tag.to_le_bytes());
            let result = match item.op {
                TASK_QUERY_BY_CAP => {
                    let task = self.task_info(
                        caller.index,
                        caller.member,
                        item.capability,
                        item.generation,
                    );
                    task.and_then(|value| {
                        if now >= until || now_ns() >= until {
                            Err(Error::Timeout as i64)
                        } else {
                            Ok(value)
                        }
                    })
                }
                _ => Err(E_AUTH), // No file capability in the signed object grant.
            };
            match result {
                Ok(value) => {
                    row[12..14].copy_from_slice(&TASK_QUERY_BY_CAP.to_le_bytes());
                    row[16..].copy_from_slice(&value);
                }
                Err(errno) => row[8..12].copy_from_slice(&(errno as i32).to_le_bytes()),
            }
        }
        finish_output(&out, &output[..length], 0)
    }
}

fn role_bit(index: usize) -> u8 {
    1 << index
}

fn task_slot(index: usize) -> u32 {
    TASK_QUERY_CAP + index as u32
}

fn route_number(sender: usize, receiver: usize) -> u32 {
    (sender * ROLE_COUNT + receiver) as u32
}

fn finish_output(out: &VerifiedSpan<'_>, bytes: &[u8], result: i64) -> Result<i64, i64> {
    if out.copy_out_and_check(bytes)? {
        Ok(result)
    } else {
        Err(EFAULT)
    }
}

/// Only the signed object owner decides how a blocking SVC is retried.
/// The wait bridge keeps a stopped context. Without it this type is
/// zero-sized and the previous PC rewind is the sole retry mechanism.
#[derive(Default)]
pub(super) struct IpcRetry {
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    key: Option<(Identity, u64, u64)>,
}

impl IpcRetry {
    #[cfg(all(
        feature = "v040-role-handoff",
        cyxia_business_package,
        cyxia_startup_catalog
    ))]
    pub(super) fn pending(&self) -> bool {
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        {
            self.key.is_some()
        }
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        {
            false
        }
    }

    pub(super) fn retain_ipc(
        &mut self,
        actor: Identity,
        root: u64,
        operation: Syscall,
        number: u64,
        pc: &mut u64,
    ) -> Result<(), Error> {
        if !matches!(operation, Syscall::IpcSend | Syscall::IpcRecv) || *pc < 4 {
            return Err(Error::Stale);
        }
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        {
            if self.key.is_some() {
                return Err(Error::Stale);
            }
            self.key = Some((actor, root, number));
        }
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        {
            let _ = (actor, root, number);
            *pc -= 4;
        }
        Ok(())
    }

    pub(super) fn take_ipc(
        &mut self,
        actor: Identity,
        root: u64,
        number: u64,
    ) -> Result<bool, Error> {
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        {
            let Some(key) = self.key else {
                return Ok(false);
            };
            if key != (actor, root, number) {
                return Err(Error::Stale);
            }
            self.key = None;
            Ok(true)
        }
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        {
            let _ = (actor, root, number);
            Ok(false)
        }
    }
}

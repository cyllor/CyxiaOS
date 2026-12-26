//! Object capabilities for the exact startup roster. All state and quotas
//! belong to the CPU0 foreground owner for the lifetime of this boot.

use super::{
    E_AUTH, EFAULT, NativeRole, ROLE_COUNT, copy_window::VerifiedSpan, now_ns, role_asid,
    role_loader::registered_role_abi, signed_resident::SignedCaller,
};
#[cfg(feature = "v040-ipc-wait-bridge-trial")]
use cyxia_kernel_core::security::ipc_wait_bridge_v040::RecvWaitBridge;
#[cfg(feature = "v040-ipc-wait-bridge-trial")]
use cyxia_kernel_core::security::ipc_wait_v040::{TerminalReason, WaitState};
use cyxia_kernel_core::{
    control_plane::control_rpc_v1::Error,
    security::{
        Error as SecurityError,
        ipc_receive_v3::{DirectionalEndpoint, Endpoint, PAYLOAD_BYTES},
        syscall::{ObjectObservation, Syscall, TASK_QUERY_BY_CAP, query_admission},
        syscall_v3::{
            ABI_VERSION, READ_VECTOR_HEADER_BYTES, READ_VECTOR_REPLY_MAX, READ_VECTOR_REQUEST_MAX,
            READ_VECTOR_RESULT_BYTES, ReadVectorRequest, ValidatedCall,
        },
    },
};

const MAX_ROUTES: usize = 8;
const TASK_QUERY_CAP: u32 = 0x100;
const IPC_SEND_CAP: u32 = 0x200;
const IPC_RECV_CAP: u32 = 0x300;
const SYSTEM_GROUP: u32 = 0xffff;
const TASK_INFO_BYTES: usize = 48;
const RUNNING: u16 = 4;
const _: () = assert!(ROLE_COUNT == u8::BITS as usize);
/// Internal yield marker for a blocking native IPC call (flags bit0=0).
/// Never written to x0: the resident restores the SVC PC and repeats the
/// call after the next admitted turn. All real errnos are small negatives.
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
    // mutate it in the same CPU0 turn that changes the receive slot.
    completion_held: bool,
    // Candidate one-slot wait state for the blocking recv_seq path. It is
    // part of the CPU0-owned route, never a second queue or an ABI field.
    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
    wait: RecvWaitBridge<1, 1>,
}

impl Route {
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
        self.wait.expire_empty_receive(now);
        None
    }

    fn fence(&mut self, departed: usize) -> Result<(), Error> {
        self.queue.fence();
        #[cfg(not(feature = "v040-ipc-wait-bridge-trial"))]
        let _ = departed;
        // Once credit was taken, recovery owns the ticket and any completion
        // evidence, including a copy that faulted before DONE.
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        if !self.completion_held {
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
}

pub(super) struct Objects {
    epoch: u64,
    members: [NativeRole; ROLE_COUNT],
    task_query_mask: u8,
    revoked_task_query: [Option<u64>; ROLE_COUNT],
    routes: [Option<Route>; MAX_ROUTES],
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
                    #[cfg(feature = "v040-ipc-wait-bridge-trial")]
                    wait: RecvWaitBridge::new(boot_epoch),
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

        let result = match call.operation {
            Syscall::QueryTask => self.query(caller, call.args),
            Syscall::RevokeCap => self.revoke(index, call.args),
            Syscall::IpcSend => self.send(caller, call.args, now),
            Syscall::IpcRecv => self.receive(caller, call.args, now),
            Syscall::SubmitReadVector => self.vector(caller, call.args, now),
            _ => Err(E_AUTH),
        };
        result.unwrap_or_else(|errno| errno)
    }

    /// Retain queued messages and receive receipts in the closed endpoint.
    /// Replacement of the role root does not reissue these object grants.
    pub(super) fn retire(&mut self, index: usize) -> Result<(), Error> {
        self.task_query_mask &= !role_bit(index);
        for route in self.routes.iter_mut().flatten() {
            if route.sender == index || route.receiver == index {
                route.fence(index)?;
            }
        }
        Ok(())
    }

    /// One stopped SVC per fixed roster role. Only a still-empty enrolled
    /// receive can suppress a turn. No task or notification slot is added.
    pub(super) fn receive_parked(&mut self, index: usize, now: u64) -> bool {
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        return self
            .routes
            .iter_mut()
            .flatten()
            .any(|route| route.receiver == index && route.parked_until(now).is_some());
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
            .filter_map(|r| r.parked_until(now))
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

    fn revoke(&mut self, index: usize, args: [u64; 6]) -> Result<i64, i64> {
        self.check_task_cap(index, args[0])?;
        if args[1] != self.epoch {
            return Err(Error::Stale as i64);
        }
        let receipt = &mut self.revoked_task_query[index];
        match *receipt {
            Some(request) if request == args[2] => Ok(0),
            Some(_) => Err(Error::Stale as i64),
            None => {
                // The catalog grants a leaf. Nothing can derive from it;
                // this update is both the deny gate and the revoke receipt.
                *receipt = Some(args[2]);
                Ok(0)
            }
        }
    }

    fn route_slot(&self, index: usize, capability: u64, send: bool) -> Option<usize> {
        let base = if send { IPC_SEND_CAP } else { IPC_RECV_CAP };
        self.routes.iter().position(|route| {
            route.as_ref().is_some_and(|route| {
                (if send { route.sender } else { route.receiver }) == index
                    && (capability as u32) == base + route.number()
            })
        })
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
        let (route, true) = self.route(caller.index, args[0], true)? else {
            return Err(Error::Stale as i64);
        };
        // Bit0 selects nonblocking; the frozen ABI allows no other bit here.
        if args[5] & !1 != 0 {
            return Err(Error::Unsupported as i64);
        }
        let mut buffer = [0; PAYLOAD_BYTES];
        let count = args[2] as usize;
        let payload = &mut buffer[..count];
        if count != 0 {
            VerifiedSpan::verify_signed(caller, args[1], count, false)?.copy_in(payload)?;
        }
        // Resolve an already-due empty wait before a later send can hide
        // that fact. A previously queued head still wins over the timer.
        #[cfg(feature = "v040-ipc-wait-bridge-trial")]
        let _ = route.parked_until(now);
        let accepted = route
            .queue
            .send_wait(
                caller.member.actor,
                route.queue.endpoint().generation,
                args[3],
                payload,
                args[5] == 1,
                args[4],
                now,
            )
            .map_err(|error| error as i64)?;
        // A blocking sender with a full queue yields and retries the same
        // request after the receiver frees space (or times out).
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
        let out = VerifiedSpan::verify_signed(caller, args[1], capacity, true)?;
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
        let copied = route.queue.finish_copy(ticket, exact);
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

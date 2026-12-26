//! The resident grants one stopped SVC to one worker. The mailbox's release
//! and acquire edges publish the actual Route and its return. A loan marker
//! cannot access the queue. No worker references Objects, EL0 or the roster.
use super::*;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

// Unique even for two owners with identical boot identities. Relaxed only
// allocates names. The resident mailbox provides ordering and stop proof.
static NEXT_LOAN: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub(super) struct Loan {
    serial: NonZeroU64,
    sender: u8,
    receiver: u8,
}

impl Loan {
    pub(super) fn matches(self, holder: usize, selector: u32, send: bool) -> bool {
        let sender = self.sender as usize;
        let receiver = self.receiver as usize;
        let (index, base) = if send {
            (sender, IPC_SEND_CAP)
        } else {
            (receiver, IPC_RECV_CAP)
        };
        holder == index && selector == base + route_number(sender, receiver)
    }
}

// The fixed mailbox charges this frame inline. Boxing it would add an
// allocation to every send and an allocator dependency to the no_std owner.
#[allow(clippy::large_enum_variant)]
enum Action {
    Send(PreparedSend),
    Ack(u64),
}

impl Action {
    fn prepare(route: &Route, caller: &SignedCaller, call: &ValidatedCall) -> Result<Self, Error> {
        match call.operation {
            Syscall::IpcSend => route.capture_send(caller, call.args).map(Self::Send),
            Syscall::IpcRecv => Ok(Self::Ack(call.args[5])),
            _ => Err(Error::Auth),
        }
    }

    fn run(&self, route: &mut Route, actor: Identity, now: u64) -> i64 {
        let generation = route.queue.endpoint().generation;
        let result = match self {
            Self::Send(frame) => route
                .queue
                .send_prepared_wait(actor, frame, true, 0, now)
                .map(|_| ()),
            Self::Ack(seq) => {
                // can_handoff excludes mapped waits. Native ACK checks DONE
                // and skips the callback for an exact retired replay.
                let credit = &mut route.completion_held;
                route.queue.ack(actor, generation, *seq, || {
                    if !*credit {
                        return Err(Error::Conflict);
                    }
                    *credit = false;
                    Ok(())
                })
            }
        };
        result.map_or_else(|e| e as i64, |()| 0)
    }
}

/// Non-cloneable. An offer stays here until stopped withdrawal or return.
/// A timeout cannot recreate the missing route or authorize another worker.
#[must_use]
pub(in super::super) struct EndpointTurn {
    route: Option<Route>,
    serial: NonZeroU64,
    cpu: usize,
    actor: Identity,
    action: Option<Action>,
}

impl EndpointTurn {
    pub(in super::super) fn execute(
        &mut self,
        cpu: usize,
        generation: u64,
        now: u64,
    ) -> Option<i64> {
        if cpu != self.cpu || generation != self.actor.generation {
            return None;
        }
        let route = self.route.as_mut()?;
        // Borrow the in-place frame during the exclusive turn. Even a
        // rejected publication consumes this one execution authorization.
        let result = self.action.as_ref()?.run(route, self.actor, now);
        self.action = None;
        Some(result)
    }
}

impl Objects {
    pub(in super::super) fn endpoint_borrowed(&self, index: usize) -> bool {
        self.loans
            .iter()
            .flatten()
            .any(|l| index == l.sender as usize || index == l.receiver as usize)
    }

    fn ready_slot(&self, caller: &SignedCaller, call: &ValidatedCall) -> Option<usize> {
        // Only decoded v3 nonblocking sends or pure ACKs are movable. Check
        // the whole advertised interval before attempting any signed copy.
        let send = match (call.operation, call.args) {
            (Syscall::IpcSend, [_, addr, len, request, _, 1])
                if addr != 0
                    && request != 0
                    && len <= PAYLOAD_BYTES as u64
                    && addr.checked_add(len).is_some() =>
            {
                true
            }
            (Syscall::IpcRecv, [_, 0, 0, 0, 2, seq]) if seq != 0 => false,
            _ => return None,
        };
        let capability = call.args[0];
        self.check_epoch(capability).ok()?;
        let slot = self.route_slot(caller.index, capability, send)?;
        let route = self.routes[slot].as_ref()?;
        if !route.can_handoff() || route.queue.endpoint().generation != self.epoch {
            return None;
        }
        let peer = if send { route.receiver } else { route.sender };
        let member = self.members[peer];
        let root = member.ttbr0_root | (u64::from(role_asid(peer)) << 48);
        (registered_role_abi(peer, member, root) == Some(ABI_VERSION)).then_some(slot)
    }

    // The synchronous owner uses the exact same effect and no loan. Other
    // requests continue through normal copy, fence, wait and timer handling.
    pub(super) fn dispatch_ready_ipc(
        &mut self,
        caller: &SignedCaller,
        call: &ValidatedCall,
        now: u64,
    ) -> Option<i64> {
        let slot = self.ready_slot(caller, call)?;
        let route = self.routes[slot].as_mut()?;
        Some(match Action::prepare(route, caller, call) {
            Ok(action) => action.run(route, caller.member.actor, now),
            Err(error) => error as i64,
        })
    }

    /// Only after stopping and validating this SVC under the resident owner.
    pub(in super::super) fn lend_endpoint(
        &mut self,
        caller: &SignedCaller,
        call: &ValidatedCall,
        cpu: usize,
        generation: u64,
    ) -> Option<EndpointTurn> {
        if !(1..ENDPOINT_CPUS).contains(&cpu)
            || generation == 0
            || generation != caller.member.actor.generation
            || self.members.get(caller.index) != Some(&caller.member)
            || !caller.registered()
        {
            return None;
        }
        let slot = self.ready_slot(caller, call)?;
        let route = self.routes[slot].as_ref()?;
        // Prepare before moving the route. Failed copies cannot reserve a
        // slot, advance the send watermark or create a worker obligation.
        let action = Action::prepare(route, caller, call).ok()?;
        let serial = NonZeroU64::new(
            NEXT_LOAN
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .ok()?,
        )?;
        self.loans[slot] = Some(Loan {
            serial,
            sender: route.sender as u8,
            receiver: route.receiver as u8,
        });
        Some(EndpointTurn {
            route: self.routes[slot].take(),
            serial,
            cpu,
            actor: caller.member.actor,
            action: Some(action),
        })
    }

    /// Called after mailbox stop acknowledgement, or after withdrawing an
    /// unclaimed offer. Failure leaves both sides intact for recovery.
    pub(in super::super) fn return_endpoint(
        &mut self,
        saved: &mut Option<EndpointTurn>,
        cpu: usize,
        generation: u64,
    ) -> bool {
        let Some(turn) = saved.as_mut() else {
            return false;
        };
        if cpu != turn.cpu || generation != turn.actor.generation {
            return false;
        }
        let Some(slot) = self
            .loans
            .iter()
            .position(|loan| loan.is_some_and(|l| l.serial == turn.serial))
        else {
            return false;
        };
        if self.routes[slot].is_some() || turn.route.is_none() {
            return false;
        }
        self.routes[slot] = turn.route.take();
        self.loans[slot] = None;
        *saved = None;
        true
    }
}

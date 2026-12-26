//! Workers only own stopped contexts or exclusive queues, never references
//! into the CPU0 roster, service registry or accounting ledger.
use super::super::role_loader::{HandoffProof, authorize_handoff};
use super::role_transfer::{Boundary, Ticket, Transfer};
use super::*;
use core::mem::{size_of, size_of_val};
use cyxia_kernel_core::control_plane::role_budget_v0199::{MeasuredSegment, WorkerReceipt};

#[derive(Default)]
pub(super) enum Owed {
    #[default]
    None,
    Syscall(u64),
    Stop(RoleStop),
}
#[derive(Clone, Copy)]
struct Lease {
    ticket: Ticket,
    grant: Turn,
    issued: u64,
    endpoint: bool,
}
#[derive(Default)]
pub(super) struct State {
    flight: Option<Lease>,
    next: usize,
    local: bool,
    pub(super) owed: Owed,
}
impl State {
    pub(super) fn in_flight(&self) -> bool {
        self.flight.is_some()
    }
}
struct Job<T> {
    proof: HandoffProof,
    grant: Turn,
    item: T,
}
struct Done<T> {
    item: T,
    receipt: WorkerReceipt,
}
#[derive(Default)]
struct Run {
    returns: u64,
    control_absent: bool,
    denied: u8,
    trap_limit: usize,
    entry_ns: u64,
    context: user::Context,
    owed: Owed,
    activity: u16,
    wake_ns: u64,
}
struct Rpc {
    route: Option<EndpointTurn>,
    payload: bool,
    result: Option<i64>,
}

type Exchange<T> = Transfer<Job<T>, Done<T>>;
const WORKERS: usize = 3;
#[path = "role_placement.rs"]
mod placement;
pub(super) use placement::GapHistory;
static RUN: [Exchange<Run>; WORKERS] = [const { Transfer::new() }; WORKERS];
static RPC: [Exchange<Rpc>; WORKERS] = [const { Transfer::new() }; WORKERS];

// Stopped QMP readback. Offered, withdrawn, settled, endpoint results,
// followed by entries, captures, and actor CPU nanoseconds and successful IPC by CPU.
#[used]
#[unsafe(export_name = "V040_ROLE_HANDOFF")]
static COUNTS: [AtomicU64; 35] = [const { AtomicU64::new(0) }; 35];
pub(super) const METADATA_BYTES: usize = size_of_val(&RUN)
    + size_of_val(&RPC)
    + size_of_val(&COUNTS)
    + size_of::<State>() * ROLE_COUNT
    + size_of::<AtomicU64>();

// Both paths count the same architectural boundaries. A local turn can
// enter more than once or just service a stopped request. It never creates
// a remote ticket. Word 20 counts these settled local grants. The
// final three arrays count remote context grants, their actual returns,
// and successful nonempty sends, respectively. Words 33 and 34 count
// preflight denials and paid endpoint turns with no time to execute.
pub(super) fn entering(slot: usize) {
    COUNTS[4 + slot].fetch_add(1, Ordering::Relaxed);
}

pub(super) fn captured(slot: usize) {
    COUNTS[8 + slot].fetch_add(1, Ordering::Relaxed);
}

pub(super) fn local_settled(actual_ns: u64) {
    COUNTS[12].fetch_add(actual_ns, Ordering::Relaxed);
    COUNTS[20].fetch_add(1, Ordering::Relaxed);
}

pub(super) fn busy(index: usize, task: &Task, services: &Services) -> bool {
    task.remote.in_flight()
        || services
            .objects
            .as_ref()
            .is_some_and(|o| o.endpoint_borrowed(index))
}

#[inline(never)]
fn endpoint(
    index: usize,
    member: &NativeRole,
    task: &Task,
    services: &mut Services,
    root: u64,
    target: usize,
) -> Option<Rpc> {
    let binding = registered_role_binding(index, member, root)?;
    let caller = services.caller(index, member, root);
    let ctx = &task.context;
    let Dispatch::Native(call) = binding
        .dispatch_aarch64(binding, ctx.esr, &ctx.regs, |op, first| {
            matches!(op, Syscall::IpcSend | Syscall::IpcRecv)
                && services.permits(&caller, op, first)
        })
        .ok()?
    else {
        return None;
    };
    let turn = services.objects.as_mut()?.lend_endpoint(
        &caller,
        &call,
        target,
        member.actor.generation,
    )?;
    Some(Rpc {
        route: Some(turn),
        payload: call.operation == Syscall::IpcSend && call.args[2] != 0,
        result: None,
    })
}

#[inline(never)]
pub(super) fn offer(
    index: usize,
    member: &NativeRole,
    task: &mut Task,
    budget: &mut Budget,
    services: &mut Services,
    epoch: u64,
    issued: u64,
    grant: Turn,
) -> Result<bool, Fault> {
    if LOAD_EVIDENCE
        || budget.continuous.is_none()
        // This turn already has a local role reservation. Leave enough
        // coordination credit to collect all previously published tickets.
        || budget.ledger.kernel_coordination_spent() >= KERNEL_COORDINATION_LIMIT_NS / 2
        || core::mem::take(&mut task.remote.local)
        // Retain live deterministic transactions under the protected owner.
        || (grant.accounting_scope().0 == Class::Decision && signed_control::native_active())
        || matches!(task.remote.owed, Owed::Stop(_))
        || !signed_business::is_live_epoch(epoch)
        || task.decision_svc.is_some()
        || task.stopped_ipc.pending()
        || budget.ledger.remote_pending(index)
        || grant.deadline_ns().saturating_sub(now_ns()) <= placement::RETURN_MARGIN_NS
    {
        return Ok(false);
    }
    let root = member.ttbr0_root | (u64::from(role_asid(index)) << 48);
    let candidates = core::array::from_fn(|slot| {
        if !RUN[slot].idle() || !RPC[slot].idle() {
            return None;
        }
        signed_business::role_worker_load(slot + 1, epoch)
    });
    let Some(proof) = placement::select(candidates, task.remote.next, |slot| {
        authorize_handoff(index, member, root, epoch, slot + 1)
    }) else {
        return Ok(false);
    };
    let target = proof.target();
    let boundary = Boundary {
        stopped: matches!(task.recovery, RoleRecovery::Live),
        trap_active: role_entry_pending(),
        service_pending: task.decision_svc.is_some() || task.stopped_ipc.pending(),
        unsettled: budget.ledger.remote_pending(index),
    };
    let endpoint_job = matches!(task.remote.owed, Owed::Syscall(_));
    // Only CPU0 can issue. Hold the role credit before exposing any work.
    let ticket = if let Owed::Syscall(original) = task.remote.owed {
        if original != root {
            return Err(Error::Denied.into());
        }
        let Some(item) = endpoint(index, member, task, services, root, target) else {
            return Ok(false);
        };
        // Before publication a refusal still leaves the original caller
        // responsible for the queue. Restore it even on exhaustion.
        let mut restore =
            |mut rpc: Rpc| -> Result<(), Error> {
                if services.objects.as_mut().is_some_and(|o| {
                    o.return_endpoint(&mut rpc.route, target, member.actor.generation)
                }) {
                    Ok(())
                } else {
                    Err(Error::Stale)
                }
            };
        if let Err(error) = budget.ledger.detach_role(0, grant, target) {
            restore(item)?;
            return Err(error.into());
        }
        match RPC[target - 1].offer(0, target, epoch, boundary, Job { proof, grant, item }) {
            Ok(ticket) => ticket,
            Err(job) => {
                restore(job.item)?;
                budget.ledger.withdraw_remote_role(0, grant, target)?;
                return Err(Error::Denied.into());
            }
        }
    } else {
        budget.ledger.detach_role(0, grant, target)?;
        // Re-enter within one reservation, retaining exit headroom.
        let class = grant.accounting_scope().0;
        let limited = budget
            .continuous
            .as_ref()
            .is_none_or(|c| c.limit_optional_reentry);
        let trap_limit = match class {
            Class::Decision => 1,
            Class::Optional if limited => 1,
            _ if member.role == Role::Supervisor => 4,
            _ => 8,
        };
        let margin = match class {
            Class::Decision => grant
                .reserved_ns()
                .saturating_sub(DECISION_ROLE_QUANTUM_NS - CONTROL_DECISION_EXIT_NS),
            _ if member.role == Role::Supervisor && grant.reserved_ns() == SIGNED_AUDIT_TURN_NS => {
                SIGNED_AUDIT_EXIT_NS
            }
            _ => 250_000,
        };
        let item = Run {
            trap_limit,
            // A missing selector or an empty control grant precludes
            // every signed_control call. Snapshot selectors have a
            // separate path. Never grant from this negative observation.
            control_absent: services.snapshots.is_none()
                && (services.selector(index) == 0 || services.grants.control_caps(index) == 0),
            entry_ns: grant.reserved_ns().saturating_sub(margin).min(250_000),
            context: core::mem::take(&mut task.context),
            ..Run::default()
        };
        match RUN[target - 1].offer(0, target, epoch, boundary, Job { proof, grant, item }) {
            Ok(ticket) => ticket,
            Err(job) => {
                task.context = job.item.context;
                budget.ledger.withdraw_remote_role(0, grant, target)?;
                return Err(Error::Denied.into());
            }
        }
    };
    task.remote.next = target % WORKERS;
    task.remote.flight = Some(Lease {
        ticket,
        grant,
        issued,
        endpoint: endpoint_job,
    });
    COUNTS[0].fetch_add(1, Ordering::Relaxed);
    Ok(true)
}

fn enter(job: &mut Job<Run>, epoch: u64, deadline: u64, started: u64) -> Option<()> {
    let proof = &job.proof;
    let slot = proof.target();
    let root = proof.root_asid();
    let binding = proof.authenticate(epoch)?;
    let execution = Execution::configure()?;
    let run = &mut job.item;
    let ctx = &mut run.context;
    // One aggregate entry allowance, including prior dispatch work.
    for _ in 0..run.trap_limit {
        let wall = timer::ticks();
        let remaining = deadline
            .saturating_sub(ns_from_ticks(wall))
            .saturating_sub(250_000)
            .min(run.entry_ns.saturating_sub(timer::cpu_elapsed_ns(started)));
        let ticks = remaining.checked_mul(timer::frequency())? / 1_000_000_000;
        if ticks == 0 {
            return Some(());
        }
        let until = wall.checked_add(ticks)?;
        if !claim_remote_role_entry(root, proof, epoch) {
            return None;
        }
        ctx.kind = 0;
        entering(slot);
        // SAFETY: Only the ticket holder has the full context. Its proof
        // authenticates this pinned, non-retirable root and ASID on this CPU.
        unsafe {
            timer::arm(until);
            user::enter_pinned_until_retired(ctx, root & ROLE_ROOT_MASK, (root >> 48) as u8);
            cpu::disable_timer();
        }
        if take_role_capture(root, ctx.kind)? != root {
            return None;
        }
        let current = proof.authenticate(epoch)?;
        captured(slot);
        run.returns += 1;
        match execution.handle_return(ctx) {
            Return::Timer | Return::Yield => break,
            Return::Emulated => continue,
            Return::TerminateTask => {
                run.owed = Owed::Stop(RoleStop::Fault {
                    esr: ctx.esr,
                    far: ctx.far,
                })
            }
            Return::FailStop => return None,
            Return::Syscall => {
                let mut denied = false;
                let decoded = binding
                    .dispatch_aarch64(current, ctx.esr, &ctx.regs, |op, _| match call_owner(op) {
                        CallOwner::Lifecycle => true,
                        CallOwner::Control if run.control_absent => {
                            denied = true;
                            false
                        }
                        _ => false,
                    })
                    .ok()?;
                if denied && matches!(decoded, Dispatch::Return(E_AUTH)) {
                    ctx.regs[0] = E_AUTH as u64;
                    run.denied += 1;
                    continue;
                }
                // Keep the SVC intact for fresh rights and span validation.
                let Dispatch::Native(call) = decoded else {
                    run.owed = Owed::Syscall(root);
                    return Some(());
                };
                match call.operation {
                    Syscall::Clock => {
                        ctx.regs[0] = read_clock_v3().ok()? as u64;
                        run.activity |= CLOCK;
                        continue;
                    }
                    Syscall::Yield => {
                        ctx.regs[0] = 0;
                        run.activity |= YIELD;
                    }
                    Syscall::Sleep => {
                        let now = read_clock_v3().ok()? as u64;
                        ctx.regs[0] = 0;
                        run.activity |= SLEEP;
                        if call.args[0] > now {
                            run.wake_ns = call.args[0];
                        } else {
                            continue;
                        }
                    }
                    Syscall::Exit => run.owed = Owed::Stop(RoleStop::Exited(call.args[0] as i32)),
                    _ => run.owed = Owed::Syscall(root),
                }
            }
        }
        break;
    }
    Some(())
}

type Pay<'a> = dyn FnMut() -> Option<(u64, u64, u64)> + 'a;

#[inline(never)]
fn serve<T: Send>(
    queue: &Exchange<T>,
    ticket: Ticket,
    slot: usize,
    epoch: u64,
    deadline: u64,
    pay: &mut Pay<'_>,
    execute: fn(&mut Job<T>, u64, u64, u64) -> Option<()>,
) -> bool {
    let Some(mut job) = queue.claim(slot, epoch, ticket) else {
        return pay().is_some();
    };
    let limit = deadline.min(job.grant.deadline_ns());
    let start_ns = now_ns();
    let tick = timer::cpu_ticks();
    let ok = ticket.source() == 0
        && job.proof.target() == slot
        && queue.claimed(ticket)
        && job
            .grant
            .accounting_scope()
            .1
            .is_some_and(|(index, actor)| {
                job.proof
                    .authenticate_assignment(epoch, index, actor)
                    .is_some()
            })
        && execute(&mut job, epoch, limit, tick).is_some();
    let cpu_ns = timer::cpu_elapsed_ns(tick);
    let end_ns = now_ns();
    let Some(physical) = pay() else {
        return false;
    };
    if !ok || !queue.claimed(ticket) {
        return false;
    }
    // Close the actor interval here, inside the physical permit.
    let measured = MeasuredSegment {
        start_ns,
        end_ns,
        cpu_ns,
    };
    let Ok(receipt) = WorkerReceipt::finish(job.grant, slot, measured, physical) else {
        return false;
    };
    queue
        .complete(
            slot,
            epoch,
            ticket,
            true,
            Done {
                item: job.item,
                receipt,
            },
        )
        .is_ok()
}

pub(in super::super) fn remote_role_pending(slot: usize, epoch: u64) -> bool {
    (1..=WORKERS).contains(&slot)
        && (RUN[slot - 1].pending(slot, epoch).is_some()
            || RPC[slot - 1].pending(slot, epoch).is_some())
}

pub(in super::super) fn run_remote_role(
    slot: usize,
    epoch: u64,
    deadline: u64,
    pay: &mut Pay<'_>,
) -> bool {
    if cpu::registered_slot() != Some(slot) || !(1..=WORKERS).contains(&slot) {
        let _ = pay();
        return false;
    }
    let queue = &RUN[slot - 1];
    if let Some(ticket) = queue.pending(slot, epoch) {
        return serve(queue, ticket, slot, epoch, deadline, pay, enter);
    }
    if let Some(ticket) = RPC[slot - 1].pending(slot, epoch) {
        return serve(
            &RPC[slot - 1],
            ticket,
            slot,
            epoch,
            deadline,
            pay,
            |job, epoch, limit, _| {
                job.proof.authenticate(epoch)?;
                let now = now_ns();
                if limit.saturating_sub(now) > 250_000 {
                    job.item.result = Some(job.item.route.as_mut()?.execute(
                        job.proof.target(),
                        job.proof.actor().generation,
                        now,
                    )?);
                }
                Some(())
            },
        );
    }
    pay().is_some()
}

// A timeout only permits withdrawal of an unclaimed offer. A claimed
// context remains inaccessible until a verified stop and physical debit.
#[inline(never)]
fn reclaim<T: Send>(
    queue: &Exchange<T>,
    lease: Lease,
    epoch: u64,
    budget: &mut Budget,
    actor: Identity,
) -> Result<Option<(T, bool)>, Fault> {
    let Lease {
        ticket,
        grant,
        issued,
        ..
    } = lease;
    let slot = ticket.target();
    let now = now_ns();
    let (item, paid) = if queue.stopped(ticket) {
        budget.sample_gap()?;
        let done = queue.take(0, epoch, ticket).ok_or(Error::Stale)?;
        (done.item, Some(done.receipt))
    } else if now.saturating_sub(issued) >= placement::WITHDRAW_NS
        || grant.deadline_ns().saturating_sub(now) <= placement::RETURN_MARGIN_NS
    {
        budget.sample_gap()?;
        let Some(job) = queue.withdraw(0, epoch, ticket) else {
            if now > grant.deadline_ns() && !queue.stopped(ticket) {
                return Err(Fault::Deadline {
                    actor: actor.id,
                    ended: now,
                    deadline: grant.deadline_ns(),
                });
            }
            return Ok(None);
        };
        (job.item, None)
    } else {
        return Ok(None);
    };
    let (receipt, ended, withdrawn) = if let Some(stopped) = paid {
        let ended = stopped.end_ns();
        (
            budget.ledger.merge_remote_role(0, grant, slot, stopped)?,
            ended,
            false,
        )
    } else {
        (
            budget.ledger.withdraw_remote_role(0, grant, slot)?,
            issued,
            true,
        )
    };
    if receipt.actual_ns > grant.reserved_ns() {
        return Err(Fault::Budget {
            actor: actor.id,
            used: receipt.actual_ns,
            prepaid: grant.reserved_ns(),
        });
    }
    if receipt.overrun || receipt.crossed_window {
        return Err(Fault::Deadline {
            actor: actor.id,
            ended,
            deadline: grant.deadline_ns(),
        });
    }
    COUNTS[if withdrawn { 1 } else { 2 }].fetch_add(1, Ordering::Relaxed);
    COUNTS[12 + slot].fetch_add(receipt.actual_ns, Ordering::Relaxed);
    Ok(Some((item, withdrawn)))
}

#[inline(never)]
pub(super) fn collect(
    tasks: &mut [Task; ROLE_COUNT],
    manifest: &NativeRoleManifest,
    budget: &mut Budget,
    services: &mut Services,
    epoch: u64,
) -> Result<(), Fault> {
    for (index, task) in tasks.iter_mut().enumerate() {
        let Some(lease) = task.remote.flight else {
            continue;
        };
        let ticket = lease.ticket;
        let slot = ticket.target();
        let actor = manifest.members[index].actor;
        if cpu::registered_slot() != Some(0)
            || ticket.source() != 0
            || ticket.epoch() != epoch
            || !(1..=WORKERS).contains(&slot)
            || ticket.generation() == 0
            || lease.grant.accounting_scope().1 != Some((index, actor))
            || !budget.ledger.remote_pending(index)
        {
            return Err(Error::Stale.into());
        }
        if lease.endpoint {
            let Some((mut rpc, withdrawn)) = reclaim(&RPC[slot - 1], lease, epoch, budget, actor)?
            else {
                continue;
            };
            if !services
                .objects
                .as_mut()
                .ok_or(Error::Stale)?
                .return_endpoint(&mut rpc.route, slot, actor.generation)
            {
                return Err(Error::Stale.into());
            }
            task.remote.local = withdrawn || rpc.result.is_none();
            if let Some(answer) = rpc.result {
                task.context.regs[0] = answer as u64;
                task.record_rejection(answer);
                task.remote.owed = Owed::None;
                COUNTS[3].fetch_add(1, Ordering::Relaxed);
                if answer == 0 {
                    COUNTS[16 + slot].fetch_add(1, Ordering::Relaxed);
                    if rpc.payload {
                        COUNTS[29 + slot].fetch_add(1, Ordering::Relaxed);
                    }
                }
            } else if !withdrawn {
                COUNTS[34].fetch_add(1, Ordering::Relaxed);
            }
        } else {
            let Some((run, withdrawn)) = reclaim(&RUN[slot - 1], lease, epoch, budget, actor)?
            else {
                continue;
            };
            if !withdrawn {
                COUNTS[21 + slot].fetch_add(1, Ordering::Relaxed);
                COUNTS[25 + slot].fetch_add(run.returns, Ordering::Relaxed);
                // Only the foreground updates the existing denial ledger.
                for _ in 0..run.denied {
                    task.record_rejection(E_AUTH);
                }
                COUNTS[33].fetch_add(u64::from(run.denied), Ordering::Relaxed);
            }
            task.context = run.context;
            task.activity |= run.activity;
            task.wake_ns = task.wake_ns.max(run.wake_ns);
            task.remote.owed = run.owed;
            // Only failed claims need a guaranteed local fallback.
            task.remote.local = withdrawn;
        }
        task.remote.flight = None;
    }
    Ok(())
}

/// Keep the existing once-per-window role turns. When the first wave has
/// occupied every remote mailbox, let CPU0 run a local turn concurrently,
/// then reconsider the remaining roles as replies free individual slots.
/// No ownership, authorization, or grant is held for a deferred index.
#[derive(Default)]
pub(super) struct Batch {
    waiting: u16,
    window: u64,
    retry_until: u64,
    local: bool,
    collected: bool,
}
impl Batch {
    pub(super) fn begin(&mut self, window: u64, now: u64) {
        *self = Self {
            window,
            retry_until: now.saturating_add(8_000_000),
            ..Self::default()
        };
    }

    pub(super) fn reclaim_due(&mut self) -> bool {
        // One mid-pass scan after CPU0 has done useful work. Subsequent
        // completions are collected at the next ordinary loop entry.
        self.local && !LOAD_EVIDENCE && !core::mem::replace(&mut self.collected, true)
    }

    fn full(&self, epoch: u64) -> bool {
        let mut occupied = false;
        for i in 0..WORKERS {
            if !RUN[i].idle() || !RPC[i].idle() {
                occupied = true;
            } else if signed_business::role_worker_eligible(i + 1, epoch) {
                return false;
            }
        }
        occupied
    }

    pub(super) fn defer(&mut self, index: usize, epoch: u64, task: &Task) -> bool {
        if LOAD_EVIDENCE
            || COLD_OFF
            || task.remote.local
            || task.remote.in_flight()
            || !matches!(task.remote.owed, Owed::None)
            || task.decision_svc.is_some()
            || task.stopped_ipc.pending()
            || !matches!(task.recovery, RoleRecovery::Live)
            || now_ns() >= self.retry_until
            || !self.full(epoch)
        {
            return false;
        }
        if !self.local {
            self.local = true;
            return false;
        }
        self.waiting |= 1 << index;
        true
    }

    pub(super) fn take(&mut self, epoch: u64, now: u64) -> Option<usize> {
        if now / WINDOW_NS != self.window {
            self.waiting = 0
        }
        if self.waiting == 0 || (now < self.retry_until && self.full(epoch)) {
            return None;
        }
        let index = self.waiting.trailing_zeros() as usize;
        self.waiting &= !(1 << index);
        Some(index)
    }

    pub(super) fn next_check(&self, tasks: &[Task; ROLE_COUNT], now: u64) -> u64 {
        let fallback = self.pending().then_some(self.retry_until);
        let flights = tasks.iter().filter_map(|task| {
            let lease = task.remote.flight?;
            Some((lease.issued, lease.grant.deadline_ns()))
        });
        placement::next_check(now, fallback, flights)
    }

    pub(super) fn pending(&self) -> bool {
        self.waiting != 0
    }
}

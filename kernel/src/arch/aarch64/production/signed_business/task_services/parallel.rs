//! D01 dispatch with short Group borrows and independently owned EL0 contexts.
//! No reference to Group, Runtime or Vm crosses `enter_detached`.
use super::group_custody::Custody;
use super::*;

#[path = "parallel/child_failure.rs"]
mod child_failure;

#[cfg(not(feature = "v0303-group-arena-trial"))]
#[path = "parallel/settlement_failure.rs"]
mod settlement_failure;
#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(in super::super) use settlement_failure::record_settlement_failure;

#[cfg(feature = "v0303-group-arena-trial")]
#[path = "parallel/arena.rs"]
mod arena;
#[cfg(feature = "v0303-group-arena-trial")]
pub(in super::super) use arena::{
    complete_retirement, drive, observe, recover_retirement, recovery_pending,
    request_retirement, retirement_requested, retirement_settled, retire_child, wake,
};
#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
#[path = "parallel/fork_retirement.rs"]
mod fork_retirement;
#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
#[path = "parallel/fork_observation.rs"]
pub(in super::super) mod fork_observation;
#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
pub(in super::super) use fork_retirement::{
    complete_retirement, recover_retirement, recovery_pending, request_retirement,
    retirement_requested, retirement_settled, retirement_settlement_failed,
};
#[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
#[path = "parallel/legacy_retirement.rs"]
mod legacy_retirement;
#[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
pub(in super::super) use legacy_retirement::{
    complete_retirement, recover_retirement, recovery_pending, request_retirement,
    retirement_requested, retirement_settled, retirement_settlement_failed,
    retire_child, root_retirement_complete, fixed_child_finalizer, request_failed_dispatch,
};
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) const CONTEXT_SLOTS: usize = 3;
#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(super) const CONTEXT_SLOTS: usize = 2;

static CUSTODY: Custody = Custody::new();
static ENTERED: AtomicU64 = AtomicU64::new(0);
#[used]
#[unsafe(export_name = "V0303_NATIVE_PARALLEL_REPORT")]
static REPORT: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
pub(in super::super) const METADATA_BYTES: usize = core::mem::size_of::<Custody>()
    + core::mem::size_of::<AtomicU64>()
    + core::mem::size_of_val(&REPORT)
    + child_failure::METADATA_BYTES
    + ARENA_METADATA_BYTES
    + FORK_RETIREMENT_BYTES
    + LEGACY_RETIREMENT_BYTES
    + SETTLEMENT_FAILURE_BYTES
    + core::mem::size_of::<[Option<u64>; CONTEXT_SLOTS]>();
#[cfg(not(feature = "v0303-group-arena-trial"))]
const SETTLEMENT_FAILURE_BYTES: usize = settlement_failure::METADATA_BYTES;
#[cfg(feature = "v0303-group-arena-trial")]
const SETTLEMENT_FAILURE_BYTES: usize = 0;
#[cfg(feature = "v0303-group-arena-trial")]
const ARENA_METADATA_BYTES: usize = arena::METADATA_BYTES;
#[cfg(not(feature = "v0303-group-arena-trial"))]
const ARENA_METADATA_BYTES: usize = 0;

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
const FORK_RETIREMENT_BYTES: usize = fork_retirement::METADATA_BYTES
    + fork_observation::METADATA_BYTES;
#[cfg(not(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial"))))]
const FORK_RETIREMENT_BYTES: usize = 0;
#[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
const LEGACY_RETIREMENT_BYTES: usize = legacy_retirement::METADATA_BYTES;
#[cfg(not(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial"))))]
const LEGACY_RETIREMENT_BYTES: usize = 0;

fn actor(epoch: u64) -> Identity {
    let key = thread(GROUP_CPU, epoch);
    Identity {
        id: key.id,
        generation: key.generation,
    }
}

pub(in super::super) fn owns(key: ObjectKey) -> bool {
    #[cfg(feature = "v0303-group-arena-trial")]
    return prepared(key.generation) && native_runtime::published_actor(Identity {
        id: key.id, generation: key.generation,
    });
    #[cfg(not(feature = "v0303-group-arena-trial"))]
    { prepared(key.generation)
        && (key == thread(GROUP_CPU, key.generation)
            || is_child(Identity {
                id: key.id,
                generation: key.generation,
            })) }
}

fn access<T>(f: impl FnOnce(&mut Group) -> T) -> Option<T> {
    let _borrow = CUSTODY.try_metadata()?;
    // SAFETY: bootstrap published GROUP; trial take() never yields a permanent
    // &mut Group. This non-Send scoped guard is the sole metadata accessor.
    let group = unsafe { (&mut *addr_of_mut!(GROUP)).assume_init_mut() };
    Some(f(group))
}

fn finish<T>(mut f: impl FnMut(&mut Group) -> T) -> T {
    loop {
        if let Some(value) = access(&mut f) {
            return value;
        }
        REPORT[6].fetch_add(1, Ordering::Relaxed);
        // The other metadata borrower cannot be in EL0 or wait for this
        // context's return. Sleep on this CPU's private bounded timer.
        poll_later();
    }
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(in super::super) fn wake(epoch: u64) {
    if !prepared(epoch) || CUSTODY.closed() {
        return;
    }
    let Ok(token) = owner_context::registration(actor(epoch)) else {
        return;
    };
    let Ok(_active) = owner_context::activate(token) else {
        return;
    };
    let _ = access(|group| {
        // A peer may have passed the outer check before the parent's final
        // metadata turn. Closing and this recheck share the same guard.
        if CUSTODY.closed() {
            return;
        }
        group.runtime_parent_turn();
        group.wake();
    });
}

pub(in super::super) struct Turn {
    pub state: RunState,
    pub code: i32,
    pub entered: bool,
    pub continued: bool,
}
impl Turn {
    /// Publish parent closure while the caller still owns Group metadata.
    /// Scheduler settlement follows outside that guard; a peer must not wake
    /// the now-terminal parent in that interval. Existing context loans and
    /// stop receipts remain owned until their actual return and final drain.
    fn complete(index: usize, state: RunState, code: i32, entered: bool, continued: bool) -> Self {
        if !cfg!(feature = "v0303-group-arena-trial") && index == 0 && state == RunState::Exited {
            CUSTODY.close();
        }
        Self {
            state,
            code,
            entered,
            continued,
        }
    }

    fn pending() -> Self {
        Self {
            state: RunState::Runnable,
            code: 0,
            entered: false,
            continued: false,
        }
    }
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
enum Preparation {
    Complete(Turn),
    Enter {
        tables: RootProvenance,
        shared: bool,
        registration: owner_context::Registration,
        tracked: bool,
    },
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(in super::super) fn drive(
    slot: usize,
    key: ObjectKey,
    parent: &mut user::Context,
    sleeping: &mut Option<u64>,
    exec: signed_exec_trap::Execution,
    deadline: u64,
    deadline_ns: u64,
) -> Turn {
    if !owns(key) || cpu::registered_slot() != Some(slot) {
        fatal(BUSINESS_FAULT);
    }
    let index = usize::from(key != thread(GROUP_CPU, key.generation));
    #[cfg(any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial"))]
    if index != 0 && legacy_retirement::child_closing(key) {
        return Turn { state: RunState::Blocked, code: 0, entered: false, continued: true };
    }
    let Some(_context_loan) = CUSTODY.try_context(index) else {
        return Turn::pending();
    };
    if index == 0 {
        if slot != GROUP_CPU {
            fatal(BUSINESS_FAULT);
        }
        return drive_context(
            index,
            slot,
            key.generation,
            parent,
            sleeping,
            exec,
            deadline,
            deadline_ns,
        );
    }
    let mut context = user::Context::empty();
    let turn = drive_context(
        index,
        slot,
        key.generation,
        &mut context,
        sleeping,
        exec,
        deadline,
        deadline_ns,
    );
    #[cfg(any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial"))]
    if turn.state == RunState::Exited {
        // Retain the stopped child's result before dropping its Context loan.
        // The original active Dispatch still prevents Recovery from starting;
        // parent closure cannot race past this handoff and replace the code.
        legacy_retirement::retire_child(key, turn.code);
    }
    turn
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
fn drive_context(
    index: usize,
    slot: usize,
    epoch: u64,
    context: &mut user::Context,
    sleeping: &mut Option<u64>,
    exec: signed_exec_trap::Execution,
    deadline: u64,
    deadline_ns: u64,
) -> Turn {
    // Keep the child's loan until its Context is back in Group. The caller
    // provides an empty local slot for the child and the real slot for CPU2.
    fn restore_child(group: &mut Group, context: &mut user::Context) {
        core::mem::swap(&mut group.child_context, context);
        group.runtime_select(0, 0);
    }

    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let prepared = {
        let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let prepare = |group: &mut Group, context: &mut user::Context| {
            group.runtime_select(index, core::ptr::from_ref(context) as usize);
            if CUSTODY.closed() {
                return Preparation::Complete(Turn::pending());
            }
            if let Some(state) = group.resume_parallel_fault(context) {
                return Preparation::Complete(Turn::complete(
                    index,
                    state,
                    context.regs[0] as i32,
                    false,
                    true,
                ));
            }
            let pending = if index == 0 {
                group.finish_owner_work(context);
                group.resume_linux(context, deadline_ns)
            } else {
                group.runtime_prepare_child(context, deadline_ns)
            };
            if let Some(state) = pending {
                return Preparation::Complete(Turn::complete(
                    index,
                    state,
                    context.regs[0] as i32,
                    false,
                    true,
                ));
            }
            let shared = index == 0 || group.runtime_child_shared();
            let tables = if shared {
                group.owner.tables
            } else {
                group.child.tables
            }
            .unwrap_or_else(|| fatal(BUSINESS_FAULT));
            if !is_live_epoch(tables.epoch()) || now_ns() >= deadline_ns {
                return Preparation::Complete(Turn::pending());
            }
            let validate = || with_static_table_ledger(|ledger| tables.validate_for_enter(ledger));
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            let validated = if !shared {
                let child = group.vm.legacy_child_key()
                    .and_then(|key| group.vm.registration(key).ok())
                    .unwrap_or_else(|| fatal(BUSINESS_FAULT));
                owner_context::with_registration(child, validate).and_then(core::convert::identity)
            } else {
                validate()
            };
            #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
            let validated = validate();
            match validated {
                Ok(()) => (),
                Err(SvcError::Busy) => return Preparation::Complete(Turn::pending()),
                Err(_) => fatal(BUSINESS_FAULT),
            }
            #[allow(unused_mut)] // fork-VM selects a different registered root.
            let mut registration = token;
            #[allow(unused_mut)]
            let mut tracked = shared;
            if shared {
                match group.observe_owner_enter(tables.fixed().unwrap_or_else(|| fatal(BUSINESS_FAULT)), context) {
                    Ok(()) => (),
                    Err(SvcError::Busy) => return Preparation::Complete(Turn::pending()),
                    Err(_) => fatal(BUSINESS_FAULT),
                }
            } else {
                #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
                if tables.fixed().is_none_or(|root| slot != root.slot()) {
                    fatal(BUSINESS_FAULT);
                }
                #[cfg(feature = "v0303-native-fork-vm-trial")]
                if let Some(child_key) = group.vm.legacy_child_key() {
                    let child = group.vm.registration(child_key).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                    let result = owner_context::with_registration(child, || {
                        let (_, cpu, generation) = owner_context::authorize(group.child.actor)?;
                        group.vm.with_execution(child_key, |view| Ok(view.observe_enter(cpu, generation)))
                            .map_err(vm_service_error)?
                    });
                    match result {
                        Ok(Ok(())) => (),
                        Ok(Err(SvcError::Busy)) | Err(SvcError::Busy) => {
                            return Preparation::Complete(Turn::pending());
                        }
                        _ => fatal(BUSINESS_FAULT),
                    }
                    registration = child;
                    tracked = true;
                }
            }
            Preparation::Enter {
                tables,
                shared,
                registration,
                tracked,
            }
        };
        access(|group| {
            // A missed borrow must leave the slot intact. A continuation that
            // stays in EL1 needs no second wait within this paid dispatch.
            if index != 0 {
                core::mem::swap(&mut group.child_context, context);
            }
            let result = prepare(group, context);
            if index != 0 && matches!(result, Preparation::Complete(_)) {
                restore_child(group, context);
            }
            result
        })
    };
    let Some(prepared) = prepared else {
        return Turn::pending();
    };
    let Preparation::Enter {
        tables,
        shared,
        registration,
        tracked,
    } = prepared
    else {
        let Preparation::Complete(turn) = prepared else {
            unreachable!()
        };
        return turn;
    };
    let stopped = {
        let _active =
            owner_context::activate(registration).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        enter_detached(slot, context, tables, exec, deadline, tracked)
    };
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        group.runtime_select(index, core::ptr::from_ref(context) as usize);
        if shared {
            group
                .observe_owner_stopped(context)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            group
                .acknowledge_stop_capture(context, stopped.root_asid)
                .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            REPORT[5].fetch_or(1u64 << slot, Ordering::Release);
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if !shared && tracked {
            owner_context::with_registration(registration, || -> Result<(), SvcError> {
                let (binding, cpu, generation) = owner_context::authorize(group.child.actor)?;
                let child_key = group.vm.legacy_child_key().ok_or(SvcError::Stale)?;
                group.vm.with_execution(child_key, |view| Ok(view.observe_stopped(cpu, generation)))
                    .map_err(vm_service_error)??;
                stop_requests::returned(binding, generation, stopped.root_asid)
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            REPORT[5].fetch_or(1u64 << slot, Ordering::Release);
        }
        let closed = CUSTODY.closed();
        let stopped_turn = Turn { entered: true, ..Turn::pending() };
        if index != 0 {
            let turn = if closed {
                stopped_turn
            } else {
                group.runtime_complete_child(context, stopped.event, stopped.root_asid, deadline_ns)
            };
            // Publish under the same guard as stop capture, even if the
            // parent closed while EL0 was running. No second finish() poll.
            restore_child(group, context);
            return turn;
        }
        if closed {
            return stopped_turn;
        }
        group.authenticate_linux_stop(stopped.root_asid);
        let code = context.regs[0] as i32;
        let state = match stopped.event {
            signed_exec_trap::Return::Syscall => {
                group.syscall(context, sleeping, deadline_ns, stopped.root_asid)
            }
            signed_exec_trap::Return::TerminateTask if group.fault(context, stopped.root_asid) => {
                RunState::Runnable
            }
            signed_exec_trap::Return::TerminateTask => {
                recovery::record_business_failure(group.owner.actor, context.esr, context.far)
                    .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
                RunState::Exited
            }
            signed_exec_trap::Return::FailStop => fatal(BUSINESS_FAULT),
            _ => RunState::Runnable,
        };
        Turn::complete(index, state, code, true, false)
    })
}

fn enter_detached(
    slot: usize,
    context: &mut user::Context,
    tables: RootProvenance,
    exec: signed_exec_trap::Execution,
    deadline: u64,
    tracked: bool,
) -> Stopped {
    if !on_signed_cpu(slot) || !crate::machine::table_window::closed() {
        fatal(BUSINESS_FAULT);
    }
    let (active, stopped) = entry_mailboxes(slot, tracked);
    let root_asid = tables.address() | u64::from(tables.asid()) << 48;
    if active.load(Ordering::Acquire) != 0 || stopped.load(Ordering::Acquire) != 0 {
        fatal(BUSINESS_FAULT);
    }
    context.kind = 0;
    active.store(root_asid, Ordering::Release);
    let bit = 1u64 << slot;
    let prior = ENTERED.fetch_or(bit, Ordering::AcqRel);
    if prior & bit != 0 {
        fatal(BUSINESS_FAULT);
    }
    REPORT[0].store(0x4359585041524131, Ordering::Release);
    REPORT[1].store(1, Ordering::Release);
    REPORT[2].fetch_or(bit, Ordering::Release);
    REPORT[3].fetch_max(u64::from((prior | bit).count_ones()), Ordering::AcqRel);
    if prior != 0 {
        REPORT[4].fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: the context loan is unique and metadata preparation recorded
    // this exact CPU/root before entry. Group is no longer borrowed. A peer
    // can request a stop but cannot retire the context or bypass its receipt.
    unsafe {
        timer::arm(deadline);
        user::enter_owned_until_retired(context, tables.address(), tables.asid());
        cpu::disable_timer();
    }
    ENTERED.fetch_and(!bit, Ordering::AcqRel);
    if active.load(Ordering::Acquire) != 0 || context.kind == 0 {
        fatal(BUSINESS_FAULT);
    }
    let captured = stopped
        .compare_exchange(root_asid, 0, Ordering::AcqRel, Ordering::Acquire)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    Stopped {
        event: exec.handle_return(context),
        root_asid: captured,
    }
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(in super::super) fn observe(
    key: ObjectKey,
    reserved: u64,
    cost: u64,
    finished: u64,
    ok: bool,
    continued: bool,
) {
    let epoch = key.generation;
    if key != thread(GROUP_CPU, epoch) { return; }
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _ = access(|group| {
        group.observe_linux_dispatch(
            reserved,
            cost,
            finished,
            ok,
            [0, cost, u64::from(continued)],
        )
    });
    application_observation::sample_retirement_cpu(epoch);
}

fn child_failure_context(context: &user::Context, root: u64) -> [u64; 8] {
    [context.pc, context.esr, context.far, context.regs[8], context.regs[19],
        context.kind, context.sp, root]
}

pub(super) fn observe_child_auth_failure(actor: Identity, cause: u64,
    context: &user::Context, root: u64) {
    child_failure::auth([cpu::registered_slot().map_or(u64::MAX, |slot| slot as u64),
        actor.id, actor.generation], cause, now_ns(), child_failure_context(context, root));
}

#[cfg(not(feature = "v0303-group-arena-trial"))]
pub(in super::super) fn observe_child_dispatch(key: ObjectKey, slot: usize,
    reserved: u64, cost: u64, finished: u64, settled: Result<(), cyxia_prototype::domains::Error>,
    continued: bool, entered: bool, started: u64, window: u64) {
    if key == thread(GROUP_CPU, key.generation) { return; }
    let owner = [slot as u64, key.id, key.generation];
    if settled.is_ok() && !child_failure::needs_settlement(owner) { return; }
    let token = owner_context::registration(actor(key.generation)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        // drive() has returned this child's unique context loan. Read only
        // that retained identity, before retire_child can change its state.
        // Never use the outer worker's unrelated parent Context or query VM.
        let context = (!CUSTODY.closed() && group.has_child()
            && group.child.actor.id == key.id && group.child.actor.generation == key.generation)
            .then(|| child_failure_context(&group.child_context, 0));
        child_failure::dispatch(owner, context, reserved, cost, finished, settled.is_ok(),
            settled.err().map_or(0, |error| error as u64), continued, entered, started, window);
    });
}

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
pub(in super::super) fn retire_child(key: ObjectKey, code: i32) {
    let epoch = key.generation;
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        // Closing transfers all finalization to the parent. Check under the
        // metadata guard: the child's context loan can already be returned
        // while its scheduler settlement races the parent's final drain.
        if CUSTODY.closed() || !group.has_child() {
            return;
        }
        group.runtime_select(1, 0);
        group.retire_child(code);
        group.runtime_select(0, 0);
    });
}

pub(in super::super) fn retire(epoch: u64) {
    #[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
    {
        legacy_retirement::request_owner_retirement(epoch);
        // No Group borrow, owner activation, dispatch or context loan crosses
        // this wait. The preallocated finalizer owns the original obligations.
        while !retirement_settled(epoch) { poll_later(); }
        return;
    }
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    if !fork_retirement::claim_owner_drain(epoch) {
        while !retirement_settled(epoch) { poll_later(); }
        return;
    }
    #[cfg(feature = "v0303-group-arena-trial")]
    {
        request_retirement(epoch);
        // This worker owns no dispatch or Context loan now. Keep its fixed
        // parent root and stopped Context until CPU0's paid drain settles.
        while !retirement_settled(epoch) { poll_later(); }
        return;
    }
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    {
    CUSTODY.close();
    while CUSTODY.outstanding() != 0 {
        poll_later();
    }
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        group.runtime_select(0, 0);
        group.retire();
    });
    REPORT[7].store(CUSTODY.outstanding(), Ordering::Release);
    }
}

#[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
pub(in super::super) fn root_retirement_complete(task: ObjectKey) -> bool {
    fork_retirement::root_retirement_complete(task)
}

#[cfg(feature = "v0303-group-arena-trial")]
pub(in super::super) fn root_retirement_complete(task: ObjectKey) -> bool {
    if !CUSTODY.closed() || CUSTODY.outstanding() != 0 { return false; }
    let Ok(token) = owner_context::registration(actor(task.generation)) else { return false; };
    let Ok(_active) = owner_context::activate(token) else { return false; };
    finish(|group| group.runtime_root_retired(task))
}

pub(in super::super) fn retirement_complete(epoch: u64) {
    #[cfg(feature = "v0303-group-arena-trial")]
    { let _ = epoch; return; }
    #[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
    {
        legacy_retirement::acknowledge_worker_tail(epoch);
        // The original root/Context/D01 tail is now returned. Terminal record
        // publication and its own debit belong to CPU0's retained finalizer.
        // No Group metadata or owner activation crosses this worker wait.
        while !legacy_retirement::retirement_published(epoch) { poll_later(); }
        return;
    }
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    {
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    if retirement_requested(epoch) {
        if !retirement_settled(epoch) { fatal(BUSINESS_FAULT); }
        finish(|group| {
            group.runtime_fork_publish_retirement();
            group.finish_linux_retirement();
        });
        return;
    }
    fork_retirement::finish_owner_drain(epoch);
    finish(|group| group.finish_linux_retirement());
    }
}

/// Group retirement has released its foreground before the worker clears
/// the fixed parent root. Reacquire that exact registered owner only for
/// this final clear; scheduler removal remains outside this scope.
pub(in super::super) fn clear_parent_root(holder: Identity, tables: fixed_tables::Root) {
    #[cfg(all(not(feature = "v0303-group-arena-trial"), any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial")))]
    {
        let task = ObjectKey { id: holder.id, generation: holder.generation };
        if !root_retirement_complete(task) { fatal(BUSINESS_FAULT); }
        let _ = tables;
        return;
    }
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    if retirement_requested(holder.generation) {
        let task = ObjectKey { id: holder.id, generation: holder.generation };
        if !root_retirement_complete(task) { fatal(BUSINESS_FAULT); }
        return;
    }
    let token = owner_context::registration(holder).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    #[cfg(feature = "v0303-group-arena-trial")]
    {
        finish(|group| {
            if group.owner.tables.is_some() {
                clear_fixed_root(tables);
                group.owner.tables = None;
            }
        });
        return;
    }
    #[cfg(not(feature = "v0303-group-arena-trial"))]
    clear_fixed_root(tables);
}

impl Group {
    pub(super) fn parallel_fault(&mut self, context: &user::Context, captured_root: u64) -> bool {
        #[cfg(feature = "v0303-group-arena-trial")]
        let index = self.runtime_current_context_key().map(|key| key.slot()).unwrap_or(CONTEXT_SLOTS);
        #[cfg(not(feature = "v0303-group-arena-trial"))]
        let index = usize::from(self.runtime_current_actor() != self.owner.actor);
        if index >= self.parallel_faults.len() || !self.runtime_authenticate(captured_root) {
            return false;
        }
        if self.parallel_faults[index].is_some_and(|root| root != captured_root) {
            return false;
        }
        self.parallel_faults[index] = Some(captured_root);
        self.resume_parallel_fault(context) != Some(RunState::Exited)
    }

    /// The context loan, or its stored child context between dispatches, owns
    /// the original faulting instruction until every peer's stop is captured.
    /// Do not re-enter a faulting context through an outstanding stop gate.
    fn resume_parallel_fault(&mut self, context: &user::Context) -> Option<RunState> {
        #[cfg(feature = "v0303-group-arena-trial")]
        let index = self.runtime_current_context_key().map(|key| key.slot()).unwrap_or(CONTEXT_SLOTS);
        #[cfg(not(feature = "v0303-group-arena-trial"))]
        let index = usize::from(self.runtime_current_actor() != self.owner.actor);
        let root = self.parallel_faults.get(index).copied().flatten()?;
        if !self.runtime_authenticate(root) {
            return Some(RunState::Exited);
        }
        let space = self.runtime_current_space();
        let Some(as_key) = self.vm.key_for_space(space).ok() else {
            return Some(RunState::Exited);
        };
        // The original fault and exact AS incarnation retain the stop request.
        // A pending syscall has independent custody; do not lose this fault
        // just because another metadata caller temporarily owns the window.
        let result = self.vm.with_space(as_key, |view| {
            if !view.jit_allows_entry(space.actor) { return Err(Errno::Again); }
            match view.mutation_stop()? {
                true => (),
                false => return Err(Errno::Again),
            }
            let handled = view.fault(space, context);
            view.mutation_resume()?;
            Ok(handled)
        });
        let handled = match result {
            Ok(handled) => handled,
            Err(Errno::Again) => return Some(RunState::Runnable),
            Err(_) => false,
        };
        self.parallel_faults[index] = None;
        if handled {
            #[cfg(feature = "v0303-group-arena-trial")]
            self.runtime_linux_mut().fault();
            #[cfg(not(feature = "v0303-group-arena-trial"))]
            if index == 0 || self.runtime_child_shared() { self.linux.fault(); }
            return Some(RunState::Runnable);
        }
        #[cfg(feature = "v0303-native-fork-vm-trial")]
        if index != 0 || cfg!(feature = "v0303-group-arena-trial") {
            return Some(self.runtime_queue_child_exit(139));
        }
        Some(RunState::Exited)
    }
}

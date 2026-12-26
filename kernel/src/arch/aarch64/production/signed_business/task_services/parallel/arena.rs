//! A ContextKey owns each stopped context. Group metadata is never borrowed
//! across EL0 entry, and slot reuse never authorizes a stale dispatch.
use super::*;
use super::super::native_runtime::{ContextKey, RuntimeError};

// One boot-bound request owns the closed Group until its physical retirement
// proof and the CPU0 Recovery settlement both complete. No failed business
// CPU can manufacture another dispatch or erase this responsibility.
static RETIREMENT: AtomicU64 = AtomicU64::new(0);
pub(super) const METADATA_BYTES: usize = core::mem::size_of::<AtomicU64>();
const REQUESTED: u64 = 1;
const DRAINED: u64 = 2;
const SETTLED: u64 = 3;

pub(in super::super::super) fn request_retirement(epoch: u64) {
    if epoch == 0 || epoch > u64::MAX >> 2 || !prepared(epoch) { fatal(BUSINESS_FAULT); }
    // Publish conservative failure before Requested becomes observable. The
    // report's first nonzero outcome survives a concurrent normal close.
    super::super::linux_process::retain_arena_exit_error(125);
    CUSTODY.close();
    let request = epoch << 2 | REQUESTED;
    if let Err(old) = RETIREMENT.compare_exchange(0, request, Ordering::AcqRel, Ordering::Acquire) {
        if old >> 2 != epoch || old & 3 == 0 { fatal(BUSINESS_FAULT); }
    }
}

pub(in super::super::super) fn retirement_requested(epoch: u64) -> bool {
    let state = RETIREMENT.load(Ordering::Acquire);
    epoch != 0 && state >> 2 == epoch && state & 3 != 0
}

pub(in super::super::super) fn retirement_settled(epoch: u64) -> bool {
    epoch != 0 && RETIREMENT.load(Ordering::Acquire) == epoch << 2 | SETTLED
}

pub(in super::super::super) fn recovery_pending(epoch: u64) -> bool {
    retirement_requested(epoch) && !retirement_settled(epoch)
}

/// CPU0 calls once under an existing prepaid Recovery turn. Gate/D01 drain is
/// checked again with Group metadata held; no wait or ordinary dispatch is
/// needed to obtain this independent cleanup authority.
pub(in super::super::super) fn recover_retirement(
    epoch: u64, deadline: u64, ready: &mut dyn FnMut() -> Result<bool, SvcError>,
) -> Result<bool, SvcError> {
    if cpu::registered_slot() != Some(0) || !prepared(epoch) { return Err(SvcError::Unauthorized); }
    if !recovery_pending(epoch) { return Ok(false); }
    let token = owner_context::registration(actor(epoch))?;
    let _active = owner_context::activate(token)?;
    access(|group| {
        if !CUSTODY.closed() || CUSTODY.outstanding() != 0 || !ready()? { return Ok(false); }
        if now_ns() >= deadline { return Err(SvcError::Busy); }
        let request = epoch << 2 | REQUESTED;
        let drained = epoch << 2 | DRAINED;
        if RETIREMENT.load(Ordering::Acquire) == drained { return Ok(true); }
        if group.runtime_arena_shutdown_step(125, deadline)
            && group.runtime_root_retired(thread(GROUP_CPU, epoch))
        {
            RETIREMENT.compare_exchange(request, drained, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| SvcError::Stale)?;
            REPORT[7].store(CUSTODY.outstanding(), Ordering::Release);
            Ok(true)
        } else { Ok(false) }
    }).unwrap_or(Err(SvcError::Busy))
}

/// Publish the already checked retirement proof only after the grant that
/// performed it really settled. Failed settlement leaves custody closed.
pub(in super::super::super) fn complete_retirement(epoch: u64) {
    if cpu::registered_slot() != Some(0) { fatal(BUSINESS_FAULT); }
    RETIREMENT.compare_exchange(epoch << 2 | DRAINED, epoch << 2 | SETTLED,
        Ordering::AcqRel, Ordering::Acquire).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
}

fn service_errno(error: SvcError) -> Errno {
    match error {
        SvcError::Busy => Errno::Again,
        SvcError::Stale => Errno::Stale,
        SvcError::Unauthorized => Errno::Auth,
        _ => Errno::Fault,
    }
}

pub(in super::super::super) fn wake(epoch: u64) {
    if !prepared(epoch) || CUSTODY.closed() { return; }
    let Ok(token) = owner_context::registration(actor(epoch)) else { return; };
    let Ok(_active) = owner_context::activate(token) else { return; };
    let _ = access(|group| {
        if CUSTODY.closed() { return; }
        // Only the selected process's protected continuations may request
        // a wake here. Do not infer a parent wake from a child request.
        let mut batch = cyxia_prototype::domains::tasks::compute_result_v040::RetainedWakeBatch::default();
        group.runtime_arena_wake(|key| {
            batch.retain(key).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        });
        if !CUSTODY.closed() {
            group.publish_wakes(batch);
        }
    });
}

pub(in super::super::super) fn drive(
    slot: usize, object: ObjectKey, _parent: &mut user::Context,
    _sleeping: &mut Option<u64>, exec: signed_exec_trap::Execution,
    deadline: u64, deadline_ns: u64,
) -> Turn {
    if !owns(object) || cpu::registered_slot() != Some(slot) { fatal(BUSINESS_FAULT); }
    let Some(Some(key)) = access(|group| group.runtime_context_key(object)) else {
        return Turn::pending();
    };
    let Some(_loan) = CUSTODY.try_context(key.slot()) else { return Turn::pending(); };
    let Some(Ok(mut context)) = access(|group| group.runtime_take_context(key)) else {
        return Turn::pending();
    };
    let turn = drive_context(slot, key, object.generation, &mut context, exec, deadline, deadline_ns);
    finish(|group| {
        group.runtime_observe_arena_progress(key,&context);
        let returned = core::mem::replace(&mut context, user::Context::empty());
        if let Err((retained, _)) = group.runtime_return_context(key, returned) {
            context = retained;
            fatal(BUSINESS_FAULT);
        }
        group.runtime_clear_selection();
    });
    turn
}

enum Prepared {
    Complete(Turn),
    Enter { space: Space, tables: RootProvenance, registration: owner_context::Registration },
}

fn drive_context(
    slot: usize, key: ContextKey, epoch: u64, context: &mut user::Context,
    exec: signed_exec_trap::Execution, deadline: u64, deadline_ns: u64,
) -> Turn {
    let root_registration = owner_context::registration(actor(epoch))
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let prepared = {
        let _active = owner_context::activate(root_registration).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        access(|group| {
            if group.runtime_select_key(key, core::ptr::from_ref(context) as usize).is_err()
                || CUSTODY.closed() { return Prepared::Complete(Turn::pending()); }
            // Closing contexts must resume with their retained finalizer, not
            // a fresh public activation of the closing address space.
            if let Some(state) = group.runtime_prepare_context(key, context, deadline_ns) {
                return Prepared::Complete(Turn::complete(key.slot(), state, context.regs[0] as i32, false, true));
            }
            if let Some(state) = group.resume_parallel_fault(context) {
                return Prepared::Complete(Turn::complete(key.slot(), state, context.regs[0] as i32, false, true));
            }
            let space = group.runtime_context_space(key).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            let as_key = group.vm.key_for_space(space).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            let tables = space.tables.unwrap_or_else(|| fatal(BUSINESS_FAULT));
            let registration = group.vm.registration(as_key).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            if !is_live_epoch(epoch) || now_ns() >= deadline_ns { return Prepared::Complete(Turn::pending()); }
            let validated = owner_context::with_registration(registration, || {
                match tables {
                    RootProvenance::Fixed(root) => with_static_table_ledger(|ledger| root.validate_for_enter(ledger)),
                    RootProvenance::Managed(root) => super::super::super::super::frames::with_business_ledger(|ledger| root.validate_for_enter(ledger)),
                }
            });
            match validated {
                Ok(Ok(())) => (),
                Ok(Err(SvcError::Busy)) | Err(SvcError::Busy) => return Prepared::Complete(Turn::pending()),
                _ => fatal(BUSINESS_FAULT),
            }
            let observed = owner_context::with_registration(registration, || -> Result<(), Errno> {
                let (_, cpu, generation) = owner_context::authorize(space.actor).map_err(service_errno)?;
                group.vm.with_execution(as_key, |view| {
                    if !view.jit_allows_entry(space.actor) { return Err(Errno::Again); }
                    view.observe_enter(cpu, generation).map_err(service_errno)
                })
            });
            match observed {
                Ok(Ok(())) => (),
                Ok(Err(Errno::Again)) | Err(SvcError::Busy) => return Prepared::Complete(Turn::pending()),
                _ => fatal(BUSINESS_FAULT),
            }
            Prepared::Enter { space, tables, registration }
        })
    };
    let Some(prepared) = prepared else { return Turn::pending(); };
    let (space, tables, registration) = match prepared {
        Prepared::Complete(turn) => return turn,
        Prepared::Enter { space, tables, registration } => (space, tables, registration),
    };
    let active = owner_context::activate(registration).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let stopped = enter_detached(slot, context, tables, exec, deadline, true);
    // The exact registry read pin outlives the architectural return and its
    // target-owned ACK. Closing cannot reclaim this root in that interval.
    finish(|group| {
        group.runtime_select_key(key, core::ptr::from_ref(context) as usize).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        let observed = (|| -> Result<(), Errno> {
            let (binding, cpu, generation) = owner_context::authorize(space.actor).map_err(service_errno)?;
            let as_key = group.vm.key_for_space(space)?;
            group.vm.with_execution(as_key, |view| view.observe_stopped(cpu, generation).map_err(service_errno))?;
            stop_requests::returned(binding, generation, stopped.root_asid).map_err(service_errno)
        })();
        observed.unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        REPORT[5].fetch_or(1u64 << slot, Ordering::Release);
    });
    drop(active);
    let _active = owner_context::activate(root_registration).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        group.runtime_select_key(key, core::ptr::from_ref(context) as usize).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        group.runtime_complete_context(key, context, stopped.event, stopped.root_asid, deadline_ns)
    })
}

pub(in super::super::super) fn observe(object: ObjectKey, reserved: u64, cost: u64, finished: u64, ok: bool, continued: bool) {
    let token = owner_context::registration(actor(object.generation)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        if let Some(key) = group.runtime_context_key(object) {
            if group.runtime_select_key(key, 0).is_ok() {
                group.runtime_linux_mut().observe_dispatch(reserved, cost, finished, ok, [0, cost, u64::from(continued)]);
            }
        }
        group.runtime_clear_selection();
    });
    application_observation::sample_retirement_cpu(object.generation);
}

pub(in super::super::super) fn retire_child(object: ObjectKey, code: i32) {
    let token = owner_context::registration(actor(object.generation)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        if let Some(key) = group.runtime_context_key(object) {
            match group.runtime_retire_context(key, code) {
                Ok(_) | Err(RuntimeError::Retained | RuntimeError::Rejected(-11)) => (),
                Err(_) => fatal(BUSINESS_FAULT),
            }
        }
        group.runtime_clear_selection();
    });
}

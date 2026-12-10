//! A ContextKey owns each stopped context. Group metadata is never borrowed
//! across EL0 entry, and slot reuse never authorizes a stale dispatch.
use super::*;
use super::super::native_runtime::{ContextKey, RuntimeError};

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
        if !CUSTODY.closed() { group.runtime_arena_wake(); }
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
                group.vm.with_space(as_key, |view| {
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
            group.runtime_vm_call(space, |view| view.observe_stopped(cpu, generation).map_err(service_errno))?;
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

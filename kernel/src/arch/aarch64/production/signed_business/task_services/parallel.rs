//! D01 dispatch with short Group borrows and independently owned EL0 contexts.
//! No reference to Group, Runtime or Vm crosses `enter_detached`.
use super::group_custody::Custody;
use super::*;

static CUSTODY: Custody = Custody::new();
static ENTERED: AtomicU64 = AtomicU64::new(0);
#[used]
#[unsafe(export_name = "V0303_NATIVE_PARALLEL_REPORT")]
static REPORT: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
pub(in super::super) const METADATA_BYTES: usize = core::mem::size_of::<Custody>()
    + core::mem::size_of::<AtomicU64>()
    + core::mem::size_of_val(&REPORT)
    + core::mem::size_of::<[Option<u64>; 2]>();

fn actor(epoch: u64) -> Identity {
    let key = thread(GROUP_CPU, epoch);
    Identity {
        id: key.id,
        generation: key.generation,
    }
}

pub(in super::super) fn owns(key: ObjectKey) -> bool {
    prepared(key.generation)
        && (key == thread(GROUP_CPU, key.generation)
            || is_child(Identity {
                id: key.id,
                generation: key.generation,
            }))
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
        if index == 0 && state == RunState::Exited {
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

enum Preparation {
    Complete(Turn),
    Enter {
        tables: fixed_tables::Root,
        shared: bool,
        registration: owner_context::Registration,
        tracked: bool,
    },
}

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
    let Some(mut context) =
        access(|group| core::mem::replace(&mut group.child_context, user::Context::empty()))
    else {
        return Turn::pending();
    };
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
    finish(|group| {
        group.child_context = core::mem::replace(&mut context, user::Context::empty());
        group.runtime_select(0, 0);
    });
    turn
}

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
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let prepared = {
        let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        access(|group| {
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
                let child = group
                    .vm
                    .fork_registration()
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
                match group.observe_owner_enter(tables, context) {
                    Ok(()) => (),
                    Err(SvcError::Busy) => return Preparation::Complete(Turn::pending()),
                    Err(_) => fatal(BUSINESS_FAULT),
                }
            } else {
                #[cfg(not(feature = "v0303-native-fork-vm-trial"))]
                if slot != tables.slot() {
                    fatal(BUSINESS_FAULT);
                }
                #[cfg(feature = "v0303-native-fork-vm-trial")]
                if let Some(child) = group.vm.fork_registration() {
                    let result = owner_context::with_registration(child, || {
                        let (_, cpu, generation) = owner_context::authorize(group.child.actor)?;
                        group.vm.fork_observe_enter(cpu, generation)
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
                group.vm.fork_observe_stopped(cpu, generation)?;
                stop_requests::returned(binding, generation, stopped.root_asid)
            })
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT))
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
            REPORT[5].fetch_or(1u64 << slot, Ordering::Release);
        }
        if CUSTODY.closed() {
            return Turn {
                entered: true,
                ..Turn::pending()
            };
        }
        if index != 0 {
            return group.runtime_complete_child(
                context,
                stopped.event,
                stopped.root_asid,
                deadline_ns,
            );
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
    tables: fixed_tables::Root,
    exec: signed_exec_trap::Execution,
    deadline: u64,
    tracked: bool,
) -> Stopped {
    if cpu::registered_slot() != Some(slot) || !crate::machine::table_window::closed() {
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
    let captured = stopped.swap(0, Ordering::AcqRel);
    if active.swap(0, Ordering::AcqRel) != 0 || context.kind == 0 || captured != root_asid {
        fatal(BUSINESS_FAULT);
    }
    Stopped {
        event: exec.handle_return(context),
        root_asid: captured,
    }
}

pub(in super::super) fn observe(
    epoch: u64,
    reserved: u64,
    cost: u64,
    finished: u64,
    ok: bool,
    continued: bool,
) {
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
}

pub(in super::super) fn retire_child(epoch: u64, code: i32) {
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

pub(in super::super) fn retirement_complete(epoch: u64) {
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| group.finish_linux_retirement());
}

/// Group retirement has released its foreground before the worker clears
/// the fixed parent root. Reacquire that exact registered owner only for
/// this final clear; scheduler removal remains outside this scope.
pub(in super::super) fn clear_parent_root(holder: Identity, tables: fixed_tables::Root) {
    let token = owner_context::registration(holder).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    clear_fixed_root(tables);
}

impl Group {
    pub(super) fn parallel_fault(&mut self, context: &user::Context, captured_root: u64) -> bool {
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
        let index = usize::from(self.runtime_current_actor() != self.owner.actor);
        let root = self.parallel_faults.get(index).copied().flatten()?;
        if !self.runtime_authenticate(root) {
            return Some(RunState::Exited);
        }
        let shared = index == 0 || self.runtime_child_shared();
        if !shared {
            self.parallel_faults[index] = None;
            #[cfg(feature = "v0303-native-fork-vm-trial")]
            if let Some(registration) = self.vm.fork_registration() {
                let handled = owner_context::with_registration(registration, || {
                    self.vm.fault(self.child, context)
                })
                .unwrap_or(false);
                return Some(if handled {
                    RunState::Runnable
                } else {
                    self.runtime_queue_child_exit(139)
                });
            }
            return Some(RunState::Exited);
        }
        // Process::pending also retains an unaccepted syscall waiting for
        // this fault's stop. Blocking its owner on that waiter would deadlock.
        // mutation_stop below checks the VM's actual pending_vm_stop custody;
        // an accepted Linux mutation still excludes this fault until complete.
        if !self.vm.jit_allows_entry(self.runtime_current_actor()) {
            return Some(RunState::Runnable);
        }
        match self.vm.mutation_stop() {
            Ok(true) => (),
            Ok(false) | Err(Errno::Again) => return Some(RunState::Runnable),
            Err(_) => return Some(RunState::Exited),
        }
        let handled = self.vm.fault(self.owner, context);
        match self.vm.mutation_resume() {
            Ok(()) => (),
            Err(Errno::Again) => return Some(RunState::Runnable),
            Err(_) => return Some(RunState::Exited),
        }
        self.parallel_faults[index] = None;
        if handled {
            self.linux.fault();
        }
        Some(if handled {
            RunState::Runnable
        } else {
            RunState::Exited
        })
    }
}

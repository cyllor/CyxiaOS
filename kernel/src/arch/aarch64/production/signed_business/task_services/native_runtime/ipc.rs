//! Opt-in local stream calls for the signed three-process arena. Every call
//! runs under the Group foreground and exact stopped root. The receiver owns
//! an ordinary FD only after the checked user copy. No dynamic SDK FD, file
//! grant or process identifier is interpreted as local IPC authority.
use super::*;
use cyxia_posix::native_process::ipc::UserMemory;

// The guest judge reads these counters only after physical retirement.
// Rights consumed include truncation, so the guest must also prove it used
// the received OFD and that the original endpoint was absent at entry.
#[used]
#[unsafe(export_name = "V0303_NATIVE_IPC_REPORT")]
static IPC_REPORT: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub(super) const PAGE_SLOT: u32 = 4;
// First forced closure only. This diagnostic never feeds settlement,
// dispatch, authorization or retirement. Zero is empty, MAX is incomplete.
#[used]
#[unsafe(export_name = "V0303_NATIVE_IPC_FIRST_STOP")]
static FIRST_STOP: [AtomicU64; 20] = [const { AtomicU64::new(0) }; 20];
pub(super) const REPORT_BYTES: usize =
    core::mem::size_of_val(&IPC_REPORT) + core::mem::size_of_val(&FIRST_STOP);

fn first_stop(fields: [u64; 19]) {
    if FIRST_STOP[0]
        .compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    for (word, value) in FIRST_STOP[1..].iter().zip(fields) {
        word.store(value, Ordering::Relaxed);
    }
    FIRST_STOP[0].store(0x4359584950533031, Ordering::Release);
}

pub(in super::super::super) fn settlement_failed(
    dispatch: cyxia_prototype::domains::tasks::Dispatch,
    error: cyxia_prototype::domains::Error,
    cost: u64,
    finished: u64,
    deadline: u64,
    turn: &parallel::Turn,
) {
    first_stop([
        1,
        1,
        u64::from(dispatch.cpu),
        dispatch.thread.id,
        dispatch.thread.generation,
        dispatch.sequence,
        dispatch.window,
        dispatch.reserved_ns,
        dispatch.started_ns,
        deadline,
        finished,
        cost,
        turn.state as u64,
        u64::from(turn.entered),
        u64::from(turn.continued),
        error as u64,
        0,
        0,
        0,
    ]);
}

pub(in super::super::super) fn worker_retired(
    slot: usize,
    task: ObjectKey,
    context: &user::Context,
) {
    first_stop([
        1,
        2,
        slot as u64,
        task.id,
        task.generation,
        0,
        0,
        0,
        0,
        0,
        now_ns(),
        0,
        0,
        0,
        0,
        0,
        context.regs[8],
        context.esr,
        context.pc,
    ]);
}

pub(super) fn renderer_pair_denied() {
    IPC_REPORT[10].fetch_add(1, Ordering::Release);
}

fn observe(role: u8, nr: u64, before: usize, after: usize) {
    let index = match nr {
        199 => 2,
        211 => 3,
        212 => 4,
        73 => 5,
        _ => return,
    };
    IPC_REPORT[index].fetch_add(1, Ordering::Release);
    IPC_REPORT[6].fetch_add(after.saturating_sub(before) as u64, Ordering::Release);
    IPC_REPORT[7].fetch_add(before.saturating_sub(after) as u64, Ordering::Release);
    if nr == 211 || nr == 212 {
        IPC_REPORT[if nr == 211 { 8 } else { 9 }].fetch_or(1 << role, Ordering::Release);
    }
    IPC_REPORT[1].store(2, Ordering::Release);
    IPC_REPORT[0].store(0x4359584950433031, Ordering::Release);
}

// The stopped caller retains the exact arguments before acceptance.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Input {
    key: ContextKey,
    session: u64,
    root: u64,
    pc: u64,
    nr: u64,
    args: [u64; 6],
}

#[derive(Default)]
struct CopyProgress {
    writing: core::cell::Cell<bool>,
    input_busy: core::cell::Cell<bool>,
}
impl CopyProgress {
    fn error(&self, error: Errno) -> PosixError {
        match error {
            Errno::Again | Errno::Busy | Errno::Budget => {
                if !self.writing.get() {
                    self.input_busy.set(true);
                }
                PosixError::Again
            }
            _ => PosixError::Fault,
        }
    }
    fn can_resume(&self) -> bool {
        self.input_busy.get() && !self.writing.get()
    }
}

struct StoppedSpace<'a, 'b> {
    copy: &'a CopyProgress,
    space: Space,
    view: &'a vm::Vm<'b>,
}

impl UserMemory for StoppedSpace<'_, '_> {
    fn read(&self, address: u64, bytes: &mut [u8]) -> Result<(), PosixError> {
        copy_in(self.space, self.view, address, bytes).map_err(|e| self.copy.error(e))
    }

    fn writable(&self, address: u64, count: usize) -> Result<(), PosixError> {
        visit_span(
            self.space,
            Some(self.view),
            address,
            count as u64,
            true,
            |_, _, _| Ok(()),
        )
        .map_err(|e| self.copy.error(e))
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<(), PosixError> {
        // Never restart decoding a message after starting publication.
        self.copy.writing.set(true);
        copy_out(self.space, Some(self.view), address, bytes).map_err(|e| self.copy.error(e))
    }
}

impl Group {
    pub(super) fn runtime_socket_io(&self, fd: u64) -> bool {
        // A blocked pipe syscall owns a lease even if its integer was reused.
        self.runtime_arena()
            && self.runtime.contexts[self.runtime.current]
                .pipe_operation
                .is_none()
            && i32::try_from(fd).ok().is_some_and(|fd| {
                self.runtime.processes[self.runtime_table()]
                    .descriptors
                    .as_ref()
                    .is_some_and(|descriptors| descriptors.is_socket(fd) == Ok(true))
            })
    }

    pub(super) fn runtime_ipc_call(&mut self, context: &mut user::Context, root: u64) -> RunState {
        let Some(key) = self.runtime_current_context_key() else {
            return self.runtime_queue_child_exit(125);
        };
        let index = self.runtime.current;
        let input = Input {
            key,
            session: self.runtime_session_id(),
            root,
            pc: context.pc,
            nr: context.regs[8],
            args: context.regs[..6].try_into().unwrap(),
        };
        if !self.runtime_authenticate(root)
            || self.runtime.contexts[index]
                .ipc_input
                .take()
                .is_some_and(|p| p != input)
        {
            return self.runtime_queue_child_exit(125);
        }
        let copy = CopyProgress::default();
        match self.runtime_local_ipc(&context.regs, &copy) {
            Err(RuntimeError::Rejected(-11)) if copy.can_resume() => {
                self.runtime.contexts[index].ipc_input = Some(input);
                return RunState::Runnable;
            }
            Err(RuntimeError::Retained) => {
                self.runtime.contexts[index].retained = true;
                return RunState::Blocked;
            }
            Err(RuntimeError::Rejected(e)) => context.regs[0] = e as u64,
            Ok(n) => context.regs[0] = n as u64,
        }
        RunState::Runnable
    }

    fn runtime_local_ipc(
        &mut self,
        regs: &[u64; 31],
        copy: &CopyProgress,
    ) -> Result<i64, RuntimeError> {
        if !self.runtime_arena() {
            return Err(RuntimeError::Rejected(-38));
        }
        let sandbox = self.runtime_sandbox();
        if sandbox.role > 2
            || sandbox.role != self.runtime_role()
            || !sandbox.allows(regs[8])
            || !is_live_epoch(sandbox.subject.generation)
            || recovery::audit_degraded()
        {
            return Err(RuntimeError::Rejected(-13));
        }
        let space = self.runtime_current_space();
        let key = self.vm.key_for_space(space)?;
        let table = self.runtime_table();
        let descriptors = self.runtime.processes[table]
            .descriptors
            .as_mut()
            .ok_or(RuntimeError::Retained)?;
        let pipes = &mut self.runtime.pipes;
        let before = descriptors.queued_rights();
        let result = self.vm.with_space(key, |view| {
            Ok(descriptors.local_ipc(pipes, &StoppedSpace { space, view, copy }, regs))
        })?;
        if result.is_ok() {
            observe(sandbox.role, regs[8], before, descriptors.queued_rights());
        }
        match result {
            // An inconsistent backend teardown must never authorize a retry
            // or resume the actor as if its reference debt had disappeared.
            Err(PosixError::Io) => Err(RuntimeError::Retained),
            other => other.map_err(Into::into),
        }
    }
}

impl Group {
    fn ipc_root_live(&self) -> bool {
        let process = &self.runtime.processes[0];
        let owner = self.owner;
        process.record.phase() == arena::Phase::Live
            && process.record.actor() == owner.actor
            && process.record.space() == Some(self.vm.root_key())
            && process.sandbox.is_some_and(|p| {
                p.role == 0
                    && p.memory_owner
                    && p.authentic(
                        self.runtime_profile(),
                        owner.actor,
                        owner.root() | u64::from(owner.asid) << 48,
                    )
            })
    }

    /// The normal unpublished import gate remains mandatory. An inherited
    /// socket with a still-queued Browser page gives the renderer VM one
    /// borrowed Share, never a user-visible mapping or an FD. No Zygote
    /// mapping is created. All switches of owner registration are sequential.
    pub(super) fn runtime_stage_ipc_page(
        &mut self,
        request: u64,
        process: ProcessKey,
        destination: vm::AddressSpaceKey,
        prepared: &owner_context::PreparedRegistration,
    ) -> Result<(), RuntimeError> {
        let issuer = self.owner.actor;
        let space = self.vm.space(destination).inspect_err(|e| {
            self.runtime_admission_diagnostic(request, 0x230, 3, *e as i32 as i64 as u64)
        })?;
        if !self.runtime_arena()
            || self.runtime_role() != 1
            || !self.ipc_root_live()
            || recovery::audit_degraded()
            || issuer.generation != space.actor.generation
        {
            self.runtime_admission_diagnostic(request, 0x231, 4, SvcError::Unauthorized as u64);
            return Err(RuntimeError::Rejected(-13));
        }
        let profile = self.runtime_profile();
        let row = &mut self.runtime.processes[process.slot()];
        if !row.record.matches(process)
            || row.record.phase() != arena::Phase::Prepared
            || row.record.space() != Some(destination)
            || row.record.actor() != space.actor
            || !row.sandbox.is_some_and(|sandbox| {
                sandbox.role == 2
                    && sandbox.memory_owner
                    && !sandbox.may_derive
                    && sandbox.authentic(
                        profile,
                        space.actor,
                        space.root() | u64::from(space.asid) << 48,
                    )
            })
        {
            self.runtime_admission_diagnostic(request, 0x232, 4, SvcError::Unauthorized as u64);
            return Err(RuntimeError::Rejected(-13));
        }
        if !row
            .descriptors
            .as_mut()
            .ok_or(RuntimeError::Retained)?
            .authorize_page_receiver(issuer.id as u32, issuer.generation)
            .inspect_err(|e| self.runtime_admission_diagnostic(request, 0x233, 5, *e as u64))?
        {
            return Ok(());
        }
        let object = Identity {
            id: 0x564d_0004,
            generation: issuer.generation,
        };
        let page = self
            .vm
            .with_space(self.vm.root_key(), |vm| {
                Ok(vm.export_ipc_page(PAGE_SLOT, object, issuer))
            })
            .inspect_err(|e| {
                self.runtime_admission_diagnostic(request, 0x234, 3, *e as i32 as i64 as u64)
            })?
            .inspect_err(|e| self.runtime_admission_diagnostic(request, 0x235, 4, *e as u64))
            .map_err(|_| RuntimeError::Rejected(-13))?;
        owner_context::with_prepared(prepared, || {
            self.vm
                .with_space(destination, |vm| Ok(vm.import_ipc_page(PAGE_SLOT, page)))
        })
        .inspect_err(|e| self.runtime_admission_diagnostic(request, 0x236, 4, *e as u64))
        .map_err(|_| RuntimeError::Retained)?
        .inspect_err(|e| {
            self.runtime_admission_diagnostic(request, 0x237, 3, *e as i32 as i64 as u64)
        })?
        .inspect_err(|e| self.runtime_admission_diagnostic(request, 0x238, 4, *e as u64))
        .map_err(|_| RuntimeError::Rejected(-13))?;
        IPC_REPORT[11].fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// A mapping continues to hold its independent VM lease after close.
    /// A later mmap must resolve the current table entry again, even if its
    /// numeric FD equals a pre-staged registry slot. Anonymous calls retain
    /// their ordinary VM decoder and have no access to the staged page.
    pub(super) fn runtime_ipc_mapping(
        &self,
        regs: &[u64; 31],
        root: u64,
    ) -> Result<Option<u32>, i64> {
        if regs[8] != 222 || regs[3] & 0x20 != 0 {
            return Ok(None);
        }
        let sandbox = self.runtime_sandbox();
        if !self.runtime_arena()
            || !self.runtime_authenticate(root)
            || !self.ipc_root_live()
            || !matches!(sandbox.role, 0 | 2)
            || !sandbox.memory_owner
            || sandbox.role != self.runtime_role()
            || recovery::audit_degraded()
            || regs[1] != PAGE as u64
            || !matches!(regs[2], 1 | 3)
            || regs[3] != 1
            || regs[5] != 0
        {
            IPC_REPORT[13].fetch_add(1, Ordering::Release);
            return Err(-13);
        }
        let issuer = self.owner.actor;
        if i32::try_from(regs[4]).ok().and_then(|fd| {
            self.runtime.processes[self.runtime_table()]
                .descriptors
                .as_ref()?
                .shared_page(fd)
                .ok()
        }) != Some((issuer.id as u32, issuer.generation))
        {
            IPC_REPORT[14].fetch_add(1, Ordering::Release);
            return Err(-9);
        }
        IPC_REPORT[12].fetch_or(1 << sandbox.role, Ordering::Release);
        IPC_REPORT[15].fetch_add(1, Ordering::Release);
        Ok(Some(PAGE_SLOT))
    }
}

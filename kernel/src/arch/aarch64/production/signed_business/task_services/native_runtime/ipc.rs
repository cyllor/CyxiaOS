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
static IPC_REPORT: [AtomicU64; 11] = [const { AtomicU64::new(0) }; 11];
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
    IPC_REPORT[1].store(1, Ordering::Release);
    IPC_REPORT[0].store(0x4359584950433031, Ordering::Release);
}

struct StoppedSpace<'a, 'b> {
    space: Space,
    view: &'a vm::Vm<'b>,
}

fn memory_error(error: Errno) -> PosixError {
    match error {
        Errno::Again | Errno::Busy | Errno::Budget => PosixError::Again,
        _ => PosixError::Fault,
    }
}

impl UserMemory for StoppedSpace<'_, '_> {
    fn read(&self, address: u64, bytes: &mut [u8]) -> Result<(), PosixError> {
        copy_in(self.space, self.view, address, bytes).map_err(memory_error)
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
        .map_err(memory_error)
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<(), PosixError> {
        copy_out(self.space, Some(self.view), address, bytes).map_err(memory_error)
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

    pub(super) fn runtime_local_ipc(&mut self, regs: &[u64; 31]) -> Result<i64, RuntimeError> {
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
            Ok(descriptors.local_ipc(pipes, &StoppedSpace { space, view }, regs))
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

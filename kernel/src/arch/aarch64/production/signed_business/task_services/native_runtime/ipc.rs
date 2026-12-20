//! Opt-in local streams for signed arena processes or dynamic threads. Every call
//! runs under the Group foreground and exact stopped root. The receiver owns
//! an ordinary FD only after the checked user copy. No dynamic SDK FD, file
//! grant or process identifier is interpreted as local IPC authority.
use super::*;
use cyxia_posix::native_process::epoll::Epoll;
use cyxia_posix::native_process::ipc::{Poll, UserMemory};

// One continuation slot owns either kind of wait. Long-lived subscriptions
// remain with the original OFD owner after an individual wait is delivered.
pub(super) enum Pending<'a> {
    Poll(Poll),
    Epoll(Epoll<'a>),
}

impl<'a> Pending<'a> {
    fn retains_epoll(&self, identity: Option<u64>) -> bool {
        matches!(self, Self::Epoll(wait) if identity.is_some() && wait.identity() == identity)
    }

    fn finish(&mut self, descriptors: Option<&Descriptors<'_>>) -> Result<(), PosixError> {
        match self {
            Self::Poll(_) => Ok(()),
            Self::Epoll(wait) => wait.finish(descriptors.ok_or(PosixError::Badf)?),
        }
    }

    fn capture(
        descriptors: &Descriptors<'a>,
        memory: &impl UserMemory,
        regs: &[u64; 31],
        now: u64,
    ) -> Result<Self, PosixError> {
        match regs[8] {
            73 => Poll::capture(descriptors, memory, regs, now).map(Self::Poll),
            22 => Epoll::capture(descriptors, memory, regs, now).map(Self::Epoll),
            _ => Err(PosixError::Nosys),
        }
    }

    fn ready(
        &self,
        descriptors: &Descriptors<'_>,
        pipes: &Pipes,
        now: u64,
    ) -> Result<bool, PosixError> {
        match self {
            Self::Poll(wait) => wait.ready(descriptors, pipes, now),
            Self::Epoll(wait) => wait.ready(descriptors, pipes, now),
        }
    }

    fn publish(
        &self,
        descriptors: &mut Descriptors<'_>,
        pipes: &Pipes,
        memory: &impl UserMemory,
        now: u64,
    ) -> Result<Option<i64>, PosixError> {
        match self {
            Self::Poll(wait) => wait.publish(descriptors, pipes, memory, now),
            Self::Epoll(wait) => wait.publish(descriptors, pipes, memory, now),
        }
    }
}

/// The original mask belongs to this context's existing wait. On EINTR it
/// stays here until signal-frame publication saves it; restoring it earlier
/// could hide the very signal that the temporary mask made deliverable.
pub(super) struct SignalMask {
    original: u64,
    interrupted: bool,
}

impl SignalMask {
    fn capture(
        memory: &impl UserMemory,
        regs: &[u64; 31],
        signals: &mut Signals,
    ) -> Result<Option<Self>, PosixError> {
        let slot = match regs[8] {
            22 => 4,
            73 => 3,
            _ => return Ok(None),
        };
        if regs[slot] == 0 {
            return Ok(None);
        }
        if regs[slot + 1] != 8 {
            return Err(PosixError::Inval);
        }
        let mut bytes = [0u8; 8];
        memory.read(regs[slot], &mut bytes)?;
        let original = signals.mask();
        signals.set_mask(u64::from_le_bytes(bytes));
        Ok(Some(Self { original, interrupted: false }))
    }
}

// The guest judge reads these counters only after physical retirement.
// Rights consumed include truncation, so the guest must also prove it used
// the received OFD and that the original endpoint was absent at entry.
#[used]
#[unsafe(export_name = "V0303_NATIVE_IPC_REPORT")]
static IPC_REPORT: [AtomicU64; 18] = [const { AtomicU64::new(0) }; 18];
#[cfg(feature = "v0303-native-ipc-trial")]
pub(super) const PAGE_SLOT: u32 = 4;
// First forced closure only. This diagnostic never feeds settlement,
// dispatch, authorization or retirement. Zero is empty, MAX is incomplete.
#[used]
#[unsafe(export_name = "V0303_NATIVE_IPC_FIRST_STOP")]
static FIRST_STOP: [AtomicU64; 20] = [const { AtomicU64::new(0) }; 20];
// Observation only: version, first authenticated nr22 calls, parked Thread
// context mask, terminal Thread mask, parked Arena mask, terminal count, EINTR.
// A retry is not another syscall; all cleanup balances remain with the owner.
#[used]
#[unsafe(export_name = "V0303_NATIVE_EPOLL_REPORT")]
static EPOLL_REPORT: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
pub(super) const REPORT_BYTES: usize =
    core::mem::size_of_val(&IPC_REPORT) + core::mem::size_of_val(&FIRST_STOP)
        + core::mem::size_of_val(&EPOLL_REPORT);

fn epoll_begin(nr: u64) {
    if nr != 22 { return; }
    EPOLL_REPORT[2].fetch_add(1, Ordering::Relaxed);
    EPOLL_REPORT[1].store(1, Ordering::Relaxed);
    EPOLL_REPORT[0].store(0x4359_5845_504f_4c31, Ordering::Release);
}

fn epoll_park(nr: u64, index: usize, threaded: bool) {
    if nr == 22 && index < u64::BITS as usize {
        EPOLL_REPORT[if threaded { 3 } else { 5 }].fetch_or(1 << index, Ordering::Release);
    }
}

fn epoll_terminal(nr: u64, index: usize, threaded: bool, result: i64) {
    if nr != 22 { return; }
    if threaded && index < u64::BITS as usize {
        EPOLL_REPORT[4].fetch_or(1 << index, Ordering::Release);
    }
    EPOLL_REPORT[6].fetch_add(1, Ordering::Release);
    if result == -4 { EPOLL_REPORT[7].fetch_add(1, Ordering::Release); }
}

#[cfg(feature = "v0303-native-ipc-trial")]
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

#[cfg(feature = "v0303-native-ipc-trial")]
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

#[cfg(feature = "v0303-native-ipc-trial")]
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

#[cfg(feature = "v0303-native-ipc-trial")]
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
    IPC_REPORT[1].store(3, Ordering::Release);
    IPC_REPORT[0].store(0x4359584950433031, Ordering::Release);
}

// The stopped caller retains the exact arguments before acceptance.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    #[cfg(feature = "v0303-native-ipc-trial")]
    Arena(ContextKey),
    #[cfg(feature = "v0303-dynamic-channel-trial")]
    Thread(Identity),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Input {
    key: Caller,
    stream: Option<u64>,
    target: Option<u64>,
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
        copy_out_tracked(self.space, Some(self.view), address, bytes, || {
            self.copy.writing.set(true);
        })
        .map_err(|e| self.copy.error(e))
    }
}

impl Group {
    pub(super) fn runtime_epoll_threaded(&self) -> bool {
        #[cfg(feature = "v0303-dynamic-channel-trial")]
        if self.runtime_channel_enabled() { return true; }
        false
    }

    pub(super) fn runtime_finish_wait_mask(&mut self, index: usize, result: i64) {
        let row = &mut self.runtime.contexts[index];
        if result == -4 {
            if let Some(mask) = row.wait_sigmask.as_mut() { mask.interrupted = true; }
        } else if let Some(mask) = row.wait_sigmask.take() {
            row.signals.set_mask(mask.original);
        }
    }

    pub(super) fn runtime_restore_wait_mask(&mut self, index: usize) {
        let row = &mut self.runtime.contexts[index];
        if row.wait_sigmask.as_ref().is_some_and(|mask| mask.interrupted) {
            let mask = row.wait_sigmask.take().unwrap();
            row.signals.set_mask(mask.original);
        }
    }

    pub(super) fn runtime_signal_frame_mask(&self, index: usize) -> u64 {
        let row = &self.runtime.contexts[index];
        row.wait_sigmask.as_ref().filter(|mask| mask.interrupted)
            .map_or_else(|| row.signals.mask(), |mask| mask.original)
    }

    pub(super) fn runtime_signal_mask_delivered(&mut self, index: usize) {
        let row = &mut self.runtime.contexts[index];
        if row.wait_sigmask.as_ref().is_some_and(|mask| mask.interrupted) {
            // The successfully written signal frame now owns restoration.
            row.wait_sigmask = None;
        }
    }

    /// Close the accepted operation under its original process table before
    /// discarding its continuation. A missing owner or inconsistent reference
    /// is retained, never converted into a successful wait/cancel/exit.
    pub(super) fn runtime_finish_ipc_wait(&mut self, index: usize) -> bool {
        if self.runtime.contexts[index].poll.is_some() {
            let table = self.runtime_signal_target(index);
            let descriptors = self.runtime.processes[table].descriptors.as_ref();
            if self.runtime.contexts[index].poll.as_mut().unwrap().finish(descriptors).is_err() {
                self.runtime.contexts[index].retained = true;
                return false;
            }
            self.runtime.contexts[index].poll = None;
        }
        true
    }

    pub(super) fn runtime_cancel_ipc_wait(&mut self, index: usize, result: i64) -> bool {
        if !self.runtime_finish_ipc_wait(index) { return false; }
        if let Some(input) = self.runtime.contexts[index].ipc_input {
            epoll_terminal(input.nr, index, self.runtime_epoll_threaded(), result);
        }
        self.runtime.contexts[index].ipc_input = None;
        self.runtime_finish_wait_mask(index, result);
        true
    }

    #[cfg(feature = "v0303-dynamic-channel-trial")]
    pub(in super::super) fn runtime_channel_enabled(&self) -> bool {
        let owner = self.runtime_profile();
        owner.max_processes() == 1
            && owner.max_threads_per_process() == 2
            && owner.max_contexts() == 2
            && owner.initial_role() == 0
            && owner.template_generation()
                == cyxia_kernel_core::security::dynamic_runtime::CHANNEL_TEMPLATE
    }

    #[cfg(feature = "v0303-dynamic-channel-trial")]
    pub(in super::super) fn runtime_native_name(&self, fd: u64) -> bool {
        i32::try_from(fd).is_ok_and(|fd| {
            self.runtime.processes[0]
                .descriptors
                .as_ref()
                .is_some_and(|table| table.identity(fd).is_ok())
        })
    }

    #[cfg(feature = "v0303-dynamic-channel-trial")]
    pub(in super::super) fn runtime_refresh_file_names(&mut self) -> bool {
        let Some(occupied) = self.dynamic_file_names() else {
            return false;
        };
        !recovery::audit_degraded()
            && self.runtime_table() == 0
            && self.runtime.processes[0]
                .descriptors
                .as_mut()
                .is_some_and(|table| table.exclude_file_names(occupied).is_ok())
    }

    fn runtime_ipc_caller(&self) -> Option<Caller> {
        #[cfg(feature = "v0303-native-ipc-trial")]
        if self.runtime_arena() {
            return self.runtime_current_context_key().map(Caller::Arena);
        }
        #[cfg(feature = "v0303-dynamic-channel-trial")]
        if self.runtime_channel_enabled() && self.runtime_table() == 0 {
            return Some(Caller::Thread(self.runtime_current_actor()));
        }
        None
    }

    fn runtime_ipc_reject(&mut self) -> RunState {
        #[cfg(feature = "v0303-native-ipc-trial")]
        if self.runtime_arena() {
            return self.runtime_queue_child_exit(125);
        }
        self.runtime.contexts[self.runtime.current].retained = true;
        RunState::Blocked
    }

    fn runtime_ipc_stream(&self, regs: &[u64; 31]) -> Option<u64> {
        if !matches!(regs[8], 21 | 22 | 63 | 64 | 211 | 212) {
            return None;
        }
        let fd = i32::try_from(regs[0]).ok()?;
        self.runtime.processes[self.runtime_table()]
            .descriptors
            .as_ref()?
            .identity(fd)
            .ok()
    }

    fn runtime_ipc_target(&self, regs: &[u64; 31]) -> Option<u64> {
        if regs[8] != 21 {
            return None;
        }
        let fd = i32::try_from(regs[2]).ok()?;
        self.runtime.processes[self.runtime_table()]
            .descriptors
            .as_ref()?
            .identity(fd)
            .ok()
    }

    pub(super) fn runtime_socket_io(&self, fd: u64) -> bool {
        // A blocked pipe syscall owns a lease even if its integer was reused.
        self.runtime_ipc_caller().is_some()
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
        let Some(key) = self.runtime_ipc_caller() else {
            return self.runtime_ipc_reject();
        };
        let index = self.runtime.current;
        let mut input = Input {
            key,
            stream: self.runtime_ipc_stream(&context.regs),
            target: self.runtime_ipc_target(&context.regs),
            session: self.runtime_session_id(),
            root,
            pc: context.pc,
            nr: context.regs[8],
            args: context.regs[..6].try_into().unwrap(),
        };
        if !self.runtime_authenticate(root) {
            return self.runtime_ipc_reject();
        }
        let threaded = self.runtime_epoll_threaded();
        if self.runtime.contexts[index].ipc_input.is_none() { epoll_begin(input.nr); }
        if let Some(previous) = self.runtime.contexts[index].ipc_input {
            if (Input {
                stream: input.stream,
                target: input.target,
                ..previous
            }) != input
            {
                return self.runtime_ipc_reject();
            }
            // Once enrolled, epoll owns an operation reference, so close or
            // FD reuse cannot cancel or retarget it. Unaccepted preparations
            // and ordinary descriptor operations still recheck current names.
            let retained_epoll = input.nr == 22 && self.runtime.contexts[index].poll.as_ref()
                .is_some_and(|wait| wait.retains_epoll(previous.stream));
            if previous.stream != input.stream && !retained_epoll || previous.target != input.target {
                if !self.runtime_finish_ipc_wait(index) { return RunState::Blocked; }
                self.runtime.contexts[index].wait = None;
                self.runtime.contexts[index].ipc_input = None;
                self.runtime_finish_wait_mask(index, -9);
                epoll_terminal(input.nr, index, threaded, -9);
                context.regs[0] = (-9i64) as u64;
                return RunState::Runnable;
            }
            if retained_epoll { input.stream = previous.stream; }
            self.runtime.contexts[index].ipc_input = None;
        }
        if matches!(self.runtime.contexts[index].wait, Some(Wait::Poll)) {
            self.runtime.contexts[index].wait = None;
        }
        let copy = CopyProgress::default();
        let result = self.runtime_local_ipc(&context.regs, &copy);
        // A signal can precede the first enrollment, so cancellation of an
        // already parked wait alone is insufficient. Preserve committed
        // output and backend debt; only an unconsumed wait returns EINTR.
        if matches!(input.nr, 22 | 73)
            && self.runtime.contexts[index].signals.ready()
            && (matches!(result, Ok(None))
                || matches!(result, Err(RuntimeError::Rejected(-11))) && copy.can_resume())
        {
            if !self.runtime_finish_ipc_wait(index) {
                self.runtime.contexts[index].ipc_input = Some(input);
                return RunState::Blocked;
            }
            self.runtime.contexts[index].wait = None;
            self.runtime_finish_wait_mask(index, -4);
            epoll_terminal(input.nr, index, threaded, -4);
            context.regs[0] = (-4i64) as u64;
            return RunState::Runnable;
        }
        let value = match result {
            Err(RuntimeError::Rejected(-11)) if copy.can_resume() => {
                self.runtime.contexts[index].ipc_input = Some(input);
                return RunState::Runnable;
            }
            Err(RuntimeError::Retained) => {
                self.runtime.contexts[index].ipc_input = Some(input);
                self.runtime.contexts[index].retained = true;
                return RunState::Blocked;
            }
            Err(RuntimeError::Rejected(e)) => e,
            Ok(Some(n)) => n,
            Ok(None) => {
                self.runtime.contexts[index].ipc_input = Some(input);
                self.runtime.contexts[index].wait = Some(Wait::Poll);
                epoll_park(input.nr, index, threaded);
                return RunState::Blocked;
            }
        };
        if !self.runtime_finish_ipc_wait(index) {
            self.runtime.contexts[index].ipc_input = Some(input);
            return RunState::Blocked;
        }
        context.regs[0] = value as u64;
        self.runtime_finish_wait_mask(index, value);
        epoll_terminal(input.nr, index, threaded, value);
        RunState::Runnable
    }

    // Scheduler probes never enter the user VM. A paid turn authenticates the
    // trap again and copies out only if a fresh scan still finds readiness.
    #[cfg(feature = "v0303-native-ipc-trial")]
    pub(super) fn runtime_poll_ready(&self) -> bool {
        self.runtime_poll_ready_for(self.runtime.current, self.runtime_table())
    }
    pub(super) fn runtime_poll_ready_for(&self, index: usize, table: usize) -> bool {
        if recovery::audit_degraded() {
            return true;
        }
        let Some(poll) = self.runtime.contexts[index].poll.as_ref() else {
            return true;
        };
        let Some(fds) = self.runtime.processes[table].descriptors.as_ref() else {
            return true;
        };
        poll.ready(fds, &self.runtime.pipes, now_ns())
            .unwrap_or(true)
    }

    fn runtime_local_ipc(
        &mut self,
        regs: &[u64; 31],
        copy: &CopyProgress,
    ) -> Result<Option<i64>, RuntimeError> {
        if self.runtime_ipc_caller().is_none() {
            return Err(RuntimeError::Rejected(-38));
        }
        #[cfg(feature = "v0303-dynamic-channel-trial")]
        if self.runtime_channel_enabled() && !self.runtime_refresh_file_names() {
            return Err(RuntimeError::Rejected(-13));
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
        let row = &mut self.runtime.contexts[self.runtime.current];
        let poll = &mut row.poll;
        let wait_sigmask = &mut row.wait_sigmask;
        let signals = &mut row.signals;
        let mut admitted = false;
        let result = self
            .vm
            .with_space(key, |view| {
                admitted = true;
                let memory = StoppedSpace { space, view, copy };
                if !matches!(regs[8], 22 | 73) {
                    return Ok(descriptors.local_ipc(pipes, &memory, regs).map(Some));
                }
                if wait_sigmask.is_none() {
                    match SignalMask::capture(&memory, regs, signals) {
                        Ok(mask) => *wait_sigmask = mask,
                        Err(error) => return Ok(Err(error)),
                    }
                }
                // The owner installed the checked mask under the same Group
                // gate as enrollment. The POSIX object adapter has no signal
                // authority; only its already-supported no-mask input is used.
                let mut wait_regs = *regs;
                wait_regs[if regs[8] == 22 { 4 } else { 3 }] = 0;
                let now = now_ns();
                let pending = match poll {
                    Some(snapshot) => snapshot,
                    None => match Pending::capture(descriptors, &memory, &wait_regs, now) {
                        Ok(snapshot) => poll.insert(snapshot),
                        Err(error) => return Ok(Err(error)),
                    },
                };
                Ok(pending.publish(descriptors, pipes, &memory, now))
            })
            .map_err(|error| {
                if !admitted && matches!(error, Errno::Again | Errno::Busy | Errno::Budget) {
                    copy.input_busy.set(true);
                }
                RuntimeError::from(error)
            })?;
        if regs[8] == 73 {
            match result {
                Ok(None) => {
                    IPC_REPORT[16].fetch_or(1 << sandbox.role, Ordering::Release);
                }
                Ok(Some(0)) => {
                    IPC_REPORT[17].fetch_add(1, Ordering::Release);
                }
                _ => (),
            }
        }
        if matches!(result, Ok(Some(_))) {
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

#[cfg(feature = "v0303-native-ipc-trial")]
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

    fn ipc_page_receiver(
        &self,
        request: u64,
        process: ProcessKey,
        destination: vm::AddressSpaceKey,
    ) -> Result<Identity, RuntimeError> {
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
        let row = &self.runtime.processes[process.slot()];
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
        Ok(issuer)
    }

    /// Consume the inherited socket ticket once, while installing the
    /// unpublished child. Only a matching ticket enters the import phase.
    pub(super) fn runtime_authorize_ipc_page(
        &mut self,
        request: u64,
        process: ProcessKey,
        destination: vm::AddressSpaceKey,
    ) -> Result<bool, RuntimeError> {
        let issuer = self.ipc_page_receiver(request, process, destination)?;
        self.runtime.processes[process.slot()]
            .descriptors
            .as_mut()
            .ok_or(RuntimeError::Retained)?
            .authorize_page_receiver(issuer.id as u32, issuer.generation)
            .inspect_err(|e| self.runtime_admission_diagnostic(request, 0x233, 5, *e as u64))
            .map_err(RuntimeError::from)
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
    ) -> Result<bool, RuntimeError> {
        // A retained turn owns no address-space borrow or cached frame.
        // Recheck both endpoints and export a fresh handle on every turn.
        let issuer = self.ipc_page_receiver(request, process, destination)?;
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
        let imported = owner_context::with_prepared(prepared, || {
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
        if imported {
            IPC_REPORT[11].fetch_add(1, Ordering::Release);
        }
        Ok(imported)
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

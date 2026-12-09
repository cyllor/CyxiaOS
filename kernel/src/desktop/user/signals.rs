//! Foreground Linux signal policy with architecture-owned frame serialization.
//! The parent wakes interrupted waits and owns process termination. All frame
//! I/O goes through Runner usercopy; no pointer supplied by user code is dereferenced.
use super::{Errno, Runner, Supervisor, Thread, Wait};
use crate::process_arch::{self, SIGNAL_FRAME_BYTES as FRAME_BYTES};
use cyxia_posix::signal::{
    self, Action, Actions, AltStack, Delivery, Info, SA_ONSTACK, SA_RESTART,
};

#[derive(Clone, Copy)]
pub(super) struct Request {
    tid: u32,
    target: Target,
    signal: u32,
}

#[derive(Clone, Copy)]
enum Target {
    Process(u32),
    Group(u32),
    TerminalGroup { session: u32, group: u32 },
}

impl Thread {
    fn signal_retry_restartable(&self) -> bool {
        signal::restartable_syscall(
            process_arch::IMAGE_ABI,
            self.context.syscall_number(),
            self.context.arguments(),
        )
    }

    pub(super) fn signal_wait_restartable(&self) -> bool {
        self.signal_retry_restartable()
            && match self.waiting {
                Some(Wait::Unix { .. } | Wait::TimerRead { .. } | Wait::Retry(_)) => {
                    self.retry_syscall
                }
                Some(Wait::Child {
                    nonblock: false, ..
                }) => true,
                Some(Wait::Futex {
                    until: u64::MAX, ..
                }) => true,
                _ => false,
            }
    }
}

impl Runner {
    pub(super) fn prepare_job_signal(&mut self, signal: u32) {
        self.threads
            .shared
            .pending
            .cancel_opposite_job_signals(signal);
        self.thread.signals.cancel_opposite_job_signals(signal);
        for thread in &mut self.threads.parked {
            thread.signals.cancel_opposite_job_signals(signal);
        }
        match signal {
            18 => self.threads.shared.job.resume(),
            9 => self.threads.shared.job.resume_for_kill(),
            _ => {}
        }
        self.threads.shared.idle_wait = None;
        self.refresh_thread_state();
    }

    pub(super) fn raise_process_signal(&mut self, signal: u32, info: Info) -> Result<(), Errno> {
        if signal == 0 || signal as usize > signal::COUNT {
            return Err(Errno::Inval);
        }
        self.prepare_job_signal(signal);
        self.threads
            .shared
            .pending
            .raise(&self.threads.shared.actions, signal, info, false)
    }

    fn stop_job(&mut self, signal: u32) {
        self.threads
            .shared
            .job
            .stop(signal)
            .expect("default stop signal");
        // Linux restarts a terminal read after a job-control stop. Retain the
        // original syscall and OFD binding, but start MIN/TIME again when the
        // read actually re-enters; suspended wall time is not its new timeout.
        self.thread.pty_read = None;
        for thread in &mut self.threads.parked {
            thread.pty_read = None;
        }
        self.threads.shared.idle_wait = None;
        if self.threads.shared.dispatch.take().is_some() {
            super::ai::record(super::ai::Domain::CpuThread, |c| c.cancelled());
        }
        self.refresh_thread_state();
    }

    /// Inspect before wake() can replace an unfinished wait with EINTR. A
    /// blocked or caught stop signal is left to normal mask/handler processing.
    pub(super) fn stop_pending_thread(&mut self, slot: usize) -> bool {
        let orphaned = self.threads.shared.job.orphaned();
        loop {
            match self
                .thread_at(slot)
                .signals
                .next_for_group(&self.threads.shared.actions, orphaned)
            {
                Some(Delivery::Ignore(signal)) => {
                    // Discard before wake() can turn an unfinished I/O into
                    // EINTR merely because an ignored signal (including an
                    // orphan-suppressed stop) happened to be pending.
                    self.thread_at_mut(slot)
                        .signals
                        .consume(signal)
                        .expect("pending stop");
                }
                Some(Delivery::Stop(signal)) => {
                    self.thread_at_mut(slot)
                        .signals
                        .consume(signal)
                        .expect("pending stop");
                    self.stop_job(signal);
                    return true;
                }
                _ => return false,
            }
        }
    }

    /// A controlling-terminal access generates a signal for the caller's
    /// entire protected session/group. This is not an explicit kill(2): UID
    /// checks cannot prevent the terminal from stopping mixed-UID group members.
    /// No byte or terminal state has changed before this deferred operation.
    pub(super) fn request_terminal_group_signal(
        &mut self,
        descriptor: i32,
        session: u32,
        group: u32,
        signal: u32,
    ) -> Result<u64, Errno> {
        if !matches!(signal, 21 | 22) {
            return Err(Errno::Inval);
        }
        if self.pending_signal.is_some() {
            return Err(Errno::Again);
        }
        let caller = self.identity.ok_or(Errno::Io)?;
        if caller.session() != session || caller.group() != group || caller.terminal_detached() {
            return Err(Errno::Notty);
        }
        let handle = self.process.pty(descriptor)?.ok_or(Errno::Notty)?;
        let owner = self.process.backend_owner(descriptor)?;
        if handle & 1 == 0 || super::pty::inspect(|p| p.session(owner, handle))? != session {
            return Err(Errno::Notty);
        }
        let identity = self.process.description_identity(descriptor)?;
        self.thread.context.restart_syscall()?;
        self.thread.retry_syscall = true;
        self.thread.retry_descriptor = Some((descriptor, identity));
        self.pending_signal = Some(Request {
            tid: self.thread.tid,
            target: Target::TerminalGroup { session, group },
            signal,
        });
        self.block(Wait::Signal);
        // Preserve arg0 of the rewound syscall. No fabricated successful read
        // or ioctl completion is published while the process is stopped.
        Ok(descriptor as u64)
    }

    /// Cross-process lookup belongs to the supervisor after all AP contexts
    /// have returned. This request owns no target references or user pointers.
    pub(super) fn request_process_signal(
        &mut self,
        target: u64,
        signal: u32,
    ) -> Result<u64, Errno> {
        let target = u32::try_from(target)
            .ok()
            .filter(|pid| *pid != 0 && *pid <= i32::MAX as u32)
            .ok_or(Errno::Srch)?;
        if self.pending_signal.is_some() {
            return Err(Errno::Again);
        }
        self.pending_signal = Some(Request {
            tid: self.thread.tid,
            target: Target::Process(target),
            signal,
        });
        self.block(Wait::Signal);
        Ok(0)
    }

    pub(super) fn request_process_group_signal(
        &mut self,
        group: u32,
        signal: u32,
    ) -> Result<u64, Errno> {
        if group == 0 || group > i32::MAX as u32 {
            return Err(Errno::Srch);
        }
        if self.pending_signal.is_some() {
            return Err(Errno::Again);
        }
        self.pending_signal = Some(Request {
            tid: self.thread.tid,
            target: Target::Group(group),
            signal,
        });
        self.block(Wait::Signal);
        Ok(0)
    }

    pub(super) fn signal_stack(&mut self, new: u64, old: u64) -> Result<u64, Errno> {
        let previous = self.thread.alt_stack;
        let next = if new == 0 {
            None
        } else {
            if previous.contains(self.thread.context.sp()) {
                return Err(Errno::Perm);
            }
            let mut bytes = [0; 24];
            self.copy_from(new, &mut bytes)?;
            let stack = AltStack::decode_for(&bytes, true, process_arch::IMAGE_ABI)?;
            if stack.size != 0 {
                self.validate(stack.base, super::count(stack.size)?, true)?;
            }
            Some(stack)
        };
        if old != 0 {
            self.copy_to(old, &previous.encode(self.thread.context.sp()))?;
        }
        if let Some(stack) = next {
            self.thread.alt_stack = stack;
        }
        Ok(0)
    }
    pub(super) fn signal_action(
        &mut self,
        signal: u64,
        action: u64,
        old: u64,
        set_size: u64,
    ) -> Result<u64, Errno> {
        if set_size != 8 {
            return Err(Errno::Inval);
        }
        let signal = u32::try_from(signal).map_err(|_| Errno::Inval)?;
        let previous = self.threads.shared.actions.action(signal)?;
        let new = if action != 0 {
            let mut bytes = [0; 32];
            self.copy_from(action, &mut bytes)?;
            let new = Action::decode_for(&bytes, process_arch::IMAGE_ABI)?;
            Actions::validate_action_for(signal, new, process_arch::IMAGE_ABI)?;
            Some(new)
        } else {
            None
        };
        // Read the proposed action before writing oldact (the two may alias).
        // No disposition changes if either user buffer is invalid.
        if old != 0 {
            self.copy_to(old, &previous.encode())?;
        }
        if let Some(new) = new {
            self.threads
                .shared
                .actions
                .set_action_for(signal, new, process_arch::IMAGE_ABI)?;
            if self.threads.shared.actions.ignored(signal)? {
                self.thread.signals.consume(signal)?;
                self.threads.shared.pending.consume(signal)?;
                for thread in &mut self.threads.parked {
                    thread.signals.consume(signal)?;
                }
            }
        }
        Ok(0)
    }

    pub(super) fn signal_mask(
        &mut self,
        how: u64,
        set: u64,
        old: u64,
        set_size: u64,
    ) -> Result<u64, Errno> {
        if set_size != 8 {
            return Err(Errno::Inval);
        }
        let previous = self.thread.signals.mask();
        let next = if set != 0 {
            let mut bytes = [0; 8];
            self.copy_from(set, &mut bytes)?;
            Some(
                self.thread
                    .signals
                    .changed_mask(how, u64::from_le_bytes(bytes))?,
            )
        } else {
            None
        };
        if old != 0 {
            self.copy_to(old, &previous.to_le_bytes())?;
        }
        if let Some(next) = next {
            self.thread.signals.set_mask(next);
        }
        Ok(0)
    }

    /// Queue real pending delivery. Parent must wake an interrupted waiting
    /// process if signals.ready(), then apply that syscall's EINTR semantics.
    pub(super) fn queue_signal(
        &mut self,
        signal: u32,
        info: Info,
        forced: bool,
    ) -> Result<(), Errno> {
        if signal == 0 || signal as usize > signal::COUNT {
            return Err(Errno::Inval);
        }
        self.prepare_job_signal(signal);
        self.thread
            .signals
            .raise(&self.threads.shared.actions, signal, info, forced)
    }

    /// Run before each user entry. Some(code) requests default termination;
    /// any error building a handler frame must terminate with SIGSEGV/139.
    /// No context or mask changes occur before complete frame copy succeeds.
    pub(super) fn deliver_signal(&mut self) -> Result<Option<u32>, Errno> {
        if !self.linux {
            return Ok(None);
        }
        self.threads
            .shared
            .pending
            .transfer_ready(&mut self.thread.signals, &self.threads.shared.actions);
        // At most 64 signal numbers plus one deferred-mask restoration. A
        // ppoll signal may become ignored before this delivery; in that case
        // restore the original mask before any user instruction can execute.
        for _ in 0..=signal::COUNT {
            match self.thread.signals.next_for_group(
                &self.threads.shared.actions,
                self.threads.shared.job.orphaned(),
            ) {
                None => {
                    if self.thread.poll_saved_mask.is_some() {
                        self.thread.restore_poll_mask();
                        self.threads
                            .shared
                            .pending
                            .transfer_ready(&mut self.thread.signals, &self.threads.shared.actions);
                        continue;
                    }
                    return Ok(None);
                }
                Some(Delivery::Ignore(signal)) => self.thread.signals.consume(signal)?,
                Some(Delivery::Terminate(signal)) => {
                    self.thread.signals.consume(signal)?;
                    return Ok(Some(128 + signal));
                }
                Some(Delivery::Stop(signal)) => {
                    self.thread.signals.consume(signal)?;
                    self.stop_job(signal);
                    return Ok(None);
                }
                Some(Delivery::Handler {
                    signal,
                    action,
                    info,
                }) => {
                    self.validate(action.handler, process_arch::INSTRUCTION_ALIGNMENT, false)?;
                    self.validate(action.restorer, process_arch::INSTRUCTION_ALIGNMENT, false)?;
                    let address = process_arch::signal_frame_address(
                        self.thread.alt_stack,
                        self.thread.context.sp(),
                        action.flags & SA_ONSTACK != 0,
                    )?;
                    self.validate(address, FRAME_BYTES, true)?;
                    let mut bytes = [0; FRAME_BYTES];
                    self.thread.context.encode_signal_frame(
                        &mut bytes,
                        address,
                        self.thread
                            .poll_saved_mask
                            .unwrap_or_else(|| self.thread.signals.mask()),
                        signal,
                        info,
                        self.thread.alt_stack,
                        action.restorer,
                        self.thread.retry_syscall
                            && self.thread.signal_retry_restartable()
                            && action.flags & SA_RESTART != 0,
                    )?;
                    self.copy_to(address, &bytes)?;
                    self.thread.signals.enter_for(
                        &mut self.threads.shared.actions,
                        signal,
                        address,
                        process_arch::IMAGE_ABI,
                    )?;
                    // The handler runs under the temporary mask plus its
                    // action mask. Its saved frame now owns the original mask
                    // that rt_sigreturn must restore. A nested handler ppoll
                    // can acquire a fresh obligation without losing this one.
                    self.thread.poll_saved_mask = None;
                    self.thread.retry_syscall = false;
                    // After a handler, sigreturn re-enters user code and its
                    // restored syscall performs a fresh FD lookup. If delivery
                    // became ignored, keep the weak binding for normal replay.
                    self.thread.retry_descriptor = None;
                    self.thread
                        .context
                        .signal_handler(action, address, signal)?;
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    /// A successful rt_sigreturn restores user-edited registers, mask and
    /// floating-point state. Return the restored result so syscall completion
    /// does not overwrite it. An error is a bad frame: parent must terminate
    /// SIGSEGV, not resume the restorer with a fabricated syscall error value.
    pub(super) fn signal_return(&mut self) -> Result<u64, Errno> {
        let address = self.thread.context.signal_return_address()?;
        let mut bytes = [0; FRAME_BYTES];
        self.copy_from(address, &mut bytes)?;
        let (context, mask, stack) = self.thread.context.restore_signal_frame(&bytes, address)?;
        if stack.size != 0 {
            self.validate(stack.base, super::count(stack.size)?, true)?;
        }
        self.validate(context.pc(), process_arch::INSTRUCTION_ALIGNMENT, false)?;
        self.validate(context.sp().checked_sub(1).ok_or(Errno::Fault)?, 1, true)?;
        // All user-context and mapping checks precede the commit. Linux libc
        // may leave inner handlers through siglongjmp, so a private LIFO token
        // cannot determine whether this valid outer user context may return.
        self.thread.signals.set_mask(mask);
        self.thread.alt_stack = stack;
        self.thread.context = context;
        Ok(self.thread.context.result())
    }
}

impl Supervisor {
    pub(super) fn signal_session_group(&mut self, session: u32, group: u32, signal: u32) {
        for target in self.runners.iter_mut().filter(|runner| {
            runner.status.state.active()
                && runner.linux
                && runner.identity.is_some_and(|identity| {
                    identity.session() == session && identity.group() == group
                })
        }) {
            target
                .raise_process_signal(
                    signal,
                    Info {
                        code: 128,
                        ..Info::EMPTY
                    },
                )
                .expect("bounded standard terminal signal");
        }
    }

    /// Called only by CPU0 after the parallel phase has drained every root and
    /// restored every Runner. No user process runs between validation, enqueue,
    /// and completion; a cancelled origin must not send a deferred signal.
    pub(super) fn service_signals(&mut self, origin: usize) {
        let Some(request) = self.runners[origin].pending_signal.take() else {
            return;
        };
        let sender = &self.runners[origin];
        if !sender.status.state.active()
            || !sender.linux
            || !core::iter::once(&sender.thread)
                .chain(sender.threads.parked.iter())
                .any(|thread| {
                    thread.active
                        && thread.tid == request.tid
                        && matches!(thread.waiting, Some(Wait::Signal))
                })
        {
            return;
        }
        if let Target::TerminalGroup { session, group } = request.target {
            // Group identity was captured at the actual terminal-access gate,
            // just like input-generated PTY signals. Later foreground changes
            // and setpgid cannot retarget this already-generated obligation.
            self.signal_session_group(session, group, request.signal);
            let runner = &mut self.runners[origin];
            for thread in
                core::iter::once(&mut runner.thread).chain(runner.threads.parked.iter_mut())
            {
                if thread.active && thread.tid == request.tid {
                    thread.waiting = None;
                    thread.ready_since = super::now();
                    runner.status.wakeups = runner.status.wakeups.saturating_add(1);
                    break;
                }
            }
            runner.refresh_thread_state();
            return;
        }
        let sender_pid = sender.status.pid;
        let sender_credentials = *sender.process.credentials();
        let sender_session = sender.identity.and_then(|identity| identity.getsid(0).ok());
        let mut found = false;
        let mut delivered = false;
        let mut failure = Errno::Srch;
        for target in self.runners.iter_mut().filter(|runner| {
            runner.status.state.active()
                && match request.target {
                    Target::Process(pid) => runner.status.pid == pid,
                    Target::Group(group) => runner
                        .identity
                        .is_some_and(|identity| identity.getpgid(0) == Ok(group)),
                    Target::TerminalGroup { .. } => false,
                }
        }) {
            found = true;
            let result = (|| {
                let target_session = target.identity.and_then(|identity| identity.getsid(0).ok());
                if !sender_credentials.may_signal(
                    target.process.credentials(),
                    request.signal,
                    sender_session.is_some() && sender_session == target_session,
                ) {
                    return Err(Errno::Perm);
                }
                // Linux file-domain signal permission does not grant native delivery.
                // Native runners can be queried, but have no Linux delivery
                // contract: never report successful undeliverable signals.
                if request.signal == 0 {
                    return Ok(0);
                }
                if !target.linux {
                    return Err(Errno::Opnotsupp);
                }
                target.raise_process_signal(
                    request.signal,
                    Info {
                        code: 0, // SI_USER
                        sender_pid,
                        address: 0,
                    },
                )?;
                Ok(0)
            })();
            match result {
                Ok(_) => delivered = true,
                Err(error) => failure = error,
            }
        }
        // Group delivery succeeds if at least one permitted member receives
        // the signal, including an ignored disposition. Permission is checked
        // independently for every target; a group never upgrades UID authority.
        let result = if delivered {
            Ok(0)
        } else {
            Err(if found { failure } else { Errno::Srch })
        };
        self.runners[origin].supervisor_result(request.tid, result);
    }
}

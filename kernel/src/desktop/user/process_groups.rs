//! Registry operations at the same serialized CPU0 boundary as fork/exec.
//! No runner holds references into another process while an AP can execute it.
use super::{Errno, Runner, Supervisor, Wait, spawn};
use cyxia_posix::process_identity::{Identity, Membership, newly_orphaned_group, orphaned_group};

#[derive(Clone, Copy)]
pub(super) enum Operation {
    NewSession,
    Set {
        pid: i32,
        group: i32,
    },
    Group(i32),
    Session(i32),
    Foreground {
        descriptor: i32,
        identity: u64,
        group: u32,
    },
}

#[derive(Clone, Copy)]
pub(super) struct Request {
    pub(super) tid: u32,
    operation: Operation,
}

impl Runner {
    pub(super) fn request_process_identity(&mut self, operation: Operation) -> Result<u64, Errno> {
        if self.pending_spawn.is_some() {
            return Err(Errno::Again);
        }
        self.pending_spawn = Some(spawn::Request::Identity(Request {
            tid: self.thread.tid,
            operation,
        }));
        self.block(Wait::Spawn);
        Ok(0)
    }

    pub(super) fn request_foreground_group(
        &mut self,
        descriptor: i32,
        group: u32,
    ) -> Result<u64, Errno> {
        if group == 0 || group > i32::MAX as u32 {
            return Err(Errno::Inval);
        }
        let identity = self.process.description_identity(descriptor)?;
        self.request_process_identity(Operation::Foreground {
            descriptor,
            identity,
            group,
        })
    }
}

impl Supervisor {
    /// All user contexts are back under CPU0 ownership. Keep only a bounded
    /// snapshot inside each existing job record; the live Runner registry is
    /// still the sole source of process identity and parentage.
    #[inline(never)]
    pub(super) fn refresh_job_control(&mut self, check_exit: bool) {
        let before: [Option<Membership>; super::SLOTS] =
            core::array::from_fn(|i| self.runners[i].threads.shared.job.membership());
        let after: [Option<Membership>; super::SLOTS] = core::array::from_fn(|i| {
            let runner = &self.runners[i];
            runner
                .status
                .state
                .active()
                .then_some(runner.identity)
                .flatten()
                .map(|identity| Membership {
                    identity,
                    parent_pid: runner.status.parent_pid,
                })
        });
        if before == after {
            return;
        }
        // Membership-changing syscalls publish immediately with check_exit=false.
        // Therefore a disappeared old PID here is an actual termination, never
        // a group/session change inferred from an arbitrary timer or receipt.
        let exited = check_exit
            && before.iter().flatten().any(|old| {
                !after
                    .iter()
                    .flatten()
                    .any(|new| new.identity.pid() == old.identity.pid())
            });
        let mut orphaned = [true; super::SLOTS];
        for (index, entry) in after.iter().enumerate() {
            let Some(member) = entry else { continue };
            let session = member.identity.session();
            let group = member.identity.group();
            let same_group = |other: &Membership| {
                other.identity.session() == session && other.identity.group() == group
            };
            if after[..index].iter().flatten().any(same_group) {
                continue;
            }
            let is_orphaned = orphaned_group(&after, session, group);
            for (slot, other) in after.iter().enumerate() {
                if other.as_ref().is_some_and(same_group) {
                    orphaned[slot] = is_orphaned;
                }
            }
            if exited
                && is_orphaned
                && newly_orphaned_group(&before, &after, session, group)
                && after.iter().enumerate().any(|(slot, other)| {
                    other.as_ref().is_some_and(same_group)
                        && self.runners[slot].threads.shared.job.stopped()
                })
            {
                // Generate HUP for every member before CONT for any member.
                // The latter resumes a stopped process even when blocked or
                // ignored, without freeing its descriptors, waits or grants.
                for signal in [1, 18] {
                    self.signal_session_group(session, group, signal);
                }
            }
        }
        for (index, runner) in self.runners.iter_mut().enumerate() {
            runner
                .threads
                .shared
                .job
                .publish_membership(after[index], orphaned[index]);
        }
    }

    fn registered_identity(&self, pid: u32) -> Option<Identity> {
        self.runners
            .iter()
            .find(|r| r.status.pid == pid && r.status.state.active())
            .and_then(|r| r.identity)
            .or_else(|| self.children.identity(pid))
    }

    fn group_member(&self, group: u32) -> Option<Identity> {
        self.runners
            .iter()
            .filter(|r| r.status.state.active())
            .filter_map(|r| r.identity)
            .find(|identity| identity.group() == group)
            .or_else(|| self.children.group_member(group))
    }

    pub(super) fn same_session_group(&self, session: u32, group: u32) -> bool {
        self.group_member(group)
            .is_some_and(|member| member.session() == session)
    }

    pub(super) fn process_identity_operation(
        &mut self,
        origin: usize,
        request: Request,
    ) -> Result<u64, Errno> {
        // Freeze exit identities before slot reuse and refresh live receipts
        // after a local setsid or an exec publication.
        self.publish_child_exits();
        let caller = self.runners[origin].identity.ok_or(Errno::Io)?;
        match request.operation {
            Operation::NewSession => {
                let session = self.runners[origin]
                    .identity
                    .as_mut()
                    .ok_or(Errno::Io)?
                    .setsid()?;
                self.children
                    .update_identity(self.runners[origin].identity.ok_or(Errno::Io)?);
                self.refresh_job_control(false);
                Ok(u64::from(session))
            }
            Operation::Group(pid) | Operation::Session(pid) => {
                let target = if pid == 0 {
                    caller.pid()
                } else {
                    u32::try_from(pid).map_err(|_| Errno::Srch)?
                };
                let identity = self.registered_identity(target).ok_or(Errno::Srch)?;
                Ok(u64::from(match request.operation {
                    Operation::Group(_) => identity.group(),
                    _ => identity.session(),
                }))
            }
            Operation::Set { pid, group } => {
                let pid = if pid == 0 { caller.pid() as i32 } else { pid };
                let group = if group == 0 { pid } else { group };
                if group < 0 {
                    return Err(Errno::Inval);
                }
                let pid = u32::try_from(pid).map_err(|_| Errno::Srch)?;
                let slot = self
                    .runners
                    .iter()
                    .position(|r| r.status.pid == pid && r.status.state.active())
                    .ok_or(Errno::Srch)?;
                let member = self.group_member(group as u32);
                let parent = self.runners[slot].status.parent_pid;
                let identity = self.runners[slot].identity.as_mut().ok_or(Errno::Srch)?;
                identity.setpgid_registered(caller, parent, group, member)?;
                self.children.update_identity(*identity);
                self.refresh_job_control(false);
                Ok(0)
            }
            Operation::Foreground {
                descriptor,
                identity,
                group,
            } => {
                self.runners[origin]
                    .process
                    .validate_description_identity(descriptor, identity)?;
                if caller.terminal_detached() {
                    return Err(Errno::Notty);
                }
                // The caller may have become background since the syscall
                // reached its deferred registry request. Recheck the actual
                // requesting thread's mask and the current disposition/group
                // at the same serialized boundary as foreground publication.
                let runner = &mut self.runners[origin];
                let parked = if runner.thread.active && runner.thread.tid == request.tid {
                    None
                } else {
                    Some(
                        runner
                            .threads
                            .parked
                            .iter()
                            .position(|thread| thread.active && thread.tid == request.tid)
                            .ok_or(Errno::Srch)?,
                    )
                };
                if let Some(index) = parked {
                    core::mem::swap(&mut runner.thread, &mut runner.threads.parked[index]);
                }
                let access =
                    runner.pty_access(descriptor, cyxia_posix::tty_job_control::Access::Change);
                if let Some(index) = parked {
                    core::mem::swap(&mut runner.thread, &mut runner.threads.parked[index]);
                }
                if let Some(value) = access? {
                    // A terminal signal now owns this syscall's replay. The
                    // lifecycle service must not turn its Wait::Signal into a
                    // successful tcsetpgrp result or clear its OFD binding.
                    return Ok(value);
                }
                if !self.same_session_group(caller.session(), group) {
                    return Err(Errno::Perm);
                }
                self.runners[origin].set_foreground_group_validated(
                    descriptor,
                    caller.session(),
                    group,
                )?;
                Ok(0)
            }
        }
    }
}

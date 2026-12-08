//! Registry operations at the same serialized CPU0 boundary as fork/exec.
//! No runner holds references into another process while an AP can execute it.
use super::{Errno, Runner, Supervisor, Wait, spawn};
use cyxia_posix::process_identity::Identity;

#[derive(Clone, Copy)]
pub(super) enum Operation {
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

//! Bounded process/group/session identity for the admitted Linux process slice.
//!
//! The supervisor allocates unique, non-reused PIDs. These records allocate no
//! IDs or group registry: fork/spawn inherit membership and exec preserves it.
//! Local methods need no process registry. Cross-process changes use
//! `setpgid_registered` with identities obtained by the supervisor while every
//! user CPU is stopped; a caller-supplied PID is never membership evidence.
use crate::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pid: u32,
    group: u32,
    session: u32,
    executed: bool,
    terminal_detached: bool,
}

impl Identity {
    /// The existing boot launcher gives an independent process a new session.
    /// A child must use `child` instead of this constructor.
    pub fn session_leader(pid: u32) -> Result<Self, Errno> {
        validate_pid(pid)?;
        Ok(Self {
            pid,
            group: pid,
            session: pid,
            executed: true,
            terminal_detached: false,
        })
    }

    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Inherit both memberships for fork or spawn, using a newly admitted PID.
    /// The caller still proves global uniqueness; known identity reuse is
    /// rejected before any child state is returned.
    pub fn child(&self, pid: u32) -> Result<Self, Errno> {
        validate_pid(pid)?;
        if pid == self.pid || pid == self.group || pid == self.session {
            return Err(Errno::Inval);
        }
        Ok(Self {
            pid,
            executed: false,
            ..*self
        })
    }

    /// An exec replacement keeps process identity and both memberships.
    pub const fn for_exec(&self) -> Self {
        Self {
            executed: true,
            ..*self
        }
    }

    pub const fn has_executed(&self) -> bool {
        self.executed
    }

    pub const fn group(&self) -> u32 {
        self.group
    }

    pub const fn session(&self) -> u32 {
        self.session
    }

    /// A non-leader can relinquish its controlling terminal without detaching
    /// the rest of the session. Fork and exec retain this per-process state.
    pub const fn terminal_detached(&self) -> bool {
        self.terminal_detached
    }

    pub fn detach_terminal(&mut self) {
        self.terminal_detached = true;
    }

    /// The caller must first successfully claim the terminal for this session.
    pub fn attach_terminal(&mut self) {
        self.terminal_detached = false;
    }

    pub fn getpgid(&self, pid: i32) -> Result<u32, Errno> {
        self.require_self(pid)?;
        Ok(self.group)
    }

    pub fn getsid(&self, pid: i32) -> Result<u32, Errno> {
        self.require_self(pid)?;
        Ok(self.session)
    }

    /// PIDs are never reused, and a new group can only take its leader's PID.
    /// A non-group-leader can therefore create this unique session.
    /// Existing open terminal FDs remain capabilities; no terminal is assigned
    /// to the newly created session by this operation.
    pub fn setsid(&mut self) -> Result<u32, Errno> {
        if self.group == self.pid {
            return Err(Errno::Perm);
        }
        self.group = self.pid;
        self.session = self.pid;
        self.terminal_detached = false;
        Ok(self.pid)
    }

    pub fn setpgid(&mut self, pid: i32, group: i32) -> Result<(), Errno> {
        let pid = if pid == 0 { self.pid as i32 } else { pid };
        let group = if group == 0 { pid } else { group };
        // Match Linux's normalization/error order, including a negative pid
        // with pgid zero. Both admitted Linux ABIs use signed 32-bit pid_t.
        if group < 0 {
            return Err(Errno::Inval);
        }
        self.require_self(pid)?;
        if self.pid == self.session {
            // Linux rejects even an unchanged group for a session leader.
            return Err(Errno::Perm);
        }
        let group = group as u32;
        if group != self.pid && group != self.group {
            // We cannot prove another group's existence or session locally.
            return Err(Errno::Opnotsupp);
        }
        self.group = group;
        Ok(())
    }

    /// Registry-backed Linux setpgid. `parent_pid` is protected process
    /// metadata; `member` proves a requested existing group's current session.
    /// All validation precedes mutation, including parent-after-exec rejection.
    pub fn setpgid_registered(
        &mut self,
        caller: Self,
        parent_pid: u32,
        group: i32,
        member: Option<Self>,
    ) -> Result<(), Errno> {
        let group = if group == 0 { self.pid as i32 } else { group };
        if group < 0 {
            return Err(Errno::Inval);
        }
        if caller.pid != self.pid {
            if parent_pid != caller.pid {
                return Err(Errno::Srch);
            }
            if self.session != caller.session {
                return Err(Errno::Perm);
            }
            if self.executed {
                return Err(Errno::Access);
            }
        }
        if self.pid == self.session {
            return Err(Errno::Perm);
        }
        let group = group as u32;
        if group != self.pid
            && !member.is_some_and(|m| m.group == group && m.session == self.session)
        {
            return Err(Errno::Perm);
        }
        self.group = group;
        Ok(())
    }

    fn require_self(&self, pid: i32) -> Result<(), Errno> {
        if pid < 0 {
            Err(Errno::Srch)
        } else if pid == 0 || pid as u32 == self.pid {
            Ok(())
        } else {
            // Lack of a registry is not evidence that the process is absent.
            Err(Errno::Opnotsupp)
        }
    }
}

/// A supervisor-owned snapshot. Only live process records belong in this
/// array; retained exit receipts do not establish a living parent relationship.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Membership {
    pub identity: Identity,
    pub parent_pid: u32,
}

/// POSIX orphaned-process-group definition: no member has a living parent in
/// the same session and a different group. Empty groups are vacuously orphaned,
/// but cannot generate a transition notification (see `newly_orphaned_group`).
pub fn orphaned_group(members: &[Option<Membership>], session: u32, group: u32) -> bool {
    !members.iter().flatten().any(|member| {
        member.identity.session() == session
            && member.identity.group() == group
            && members.iter().flatten().any(|parent| {
                parent.identity.pid() == member.parent_pid
                    && parent.identity.session() == session
                    && parent.identity.group() != group
            })
    })
}

/// Identify one non-orphaned -> orphaned transition in a group that remains
/// populated. The supervisor separately checks the cause and stopped members
/// before generating SIGHUP followed by SIGCONT.
pub fn newly_orphaned_group(
    before: &[Option<Membership>],
    after: &[Option<Membership>],
    session: u32,
    group: u32,
) -> bool {
    after
        .iter()
        .flatten()
        .any(|member| member.identity.session() == session && member.identity.group() == group)
        && !orphaned_group(before, session, group)
        && orphaned_group(after, session, group)
}

fn validate_pid(pid: u32) -> Result<(), Errno> {
    if pid == 0 || pid > i32::MAX as u32 {
        Err(Errno::Inval)
    } else {
        Ok(())
    }
}

/// A process-wide stop retains all memory, descriptors and unfinished waits.
/// One latest state change is held until the supervisor copies it into the
/// existing child receipt; repeated signals do not allocate an event queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildChange {
    Stopped(u8),
    Continued,
}

/// A wait selector keeps a group snapshot distinct from Linux's `-1` sentinel.
/// In particular waitpid(0) while PGID is 1 must not become "any child".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitTarget {
    Any,
    Process(u32),
    Group(u32),
}
impl WaitTarget {
    pub fn decode(pid: i32, current_group: u32) -> Result<Self, Errno> {
        match pid {
            -1 => Ok(Self::Any),
            0 => {
                validate_pid(current_group)?;
                Ok(Self::Group(current_group))
            }
            value if value > 0 => Ok(Self::Process(value as u32)),
            value => Ok(Self::Group(value.checked_neg().ok_or(Errno::Inval)? as u32)),
        }
    }
    pub const fn matches(self, pid: u32, group: u32) -> bool {
        match self {
            Self::Any => true,
            Self::Process(wanted) => wanted == pid,
            Self::Group(wanted) => wanted == group,
        }
    }
}
impl ChildChange {
    pub const fn wait_status(self) -> u32 {
        match self {
            Self::Stopped(signal) => ((signal as u32) << 8) | 0x7f,
            Self::Continued => 0xffff,
        }
    }
    pub const fn selected(self, options: u32) -> bool {
        options
            & match self {
                Self::Stopped(_) => 2,
                Self::Continued => 8,
            }
            != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobControl {
    stopped: Option<u8>,
    change: Option<ChildChange>,
    membership: Option<Membership>,
    orphaned: bool,
}
impl Default for JobControl {
    fn default() -> Self {
        Self::new()
    }
}
impl JobControl {
    pub const fn new() -> Self {
        Self {
            stopped: None,
            change: None,
            membership: None,
            orphaned: true,
        }
    }
    pub const fn orphaned(&self) -> bool {
        self.orphaned
    }
    pub const fn membership(&self) -> Option<Membership> {
        self.membership
    }
    /// Publish only at the serialized lifecycle boundary, before user entry.
    /// This cache grants no authority and holds no independent PID registry.
    pub fn publish_membership(&mut self, membership: Option<Membership>, orphaned: bool) {
        self.membership = membership;
        self.orphaned = orphaned;
    }
    pub const fn stopped(&self) -> bool {
        self.stopped.is_some()
    }
    pub fn stop(&mut self, signal: u32) -> Result<(), Errno> {
        if !(19..=22).contains(&signal) {
            return Err(Errno::Inval);
        }
        if self.stopped.is_none() {
            self.stopped = Some(signal as u8);
            self.change = Some(ChildChange::Stopped(signal as u8));
        }
        Ok(())
    }
    /// Generation of SIGCONT resumes independently of mask/disposition.
    pub fn resume(&mut self) {
        if self.stopped.take().is_some() {
            self.change = Some(ChildChange::Continued);
        }
    }
    /// SIGKILL must be delivered to stopped processes without a false CLD_CONTINUED.
    pub fn resume_for_kill(&mut self) {
        self.stopped = None;
    }
    pub fn take_change(&mut self) -> Option<ChildChange> {
        self.change.take()
    }
}

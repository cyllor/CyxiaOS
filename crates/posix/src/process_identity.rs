//! Bounded process/group/session identity for the admitted Linux process slice.
//!
//! The supervisor allocates unique, non-reused PIDs. These records allocate no
//! IDs or group registry: fork/spawn inherit membership and exec preserves it.
//! Only self/zero queries, staying in the current group, and a non-session
//! leader creating its own group are supported. Cross-process operations and
//! joining another group need a supervisor registry and fail explicitly here.
use crate::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pid: u32,
    group: u32,
    session: u32,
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
        Ok(Self { pid, ..*self })
    }

    /// An exec replacement keeps process identity and both memberships.
    pub const fn for_exec(&self) -> Self {
        *self
    }

    pub fn getpgid(&self, pid: i32) -> Result<u32, Errno> {
        self.require_self(pid)?;
        Ok(self.group)
    }

    pub fn getsid(&self, pid: i32) -> Result<u32, Errno> {
        self.require_self(pid)?;
        Ok(self.session)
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

fn validate_pid(pid: u32) -> Result<(), Errno> {
    if pid == 0 || pid > i32::MAX as u32 {
        Err(Errno::Inval)
    } else {
        Ok(())
    }
}

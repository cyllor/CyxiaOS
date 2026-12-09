//! POSIX terminal access decisions, independent of signal delivery and I/O.
//! `background` means the caller uses its own controlling terminal's slave
//! endpoint and is outside its foreground group. The caller supplies the
//! calling thread's mask and the process-wide disposition for `Access::signal`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Change,
}

impl Access {
    pub const fn signal(self) -> u32 {
        match self {
            Self::Read => 21,                 // SIGTTIN
            Self::Write | Self::Change => 22, // SIGTTOU
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub background: bool,
    pub orphaned: bool,
    pub blocked: bool,
    pub ignored: bool,
    pub tostop: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Signal(u32),
    IoError,
}

/// All decisions precede byte consumption, output enqueueing and state changes.
/// Terminal state changes use the write rule with TOSTOP effectively enabled.
pub fn check(access: Access, context: Context) -> Decision {
    if !context.background {
        return Decision::Allow;
    }
    if access == Access::Read {
        return if context.orphaned || context.blocked || context.ignored {
            Decision::IoError
        } else {
            Decision::Signal(access.signal())
        };
    }
    if (access == Access::Write && !context.tostop) || context.blocked || context.ignored {
        Decision::Allow
    } else if context.orphaned {
        Decision::IoError
    } else {
        Decision::Signal(access.signal())
    }
}

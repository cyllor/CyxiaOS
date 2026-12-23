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

// ---------------------------------------------------------------------------
// LA-T03 fork/clone/exec/wait semantics contract (CANDIDATE / NOT_RUN).
//
// LAC §8.1: AArch64 has no dedicated fork syscall number; fork-class behavior
// is carried by a `clone` composition (SIGCHLD, no sharing flags). This
// classifier consumes only the clone flags word — the number→call mapping is
// the protected ABI binding's duty and is never re-derived here, and no x86
// fork number is invented for AArch64. Flag values are Linux UAPI request
// data, not authority: a claimed class still passes the inheritance whitelist
// and the privilege-drop commit point before any child is admitted.
//
// Production fork/COW admission stays gated on version-matched prerequisite
// evidence (BA-07); nothing here runs a child or claims a gate pass.
// ---------------------------------------------------------------------------

/// Linux clone sharing flags (UAPI constants). The low byte of the flags word
/// is the termination signal (CSIGNAL); the remaining bits are sharing flags.
pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_PIDFD: u64 = 0x0000_1000;
pub const CLONE_PTRACE: u64 = 0x0000_2000;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_PARENT: u64 = 0x0000_8000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_DETACHED: u64 = 0x0040_0000;
pub const CLONE_UNTRACED: u64 = 0x0080_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
/// Namespace-creation flags: known but not admitted in the current slice.
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWCGROUP: u64 = 0x0200_0000;
const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const CLONE_IO: u64 = 0x8000_0000;

/// Every sharing bit this contract knows. Unknown bits fail closed (EINVAL),
/// never silently ignored: clone has no "ignore unknown flags" allowance.
const CLONE_KNOWN: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_PIDFD
    | CLONE_PTRACE
    | CLONE_VFORK
    | CLONE_PARENT
    | CLONE_THREAD
    | CLONE_NEWNS
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED
    | CLONE_UNTRACED
    | CLONE_CHILD_SETTID
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_IO;

const CLONE_NAMESPACES: u64 = CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

/// SIGCHLD: the fork-class termination signal on both admitted Linux ISAs.
pub const SIGCHLD: u64 = 17;
/// CSIGNAL mask: the termination signal occupies the low byte of clone flags.
const CSIGNAL: u64 = 0xff;

/// The derivation class a clone flags word composes (LAC §8.1 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneClass {
    /// fork-class: private address space, only the calling thread is copied,
    /// FD references (shared OFD) and necessary process state are inherited.
    /// On AArch64 this is `clone(SIGCHLD, 0)` — never a dedicated fork number.
    Fork,
    /// thread clone: `CLONE_VM | CLONE_THREAD | CLONE_SIGHAND` plus the
    /// TLS/TID bits the frozen runtime needs. Not every combination is the
    /// same kind of thread; the exact sharing set is preserved.
    Thread,
    /// vfork-class: `CLONE_VM | CLONE_VFORK`, real VM sharing with the caller
    /// suspended until the child execs or exits. Requires independent signed
    /// admission, never substituted by an ordinary fork.
    Vfork,
}

/// Classify a clone flags word into its derivation class, fail-closed.
///
/// Errors: `Inval` for unknown bits or malformed combinations (Linux clone
/// EINVAL rules); `Opnotsupp` for known-but-unadmitted combinations
/// (namespaces, shared-VM without thread/vfork, FD-table sharing fork), so a
/// missing capability is reported honestly instead of faking success or
/// falling back to a different relation.
pub fn classify_clone(flags: u64) -> Result<CloneClass, Errno> {
    let signal = flags & CSIGNAL;
    let share = flags & !CSIGNAL;
    if share & !CLONE_KNOWN != 0 {
        return Err(Errno::Inval);
    }
    // Linux: a termination signal must be a valid signal number (1..=64) or 0.
    if signal > 64 {
        return Err(Errno::Inval);
    }
    if share & CLONE_NAMESPACES != 0 {
        // Namespace creation is not admitted in the current slice.
        return Err(Errno::Opnotsupp);
    }
    // Linux ordering rules: CLONE_THREAD requires CLONE_SIGHAND, and
    // CLONE_SIGHAND requires CLONE_VM.
    if share & CLONE_THREAD != 0 && share & CLONE_SIGHAND == 0 {
        return Err(Errno::Inval);
    }
    if share & CLONE_SIGHAND != 0 && share & CLONE_VM == 0 {
        return Err(Errno::Inval);
    }
    if share & CLONE_THREAD != 0 {
        // Threads share the VM and signal handlers; they send no exit signal.
        if signal != 0 || share & CLONE_VFORK != 0 {
            return Err(Errno::Inval);
        }
        return Ok(CloneClass::Thread);
    }
    if share & CLONE_VFORK != 0 {
        // vfork-class requires real VM sharing; CLONE_VFORK alone is malformed.
        if share & CLONE_VM == 0 {
            return Err(Errno::Inval);
        }
        if signal != SIGCHLD {
            return Err(Errno::Inval);
        }
        // The signed static slice lends the VM alone. In particular, the
        // new process has its own FD and signal tables and no TID writes.
        if share != CLONE_VM | CLONE_VFORK {
            return Err(Errno::Opnotsupp);
        }
        return Ok(CloneClass::Vfork);
    }
    if share & CLONE_VM != 0 {
        // Shared-VM process creation without CLONE_THREAD/CLONE_VFORK is a
        // distinct relation the slice does not admit; never fake it as fork.
        return Err(Errno::Opnotsupp);
    }
    if share != 0 {
        // FD-table/fs/sighand sharing without a shared VM is not fork-class
        // inheritance (fork copies FD *references*, not the table).
        return Err(Errno::Opnotsupp);
    }
    if signal == SIGCHLD {
        Ok(CloneClass::Fork)
    } else {
        // No SIGCHLD notification: not the admitted fork-class composition.
        Err(Errno::Opnotsupp)
    }
}

/// Operations dispatched to the protected process, signal and FD owners.
/// The caller authenticates the stopped root, Linux ABI and sandbox first.
/// Classification itself grants no authority to create or address a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessCall {
    Clone,
    Fork,
    Vfork,
    Execve,
    Wait4,
    Kill,
    RtSigaction,
    Futex,
    Read,
    Write,
}

/// Route AArch64 syscall numbers. Only clone(2) interprets the first argument
/// here. Other calls keep their original registers for the selected owner.
/// None leaves VM, lifecycle and remaining syscalls to their existing decoders.
pub fn decode_process_call(nr: u64, first: u64) -> Result<Option<ProcessCall>, Errno> {
    Ok(Some(match nr {
        220 => match classify_clone(first)? {
            CloneClass::Thread => ProcessCall::Clone,
            CloneClass::Fork => ProcessCall::Fork,
            CloneClass::Vfork => ProcessCall::Vfork,
        },
        221 => ProcessCall::Execve,
        260 => ProcessCall::Wait4,
        129..=131 => ProcessCall::Kill, // kill, tkill, tgkill
        134 => ProcessCall::RtSigaction,
        98 => ProcessCall::Futex,
        63 => ProcessCall::Read,
        64 => ProcessCall::Write,
        _ => return Ok(None),
    }))
}

/// Linux wait status word (the raw value waitpid/waitid report). Encodes exit
/// code, terminating signal and core-dump bit exactly; stop/continue statuses
/// are produced by `ChildChange::wait_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus(u32);

impl ExitStatus {
    /// Normal exit: `code << 8`, low byte zero.
    pub const fn exited(code: u8) -> Self {
        Self((code as u32) << 8)
    }
    /// Terminated by a signal (1..=64); bit 0x80 marks a core dump.
    pub fn signaled(signal: u8, core_dumped: bool) -> Result<Self, Errno> {
        if signal == 0 || signal > 64 {
            return Err(Errno::Inval);
        }
        Ok(Self(signal as u32 | if core_dumped { 0x80 } else { 0 }))
    }
    pub const fn raw(self) -> u32 {
        self.0
    }
    pub const fn if_exited(self) -> Option<u8> {
        if self.0 & 0x7f == 0 {
            Some((self.0 >> 8) as u8)
        } else {
            None
        }
    }
    pub const fn if_signaled(self) -> Option<u8> {
        let low = self.0 & 0x7f;
        if low != 0 && low != 0x7f {
            Some((self.0 & 0x7f) as u8)
        } else {
            None
        }
    }
}

/// waitpid option bits (Linux). Unknown bits fail closed.
pub const WNOHANG: u32 = 1;
pub const WUNTRACED: u32 = 2;
pub const WCONTINUED: u32 = 8;
/// waitid-only: leave the zombie unreaped (peek).
pub const WNOWAIT: u32 = 0x0100_0000;
const WAIT_OPTIONS: u32 = WNOHANG | WUNTRACED | WCONTINUED | WNOWAIT;

/// One child's exit/reap receipt, owned by the native supervisor. The exit
/// status is recorded exactly once; a zombie is reaped exactly once. A wait
/// after reaping reports `Child` (ECHILD) — the retained receipt is evidence,
/// not a living child. Bounded: no allocation, no event queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitReceipt {
    status: Option<ExitStatus>,
    reaped: bool,
}

impl Default for ExitReceipt {
    fn default() -> Self {
        Self::new()
    }
}

impl ExitReceipt {
    pub const fn new() -> Self {
        Self {
            status: None,
            reaped: false,
        }
    }
    pub const fn is_zombie(&self) -> bool {
        self.status.is_some() && !self.reaped
    }
    pub const fn is_reaped(&self) -> bool {
        self.reaped
    }
    /// Record the terminal exit once. A second record (e.g. a racing exit
    /// notification) is `Busy` and never overwrites the first status.
    pub fn record_exit(&mut self, status: ExitStatus) -> Result<(), Errno> {
        if self.status.is_some() {
            return Err(Errno::Busy);
        }
        self.status = Some(status);
        Ok(())
    }
    /// Reap a zombie. `WNOHANG` with no zombie yields `Ok(None)` (waitpid 0);
    /// `WNOWAIT` peeks without consuming. After a consuming reap the receipt
    /// is retired and any further wait is `Child` (ECHILD).
    pub fn reap(&mut self, options: u32) -> Result<Option<ExitStatus>, Errno> {
        if options & !WAIT_OPTIONS != 0 {
            return Err(Errno::Inval);
        }
        if self.reaped {
            return Err(Errno::Child);
        }
        match self.status {
            None => Ok(None),
            Some(status) => {
                if options & WNOWAIT == 0 {
                    self.reaped = true;
                }
                Ok(Some(status))
            }
        }
    }
}

/// Reparent living children of an exited process to the native supervisor
/// (LAC §8.1 adoption rule). Only `parent_pid` metadata changes; identities,
/// memberships and retained receipts are untouched. Returns the number of
/// children adopted. The supervisor calls this at the serialized lifecycle
/// boundary; a caller-supplied PID is never adoption authority by itself.
pub fn adopt_orphans(
    members: &mut [Option<Membership>],
    exited_pid: u32,
    supervisor_pid: u32,
) -> usize {
    let mut adopted = 0;
    for member in members.iter_mut().flatten() {
        if member.parent_pid == exited_pid && member.identity.pid() != exited_pid {
            member.parent_pid = supervisor_pid;
            adopted += 1;
        }
    }
    adopted
}

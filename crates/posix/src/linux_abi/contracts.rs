//! Per-call Linux interface contract registration (LAC §6.2; LA-T01).
//!
//! CANDIDATE/NOT_RUN. This registry records, for every admitted call, the
//! target ISA numbers, register/width contract, nested struct layout /
//! alignment / endianness, input-copy and output rules, object owner,
//! authorization, sharing semantics, blocking/restart behavior, linearization
//! point, side effects, errors, quota, lifecycle and a validation case — not
//! just a function name. Ignorable bits and must-reject bits are separated per
//! call (see [`super::dispatch::mmap_unknown_bits`]); nested pointers are
//! declared so an outer-struct check is never the only check.
//!
//! The registry assigns no new syscall number: every number here is the pinned
//! musl 1.2.6 number already admitted by [`super::decode`]. The seven trailing
//! `Call` variants belong to the historical desktop personality, carry no
//! Linux ISA number, and are unreachable through the protected Linux bridge
//! ([`super::decode_linux`] refuses their whole number block).
//!
//! Struct sizes/alignments are bounded candidate proposals for the B0 freeze,
//! pending the CI-2 differential against the frozen kernel/UAPI; they are not
//! frozen bindings. The registry grants no authority: the protected installer
//! and the native object owner still recheck authorization at admission.

use super::Call;
use crate::Errno;

/// Endianness of the admitted Linux wire structs. Both admitted 64-bit Linux
/// ABIs are little-endian; this is recorded per struct, not assumed globally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endianness {
    Little,
}

/// One ISA-specific struct layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructLayout {
    pub size_bytes: u16,
    pub align_bytes: u16,
    pub endianness: Endianness,
}

/// One nested user struct a call copies in or out. `variable_length` marks
/// structs whose tail (e.g. a dirent name) is sized by a length field and must
/// be bounded separately, never trusted from the outer header alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructContract {
    pub name: &'static str,
    pub aarch64: StructLayout,
    pub x86_64: StructLayout,
    pub copy_in: bool,
    pub copy_out: bool,
    /// The struct embeds user pointers needing their own bounded copy and
    /// validation; checking only the outer struct is never sufficient.
    pub nested_pointers: bool,
    pub variable_length: bool,
}

const fn layout(size_bytes: u16, align_bytes: u16) -> StructLayout {
    StructLayout {
        size_bytes,
        align_bytes,
        endianness: Endianness::Little,
    }
}

#[allow(clippy::too_many_arguments)]
const fn sc(
    name: &'static str,
    size_a64: u16,
    align_a64: u16,
    size_x64: u16,
    align_x64: u16,
    copy_in: bool,
    copy_out: bool,
    nested_pointers: bool,
    variable_length: bool,
) -> StructContract {
    StructContract {
        name,
        aarch64: layout(size_a64, align_a64),
        x86_64: layout(size_x64, align_x64),
        copy_in,
        copy_out,
        nested_pointers,
        variable_length,
    }
}

// Shared nested-struct layouts (candidate sizes; see module note).
const TIMESPEC_IN: StructContract = sc("timespec", 16, 8, 16, 8, true, false, false, false);
const TIMESPEC_OUT: StructContract = sc("timespec", 16, 8, 16, 8, false, true, false, false);
const TIMEVAL_OUT: StructContract = sc("timeval", 16, 8, 16, 8, false, true, false, false);
const STAT_OUT: StructContract = sc("stat", 128, 8, 144, 8, false, true, false, false);
const SIGACTION_IN: StructContract = sc("sigaction", 32, 8, 32, 8, true, false, false, false);
const SIGSET_IN: StructContract = sc("sigset_t", 8, 8, 8, 8, true, false, false, false);
const SIGSET_OUT: StructContract = sc("sigset_t", 8, 8, 8, 8, false, true, false, false);
const STACK_T: StructContract = sc("stack_t", 24, 8, 24, 8, true, true, false, false);
const RUSAGE_OUT: StructContract = sc("rusage", 144, 8, 144, 8, false, true, false, false);
const RLIMIT: StructContract = sc("rlimit", 16, 8, 16, 8, true, true, false, false);
const ITIMERVAL: StructContract = sc("itimerval", 32, 8, 32, 8, true, true, false, false);
const ITIMERSPEC: StructContract = sc("itimerspec", 32, 8, 32, 8, true, true, false, false);
const UTSNAME_OUT: StructContract = sc("utsname", 390, 1, 390, 1, false, true, false, false);
const IOVEC_IN: StructContract = sc("iovec", 16, 8, 16, 8, true, false, true, false);
const POLLFD: StructContract = sc("pollfd", 8, 4, 8, 4, true, true, false, false);
const EPOLL_EVENT: StructContract = sc("epoll_event", 16, 8, 12, 4, true, true, false, false);
const MSGHDR: StructContract = sc("msghdr", 56, 8, 56, 8, true, true, true, false);
const SOCKADDR_IN: StructContract = sc("sockaddr", 16, 4, 16, 4, true, false, false, false);
const SOCKADDR_OUT: StructContract = sc("sockaddr", 16, 4, 16, 4, false, true, false, false);
const DIRENT64_OUT: StructContract = sc("linux_dirent64", 19, 8, 19, 8, false, true, false, true);

/// Register/width contract. Both admitted ABIs pass 64-bit arguments; the
/// register names (x0..x5 vs rdi,rsi,rdx,r10,r8,r9) and the clone argument
/// order differ per ISA and are handled by [`super::decode`]. `pointer_args`
/// is a bitmask of the argument registers that carry user pointers requiring a
/// bounded copy; it is never a capability grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterContract {
    pub arg_count: u8,
    pub width_bits: u8,
    pub pointer_args: u8,
}

const fn regs(arg_count: u8, pointer_args: u8) -> RegisterContract {
    RegisterContract {
        arg_count,
        width_bits: 64,
        pointer_args,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectOwner {
    None,
    Process,
    Thread,
    SharedDescriptionStore,
    VfsAuthority,
    VmOwner,
    SignalOwner,
    LifecycleOwner,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authorization {
    None,
    Credentials,
    DescriptorHolder,
    PathTraversal,
    ProcessIdentity,
    VmSpace,
    SignalPermission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sharing {
    Private,
    SharedOffset,
    SharedVm,
    SharedSignalHandlers,
    SharedFdTable,
    Inherited,
}

/// Blocking/restart behavior. `SA_RESTART` is not a universal auto-retry:
/// partial I/O returns a legal committed count and never replays committed
/// bytes (LAC §8.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blocking {
    NonBlocking,
    Interruptible,
    RestartIfNoProgress,
    PartialIoLegal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SideEffect {
    FileContent,
    FileOffset,
    FdTable,
    DirectoryEntry,
    VmLayout,
    ProcessState,
    SignalState,
    CredentialState,
    ResourceLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quota {
    None,
    FdTable,
    VmBudget,
    FileStore,
    SignalQueue,
    ProcessSlots,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifecycle {
    PerCall,
    DescriptorLifetime,
    ProcessLifetime,
    ImageGeneration,
}

/// One machine-readable per-call interface contract (LAC §6.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallContract {
    pub call: Call,
    pub aarch64_number: Option<u64>,
    pub x86_64_number: Option<u64>,
    pub registers: RegisterContract,
    pub structs: &'static [StructContract],
    pub owner: ObjectOwner,
    pub authorization: Authorization,
    pub sharing: Sharing,
    pub blocking: Blocking,
    pub linearization: &'static str,
    pub side_effects: &'static [SideEffect],
    pub errors: &'static [Errno],
    pub quota: Quota,
    pub lifecycle: Lifecycle,
    pub validation_case: &'static str,
}

/// Shared responsibility profile; per-call numbers, registers, structs,
/// linearization point, errors and validation case are still registered
/// individually below.
#[derive(Clone, Copy)]
struct Profile {
    owner: ObjectOwner,
    authorization: Authorization,
    sharing: Sharing,
    blocking: Blocking,
    side_effects: &'static [SideEffect],
    quota: Quota,
    lifecycle: Lifecycle,
}

const P_FD_READ: Profile = Profile {
    owner: ObjectOwner::SharedDescriptionStore,
    authorization: Authorization::DescriptorHolder,
    sharing: Sharing::SharedOffset,
    blocking: Blocking::PartialIoLegal,
    side_effects: &[SideEffect::FileOffset],
    quota: Quota::FdTable,
    lifecycle: Lifecycle::DescriptorLifetime,
};
const P_FD_WRITE: Profile = Profile {
    owner: ObjectOwner::SharedDescriptionStore,
    authorization: Authorization::DescriptorHolder,
    sharing: Sharing::SharedOffset,
    blocking: Blocking::PartialIoLegal,
    side_effects: &[SideEffect::FileContent, SideEffect::FileOffset],
    quota: Quota::FdTable,
    lifecycle: Lifecycle::DescriptorLifetime,
};
const P_FD_CONTROL: Profile = Profile {
    owner: ObjectOwner::SharedDescriptionStore,
    authorization: Authorization::DescriptorHolder,
    sharing: Sharing::SharedOffset,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::FdTable],
    quota: Quota::FdTable,
    lifecycle: Lifecycle::DescriptorLifetime,
};
const P_PATH_LOOKUP: Profile = Profile {
    owner: ObjectOwner::VfsAuthority,
    authorization: Authorization::PathTraversal,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[],
    quota: Quota::FileStore,
    lifecycle: Lifecycle::PerCall,
};
const P_PATH_MUTATE: Profile = Profile {
    owner: ObjectOwner::VfsAuthority,
    authorization: Authorization::PathTraversal,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::DirectoryEntry, SideEffect::FileContent],
    quota: Quota::FileStore,
    lifecycle: Lifecycle::PerCall,
};
const P_PROCESS_INFO: Profile = Profile {
    owner: ObjectOwner::Process,
    authorization: Authorization::None,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[],
    quota: Quota::None,
    lifecycle: Lifecycle::ProcessLifetime,
};
const P_CREDENTIALS: Profile = Profile {
    owner: ObjectOwner::Process,
    authorization: Authorization::ProcessIdentity,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::CredentialState],
    quota: Quota::None,
    lifecycle: Lifecycle::ProcessLifetime,
};
const P_VM: Profile = Profile {
    owner: ObjectOwner::VmOwner,
    authorization: Authorization::VmSpace,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::VmLayout],
    quota: Quota::VmBudget,
    lifecycle: Lifecycle::ImageGeneration,
};
const P_SIGNAL_SEND: Profile = Profile {
    owner: ObjectOwner::SignalOwner,
    authorization: Authorization::SignalPermission,
    sharing: Sharing::SharedSignalHandlers,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::SignalState],
    quota: Quota::SignalQueue,
    lifecycle: Lifecycle::ProcessLifetime,
};
const P_SIGNAL_MASK: Profile = Profile {
    owner: ObjectOwner::Thread,
    authorization: Authorization::None,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::SignalState],
    quota: Quota::None,
    lifecycle: Lifecycle::ProcessLifetime,
};
const P_CLOCK: Profile = Profile {
    owner: ObjectOwner::None,
    authorization: Authorization::None,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[],
    quota: Quota::None,
    lifecycle: Lifecycle::PerCall,
};
const P_CLOCK_WAIT: Profile = Profile {
    owner: ObjectOwner::None,
    authorization: Authorization::None,
    sharing: Sharing::Private,
    blocking: Blocking::Interruptible,
    side_effects: &[],
    quota: Quota::None,
    lifecycle: Lifecycle::PerCall,
};
const P_SOCKET: Profile = Profile {
    owner: ObjectOwner::SharedDescriptionStore,
    authorization: Authorization::DescriptorHolder,
    sharing: Sharing::SharedOffset,
    blocking: Blocking::Interruptible,
    side_effects: &[SideEffect::FdTable],
    quota: Quota::FdTable,
    lifecycle: Lifecycle::DescriptorLifetime,
};
const P_SPAWN: Profile = Profile {
    owner: ObjectOwner::LifecycleOwner,
    authorization: Authorization::ProcessIdentity,
    sharing: Sharing::Inherited,
    blocking: Blocking::NonBlocking,
    side_effects: &[SideEffect::ProcessState],
    quota: Quota::ProcessSlots,
    lifecycle: Lifecycle::ProcessLifetime,
};
const P_LEGACY: Profile = Profile {
    owner: ObjectOwner::None,
    authorization: Authorization::None,
    sharing: Sharing::Private,
    blocking: Blocking::NonBlocking,
    side_effects: &[],
    quota: Quota::None,
    lifecycle: Lifecycle::PerCall,
};

#[allow(clippy::too_many_arguments)]
const fn entry(
    call: Call,
    aarch64_number: Option<u64>,
    x86_64_number: Option<u64>,
    registers: RegisterContract,
    structs: &'static [StructContract],
    p: Profile,
    linearization: &'static str,
    errors: &'static [Errno],
    validation_case: &'static str,
) -> CallContract {
    CallContract {
        call,
        aarch64_number,
        x86_64_number,
        registers,
        structs,
        owner: p.owner,
        authorization: p.authorization,
        sharing: p.sharing,
        blocking: p.blocking,
        linearization,
        side_effects: p.side_effects,
        errors,
        quota: p.quota,
        lifecycle: p.lifecycle,
        validation_case,
    }
}

/// Look up the registered interface contract for one call. Total over `Call`;
/// the match is compile-time exhaustive so a new variant cannot escape
/// registration. Legacy desktop operations return a contract with no Linux
/// number, marking them outside the Linux namespace.
pub fn contract(call: Call) -> CallContract {
    match call {
        Call::Readlinkat => entry(
            Call::Readlinkat,
            Some(78),
            Some(267),
            regs(4, 0b110),
            &[],
            P_PATH_LOOKUP,
            "path resolution under the authorized root view",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Inval,
                Errno::Fault,
                Errno::Nametoolong,
            ],
            "LA-T01/readlinkat",
        ),
        Call::Symlinkat => entry(
            Call::Symlinkat,
            Some(36),
            Some(266),
            regs(3, 0b101),
            &[],
            P_PATH_MUTATE,
            "directory entry commit under the VFS authority",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Exist,
                Errno::Inval,
                Errno::Fault,
                Errno::Nospc,
            ],
            "LA-T01/symlinkat",
        ),
        Call::Accept => entry(
            Call::Accept,
            Some(202),
            Some(43),
            regs(3, 0b110),
            &[SOCKADDR_OUT],
            P_SOCKET,
            "connection dequeue under the listener lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
            ],
            "LA-T01/accept",
        ),
        Call::Accept4 => entry(
            Call::Accept4,
            Some(242),
            Some(288),
            regs(4, 0b110),
            &[SOCKADDR_OUT],
            P_SOCKET,
            "connection dequeue under the listener lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
            ],
            "LA-T01/accept4",
        ),
        Call::ArchPrctl => entry(
            Call::ArchPrctl,
            None,
            Some(158),
            regs(2, 0b10),
            &[],
            P_PROCESS_INFO,
            "thread-pointer register update",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/archprctl",
        ),
        Call::Bind => entry(
            Call::Bind,
            Some(200),
            Some(49),
            regs(3, 0b10),
            &[SOCKADDR_IN],
            P_SOCKET,
            "address assignment under the socket lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Access,
                Errno::Addrinuse,
                Errno::Fault,
            ],
            "LA-T01/bind",
        ),
        Call::Brk => entry(
            Call::Brk,
            Some(214),
            Some(12),
            regs(1, 0),
            &[],
            P_VM,
            "program break commit under the VM owner; returns the actual break",
            &[Errno::Nomem],
            "LA-T01/brk",
        ),
        Call::Chdir => entry(
            Call::Chdir,
            Some(49),
            Some(80),
            regs(1, 0b1),
            &[],
            P_PATH_LOOKUP,
            "cwd update after authorized traversal",
            &[Errno::Noent, Errno::Access, Errno::Notdir, Errno::Fault],
            "LA-T01/chdir",
        ),
        Call::Chroot => entry(
            Call::Chroot,
            Some(51),
            Some(161),
            regs(1, 0b1),
            &[],
            P_PATH_LOOKUP,
            "root scope update after authorization",
            &[Errno::Access, Errno::Noent, Errno::Fault],
            "LA-T01/chroot",
        ),
        Call::Fchdir => entry(
            Call::Fchdir,
            Some(50),
            Some(81),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "cwd update from a held directory descriptor",
            &[Errno::Badf, Errno::Notdir, Errno::Access],
            "LA-T01/fchdir",
        ),
        Call::Fchown => entry(
            Call::Fchown,
            Some(55),
            Some(93),
            regs(3, 0),
            &[],
            P_FD_CONTROL,
            "ownership commit under credential authority",
            &[Errno::Badf, Errno::Access, Errno::Perm, Errno::Fault],
            "LA-T01/fchown",
        ),
        Call::Fchownat => entry(
            Call::Fchownat,
            Some(54),
            Some(260),
            regs(5, 0b10),
            &[],
            P_PATH_MUTATE,
            "ownership commit under credential authority",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Perm,
                Errno::Fault,
            ],
            "LA-T01/fchownat",
        ),
        Call::Faccessat2 => entry(
            Call::Faccessat2,
            Some(439),
            Some(439),
            regs(4, 0b10),
            &[],
            P_PATH_LOOKUP,
            "access check under the authorized root view",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Inval,
                Errno::Fault,
            ],
            "LA-T01/faccessat2",
        ),
        Call::Fchmodat2 => entry(
            Call::Fchmodat2,
            Some(452),
            Some(452),
            regs(4, 0b10),
            &[],
            P_PATH_MUTATE,
            "mode commit under credential authority",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Perm,
                Errno::Inval,
                Errno::Fault,
            ],
            "LA-T01/fchmodat2",
        ),
        Call::Getgroups => entry(
            Call::Getgroups,
            Some(158),
            Some(115),
            regs(2, 0b10),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/getgroups",
        ),
        Call::Setgroups => entry(
            Call::Setgroups,
            Some(159),
            Some(116),
            regs(2, 0b10),
            &[],
            P_CREDENTIALS,
            "group list commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Fault],
            "LA-T01/setgroups",
        ),
        Call::Setuid => entry(
            Call::Setuid,
            Some(146),
            Some(105),
            regs(1, 0),
            &[],
            P_CREDENTIALS,
            "uid commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Again],
            "LA-T01/setuid",
        ),
        Call::Setgid => entry(
            Call::Setgid,
            Some(144),
            Some(106),
            regs(1, 0),
            &[],
            P_CREDENTIALS,
            "gid commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Again],
            "LA-T01/setgid",
        ),
        Call::Setreuid => entry(
            Call::Setreuid,
            Some(145),
            Some(113),
            regs(2, 0),
            &[],
            P_CREDENTIALS,
            "uid commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Again],
            "LA-T01/setreuid",
        ),
        Call::Setregid => entry(
            Call::Setregid,
            Some(143),
            Some(114),
            regs(2, 0),
            &[],
            P_CREDENTIALS,
            "gid commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Again],
            "LA-T01/setregid",
        ),
        Call::Setresuid => entry(
            Call::Setresuid,
            Some(147),
            Some(117),
            regs(3, 0),
            &[],
            P_CREDENTIALS,
            "uid commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Again],
            "LA-T01/setresuid",
        ),
        Call::Setresgid => entry(
            Call::Setresgid,
            Some(149),
            Some(119),
            regs(3, 0),
            &[],
            P_CREDENTIALS,
            "gid commit under credential authority",
            &[Errno::Perm, Errno::Inval, Errno::Again],
            "LA-T01/setresgid",
        ),
        Call::Setfsuid => entry(
            Call::Setfsuid,
            Some(151),
            Some(122),
            regs(1, 0),
            &[],
            P_CREDENTIALS,
            "fsuid commit under credential authority",
            &[Errno::Perm, Errno::Inval],
            "LA-T01/setfsuid",
        ),
        Call::Setfsgid => entry(
            Call::Setfsgid,
            Some(152),
            Some(123),
            regs(1, 0),
            &[],
            P_CREDENTIALS,
            "fsgid commit under credential authority",
            &[Errno::Perm, Errno::Inval],
            "LA-T01/setfsgid",
        ),
        Call::Setrlimit => entry(
            Call::Setrlimit,
            Some(164),
            Some(160),
            regs(2, 0b10),
            &[RLIMIT],
            P_CREDENTIALS,
            "limit commit under the resource authority",
            &[Errno::Perm, Errno::Inval, Errno::Fault],
            "LA-T01/setrlimit",
        ),
        Call::ClockGetres => entry(
            Call::ClockGetres,
            Some(114),
            Some(229),
            regs(2, 0b10),
            &[TIMESPEC_OUT],
            P_CLOCK,
            "clock resolution read",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/clockgetres",
        ),
        Call::ClockGettime => entry(
            Call::ClockGettime,
            Some(113),
            Some(228),
            regs(2, 0b10),
            &[TIMESPEC_OUT],
            P_CLOCK,
            "monotonic/realtime clock read",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/clockgettime",
        ),
        Call::ClockNanosleep => entry(
            Call::ClockNanosleep,
            Some(115),
            Some(230),
            regs(4, 0b1100),
            &[TIMESPEC_IN, TIMESPEC_OUT],
            P_CLOCK_WAIT,
            "timer arm under the clock owner",
            &[Errno::Inval, Errno::Intr, Errno::Fault],
            "LA-T01/clocknanosleep",
        ),
        Call::Clone => entry(
            Call::Clone,
            Some(220),
            Some(56),
            regs(5, 0b11110),
            &[],
            P_SPAWN,
            "task creation commit under the lifecycle owner",
            &[Errno::Inval, Errno::Nomem, Errno::Again, Errno::Perm],
            "LA-T01/clone",
        ),
        Call::Close => entry(
            Call::Close,
            Some(57),
            Some(3),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "descriptor table removal; committed close never replays",
            &[Errno::Badf, Errno::Intr, Errno::Io],
            "LA-T01/close",
        ),
        Call::Connect => entry(
            Call::Connect,
            Some(203),
            Some(42),
            regs(3, 0b10),
            &[SOCKADDR_IN],
            P_SOCKET,
            "connection attempt under the socket lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Inprogress,
                Errno::Connrefused,
                Errno::Fault,
            ],
            "LA-T01/connect",
        ),
        Call::Dup => entry(
            Call::Dup,
            Some(23),
            Some(32),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "descriptor table insert sharing the same OFD",
            &[Errno::Badf, Errno::Mfile, Errno::Inval],
            "LA-T01/dup",
        ),
        Call::Dup2 => entry(
            Call::Dup2,
            None,
            Some(33),
            regs(2, 0),
            &[],
            P_FD_CONTROL,
            "descriptor table replace sharing the same OFD",
            &[Errno::Badf, Errno::Mfile, Errno::Inval],
            "LA-T01/dup2",
        ),
        Call::Dup3 => entry(
            Call::Dup3,
            Some(24),
            Some(292),
            regs(3, 0),
            &[],
            P_FD_CONTROL,
            "descriptor table insert sharing the same OFD",
            &[Errno::Badf, Errno::Mfile, Errno::Inval],
            "LA-T01/dup3",
        ),
        Call::EpollCreate1 => entry(
            Call::EpollCreate1,
            Some(20),
            Some(291),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "epoll instance creation",
            &[Errno::Inval, Errno::Mfile, Errno::Nomem],
            "LA-T01/epollcreate1",
        ),
        Call::EpollCtl => entry(
            Call::EpollCtl,
            Some(21),
            Some(233),
            regs(4, 0b1000),
            &[EPOLL_EVENT],
            P_FD_CONTROL,
            "interest list edit under the epoll lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Exist,
                Errno::Noent,
                Errno::Nomem,
                Errno::Fault,
            ],
            "LA-T01/epollctl",
        ),
        Call::EpollPwait => entry(
            Call::EpollPwait,
            Some(22),
            Some(281),
            regs(5, 0b10010),
            &[EPOLL_EVENT, SIGSET_IN],
            P_FD_CONTROL,
            "ready list dequeue under the epoll lock",
            &[Errno::Badf, Errno::Inval, Errno::Intr, Errno::Fault],
            "LA-T01/epollpwait",
        ),
        Call::Eventfd2 => entry(
            Call::Eventfd2,
            Some(19),
            Some(290),
            regs(2, 0),
            &[],
            P_FD_CONTROL,
            "counter object creation",
            &[Errno::Inval, Errno::Mfile, Errno::Nomem],
            "LA-T01/eventfd2",
        ),
        Call::Execve => entry(
            Call::Execve,
            Some(221),
            Some(59),
            regs(3, 0b111),
            &[],
            P_SPAWN,
            "atomic image switch after target verification",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Noexec,
                Errno::Inval,
                Errno::Nomem,
                Errno::Fault,
            ],
            "LA-T01/execve",
        ),
        Call::Exit => entry(
            Call::Exit,
            Some(93),
            Some(60),
            regs(1, 0),
            &[],
            P_SPAWN,
            "thread exit commit under the lifecycle owner",
            &[],
            "LA-T01/exit",
        ),
        Call::ExitGroup => entry(
            Call::ExitGroup,
            Some(94),
            Some(231),
            regs(1, 0),
            &[],
            P_SPAWN,
            "process exit commit under the lifecycle owner",
            &[],
            "LA-T01/exitgroup",
        ),
        Call::Faccessat => entry(
            Call::Faccessat,
            Some(48),
            Some(269),
            regs(3, 0b10),
            &[],
            P_PATH_LOOKUP,
            "access check under the authorized root view",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Inval,
                Errno::Fault,
            ],
            "LA-T01/faccessat",
        ),
        Call::Fchmod => entry(
            Call::Fchmod,
            Some(52),
            Some(91),
            regs(2, 0),
            &[],
            P_FD_CONTROL,
            "mode commit under credential authority",
            &[Errno::Badf, Errno::Access, Errno::Perm, Errno::Fault],
            "LA-T01/fchmod",
        ),
        Call::Fchmodat => entry(
            Call::Fchmodat,
            Some(53),
            Some(268),
            regs(3, 0b10),
            &[],
            P_PATH_MUTATE,
            "mode commit under credential authority",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Perm,
                Errno::Fault,
            ],
            "LA-T01/fchmodat",
        ),
        Call::Fcntl => entry(
            Call::Fcntl,
            Some(25),
            Some(72),
            regs(3, 0b100),
            &[],
            P_FD_CONTROL,
            "descriptor control under the OFD lock",
            &[Errno::Badf, Errno::Inval, Errno::Again, Errno::Fault],
            "LA-T01/fcntl",
        ),
        Call::Fdatasync => entry(
            Call::Fdatasync,
            Some(83),
            Some(75),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "data durability commit under the VFS authority",
            &[Errno::Badf, Errno::Io, Errno::Inval],
            "LA-T01/fdatasync",
        ),
        Call::Flock => entry(
            Call::Flock,
            Some(32),
            Some(73),
            regs(2, 0),
            &[],
            P_FD_CONTROL,
            "lock state edit under the OFD lock",
            &[Errno::Badf, Errno::Inval, Errno::Again, Errno::Intr],
            "LA-T01/flock",
        ),
        Call::Fork => entry(
            Call::Fork,
            None,
            Some(57),
            regs(0, 0),
            &[],
            P_SPAWN,
            "task creation commit under the lifecycle owner",
            &[Errno::Again, Errno::Nomem],
            "LA-T01/fork",
        ),
        Call::Fstat => entry(
            Call::Fstat,
            Some(80),
            Some(5),
            regs(2, 0b10),
            &[STAT_OUT],
            P_FD_CONTROL,
            "metadata read of a held descriptor",
            &[Errno::Badf, Errno::Fault, Errno::Overflow],
            "LA-T01/fstat",
        ),
        Call::Fsync => entry(
            Call::Fsync,
            Some(82),
            Some(74),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "durability commit under the VFS authority",
            &[Errno::Badf, Errno::Io, Errno::Inval],
            "LA-T01/fsync",
        ),
        Call::Ftruncate => entry(
            Call::Ftruncate,
            Some(46),
            Some(77),
            regs(2, 0),
            &[],
            P_FD_WRITE,
            "length commit under the VFS authority",
            &[Errno::Badf, Errno::Inval, Errno::Fbig, Errno::Access],
            "LA-T01/ftruncate",
        ),
        Call::Futex => entry(
            Call::Futex,
            Some(98),
            Some(202),
            regs(6, 0b11001),
            &[TIMESPEC_IN],
            P_PROCESS_INFO,
            "wait/wake under the futex hash bucket lock",
            &[
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
                Errno::Timedout,
            ],
            "LA-T01/futex",
        ),
        Call::Getcwd => entry(
            Call::Getcwd,
            Some(17),
            Some(79),
            regs(2, 0b1),
            &[],
            P_PROCESS_INFO,
            "cwd path read under the root view",
            &[Errno::Inval, Errno::Fault, Errno::Range, Errno::Access],
            "LA-T01/getcwd",
        ),
        Call::Getdents64 => entry(
            Call::Getdents64,
            Some(61),
            Some(217),
            regs(3, 0b10),
            &[DIRENT64_OUT],
            P_FD_READ,
            "directory entry read under the OFD lock",
            &[Errno::Badf, Errno::Notdir, Errno::Fault, Errno::Inval],
            "LA-T01/getdents64",
        ),
        Call::Getegid => entry(
            Call::Getegid,
            Some(177),
            Some(108),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[],
            "LA-T01/getegid",
        ),
        Call::Geteuid => entry(
            Call::Geteuid,
            Some(175),
            Some(107),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[],
            "LA-T01/geteuid",
        ),
        Call::Getgid => entry(
            Call::Getgid,
            Some(176),
            Some(104),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[],
            "LA-T01/getgid",
        ),
        Call::Getitimer => entry(
            Call::Getitimer,
            Some(102),
            Some(36),
            regs(2, 0b10),
            &[ITIMERVAL],
            P_CLOCK,
            "timer read under the itimer owner",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/getitimer",
        ),
        Call::Getpeername => entry(
            Call::Getpeername,
            Some(205),
            Some(52),
            regs(3, 0b110),
            &[SOCKADDR_OUT],
            P_SOCKET,
            "peer address read under the socket lock",
            &[Errno::Badf, Errno::Notconn, Errno::Inval, Errno::Fault],
            "LA-T01/getpeername",
        ),
        Call::Getpgid => entry(
            Call::Getpgid,
            Some(155),
            Some(121),
            regs(1, 0),
            &[],
            P_PROCESS_INFO,
            "process group read under the identity authority",
            &[Errno::Srch, Errno::Perm],
            "LA-T01/getpgid",
        ),
        Call::Getpid => entry(
            Call::Getpid,
            Some(172),
            Some(39),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected identity snapshot",
            &[],
            "LA-T01/getpid",
        ),
        Call::Getppid => entry(
            Call::Getppid,
            Some(173),
            Some(110),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected identity snapshot",
            &[],
            "LA-T01/getppid",
        ),
        Call::Getrandom => entry(
            Call::Getrandom,
            Some(278),
            Some(318),
            regs(3, 0b1),
            &[],
            P_CLOCK,
            "entropy read under the random owner",
            &[Errno::Inval, Errno::Fault, Errno::Again],
            "LA-T01/getrandom",
        ),
        Call::Getresgid => entry(
            Call::Getresgid,
            Some(150),
            Some(120),
            regs(3, 0b111),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[Errno::Fault],
            "LA-T01/getresgid",
        ),
        Call::Getresuid => entry(
            Call::Getresuid,
            Some(148),
            Some(118),
            regs(3, 0b111),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[Errno::Fault],
            "LA-T01/getresuid",
        ),
        Call::Getrlimit => entry(
            Call::Getrlimit,
            Some(163),
            Some(97),
            regs(2, 0b10),
            &[RLIMIT],
            P_PROCESS_INFO,
            "limit read under the resource authority",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/getrlimit",
        ),
        Call::Getsid => entry(
            Call::Getsid,
            Some(156),
            Some(124),
            regs(1, 0),
            &[],
            P_PROCESS_INFO,
            "session read under the identity authority",
            &[Errno::Srch, Errno::Perm],
            "LA-T01/getsid",
        ),
        Call::Getsockname => entry(
            Call::Getsockname,
            Some(204),
            Some(51),
            regs(3, 0b110),
            &[SOCKADDR_OUT],
            P_SOCKET,
            "local address read under the socket lock",
            &[Errno::Badf, Errno::Inval, Errno::Fault],
            "LA-T01/getsockname",
        ),
        Call::Getsockopt => entry(
            Call::Getsockopt,
            Some(209),
            Some(55),
            regs(5, 0b11000),
            &[],
            P_SOCKET,
            "option read under the socket lock",
            &[Errno::Badf, Errno::Inval, Errno::Noprotoopt, Errno::Fault],
            "LA-T01/getsockopt",
        ),
        Call::Gettid => entry(
            Call::Gettid,
            Some(178),
            Some(186),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected identity snapshot",
            &[],
            "LA-T01/gettid",
        ),
        Call::Gettimeofday => entry(
            Call::Gettimeofday,
            Some(169),
            Some(96),
            regs(2, 0b11),
            &[TIMEVAL_OUT],
            P_CLOCK,
            "wall clock read",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/gettimeofday",
        ),
        Call::Getuid => entry(
            Call::Getuid,
            Some(174),
            Some(102),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "atomic read of the protected credential snapshot",
            &[],
            "LA-T01/getuid",
        ),
        Call::InotifyInit1 => entry(
            Call::InotifyInit1,
            Some(26),
            Some(294),
            regs(1, 0),
            &[],
            P_FD_CONTROL,
            "inotify instance creation",
            &[Errno::Inval, Errno::Mfile, Errno::Nomem],
            "LA-T01/inotifyinit1",
        ),
        Call::InotifyAddWatch => entry(
            Call::InotifyAddWatch,
            Some(27),
            Some(254),
            regs(3, 0b10),
            &[],
            P_PATH_LOOKUP,
            "watch registration under the authorized root view",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Inval,
                Errno::Nospc,
                Errno::Fault,
            ],
            "LA-T01/inotifyaddwatch",
        ),
        Call::InotifyRmWatch => entry(
            Call::InotifyRmWatch,
            Some(28),
            Some(255),
            regs(2, 0),
            &[],
            P_FD_CONTROL,
            "watch removal under the inotify lock",
            &[Errno::Badf, Errno::Inval],
            "LA-T01/inotifyrmwatch",
        ),
        Call::Ioctl => entry(
            Call::Ioctl,
            Some(29),
            Some(16),
            regs(3, 0b100),
            &[],
            P_FD_CONTROL,
            "device control under the descriptor owner",
            &[Errno::Badf, Errno::Inval, Errno::Notty, Errno::Fault],
            "LA-T01/ioctl",
        ),
        Call::Kill => entry(
            Call::Kill,
            Some(129),
            Some(62),
            regs(2, 0),
            &[],
            P_SIGNAL_SEND,
            "signal enqueue under the target signal lock",
            &[Errno::Srch, Errno::Perm, Errno::Inval],
            "LA-T01/kill",
        ),
        Call::Listen => entry(
            Call::Listen,
            Some(201),
            Some(50),
            regs(2, 0),
            &[],
            P_SOCKET,
            "listener state edit under the socket lock",
            &[Errno::Badf, Errno::Inval, Errno::Opnotsupp],
            "LA-T01/listen",
        ),
        Call::Lseek => entry(
            Call::Lseek,
            Some(62),
            Some(8),
            regs(3, 0),
            &[],
            P_FD_CONTROL,
            "offset edit under the OFD lock",
            &[Errno::Badf, Errno::Inval, Errno::Spipe, Errno::Overflow],
            "LA-T01/lseek",
        ),
        Call::MemfdCreate => entry(
            Call::MemfdCreate,
            Some(279),
            Some(319),
            regs(2, 0b1),
            &[],
            P_FD_CONTROL,
            "anonymous file object creation",
            &[Errno::Inval, Errno::Mfile, Errno::Nomem, Errno::Fault],
            "LA-T01/memfdcreate",
        ),
        Call::Mkdirat => entry(
            Call::Mkdirat,
            Some(34),
            Some(258),
            regs(3, 0b10),
            &[],
            P_PATH_MUTATE,
            "directory entry commit under the VFS authority",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Exist,
                Errno::Inval,
                Errno::Nospc,
                Errno::Fault,
            ],
            "LA-T01/mkdirat",
        ),
        Call::Mmap => entry(
            Call::Mmap,
            Some(222),
            Some(9),
            regs(6, 0),
            &[],
            P_VM,
            "mapping commit under the VM owner; unknown-bit rule per dispatch",
            &[
                Errno::Inval,
                Errno::Nomem,
                Errno::Access,
                Errno::Again,
                Errno::Opnotsupp,
                Errno::Exist,
            ],
            "LA-T01/mmap",
        ),
        Call::Mprotect => entry(
            Call::Mprotect,
            Some(226),
            Some(10),
            regs(3, 0),
            &[],
            P_VM,
            "protection edit under the VM owner with PTE/TLB evidence",
            &[Errno::Inval, Errno::Nomem, Errno::Access],
            "LA-T01/mprotect",
        ),
        Call::Munmap => entry(
            Call::Munmap,
            Some(215),
            Some(11),
            regs(2, 0),
            &[],
            P_VM,
            "mapping removal under the VM owner",
            &[Errno::Inval],
            "LA-T01/munmap",
        ),
        Call::Nanosleep => entry(
            Call::Nanosleep,
            Some(101),
            Some(35),
            regs(2, 0b11),
            &[TIMESPEC_IN, TIMESPEC_OUT],
            P_CLOCK_WAIT,
            "timer arm under the clock owner",
            &[Errno::Inval, Errno::Intr, Errno::Fault],
            "LA-T01/nanosleep",
        ),
        Call::Newfstatat => entry(
            Call::Newfstatat,
            Some(79),
            Some(262),
            regs(4, 0b110),
            &[STAT_OUT],
            P_PATH_LOOKUP,
            "metadata read under the authorized root view",
            &[
                Errno::Badf,
                Errno::Noent,
                Errno::Access,
                Errno::Notdir,
                Errno::Fault,
                Errno::Overflow,
            ],
            "LA-T01/newfstatat",
        ),
        Call::Openat => entry(
            Call::Openat,
            Some(56),
            Some(257),
            regs(4, 0b10),
            &[],
            P_PATH_LOOKUP,
            "OFD creation/open under the authorized root view",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Exist,
                Errno::Inval,
                Errno::Mfile,
                Errno::Nospc,
                Errno::Fault,
            ],
            "LA-T01/openat",
        ),
        Call::Pipe2 => entry(
            Call::Pipe2,
            Some(59),
            Some(293),
            regs(2, 0b1),
            &[],
            P_FD_CONTROL,
            "pipe object creation",
            &[Errno::Mfile, Errno::Nomem, Errno::Inval, Errno::Fault],
            "LA-T01/pipe2",
        ),
        Call::Poll => entry(
            Call::Poll,
            None,
            Some(7),
            regs(3, 0b1),
            &[POLLFD],
            P_FD_CONTROL,
            "readiness poll under the descriptor owners",
            &[Errno::Inval, Errno::Intr, Errno::Fault, Errno::Nomem],
            "LA-T01/poll",
        ),
        Call::Ppoll => entry(
            Call::Ppoll,
            Some(73),
            Some(271),
            regs(4, 0b1001),
            &[POLLFD, TIMESPEC_IN, SIGSET_IN],
            P_FD_CONTROL,
            "readiness poll under the descriptor owners",
            &[Errno::Inval, Errno::Intr, Errno::Fault, Errno::Nomem],
            "LA-T01/ppoll",
        ),
        Call::Pread64 => entry(
            Call::Pread64,
            Some(67),
            Some(17),
            regs(4, 0b10),
            &[],
            P_FD_READ,
            "positional read under the OFD lock; offset not advanced",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Fault,
                Errno::Intr,
                Errno::Again,
                Errno::Io,
                Errno::Spipe,
            ],
            "LA-T01/pread64",
        ),
        Call::Prlimit64 => entry(
            Call::Prlimit64,
            Some(261),
            Some(302),
            regs(4, 0b1100),
            &[RLIMIT],
            P_CREDENTIALS,
            "limit read/commit under the resource authority",
            &[Errno::Srch, Errno::Perm, Errno::Inval, Errno::Fault],
            "LA-T01/prlimit64",
        ),
        Call::Pwrite64 => entry(
            Call::Pwrite64,
            Some(68),
            Some(18),
            regs(4, 0b10),
            &[],
            P_FD_WRITE,
            "positional write under the OFD lock; offset not advanced",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Fault,
                Errno::Intr,
                Errno::Again,
                Errno::Io,
                Errno::Spipe,
                Errno::Nospc,
            ],
            "LA-T01/pwrite64",
        ),
        Call::Read => entry(
            Call::Read,
            Some(63),
            Some(0),
            regs(3, 0b10),
            &[],
            P_FD_READ,
            "read commit under the OFD lock; partial count is legal",
            &[
                Errno::Badf,
                Errno::Fault,
                Errno::Intr,
                Errno::Again,
                Errno::Io,
                Errno::Isdir,
            ],
            "LA-T01/read",
        ),
        Call::Readv => entry(
            Call::Readv,
            Some(65),
            Some(19),
            regs(3, 0b10),
            &[IOVEC_IN],
            P_FD_READ,
            "scatter read commit under the OFD lock",
            &[
                Errno::Badf,
                Errno::Fault,
                Errno::Intr,
                Errno::Again,
                Errno::Io,
                Errno::Inval,
            ],
            "LA-T01/readv",
        ),
        Call::Recvfrom => entry(
            Call::Recvfrom,
            Some(207),
            Some(45),
            regs(6, 0b110010),
            &[SOCKADDR_OUT],
            P_SOCKET,
            "datagram dequeue under the socket lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
                Errno::Notconn,
            ],
            "LA-T01/recvfrom",
        ),
        Call::Recvmsg => entry(
            Call::Recvmsg,
            Some(212),
            Some(47),
            regs(3, 0b10),
            &[MSGHDR],
            P_SOCKET,
            "message dequeue under the socket lock; ancillary bounded",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
                Errno::Nomem,
            ],
            "LA-T01/recvmsg",
        ),
        Call::Renameat => entry(
            Call::Renameat,
            Some(38),
            Some(264),
            regs(4, 0b1010),
            &[],
            P_PATH_MUTATE,
            "atomic directory entry rename under the VFS authority",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Exist,
                Errno::Notempty,
                Errno::Inval,
                Errno::Nospc,
                Errno::Fault,
            ],
            "LA-T01/renameat",
        ),
        Call::Renameat2 => entry(
            Call::Renameat2,
            Some(276),
            Some(316),
            regs(5, 0b1010),
            &[],
            P_PATH_MUTATE,
            "atomic directory entry rename under the VFS authority",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Exist,
                Errno::Notempty,
                Errno::Inval,
                Errno::Nospc,
                Errno::Fault,
            ],
            "LA-T01/renameat2",
        ),
        Call::RtSigaction => entry(
            Call::RtSigaction,
            Some(134),
            Some(13),
            regs(3, 0b110),
            &[SIGACTION_IN],
            P_SIGNAL_MASK,
            "handler disposition edit under the signal lock",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/rtsigaction",
        ),
        Call::RtSigpending => entry(
            Call::RtSigpending,
            Some(136),
            Some(127),
            regs(1, 0b1),
            &[SIGSET_OUT],
            P_SIGNAL_MASK,
            "pending set read; neither queue is consumed",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/rtsigpending",
        ),
        Call::RtSigprocmask => entry(
            Call::RtSigprocmask,
            Some(135),
            Some(14),
            regs(3, 0b110),
            &[SIGSET_IN, SIGSET_OUT],
            P_SIGNAL_MASK,
            "mask edit under the thread signal lock",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/rtsigprocmask",
        ),
        Call::RtSigreturn => entry(
            Call::RtSigreturn,
            Some(139),
            Some(15),
            regs(0, 0),
            &[],
            P_SIGNAL_MASK,
            "context restore validated against the signal frame",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/rtsigreturn",
        ),
        Call::SchedYield => entry(
            Call::SchedYield,
            Some(124),
            Some(24),
            regs(0, 0),
            &[],
            P_PROCESS_INFO,
            "scheduler yield hint",
            &[],
            "LA-T01/schedyield",
        ),
        Call::Sendmsg => entry(
            Call::Sendmsg,
            Some(211),
            Some(46),
            regs(3, 0b10),
            &[MSGHDR],
            P_SOCKET,
            "message enqueue under the socket lock; ancillary bounded",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
                Errno::Nomem,
                Errno::Pipe,
            ],
            "LA-T01/sendmsg",
        ),
        Call::Sendto => entry(
            Call::Sendto,
            Some(206),
            Some(44),
            regs(6, 0b110010),
            &[SOCKADDR_IN],
            P_SOCKET,
            "datagram enqueue under the socket lock",
            &[
                Errno::Badf,
                Errno::Inval,
                Errno::Again,
                Errno::Intr,
                Errno::Fault,
                Errno::Notconn,
                Errno::Pipe,
            ],
            "LA-T01/sendto",
        ),
        Call::SetTidAddress => entry(
            Call::SetTidAddress,
            Some(96),
            Some(218),
            regs(1, 0b1),
            &[],
            P_PROCESS_INFO,
            "clear_child_tid registration under the identity owner",
            &[Errno::Fault],
            "LA-T01/settidaddress",
        ),
        Call::Setpgid => entry(
            Call::Setpgid,
            Some(154),
            Some(109),
            regs(2, 0),
            &[],
            P_CREDENTIALS,
            "process group edit under the identity authority",
            &[Errno::Srch, Errno::Perm, Errno::Inval],
            "LA-T01/setpgid",
        ),
        Call::Setsid => entry(
            Call::Setsid,
            Some(157),
            Some(112),
            regs(0, 0),
            &[],
            P_CREDENTIALS,
            "session creation under the identity authority",
            &[Errno::Perm],
            "LA-T01/setsid",
        ),
        Call::Setitimer => entry(
            Call::Setitimer,
            Some(103),
            Some(38),
            regs(3, 0b110),
            &[ITIMERVAL],
            P_CLOCK,
            "timer arm under the itimer owner",
            &[Errno::Inval, Errno::Fault],
            "LA-T01/setitimer",
        ),
        Call::Setsockopt => entry(
            Call::Setsockopt,
            Some(208),
            Some(54),
            regs(5, 0b1000),
            &[],
            P_SOCKET,
            "option edit under the socket lock",
            &[Errno::Badf, Errno::Inval, Errno::Noprotoopt, Errno::Fault],
            "LA-T01/setsockopt",
        ),
        Call::Shutdown => entry(
            Call::Shutdown,
            Some(210),
            Some(48),
            regs(2, 0),
            &[],
            P_SOCKET,
            "half-close under the socket lock",
            &[Errno::Badf, Errno::Inval, Errno::Notconn],
            "LA-T01/shutdown",
        ),
        Call::Sigaltstack => entry(
            Call::Sigaltstack,
            Some(132),
            Some(131),
            regs(2, 0b11),
            &[STACK_T],
            P_SIGNAL_MASK,
            "altstack edit under the thread signal lock",
            &[Errno::Inval, Errno::Fault, Errno::Nomem],
            "LA-T01/sigaltstack",
        ),
        Call::Socket => entry(
            Call::Socket,
            Some(198),
            Some(41),
            regs(3, 0),
            &[],
            P_SOCKET,
            "socket object creation",
            &[
                Errno::Inval,
                Errno::Mfile,
                Errno::Nomem,
                Errno::Afnotsupport,
                Errno::Protonosupport,
            ],
            "LA-T01/socket",
        ),
        Call::Socketpair => entry(
            Call::Socketpair,
            Some(199),
            Some(53),
            regs(4, 0b1000),
            &[],
            P_SOCKET,
            "connected socket pair creation",
            &[
                Errno::Inval,
                Errno::Mfile,
                Errno::Nomem,
                Errno::Afnotsupport,
                Errno::Fault,
            ],
            "LA-T01/socketpair",
        ),
        Call::Tgkill => entry(
            Call::Tgkill,
            Some(131),
            Some(234),
            regs(3, 0),
            &[],
            P_SIGNAL_SEND,
            "signal enqueue under the target signal lock",
            &[Errno::Srch, Errno::Perm, Errno::Inval],
            "LA-T01/tgkill",
        ),
        Call::TimerfdCreate => entry(
            Call::TimerfdCreate,
            Some(85),
            Some(283),
            regs(2, 0),
            &[],
            P_FD_CONTROL,
            "timer object creation",
            &[Errno::Inval, Errno::Mfile, Errno::Nomem],
            "LA-T01/timerfdcreate",
        ),
        Call::TimerfdGettime => entry(
            Call::TimerfdGettime,
            Some(87),
            Some(287),
            regs(2, 0b10),
            &[ITIMERSPEC],
            P_FD_CONTROL,
            "timer read under the timerfd lock",
            &[Errno::Badf, Errno::Inval, Errno::Fault],
            "LA-T01/timerfdgettime",
        ),
        Call::TimerfdSettime => entry(
            Call::TimerfdSettime,
            Some(86),
            Some(286),
            regs(4, 0b1100),
            &[ITIMERSPEC],
            P_FD_CONTROL,
            "timer arm under the timerfd lock",
            &[Errno::Badf, Errno::Inval, Errno::Fault],
            "LA-T01/timerfdsettime",
        ),
        Call::Tkill => entry(
            Call::Tkill,
            Some(130),
            Some(200),
            regs(2, 0),
            &[],
            P_SIGNAL_SEND,
            "signal enqueue under the target signal lock",
            &[Errno::Srch, Errno::Perm, Errno::Inval],
            "LA-T01/tkill",
        ),
        Call::Umask => entry(
            Call::Umask,
            Some(166),
            Some(95),
            regs(1, 0),
            &[],
            P_CREDENTIALS,
            "umask edit under the credential authority",
            &[],
            "LA-T01/umask",
        ),
        Call::Uname => entry(
            Call::Uname,
            Some(160),
            Some(63),
            regs(1, 0b1),
            &[UTSNAME_OUT],
            P_PROCESS_INFO,
            "identity read consistent with the installed Profile",
            &[Errno::Fault],
            "LA-T01/uname",
        ),
        Call::Unlinkat => entry(
            Call::Unlinkat,
            Some(35),
            Some(263),
            regs(3, 0b10),
            &[],
            P_PATH_MUTATE,
            "directory entry removal under the VFS authority",
            &[
                Errno::Noent,
                Errno::Access,
                Errno::Isdir,
                Errno::Notempty,
                Errno::Inval,
                Errno::Fault,
            ],
            "LA-T01/unlinkat",
        ),
        Call::Wait4 => entry(
            Call::Wait4,
            Some(260),
            Some(61),
            regs(4, 0b1010),
            &[RUSAGE_OUT],
            P_SPAWN,
            "child reap under the lifecycle owner",
            &[Errno::Child, Errno::Intr, Errno::Inval, Errno::Fault],
            "LA-T01/wait4",
        ),
        Call::Write => entry(
            Call::Write,
            Some(64),
            Some(1),
            regs(3, 0b10),
            &[],
            P_FD_WRITE,
            "write commit under the OFD lock; partial count is legal",
            &[
                Errno::Badf,
                Errno::Fault,
                Errno::Intr,
                Errno::Again,
                Errno::Io,
                Errno::Nospc,
                Errno::Pipe,
                Errno::Fbig,
            ],
            "LA-T01/write",
        ),
        Call::Writev => entry(
            Call::Writev,
            Some(66),
            Some(20),
            regs(3, 0b10),
            &[IOVEC_IN],
            P_FD_WRITE,
            "gather write commit under the OFD lock",
            &[
                Errno::Badf,
                Errno::Fault,
                Errno::Intr,
                Errno::Again,
                Errno::Io,
                Errno::Inval,
                Errno::Nospc,
            ],
            "LA-T01/writev",
        ),
        // Historical desktop personality: no Linux ISA number, unreachable
        // through the protected Linux bridge (decode_linux refuses the block).
        Call::DisplayInfo => entry(
            Call::DisplayInfo,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-displayinfo",
        ),
        Call::DisplayBlit => entry(
            Call::DisplayBlit,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-displayblit",
        ),
        Call::InputRead => entry(
            Call::InputRead,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-inputread",
        ),
        Call::InputState => entry(
            Call::InputState,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-inputstate",
        ),
        Call::Spawn => entry(
            Call::Spawn,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-spawn",
        ),
        Call::CheckpointStart => entry(
            Call::CheckpointStart,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-checkpointstart",
        ),
        Call::CheckpointPoll => entry(
            Call::CheckpointPoll,
            None,
            None,
            regs(0, 0),
            &[],
            P_LEGACY,
            "legacy desktop only; not a Linux syscall",
            &[],
            "LA-T01/legacy-checkpointpoll",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ImageAbi;
    use crate::linux_abi::{decode, decode_linux};

    #[test]
    fn registry_is_total_over_every_call() {
        for call in Call::ALL {
            let c = contract(call);
            assert_eq!(c.call, call);
            assert_eq!(c.registers.width_bits, 64);
            assert!(!c.validation_case.is_empty());
            assert!(!c.linearization.is_empty());
        }
        assert_eq!(Call::ALL.len(), 133);
    }

    #[test]
    fn registered_numbers_match_the_pinned_decode_table() {
        // Every registered Linux number must decode back to the same call on
        // its ISA; the registry invents no number. args[0]=1 satisfies the
        // legacy epoll_create size preflight in the shared table.
        let args = [1, 0, 0, 0, 0, 0];
        for call in Call::ALL {
            let c = contract(call);
            if let Some(number) = c.aarch64_number {
                assert_eq!(
                    decode_linux(ImageAbi::Aarch64, number, args).unwrap().call,
                    call,
                    "aarch64 number mismatch for {call:?}"
                );
            }
            if let Some(number) = c.x86_64_number {
                assert_eq!(
                    decode_linux(ImageAbi::X86_64, number, args).unwrap().call,
                    call,
                    "x86_64 number mismatch for {call:?}"
                );
            }
        }
    }

    #[test]
    fn legacy_desktop_operations_carry_no_linux_number() {
        for call in [
            Call::DisplayInfo,
            Call::DisplayBlit,
            Call::InputRead,
            Call::InputState,
            Call::Spawn,
            Call::CheckpointStart,
            Call::CheckpointPoll,
        ] {
            let c = contract(call);
            assert_eq!(c.aarch64_number, None);
            assert_eq!(c.x86_64_number, None);
        }
    }

    #[test]
    fn collision_counterexample_numbers_are_registered_to_linux_calls() {
        // LAC §6.1: AArch64 Linux 0x40 is write, 0x50 is fstat. The native F04
        // meanings (read_snapshot/service_call) are a different namespace; the
        // number alone never selects a table.
        assert_eq!(contract(Call::Write).aarch64_number, Some(0x40));
        assert_eq!(contract(Call::Fstat).aarch64_number, Some(0x50));
    }

    #[test]
    fn isa_specific_calls_register_only_their_own_number() {
        assert_eq!(contract(Call::Fork).aarch64_number, None);
        assert_eq!(contract(Call::Fork).x86_64_number, Some(57));
        assert_eq!(contract(Call::Dup2).aarch64_number, None);
        assert_eq!(contract(Call::Poll).aarch64_number, None);
        assert_eq!(contract(Call::ArchPrctl).aarch64_number, None);
        // AArch64 has no dedicated fork; clone carries fork-class behavior.
        assert_eq!(contract(Call::Clone).aarch64_number, Some(220));
    }

    #[test]
    fn nested_pointer_structs_are_declared_not_just_the_outer_header() {
        let readv = contract(Call::Readv);
        assert!(readv.structs.iter().any(|s| s.nested_pointers));
        let recvmsg = contract(Call::Recvmsg);
        assert!(recvmsg.structs.iter().any(|s| s.nested_pointers));
        let dirent = contract(Call::Getdents64);
        assert!(dirent.structs.iter().any(|s| s.variable_length));
    }

    #[test]
    fn stat_layout_differs_per_isa_and_is_little_endian() {
        let stat = &contract(Call::Fstat).structs[0];
        assert_eq!(stat.aarch64.size_bytes, 128);
        assert_eq!(stat.x86_64.size_bytes, 144);
        assert_eq!(stat.aarch64.endianness, Endianness::Little);
        assert_eq!(stat.x86_64.endianness, Endianness::Little);
        assert!(stat.copy_out);
    }

    #[test]
    fn partial_io_calls_never_use_a_blanket_restart_profile() {
        for call in [Call::Read, Call::Write, Call::Readv, Call::Writev] {
            assert_eq!(contract(call).blocking, Blocking::PartialIoLegal);
        }
        // brk returns the actual program break, modeled as a VM commit.
        assert_eq!(contract(Call::Brk).owner, ObjectOwner::VmOwner);
    }

    #[test]
    fn shared_decode_and_linux_decode_agree_for_registered_numbers() {
        let args = [1, 0, 0, 0, 0, 0];
        for call in Call::ALL {
            let c = contract(call);
            for (abi, number) in [
                (ImageAbi::Aarch64, c.aarch64_number),
                (ImageAbi::X86_64, c.x86_64_number),
            ] {
                if let Some(number) = number {
                    assert_eq!(
                        decode(abi, number, args).unwrap().call,
                        decode_linux(abi, number, args).unwrap().call
                    );
                }
            }
        }
    }
}

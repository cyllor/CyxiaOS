//! ISA-specific Linux syscall numbers and wire codecs, separated from shared policy.
//! Number sources: pinned musl 1.2.6 arch/{aarch64,x86_64}/bits/syscall.h.in.
//! Unsupported operations return Nosys; an x86 number is never interpreted as Arm.
use crate::{Errno, FileInfo, ImageAbi};

/// Per-call interface contract registration (LAC §6.2, LA-T01). Candidate
/// data only: it assigns no new number and has no production caller.
pub mod contracts;
/// Linux dispatch return/errno semantics candidates (LA-T01). Pure semantics;
/// the protected kernel-core bridge is the only intended caller.
pub mod dispatch;

pub const X86_64_CLOCK_GETTIME: u64 = 228;
pub const CLOCK_MONOTONIC: u64 = 1;

/// The admitted 64-bit Linux ABIs both use two little-endian 64-bit fields.
pub fn encode_timespec(ns: u64) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    bytes[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
    bytes
}

/// rt_sigpending returns blocked pending signals for the calling thread,
/// including process-directed signals still waiting in the shared queue.
/// Neither queue is consumed; other threads' private queues are not inputs.
/// Both admitted Linux ABIs use an eight-byte kernel sigset_t.
pub fn encode_sigpending(
    thread: &crate::signal::Signals,
    process: &crate::signal::Signals,
    set_size: u64,
) -> Result<[u8; 8], Errno> {
    if set_size != 8 {
        return Err(Errno::Inval);
    }
    Ok(((thread.pending() | process.pending()) & thread.mask()).to_le_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Readlinkat,
    Symlinkat,
    Accept,
    Accept4,
    ArchPrctl,
    Bind,
    Brk,
    Chdir,
    Chroot,
    Fchdir,
    Fchown,
    Fchownat,
    Faccessat2,
    Fchmodat2,
    Getgroups,
    Setgroups,
    Setuid,
    Setgid,
    Setreuid,
    Setregid,
    Setresuid,
    Setresgid,
    Setfsuid,
    Setfsgid,
    Setrlimit,
    ClockGetres,
    ClockGettime,
    ClockNanosleep,
    Clone,
    Close,
    Connect,
    Dup,
    Dup2,
    Dup3,
    EpollCreate1,
    EpollCtl,
    EpollPwait,
    Eventfd2,
    Execve,
    Exit,
    ExitGroup,
    Faccessat,
    Fchmod,
    Fchmodat,
    Fcntl,
    Fdatasync,
    Flock,
    Fork,
    Fstat,
    Fsync,
    Ftruncate,
    Futex,
    Getcwd,
    Getdents64,
    Getegid,
    Geteuid,
    Getgid,
    Getitimer,
    Getpeername,
    Getpgid,
    Getpid,
    Getppid,
    Getrandom,
    Getresgid,
    Getresuid,
    Getrlimit,
    Getsid,
    Getsockname,
    Getsockopt,
    Gettid,
    Gettimeofday,
    Getuid,
    InotifyInit1,
    InotifyAddWatch,
    InotifyRmWatch,
    Ioctl,
    Kill,
    Listen,
    Lseek,
    MemfdCreate,
    Mkdirat,
    Mmap,
    Mprotect,
    Munmap,
    Nanosleep,
    Newfstatat,
    Openat,
    Pipe2,
    Poll,
    Ppoll,
    Pread64,
    Prlimit64,
    Pwrite64,
    Read,
    Readv,
    Recvfrom,
    Recvmsg,
    Renameat,
    Renameat2,
    RtSigaction,
    RtSigpending,
    RtSigprocmask,
    RtSigreturn,
    SchedYield,
    Sendmsg,
    Sendto,
    SetTidAddress,
    Setpgid,
    Setsid,
    Setitimer,
    Setsockopt,
    Shutdown,
    Sigaltstack,
    Socket,
    Socketpair,
    Tgkill,
    TimerfdCreate,
    TimerfdGettime,
    TimerfdSettime,
    Tkill,
    Umask,
    Uname,
    Unlinkat,
    Wait4,
    Write,
    Writev,
    DisplayInfo,
    DisplayBlit,
    InputRead,
    InputState,
    Spawn,
    CheckpointStart,
    CheckpointPoll,
}
impl Call {
    /// Every registered call in enum order. The contract registry is total
    /// over this list. The trailing seven operations belong to the historical
    /// desktop personality, not the Linux namespace: they carry no Linux ISA
    /// number and `decode_linux` refuses their whole number block.
    pub const ALL: [Self; 133] = [
        Self::Readlinkat,
        Self::Symlinkat,
        Self::Accept,
        Self::Accept4,
        Self::ArchPrctl,
        Self::Bind,
        Self::Brk,
        Self::Chdir,
        Self::Chroot,
        Self::Fchdir,
        Self::Fchown,
        Self::Fchownat,
        Self::Faccessat2,
        Self::Fchmodat2,
        Self::Getgroups,
        Self::Setgroups,
        Self::Setuid,
        Self::Setgid,
        Self::Setreuid,
        Self::Setregid,
        Self::Setresuid,
        Self::Setresgid,
        Self::Setfsuid,
        Self::Setfsgid,
        Self::Setrlimit,
        Self::ClockGetres,
        Self::ClockGettime,
        Self::ClockNanosleep,
        Self::Clone,
        Self::Close,
        Self::Connect,
        Self::Dup,
        Self::Dup2,
        Self::Dup3,
        Self::EpollCreate1,
        Self::EpollCtl,
        Self::EpollPwait,
        Self::Eventfd2,
        Self::Execve,
        Self::Exit,
        Self::ExitGroup,
        Self::Faccessat,
        Self::Fchmod,
        Self::Fchmodat,
        Self::Fcntl,
        Self::Fdatasync,
        Self::Flock,
        Self::Fork,
        Self::Fstat,
        Self::Fsync,
        Self::Ftruncate,
        Self::Futex,
        Self::Getcwd,
        Self::Getdents64,
        Self::Getegid,
        Self::Geteuid,
        Self::Getgid,
        Self::Getitimer,
        Self::Getpeername,
        Self::Getpgid,
        Self::Getpid,
        Self::Getppid,
        Self::Getrandom,
        Self::Getresgid,
        Self::Getresuid,
        Self::Getrlimit,
        Self::Getsid,
        Self::Getsockname,
        Self::Getsockopt,
        Self::Gettid,
        Self::Gettimeofday,
        Self::Getuid,
        Self::InotifyInit1,
        Self::InotifyAddWatch,
        Self::InotifyRmWatch,
        Self::Ioctl,
        Self::Kill,
        Self::Listen,
        Self::Lseek,
        Self::MemfdCreate,
        Self::Mkdirat,
        Self::Mmap,
        Self::Mprotect,
        Self::Munmap,
        Self::Nanosleep,
        Self::Newfstatat,
        Self::Openat,
        Self::Pipe2,
        Self::Poll,
        Self::Ppoll,
        Self::Pread64,
        Self::Prlimit64,
        Self::Pwrite64,
        Self::Read,
        Self::Readv,
        Self::Recvfrom,
        Self::Recvmsg,
        Self::Renameat,
        Self::Renameat2,
        Self::RtSigaction,
        Self::RtSigpending,
        Self::RtSigprocmask,
        Self::RtSigreturn,
        Self::SchedYield,
        Self::Sendmsg,
        Self::Sendto,
        Self::SetTidAddress,
        Self::Setpgid,
        Self::Setsid,
        Self::Setitimer,
        Self::Setsockopt,
        Self::Shutdown,
        Self::Sigaltstack,
        Self::Socket,
        Self::Socketpair,
        Self::Tgkill,
        Self::TimerfdCreate,
        Self::TimerfdGettime,
        Self::TimerfdSettime,
        Self::Tkill,
        Self::Umask,
        Self::Uname,
        Self::Unlinkat,
        Self::Wait4,
        Self::Write,
        Self::Writev,
        Self::DisplayInfo,
        Self::DisplayBlit,
        Self::InputRead,
        Self::InputState,
        Self::Spawn,
        Self::CheckpointStart,
        Self::CheckpointPoll,
    ];
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub call: Call,
    pub args: [u64; 6],
}
/// The historical desktop ("CYX") number block. These operations belong to
/// the legacy desktop personality; the protected Linux bridge must never
/// reach them (LAC §6.1: no fallback to the historical NativeOs table).
const LEGACY_DESKTOP_BLOCK: core::ops::RangeInclusive<u64> = 0x4359_5800..=0x4359_58FF;
/// Shared decode for the existing desktop runner: the legacy desktop prefix
/// is admitted first, then the Linux table. Behavior is unchanged.
pub fn decode(abi: ImageAbi, number: u64, args: [u64; 6]) -> Result<Invocation, Errno> {
    let call = match number {
        0x43595801 => Some(Call::DisplayInfo),
        0x43595802 => Some(Call::DisplayBlit),
        0x43595803 => Some(Call::InputRead),
        0x43595804 => Some(Call::InputState),
        0x43595810 => Some(Call::Spawn),
        0x43595820 => Some(Call::CheckpointStart),
        0x43595821 => Some(Call::CheckpointPoll),
        _ => None,
    };
    if let Some(call) = call {
        return Ok(Invocation { call, args });
    }
    decode_linux_table(abi, number, args)
}
/// Linux-namespace-only decode for the protected dispatch bridge (LA-T01).
/// The whole legacy desktop block is refused with ENOSYS before any Linux
/// interpretation, so a Linux task can never reach the historical desktop
/// table through this path. For every other number this is exactly the Linux
/// table the shared `decode` uses; no new number is admitted here.
pub fn decode_linux(abi: ImageAbi, number: u64, args: [u64; 6]) -> Result<Invocation, Errno> {
    if LEGACY_DESKTOP_BLOCK.contains(&number) {
        return Err(Errno::Nosys);
    }
    decode_linux_table(abi, number, args)
}
fn decode_linux_table(abi: ImageAbi, number: u64, mut args: [u64; 6]) -> Result<Invocation, Errno> {
    if abi == ImageAbi::X86_64 {
        let at = (-100i64) as u64;
        let special = match number {
            2 => {
                args = [at, args[0], args[1], args[2], 0, 0];
                Some(Call::Openat)
            }
            4 | 6 => {
                args = [
                    at,
                    args[0],
                    args[1],
                    if number == 6 { 0x100 } else { 0 },
                    0,
                    0,
                ];
                Some(Call::Newfstatat)
            }
            21 => {
                args = [at, args[0], args[1], 0, 0, 0];
                Some(Call::Faccessat)
            }
            22 => {
                args[1] = 0;
                Some(Call::Pipe2)
            }
            82 => {
                args = [at, args[0], at, args[1], 0, 0];
                Some(Call::Renameat)
            }
            83 => {
                args = [at, args[0], args[1], 0, 0, 0];
                Some(Call::Mkdirat)
            }
            84 | 87 => {
                args = [at, args[0], if number == 84 { 0x200 } else { 0 }, 0, 0, 0];
                Some(Call::Unlinkat)
            }
            88 => {
                args = [args[0], at, args[1], 0, 0, 0];
                Some(Call::Symlinkat)
            }
            89 => {
                args = [at, args[0], args[1], args[2], 0, 0];
                Some(Call::Readlinkat)
            }
            90 => {
                args = [at, args[0], args[1], 0, 0, 0];
                Some(Call::Fchmodat)
            }
            92 | 94 => {
                args = [
                    at,
                    args[0],
                    args[1],
                    args[2],
                    if number == 94 { 0x100 } else { 0 },
                    0,
                ];
                Some(Call::Fchownat)
            }
            213 => {
                // Legacy epoll_create takes a signed C int, not a u64 size.
                if (args[0] as i32) <= 0 {
                    return Err(Errno::Inval);
                }
                args[0] = 0;
                Some(Call::EpollCreate1)
            }
            232 => {
                args[4] = 0;
                args[5] = 0;
                Some(Call::EpollPwait)
            }
            253 => {
                args[0] = 0;
                Some(Call::InotifyInit1)
            }
            284 => {
                args[1] = 0;
                Some(Call::Eventfd2)
            }
            _ => None,
        };
        if let Some(call) = special {
            if call == Call::Openat {
                args[2] = decode_open_flags(abi, args[2])?;
            }
            return Ok(Invocation { call, args });
        }
    }
    let call = match abi {
        ImageAbi::Aarch64 => match number {
            17 => Call::Getcwd,
            19 => Call::Eventfd2,
            20 => Call::EpollCreate1,
            21 => Call::EpollCtl,
            22 => Call::EpollPwait,
            23 => Call::Dup,
            24 => Call::Dup3,
            25 => Call::Fcntl,
            26 => Call::InotifyInit1,
            27 => Call::InotifyAddWatch,
            28 => Call::InotifyRmWatch,
            29 => Call::Ioctl,
            32 => Call::Flock,
            34 => Call::Mkdirat,
            35 => Call::Unlinkat,
            36 => Call::Symlinkat,
            38 => Call::Renameat,
            46 => Call::Ftruncate,
            48 => Call::Faccessat,
            49 => Call::Chdir,
            50 => Call::Fchdir,
            51 => Call::Chroot,
            54 => Call::Fchownat,
            55 => Call::Fchown,
            52 => Call::Fchmod,
            53 => Call::Fchmodat,
            56 => Call::Openat,
            57 => Call::Close,
            59 => Call::Pipe2,
            61 => Call::Getdents64,
            62 => Call::Lseek,
            63 => Call::Read,
            64 => Call::Write,
            65 => Call::Readv,
            66 => Call::Writev,
            67 => Call::Pread64,
            68 => Call::Pwrite64,
            73 => Call::Ppoll,
            78 => Call::Readlinkat,
            79 => Call::Newfstatat,
            80 => Call::Fstat,
            82 => Call::Fsync,
            83 => Call::Fdatasync,
            85 => Call::TimerfdCreate,
            86 => Call::TimerfdSettime,
            87 => Call::TimerfdGettime,
            93 => Call::Exit,
            94 => Call::ExitGroup,
            96 => Call::SetTidAddress,
            98 => Call::Futex,
            101 => Call::Nanosleep,
            102 => Call::Getitimer,
            103 => Call::Setitimer,
            113 => Call::ClockGettime,
            114 => Call::ClockGetres,
            115 => Call::ClockNanosleep,
            124 => Call::SchedYield,
            129 => Call::Kill,
            130 => Call::Tkill,
            131 => Call::Tgkill,
            132 => Call::Sigaltstack,
            134 => Call::RtSigaction,
            135 => Call::RtSigprocmask,
            136 => Call::RtSigpending,
            139 => Call::RtSigreturn,
            143 => Call::Setregid,
            144 => Call::Setgid,
            145 => Call::Setreuid,
            146 => Call::Setuid,
            147 => Call::Setresuid,
            149 => Call::Setresgid,
            151 => Call::Setfsuid,
            152 => Call::Setfsgid,
            158 => Call::Getgroups,
            159 => Call::Setgroups,
            164 => Call::Setrlimit,
            148 => Call::Getresuid,
            150 => Call::Getresgid,
            154 => Call::Setpgid,
            155 => Call::Getpgid,
            156 => Call::Getsid,
            157 => Call::Setsid,
            160 => Call::Uname,
            163 => Call::Getrlimit,
            166 => Call::Umask,
            169 => Call::Gettimeofday,
            172 => Call::Getpid,
            173 => Call::Getppid,
            174 => Call::Getuid,
            175 => Call::Geteuid,
            176 => Call::Getgid,
            177 => Call::Getegid,
            178 => Call::Gettid,
            198 => Call::Socket,
            199 => Call::Socketpair,
            200 => Call::Bind,
            201 => Call::Listen,
            202 => Call::Accept,
            203 => Call::Connect,
            204 => Call::Getsockname,
            205 => Call::Getpeername,
            206 => Call::Sendto,
            207 => Call::Recvfrom,
            208 => Call::Setsockopt,
            209 => Call::Getsockopt,
            210 => Call::Shutdown,
            211 => Call::Sendmsg,
            212 => Call::Recvmsg,
            214 => Call::Brk,
            215 => Call::Munmap,
            220 => Call::Clone,
            221 => Call::Execve,
            222 => Call::Mmap,
            226 => Call::Mprotect,
            242 => Call::Accept4,
            260 => Call::Wait4,
            261 => Call::Prlimit64,
            276 => Call::Renameat2,
            278 => Call::Getrandom,
            279 => Call::MemfdCreate,
            439 => Call::Faccessat2,
            452 => Call::Fchmodat2,
            _ => return Err(Errno::Nosys),
        },
        ImageAbi::X86_64 => match number {
            0 => Call::Read,
            1 => Call::Write,
            3 => Call::Close,
            5 => Call::Fstat,
            7 => Call::Poll,
            8 => Call::Lseek,
            9 => Call::Mmap,
            10 => Call::Mprotect,
            11 => Call::Munmap,
            12 => Call::Brk,
            13 => Call::RtSigaction,
            14 => Call::RtSigprocmask,
            15 => Call::RtSigreturn,
            16 => Call::Ioctl,
            17 => Call::Pread64,
            18 => Call::Pwrite64,
            19 => Call::Readv,
            20 => Call::Writev,
            24 => Call::SchedYield,
            32 => Call::Dup,
            33 => Call::Dup2,
            35 => Call::Nanosleep,
            36 => Call::Getitimer,
            38 => Call::Setitimer,
            39 => Call::Getpid,
            41 => Call::Socket,
            42 => Call::Connect,
            43 => Call::Accept,
            44 => Call::Sendto,
            45 => Call::Recvfrom,
            46 => Call::Sendmsg,
            47 => Call::Recvmsg,
            48 => Call::Shutdown,
            49 => Call::Bind,
            50 => Call::Listen,
            51 => Call::Getsockname,
            52 => Call::Getpeername,
            53 => Call::Socketpair,
            54 => Call::Setsockopt,
            55 => Call::Getsockopt,
            56 => Call::Clone,
            57 => Call::Fork,
            59 => Call::Execve,
            60 => Call::Exit,
            61 => Call::Wait4,
            62 => Call::Kill,
            63 => Call::Uname,
            72 => Call::Fcntl,
            73 => Call::Flock,
            74 => Call::Fsync,
            75 => Call::Fdatasync,
            77 => Call::Ftruncate,
            79 => Call::Getcwd,
            80 => Call::Chdir,
            81 => Call::Fchdir,
            93 => Call::Fchown,
            105 => Call::Setuid,
            106 => Call::Setgid,
            113 => Call::Setreuid,
            114 => Call::Setregid,
            115 => Call::Getgroups,
            116 => Call::Setgroups,
            117 => Call::Setresuid,
            119 => Call::Setresgid,
            122 => Call::Setfsuid,
            123 => Call::Setfsgid,
            160 => Call::Setrlimit,
            161 => Call::Chroot,
            260 => Call::Fchownat,
            91 => Call::Fchmod,
            95 => Call::Umask,
            96 => Call::Gettimeofday,
            97 => Call::Getrlimit,
            102 => Call::Getuid,
            104 => Call::Getgid,
            107 => Call::Geteuid,
            108 => Call::Getegid,
            109 => Call::Setpgid,
            112 => Call::Setsid,
            110 => Call::Getppid,
            118 => Call::Getresuid,
            120 => Call::Getresgid,
            121 => Call::Getpgid,
            124 => Call::Getsid,
            127 => Call::RtSigpending,
            131 => Call::Sigaltstack,
            158 => Call::ArchPrctl,
            186 => Call::Gettid,
            200 => Call::Tkill,
            202 => Call::Futex,
            217 => Call::Getdents64,
            218 => Call::SetTidAddress,
            X86_64_CLOCK_GETTIME => Call::ClockGettime,
            229 => Call::ClockGetres,
            230 => Call::ClockNanosleep,
            231 => Call::ExitGroup,
            233 => Call::EpollCtl,
            234 => Call::Tgkill,
            254 => Call::InotifyAddWatch,
            255 => Call::InotifyRmWatch,
            257 => Call::Openat,
            258 => Call::Mkdirat,
            262 => Call::Newfstatat,
            263 => Call::Unlinkat,
            264 => Call::Renameat,
            266 => Call::Symlinkat,
            267 => Call::Readlinkat,
            268 => Call::Fchmodat,
            269 => Call::Faccessat,
            271 => Call::Ppoll,
            281 => Call::EpollPwait,
            283 => Call::TimerfdCreate,
            286 => Call::TimerfdSettime,
            287 => Call::TimerfdGettime,
            288 => Call::Accept4,
            290 => Call::Eventfd2,
            291 => Call::EpollCreate1,
            292 => Call::Dup3,
            293 => Call::Pipe2,
            294 => Call::InotifyInit1,
            302 => Call::Prlimit64,
            316 => Call::Renameat2,
            318 => Call::Getrandom,
            319 => Call::MemfdCreate,
            439 => Call::Faccessat2,
            452 => Call::Fchmodat2,
            _ => return Err(Errno::Nosys),
        },
    };
    if abi == ImageAbi::X86_64 && call == Call::Clone {
        args.swap(3, 4);
    }
    if call == Call::Openat {
        args[2] = decode_open_flags(abi, args[2])?;
    }
    Ok(Invocation { call, args })
}
/// The shared descriptor policy retains its original flag values; translate at
/// the Linux wire boundary, including the inverse F_GETFL conversion.
pub fn decode_open_flags(abi: ImageAbi, flags: u64) -> Result<u64, Errno> {
    let flags = u32::try_from(flags).map_err(|_| Errno::Inval)?;
    if abi == ImageAbi::Aarch64 {
        return Ok(u64::from(flags & !0x20000));
    }
    if flags & 0x4000 != 0 {
        return Err(Errno::Inval);
    } // Unsupported O_DIRECT, never O_DIRECTORY.
    let out = (flags & !(0x8000 | 0x10000 | 0x20000))
        | if flags & 0x10000 != 0 {
            crate::O_DIRECTORY
        } else {
            0
        }
        | if flags & 0x20000 != 0 {
            crate::O_NOFOLLOW
        } else {
            0
        };
    Ok(u64::from(out))
}
pub fn encode_open_flags(abi: ImageAbi, flags: u32) -> u64 {
    if abi == ImageAbi::Aarch64 {
        return u64::from(flags);
    }
    u64::from(
        (flags & !(crate::O_DIRECTORY | crate::O_NOFOLLOW))
            | if flags & crate::O_DIRECTORY != 0 {
                0x10000
            } else {
                0
            }
            | if flags & crate::O_NOFOLLOW != 0 {
                0x20000
            } else {
                0
            },
    )
}
pub const fn epoll_bytes(abi: ImageAbi) -> usize {
    match abi {
        ImageAbi::X86_64 => 12,
        ImageAbi::Aarch64 => 16,
    }
}
pub const fn epoll_data_offset(abi: ImageAbi) -> usize {
    match abi {
        ImageAbi::X86_64 => 4,
        ImageAbi::Aarch64 => 8,
    }
}
pub fn stat_x86_64(info: FileInfo) -> [u8; 144] {
    let mut bytes = [0; 144];
    for (at, value) in [
        (0, 1u64),
        (8, info.inode),
        (16, u64::from(info.links)),
        (48, info.size),
        (56, 4096),
        (64, info.size.div_ceil(512)),
    ] {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes[24..28].copy_from_slice(&info.mode.to_le_bytes());
    bytes[28..32].copy_from_slice(&info.uid.to_le_bytes());
    bytes[32..36].copy_from_slice(&info.gid.to_le_bytes());
    bytes
}

/// The admitted musl clone wrappers leave argument data at the exact child SP.
/// This returns only the access length; it never aligns or moves that pointer.
/// Source: musl v1.2.6 src/thread/{x86_64,aarch64}/clone.s.
pub fn validate_clone_stack(abi: ImageAbi, stack: u64) -> Result<usize, Errno> {
    match abi {
        ImageAbi::Aarch64 => {
            if stack == 0 || !stack.is_multiple_of(16) {
                Err(Errno::Inval)
            } else {
                Ok(16)
            }
        }
        ImageAbi::X86_64 => {
            if !(4096..0x0000_8000_0000_0000).contains(&stack) {
                Err(Errno::Inval)
            } else {
                Ok(8)
            }
        }
    }
}

#[cfg(test)]
mod process_lifecycle_tests {
    use super::*;

    #[test]
    fn linux_x86_fork_number_is_admitted_without_relabeling_arm_calls() {
        // x86-64 has a dedicated fork entry; AArch64 uses clone(SIGCHLD, 0).
        assert_eq!(
            decode(ImageAbi::X86_64, 57, [11, 22, 33, 44, 55, 66])
                .unwrap()
                .call,
            Call::Fork
        );
        assert_eq!(
            decode(ImageAbi::Aarch64, 57, [0; 6]).unwrap().call,
            Call::Close
        );
    }

    #[test]
    fn fork_clone_arguments_remain_architecture_specific() {
        let args = [17, 0, 0, 0x1111, 0x2222, 0];
        let arm = decode(ImageAbi::Aarch64, 220, args).unwrap();
        let x86 = decode(ImageAbi::X86_64, 56, args).unwrap();
        assert_eq!(arm.call, Call::Clone);
        assert_eq!(arm.args, args);
        assert_eq!(x86.call, Call::Clone);
        assert_eq!(x86.args, [17, 0, 0, 0x2222, 0x1111, 0]);
    }

    #[test]
    fn vfork_stays_unsupported_until_its_parent_suspension_contract_exists() {
        assert_eq!(decode(ImageAbi::X86_64, 58, [0; 6]), Err(Errno::Nosys));
    }

    #[test]
    fn execve_uses_each_linux_isa_number_and_preserves_pointer_arguments() {
        let args = [0x1000, 0x2000, 0x3000, 0, 0, 0];
        for (abi, number) in [(ImageAbi::X86_64, 59), (ImageAbi::Aarch64, 221)] {
            assert_eq!(
                decode(abi, number, args),
                Ok(Invocation {
                    call: Call::Execve,
                    args
                })
            );
        }
        assert_eq!(decode(ImageAbi::X86_64, 322, args), Err(Errno::Nosys));
        assert_eq!(decode(ImageAbi::Aarch64, 281, args), Err(Errno::Nosys));
    }
}

#[cfg(test)]
mod namespace_tests {
    use super::*;

    #[test]
    fn protected_linux_decode_refuses_the_whole_legacy_desktop_block() {
        for abi in [ImageAbi::Aarch64, ImageAbi::X86_64] {
            for number in [
                0x4359_5800,
                0x4359_5801,
                0x4359_5802,
                0x4359_5803,
                0x4359_5804,
                0x4359_5810,
                0x4359_5820,
                0x4359_5821,
                0x4359_58FF,
            ] {
                assert_eq!(decode_linux(abi, number, [0; 6]), Err(Errno::Nosys));
            }
        }
    }

    #[test]
    fn shared_desktop_decode_keeps_its_legacy_prefix() {
        // The existing desktop runner still reaches its own operations; the
        // protected Linux path is the one that refuses them.
        assert_eq!(
            decode(ImageAbi::Aarch64, 0x4359_5810, [0; 6]).unwrap().call,
            Call::Spawn
        );
        assert_eq!(
            decode(ImageAbi::X86_64, 0x4359_5801, [0; 6]).unwrap().call,
            Call::DisplayInfo
        );
    }

    #[test]
    fn linux_decode_agrees_with_shared_decode_outside_the_legacy_block() {
        for abi in [ImageAbi::Aarch64, ImageAbi::X86_64] {
            for number in 0..=460u64 {
                let args = [1, 0, 0, 0, 0, 0];
                assert_eq!(decode_linux(abi, number, args), decode(abi, number, args));
            }
        }
    }

    #[test]
    fn collision_numbers_keep_their_linux_meaning_under_linux_decode() {
        // LAC §6.1 counterexamples: AArch64 Linux 64/0x40 is write and 80/0x50
        // is fstat, while native F04 0x40/0x50 are read_snapshot/service_call.
        // The number alone never selects a table; the protected binding does.
        assert_eq!(
            decode_linux(ImageAbi::Aarch64, 0x40, [0; 6]).unwrap().call,
            Call::Write
        );
        assert_eq!(
            decode_linux(ImageAbi::Aarch64, 0x50, [0; 6]).unwrap().call,
            Call::Fstat
        );
        // x86-64 has different meanings for the same numbers; still no native
        // interpretation happens here. 0x50 is chdir on x86-64, and 0x40 is
        // not an admitted x86-64 number at all (ENOSYS, never native).
        assert_eq!(
            decode_linux(ImageAbi::X86_64, 0x50, [0; 6]).unwrap().call,
            Call::Chdir
        );
        assert_eq!(
            decode_linux(ImageAbi::X86_64, 0x40, [0; 6]),
            Err(Errno::Nosys)
        );
    }

    #[test]
    fn unimplemented_linux_numbers_return_enosys_not_fake_success() {
        for abi in [ImageAbi::Aarch64, ImageAbi::X86_64] {
            // clone3 (435) stays genuinely missing on both ISAs; its
            // frozen-build fallback is a registered NOT_RUN probe, not a
            // silently admitted number. 999/MAX are unknown on both.
            for number in [435, 999, u64::MAX] {
                assert_eq!(decode_linux(abi, number, [0; 6]), Err(Errno::Nosys));
            }
        }
        // rseq is ISA-specific: 293 on AArch64, 334 on x86-64. (293 on x86-64
        // is pipe2, a different admitted call — numbers are per-ISA.)
        assert_eq!(
            decode_linux(ImageAbi::Aarch64, 293, [0; 6]),
            Err(Errno::Nosys)
        );
        assert_eq!(
            decode_linux(ImageAbi::X86_64, 334, [0; 6]),
            Err(Errno::Nosys)
        );
    }
}

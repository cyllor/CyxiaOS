#![no_std]
#![forbid(unsafe_code)]
//! Bounded POSIX file domain with explicit credentials. No architecture or raw user pointers.
pub mod ancillary;
mod byte_ring;
pub mod credentials;
pub mod dumpability;
mod fs_security;
#[cfg(feature = "inet-sockets")]
pub mod inet;
mod inet_fd;
pub mod resource_limits;
pub mod seccomp;
pub use cyxia_contracts::ImageAbi;
pub mod devfd;
mod directory;
mod links;
pub mod open_description;
mod page_slots;
pub mod shared_memory;
use open_description::Handle;
pub use open_description::{OpenDescriptions, Released};
#[cfg(feature = "linux-elf")]
pub mod auxv;
pub mod epoll;
pub mod executable;
pub mod flock;
#[cfg(feature = "futex-candidate")]
pub mod futex;
pub mod image;
pub mod inotify;
pub mod ipc;
pub mod itimer;
pub mod limits;
#[cfg(feature = "native-owner-trial")]
pub mod native_process;
pub mod pipe;
pub mod process_identity;
pub mod pty;
pub mod runtime_directory;
pub mod signal;
pub mod spawn;
pub mod timerfd;
pub mod tty_job_control;
pub mod unix;
pub mod usermem;
pub mod vm;
use cyxia_ai_fs::{Error, FileSystem, Inode, Kind, Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Errno {
    Perm = 1,
    Noent = 2,
    Srch = 3,
    Intr = 4,
    Io = 5,
    Nxio = 6,
    Noexec = 8,
    Badf = 9,
    Child = 10,
    Again = 11,
    Nomem = 12,
    TooBig = 7,
    Access = 13,
    Fault = 14,
    Busy = 16,
    Exist = 17,
    Nodev = 19,
    Notdir = 20,
    Isdir = 21,
    Inval = 22,
    Mfile = 24,
    Notty = 25,
    Fbig = 27,
    Nospc = 28,
    Spipe = 29,
    Rofs = 30,
    Pipe = 32,
    Range = 34,
    Nametoolong = 36,
    Nosys = 38,
    Notempty = 39,
    Loop = 40,
    Overflow = 75,
    Noprotoopt = 92,
    Protonosupport = 93,
    Afnotsupport = 97,
    Addrnotavail = 99,
    Netunreach = 101,
    Connreset = 104,
    Already = 114,
    Inprogress = 115,
    Opnotsupp = 95,
    Addrinuse = 98,
    Nobufs = 105,
    Isconn = 106,
    Notconn = 107,
    Connrefused = 111,
    Timedout = 110,
}
impl From<Error> for Errno {
    fn from(e: Error) -> Self {
        match e {
            Error::NotFound => Self::Noent,
            Error::Exists => Self::Exist,
            Error::NotDirectory => Self::Notdir,
            Error::IsDirectory => Self::Isdir,
            Error::NotEmpty => Self::Notempty,
            Error::TooLong => Self::Nametoolong,
            Error::TooLarge => Self::Fbig,
            Error::Full | Error::AiDenied => Self::Nospc,
            Error::InvalidPath => Self::Inval,
            Error::Stale => Self::Badf,
            Error::Exhausted => Self::Overflow,
            Error::InvalidDecision
            | Error::NeedSamples
            | Error::CandidateRejected
            | Error::NoCandidate => Self::Io,
        }
    }
}
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0x40;
pub const O_EXCL: u32 = 0x80;
pub const O_TRUNC: u32 = 0x200;
pub const O_APPEND: u32 = 0x400;
pub const O_NONBLOCK: u32 = 0x800;
pub const O_CLOEXEC: u32 = 0x80000;
pub const O_DIRECTORY: u32 = 0x4000; // Linux AArch64 ABI.
pub const O_NOFOLLOW: u32 = 0x8000;
pub const OPEN_MAX: usize = limits::PROFILE.fds_per_process;
/// Hard upper bound for the frozen `/proc/cyxia/network` v1 line (with its
/// single trailing newline). The network formatter guarantees at most 237 B.
#[cfg(feature = "full-os")]
pub const NETSTATUS_V1_BYTES: usize = 256;

/// The exact protected `/proc/cyxia/network` v1 namespace: the two boot-created
/// directory names, the virtual file and its descendants. Shared by the Linux
/// syscall adapter and the generic posix mutation entry points so a second
/// personality cannot remove or rename the directory chain behind the file.
#[cfg(feature = "full-os")]
pub fn is_protected_netstatus_path(path: &str) -> bool {
    path == "/proc"
        || path == "/proc/cyxia"
        || path == "/proc/cyxia/network"
        || path
            .strip_prefix("/proc/cyxia/network")
            .is_some_and(|suffix| suffix.starts_with('/'))
        // Sibling writable proposal path (netconfig feature): a RAMFS node
        // must not shadow or unlink the virtual control file either.
        || path == "/proc/cyxia/network-config"
        // Sibling read-only DHCPv4 DNS observation line (network-dns).
        || path == "/proc/cyxia/network-dns"
}

#[derive(Clone, Copy)]
enum Object {
    File(Inode),
    Directory {
        inode: Option<Inode>,
        path: Path,
    },
    Null,
    Output,
    Socket(u64),
    InetSocket(u64),
    Pipe(u64),
    Pty(u64),
    Memfd(u64),
    Event {
        counter: u64,
        semaphore: bool,
    },
    Timer(timerfd::Timer),
    Epoll(usize),
    Inotify(usize),
    ReadOnly(u64, &'static [u8], u16),
    /// One immutable per-open text snapshot for the read-only
    /// `/proc/cyxia/network` v1 file. The bytes are copied into the OFD at
    /// open time, so dup shares one snapshot and offset while independent
    /// opens keep independent snapshots. The storage is part of this object
    /// (it dies with the last description reference; there is no side pool).
    #[cfg(feature = "full-os")]
    Snapshot(u64, u16, [u8; NETSTATUS_V1_BYTES]),
    // An immutable FILE-runtime view. The native FILE owner retains the
    // execution token; this variant owns only the shared FD/OFD metadata.
    #[cfg(feature = "native-owner-trial")]
    Runtime(native_process::runtime_file::RuntimeObject),
}
#[derive(Clone, Copy)]
struct Description {
    object: Object,
    offset: u64,
    flags: u32,
}
pub trait Console {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub inode: u64,
    pub size: u64,
    pub mode: u32,
    pub links: u32,
    pub uid: u32,
    pub gid: u32,
}
/// This bounded device namespace contains one immutable entry, not a mutable
/// devtmpfs. Ordinary directory traversal and parent permissions still apply.
pub const NULL_DEVICE_PATH: &str = "/dev/null";
/// Metadata for the built-in null device, shared by descriptor and path stat.
pub const NULL_DEVICE_INFO: FileInfo = FileInfo {
    inode: 0,
    size: 0,
    mode: 0o20666,
    links: 1,

    uid: 0,

    gid: 0,
};
/// A process owns descriptor table entries; the shared store owns descriptions.
/// Drop is deliberately not implicit: callers must close_all with the filesystem
/// and execute the returned backend releases before reusing a process slot.
pub struct Process<'a> {
    fds: [Option<Handle>; OPEN_MAX],
    #[cfg(feature = "native-ipc-trial")]
    file_names: u16,
    objects: &'a OpenDescriptions,
    owner: u32,
    cwd: Path,
    cwd_identity: u64,
    root: fs_security::RootScope,
    credentials: credentials::Credentials,
    resource_limits: resource_limits::Limits,
    seccomp: seccomp::State,
    mask: u16,
    cloexec: [bool; OPEN_MAX],
}
impl<'a> Process<'a> {
    pub fn fchmod(&mut self, fs: &mut FileSystem, fd: i32, mode: u16) -> Result<(), Errno> {
        self.chmod_checked(fs, fd, mode)
    }
    pub fn chmod(&mut self, fs: &mut FileSystem, path: &str, mode: u16) -> Result<(), Errno> {
        let path = self.path(fs, path)?;
        self.chmod_resolved(fs, path, mode)
    }
    pub fn resolved_path(&self, fs: &FileSystem, path: &str) -> Result<Path, Errno> {
        self.path(fs, path)
    }
    pub fn resolved_path_with_follow(
        &self,
        fs: &FileSystem,
        path: &str,
        follow_final: bool,
    ) -> Result<Path, Errno> {
        self.path_at_for_access(fs, -100, path, follow_final, false)
    }
    pub fn stat(&self, fs: &FileSystem, path: &str) -> Result<FileInfo, Errno> {
        let path = self.path(fs, path)?;
        self.stat_resolved(fs, path)
    }
    /// Inspect a path immediately after `path_at` or `resolved_path` authorized
    /// its traversal. Do not restart at root: a directory FD is the lookup base.
    pub fn stat_resolved(&self, fs: &FileSystem, path: Path) -> Result<FileInfo, Errno> {
        self.validate_resolved(fs, path)?;
        if path.as_str() == NULL_DEVICE_PATH {
            return Ok(NULL_DEVICE_INFO);
        }
        let info = fs.stat(path)?;
        Ok(FileInfo {
            inode: fs.identity(path)?,
            size: info.len as u64,
            mode: info.mode as u32
                | match info.kind {
                    Kind::Directory => 0o40000,
                    Kind::File => 0o100000,
                    Kind::Symlink => 0o120000,
                },
            links: 1,

            uid: info.uid,
            gid: info.gid,
        })
    }
    /// Linux AT_EMPTY_PATH refers to the descriptor itself, or the current
    /// directory for AT_FDCWD, without requiring directory search permission.
    pub fn stat_empty_at(&self, fs: &FileSystem, fd: i32) -> Result<FileInfo, Errno> {
        if fd == -100 {
            self.stat_resolved(fs, self.cwd_path(fs)?)
        } else {
            self.fstat(fs, fd)
        }
    }
    pub fn fstat(&self, fs: &FileSystem, fd: i32) -> Result<FileInfo, Errno> {
        let d = self.objects.get(self.description(fd)?)?;
        Ok(match d.object {
            Object::Directory { inode, .. } => {
                let (id, mode, linked, uid, gid) = if let Some(h) = inode {
                    let (id, _, mode, linked) = fs.inode_info(h)?;
                    (
                        id + 1,
                        mode,
                        linked,
                        fs.inode_owner(h)?.0,
                        fs.inode_owner(h)?.1,
                    )
                } else {
                    {
                        let root = fs.stat(Path::ROOT)?;
                        (1, root.mode, true, root.uid, root.gid)
                    }
                };
                FileInfo {
                    inode: id,
                    size: 0,
                    mode: 0o40000 | u32::from(mode),
                    links: u32::from(linked),

                    uid,
                    gid,
                }
            }
            Object::File(h) => {
                let (inode, size, mode, linked) = fs.inode_info(h)?;
                let (uid, gid) = fs.inode_owner(h)?;
                FileInfo {
                    inode: inode + 1,
                    size: size as u64,
                    mode: mode as u32 | 0o100000,
                    links: u32::from(linked),

                    uid,
                    gid,
                }
            }
            Object::ReadOnly(inode, bytes, mode) => FileInfo {
                inode,
                size: bytes.len() as u64,
                mode: 0o100000 | u32::from(mode),
                links: 1,

                uid: 0,

                gid: 0,
            },
            #[cfg(feature = "full-os")]
            Object::Snapshot(inode, len, _) => FileInfo {
                inode,
                size: u64::from(len),
                mode: 0o100444,
                links: 1,

                uid: 0,

                gid: 0,
            },
            Object::Memfd(_) => return Err(Errno::Nosys),
            #[cfg(feature = "native-owner-trial")]
            Object::Runtime(_) => return Err(Errno::Opnotsupp),
            Object::Socket(inode) | Object::InetSocket(inode) => FileInfo {
                inode,
                size: 0,
                mode: 0o140600,
                links: 1,

                uid: 0,

                gid: 0,
            },
            Object::Event { .. } | Object::Timer(_) | Object::Epoll(_) | Object::Inotify(_) => {
                FileInfo {
                    inode: 0,
                    size: 0,
                    mode: 0o600,
                    links: 1,

                    uid: 0,

                    gid: 0,
                }
            }
            Object::Pipe(handle) => FileInfo {
                inode: handle & !1,
                size: 0,
                mode: 0o10600,
                links: 1,

                uid: 0,

                gid: 0,
            },
            Object::Pty(handle) => FileInfo {
                inode: handle,
                size: 0,
                mode: 0o20600,
                links: 1,

                uid: 0,

                gid: 0,
            },
            Object::Null => NULL_DEVICE_INFO,
            Object::Output => FileInfo {
                inode: 0,
                size: 0,
                mode: 0o20600,
                links: 1,

                uid: 0,

                gid: 0,
            },
        })
    }
    /// Open the built-in character device. It owns no filesystem inode and
    /// uses the existing EOF/discard backend, never a writable regular file.
    pub fn open_null(&mut self, flags: u32) -> Result<i32, Errno> {
        let known = 3
            | O_CREAT
            | O_EXCL
            | O_TRUNC
            | O_APPEND
            | O_NONBLOCK
            | O_CLOEXEC
            | O_DIRECTORY
            | O_NOFOLLOW;
        if flags & !known != 0 || flags & 3 == 3 {
            return Err(Errno::Inval);
        }
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::Notdir);
        }
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
            return Err(Errno::Exist);
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::Null,
                offset: 0,
                flags: flags & !(O_CLOEXEC | O_CREAT | O_EXCL | O_TRUNC),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    pub fn open_readonly(
        &mut self,
        inode: u64,
        bytes: &'static [u8],
        flags: u32,
    ) -> Result<i32, Errno> {
        self.open_readonly_mode(inode, bytes, flags, 0o444)
    }
    pub fn open_readonly_mode(
        &mut self,
        inode: u64,
        bytes: &'static [u8],
        flags: u32,
        mode: u16,
    ) -> Result<i32, Errno> {
        if mode & !0o555 != 0 {
            return Err(Errno::Inval);
        }
        if flags & (3 | O_TRUNC | O_CREAT) != 0 {
            return Err(Errno::Access);
        }
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::Notdir);
        }
        if flags & !(O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW) != 0 {
            return Err(Errno::Inval);
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::ReadOnly(inode, bytes, mode),
                offset: 0,
                flags: flags & !(O_CLOEXEC | O_CREAT | O_EXCL | O_TRUNC),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    /// Open one immutable, per-open text snapshot (the `/proc/cyxia/network`
    /// v1 file). The caller already resolved the pathname and owns the
    /// protocol/schema; this layer only stores the complete bytes in the OFD.
    /// Every open copies its own bytes; dup shares that description (and its
    /// offset). Reads stop at the copied length (EOF 0), lseek uses that
    /// length as the file size, and fstat reports 0444 uid=gid=0.
    /// O_WRONLY/O_RDWR/O_TRUNC/O_CREAT are EACCES; O_DIRECTORY is ENOTDIR.
    #[cfg(feature = "full-os")]
    pub fn open_snapshot(&mut self, inode: u64, bytes: &[u8], flags: u32) -> Result<i32, Errno> {
        if bytes.len() > NETSTATUS_V1_BYTES {
            return Err(Errno::Inval);
        }
        if flags & (3 | O_TRUNC | O_CREAT) != 0 {
            return Err(Errno::Access);
        }
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::Notdir);
        }
        if flags & !(O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW) != 0 {
            return Err(Errno::Inval);
        }
        self.open_snapshot_inner(inode, bytes, flags)
    }
    /// Open the writable network-config proposal path. It keeps the same
    /// immutable per-open text snapshot representation for reads, but a
    /// write-capable open (O_WRONLY/O_RDWR) is permitted: the kernel Runner
    /// intercepts `write` and enforces its launch authority, because posix has
    /// no such authority. O_TRUNC/O_CREAT/O_EXCL/O_APPEND are refused: one
    /// write must be one complete canonical line, never an append or truncate.
    #[cfg(feature = "full-os")]
    pub fn open_config_snapshot(
        &mut self,
        inode: u64,
        bytes: &[u8],
        flags: u32,
    ) -> Result<i32, Errno> {
        if bytes.len() > NETSTATUS_V1_BYTES {
            return Err(Errno::Inval);
        }
        if flags & (O_TRUNC | O_CREAT | O_EXCL | O_APPEND) != 0 {
            return Err(Errno::Access);
        }
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::Notdir);
        }
        if flags & !(3 | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW) != 0 {
            return Err(Errno::Inval);
        }
        self.open_snapshot_inner(inode, bytes, flags)
    }
    #[cfg(feature = "full-os")]
    fn open_snapshot_inner(&mut self, inode: u64, bytes: &[u8], flags: u32) -> Result<i32, Errno> {
        let length = u16::try_from(bytes.len()).map_err(|_| Errno::Inval)?;
        let mut data = [0u8; NETSTATUS_V1_BYTES];
        data[..bytes.len()].copy_from_slice(bytes);
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::Snapshot(inode, length, data),
                offset: 0,
                flags: flags & !(O_CLOEXEC | O_CREAT | O_EXCL | O_TRUNC),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    /// True only for an open snapshot description (used by ftruncate to keep
    /// its documented EACCES read-only error instead of a memfd error).
    #[cfg(feature = "full-os")]
    pub fn is_snapshot(&self, fd: i32) -> Result<bool, Errno> {
        Ok(matches!(
            self.objects.get(self.description(fd)?)?.object,
            Object::Snapshot(..)
        ))
    }
    /// Which virtual snapshot inode this description carries (`None` for any
    /// other object). Used by the kernel control-write hook to distinguish the
    /// writable config proposal from the read-only status file.
    #[cfg(feature = "full-os")]
    pub fn snapshot_inode(&self, fd: i32) -> Result<Option<u64>, Errno> {
        Ok(match self.objects.get(self.description(fd)?)?.object {
            Object::Snapshot(inode, ..) => Some(inode),
            _ => None,
        })
    }
    pub const fn empty(objects: &'a OpenDescriptions, owner: u32) -> Self {
        Self {
            fds: [None; OPEN_MAX],
            #[cfg(feature = "native-ipc-trial")]
            file_names: 0,
            objects,
            owner,
            cwd: Path::ROOT,
            cwd_identity: 1,
            root: fs_security::RootScope::GLOBAL,
            credentials: credentials::Credentials::native_root(),
            resource_limits: resource_limits::Limits::new(),
            seccomp: seccomp::State::new(),
            mask: 0o022,
            cloexec: [false; OPEN_MAX],
        }
    }
    pub fn new(objects: &'a OpenDescriptions, owner: u32) -> Result<Self, Errno> {
        let mut process = Self::empty(objects, owner);
        // Preflight the complete stdio set; construction cannot leak a prefix.
        let slots = objects.free_slots::<3>()?;
        for (fd, slot) in slots.into_iter().enumerate() {
            objects.create(
                slot,
                owner,
                Description {
                    object: if fd == 0 {
                        Object::Null
                    } else {
                        Object::Output
                    },
                    offset: 0,
                    flags: if fd == 0 { O_RDONLY } else { O_WRONLY },
                },
            )?;
            process.fds[fd] = Some(slot);
        }
        Ok(process)
    }
    /// Stable identity of the shared open description, not the numeric FD or
    /// backend endpoint. Observation does not retain a lifetime reference.
    pub fn description_identity(&self, fd: i32) -> Result<u64, Errno> {
        let handle = self.description(fd)?;
        self.objects.references(handle)?;
        Ok(handle.identity())
    }
    /// The bounded retry ABI cancels with EBADF when a parked call's FD now
    /// names another OFD. A dup alias of the same OFD remains the same identity.
    pub fn validate_description_identity(&self, fd: i32, identity: u64) -> Result<(), Errno> {
        if self.description_identity(fd)? == identity {
            Ok(())
        } else {
            Err(Errno::Badf)
        }
    }

    pub fn poll_readiness_epoch(&self) -> u64 {
        self.objects.inner.borrow().poll_readiness_epoch
    }

    /// An exact binding whose readiness is fixed or published by its producer.
    /// Numeric invalidity and unclassified object types require full sampling.
    pub fn poll_snapshot_identity(&self, fd: i32) -> Option<u64> {
        if fd < 0 {
            return Some(0);
        }
        let handle = self.description(fd).ok()?;
        match self.objects.get(handle).ok()?.object {
            #[cfg(feature = "full-os")]
            Object::Snapshot(..) => Some(handle.identity()),
            Object::File(_)
            | Object::Directory { .. }
            | Object::Null
            | Object::Output
            | Object::ReadOnly(..)
            | Object::Memfd(_)
            | Object::Socket(_)
            | Object::InetSocket(_)
            | Object::Pipe(_)
            | Object::Pty(_)
            | Object::Event { .. }
            | Object::Timer(_)
            | Object::Epoll(_)
            | Object::Inotify(_) => Some(handle.identity()),
            #[cfg(feature = "native-owner-trial")]
            Object::Runtime(_) => None,
        }
    }
    pub fn backend_owner(&self, fd: i32) -> Result<u32, Errno> {
        self.objects.owner(self.description(fd)?)
    }
    pub fn umask(&mut self, mask: u16) -> u16 {
        let old = self.mask;
        self.mask = mask & 0o777;
        old
    }
    pub fn current_umask(&self) -> u16 {
        self.mask
    }
    fn description(&self, fd: i32) -> Result<Handle, Errno> {
        self.fds
            .get(fd as usize)
            .copied()
            .flatten()
            .ok_or(Errno::Badf)
    }
    fn fd_available(&self, fd: usize) -> bool {
        #[cfg(feature = "native-ipc-trial")]
        if fd < u16::BITS as usize && self.file_names & (1 << fd) != 0 {
            return false;
        }
        self.fds[fd].is_none()
    }
    fn free_fd(&self) -> Result<usize, Errno> {
        (0..self.fd_limit())
            .find(|&fd| self.fd_available(fd))
            .ok_or(Errno::Mfile)
    }
    pub fn fd_limit(&self) -> usize {
        self.objects
            .limits()
            .fds_per_process
            .min(self.resource_limits.files() as usize)
    }
    /// Install an already authorized socket into the same descriptor namespace
    /// as files. The supervisor retains endpoint lifetime/owner responsibility.
    pub fn install_socket(&mut self, handle: u64, flags: u32) -> Result<i32, Errno> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::Socket(handle),
                offset: 0,
                flags: O_RDWR | (flags & O_NONBLOCK),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    pub fn socket(&self, fd: i32) -> Result<Option<u64>, Errno> {
        let d = self.objects.get(self.description(fd)?)?;
        Ok(match d.object {
            Object::Socket(h) => Some(h),
            _ => None,
        })
    }
    /// Install an admitted read/write pair atomically. The supervisor owns
    /// endpoint lifetimes and closes them only on the final descriptor reference.
    pub fn install_pipe(&mut self, handles: [u64; 2], flags: u32) -> Result<[i32; 2], Errno> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let mut fds = (0..self.fd_limit()).filter(|&fd| self.fd_available(fd));
        let read_fd = fds.next().ok_or(Errno::Mfile)?;
        let write_fd = fds.next().ok_or(Errno::Mfile)?;
        let [read_slot, write_slot] = self.objects.free_slots::<2>()?;
        for (fd, slot, handle, access) in [
            (read_fd, read_slot, handles[0], O_RDONLY),
            (write_fd, write_slot, handles[1], O_WRONLY),
        ] {
            self.objects.create(
                slot,
                self.owner,
                Description {
                    object: Object::Pipe(handle),
                    offset: 0,
                    flags: access | (flags & O_NONBLOCK),
                },
            )?;
            self.fds[fd] = Some(slot);
            self.cloexec[fd] = flags & O_CLOEXEC != 0;
        }
        Ok([read_fd as i32, write_fd as i32])
    }
    pub fn pipe(&self, fd: i32) -> Result<Option<u64>, Errno> {
        let d = self.objects.get(self.description(fd)?)?;
        Ok(match d.object {
            Object::Pipe(handle) => Some(handle),
            _ => None,
        })
    }
    /// The supervisor owns PTY admission and endpoint lifetime, as for pipes.
    pub fn install_pty(&mut self, handle: u64, flags: u32) -> Result<i32, Errno> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        self.install_pty_mode(handle, O_RDWR | flags)
    }
    /// Every independent terminal open has a separate OFD and access mode.
    pub fn install_pty_mode(&mut self, handle: u64, flags: u32) -> Result<i32, Errno> {
        if flags & !(3 | O_NONBLOCK | O_CLOEXEC) != 0 || flags & 3 == 3 {
            return Err(Errno::Inval);
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::Pty(handle),
                offset: 0,
                flags: flags & (3 | O_NONBLOCK),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    pub fn pty(&self, fd: i32) -> Result<Option<u64>, Errno> {
        Ok(match self.objects.get(self.description(fd)?)?.object {
            Object::Pty(handle) => Some(handle),
            _ => None,
        })
    }
    /// One admitted shared backing reference belongs to this new description.
    pub fn install_memfd(&mut self, handle: u64, flags: u32) -> Result<i32, Errno> {
        if flags & !O_CLOEXEC != 0 {
            return Err(Errno::Inval);
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::Memfd(handle),
                offset: 0,
                flags: O_RDWR,
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    pub fn memfd(&self, fd: i32) -> Result<Option<u64>, Errno> {
        Ok(match self.objects.get(self.description(fd)?)?.object {
            Object::Memfd(h) => Some(h),
            _ => None,
        })
    }
    /// Immutable bootfile bytes, independent of the shared description's offset.
    /// The static backing remains valid after the final descriptor is closed.
    pub fn readonly_file(&self, fd: i32) -> Result<Option<&'static [u8]>, Errno> {
        Ok(match self.objects.get(self.description(fd)?)?.object {
            Object::ReadOnly(_, bytes, _) => Some(bytes),
            _ => None,
        })
    }
    pub fn memfd_position(&self, fd: i32, writing: bool) -> Result<(u64, u64, u32), Errno> {
        let d = self.objects.get(self.description(fd)?)?;
        let Object::Memfd(handle) = d.object else {
            return Err(Errno::Inval);
        };
        if (writing && d.flags & 3 == O_RDONLY) || (!writing && d.flags & 3 == O_WRONLY) {
            return Err(Errno::Badf);
        }
        Ok((handle, d.offset, d.flags))
    }
    pub fn set_memfd_position(&mut self, fd: i32, offset: u64) -> Result<(), Errno> {
        let slot = self.description(fd)?;
        let d = self.objects.get(slot)?;
        if !matches!(d.object, Object::Memfd(_)) {
            return Err(Errno::Inval);
        }
        self.objects.update(slot, Description { offset, ..d })
    }
    /// Bounded event counters share their open description across dup().
    /// The descriptor admission limit also bounds event storage; no allocation.
    pub fn eventfd(&mut self, initial: u32, flags: u32) -> Result<i32, Errno> {
        if flags & !(1 | O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::Event {
                    counter: u64::from(initial),
                    semaphore: flags & 1 != 0,
                },
                offset: 0,
                flags: O_RDWR | (flags & O_NONBLOCK),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    /// Read/write readiness for local objects; socket readiness is supervisor owned.
    pub fn local_readiness(&self, fd: i32) -> Result<(bool, bool), Errno> {
        let d = self.objects.get(self.description(fd)?)?;
        Ok(match d.object {
            Object::Event { counter, .. } => (counter != 0, counter < u64::MAX - 1),
            Object::Inotify(index) => (self.objects.inotify_readable(index), false),
            Object::Socket(_)
            | Object::InetSocket(_)
            | Object::Pipe(_)
            | Object::Pty(_)
            | Object::Epoll(_)
            | Object::Timer(_) => {
                return Err(Errno::Inval);
            }
            _ => (d.flags & 3 != O_WRONLY, d.flags & 3 != O_RDONLY),
        })
    }
    pub fn is_eventfd(&self, fd: i32) -> Result<bool, Errno> {
        Ok(matches!(
            self.objects.get(self.description(fd)?)?.object,
            Object::Event { .. }
        ))
    }
    pub fn last_reference(&self, fd: i32) -> Result<bool, Errno> {
        Ok(self.objects.references(self.description(fd)?)? == 1)
    }
    pub fn flags(&self, fd: i32) -> Result<u32, Errno> {
        Ok(self.objects.get(self.description(fd)?)?.flags)
    }
    /// FIONBIO for the supported socket personality. File status belongs to
    /// the shared open description; per-descriptor close-on-exec is untouched.
    pub fn set_socket_nonblocking(&mut self, fd: i32, value: i32) -> Result<(), Errno> {
        if self.socket(fd)?.is_none() {
            return Err(Errno::Notty);
        }
        let flags = self.flags(fd)?;
        self.set_flags(
            fd,
            if value == 0 {
                flags & !O_NONBLOCK
            } else {
                flags | O_NONBLOCK
            },
        )
    }
    pub fn set_flags(&mut self, fd: i32, flags: u32) -> Result<(), Errno> {
        // Access/open-time bits are ignored, never permissions upgrades or
        // a second create/truncate. Accept the immutable bits returned by GETFL.
        let known = 3
            | O_APPEND
            | O_NONBLOCK
            | O_CREAT
            | O_EXCL
            | O_TRUNC
            | O_CLOEXEC
            | O_DIRECTORY
            | O_NOFOLLOW;
        if flags & !known != 0 {
            return Err(Errno::Inval);
        }
        let slot = self.description(fd)?;
        let mut d = self.objects.get(slot)?;
        d.flags = (d.flags & !(O_APPEND | O_NONBLOCK)) | (flags & (O_APPEND | O_NONBLOCK));
        self.objects.update(slot, d)?;
        Ok(())
    }
    pub fn close_on_exec(&self, fd: i32) -> Result<bool, Errno> {
        self.description(fd)?;
        Ok(self.cloexec[fd as usize])
    }
    pub fn set_close_on_exec(&mut self, fd: i32, close: bool) -> Result<(), Errno> {
        self.description(fd)?;
        self.cloexec[fd as usize] = close;
        Ok(())
    }
    pub fn dup_from(&mut self, fd: i32, start: i32, cloexec: bool) -> Result<i32, Errno> {
        let slot = self.description(fd)?;
        let limit = self.fd_limit();
        let start = usize::try_from(start)
            .ok()
            .filter(|n| *n < limit)
            .ok_or(Errno::Inval)?;
        let new = (start..limit)
            .find(|&i| self.fd_available(i))
            .ok_or(Errno::Mfile)?;
        self.objects.retain(slot)?;
        self.fds[new] = Some(slot);
        self.cloexec[new] = cloexec;
        Ok(new as i32)
    }
    /// Resolve and authorize a pathname for a local socket. The supervisor
    /// handles the socket namespace; this enforces real directory permissions.
    pub fn socket_path(&self, fs: &FileSystem, path: &str, create: bool) -> Result<Path, Errno> {
        let p = self.resolved_path_with_follow(fs, path, !create)?;
        if create {
            self.change_parent(fs, p)?;
        }
        if p.as_str() == NULL_DEVICE_PATH || pty::reserved_device_path(p.as_str()) {
            return Err(if create {
                Errno::Addrinuse
            } else {
                Errno::Connrefused
            });
        }
        if fs.stat(p).is_ok() {
            return Err(Errno::Addrinuse);
        }
        Ok(p)
    }
    /// Walk each component before interpreting '..'; lexical collapse alone is incorrect.
    fn path(&self, fs: &FileSystem, s: &str) -> Result<Path, Errno> {
        self.resolved_path_with_follow(fs, s, true)
    }
    pub fn path_at(&self, fs: &FileSystem, fd: i32, path: &str) -> Result<Path, Errno> {
        self.path_at_with_follow(fs, fd, path, true)
    }
    /// Follow intermediate links in all cases. A trailing slash also requires
    /// the final component to resolve to a directory, even with nofollow.
    pub fn path_at_with_follow(
        &self,
        fs: &FileSystem,
        fd: i32,
        path: &str,
        follow_final: bool,
    ) -> Result<Path, Errno> {
        self.path_at_for_access(fs, fd, path, follow_final, false)
    }
    fn directory_path(&self, fs: &FileSystem, fd: i32) -> Result<Path, Errno> {
        match self.objects.get(self.description(fd)?)?.object {
            Object::Directory { inode, path } => {
                if let Some(h) = inode
                    && !fs.inode_info(h)?.3
                {
                    return Err(Errno::Noent);
                }
                self.validate_resolved(fs, path)?;
                Ok(path)
            }
            _ => Err(Errno::Notdir),
        }
    }
    fn change_parent(&self, fs: &FileSystem, p: Path) -> Result<(), Errno> {
        self.validate_resolved(fs, p)?;
        if p == self.root.path {
            return Err(Errno::Busy);
        }
        let e = fs.stat(p.parent())?;
        if e.kind != Kind::Directory {
            return Err(Errno::Notdir);
        }
        self.check_entry_access(&e, 3, false)?;
        Ok(())
    }
    pub fn open(
        &mut self,
        fs: &mut FileSystem,
        path: &str,
        flags: u32,
        mode: u16,
    ) -> Result<i32, Errno> {
        let follow_final =
            flags & O_NOFOLLOW == 0 && flags & (O_CREAT | O_EXCL) != O_CREAT | O_EXCL;
        let path = self.resolved_path_with_follow(fs, path, follow_final)?;
        self.open_resolved(fs, path, flags, mode)
    }
    /// Open after resolving with nofollow for O_NOFOLLOW or O_CREAT|O_EXCL,
    /// and with following otherwise. Never restart traversal at the root here.
    /// The final file and creation-parent permissions are still checked here.
    pub fn open_resolved(
        &mut self,
        fs: &mut FileSystem,
        p: Path,
        flags: u32,
        mode: u16,
    ) -> Result<i32, Errno> {
        self.validate_resolved(fs, p)?;
        if p.as_str() == NULL_DEVICE_PATH {
            return self.open_null(flags);
        }
        if pty::reserved_device_path(p.as_str()) {
            return Err(if flags & O_CREAT != 0 {
                Errno::Exist
            } else {
                Errno::Noent
            });
        }
        let known = 3
            | O_CREAT
            | O_EXCL
            | O_TRUNC
            | O_APPEND
            | O_NONBLOCK
            | O_CLOEXEC
            | O_DIRECTORY
            | O_NOFOLLOW;
        if flags & !known != 0 || flags & 3 == 3 || flags & O_TRUNC != 0 && flags & 3 == O_RDONLY {
            return Err(Errno::Inval);
        }
        if let Ok(info) = fs.stat(p) {
            if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                return Err(Errno::Exist);
            }
            if info.kind == Kind::Symlink {
                return Err(Errno::Loop);
            }
        }
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        if let Ok(info) = fs.stat(p)
            && info.kind == Kind::Directory
        {
            if flags & (3 | O_CREAT | O_TRUNC) != 0 {
                return Err(Errno::Isdir);
            }
            self.check_entry_access(&info, 4, false)?;
            let inode = fs.pin_directory(p)?;
            self.objects.create(
                slot,
                self.owner,
                Description {
                    object: Object::Directory { inode, path: p },
                    offset: 0,
                    flags: flags & !(O_CLOEXEC | O_CREAT | O_EXCL | O_TRUNC),
                },
            )?;
            fs.notify_open(inode)?;
            self.fds[fd] = Some(slot);
            self.cloexec[fd] = flags & O_CLOEXEC != 0;
            return Ok(fd as i32);
        }
        if flags & O_DIRECTORY != 0 {
            fs.stat(p)?;
            return Err(Errno::Notdir);
        }
        match fs.stat(p) {
            Ok(e) => {
                if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                    return Err(Errno::Exist);
                }
                if e.kind != Kind::File {
                    return Err(Errno::Isdir);
                }
                let required = match flags & 3 {
                    O_RDONLY => 4,
                    O_WRONLY => 2,
                    _ => 6,
                };
                self.check_entry_access(&e, required, false)?;
                if flags & O_TRUNC != 0 {
                    fs.write(p, b"", false)?;
                    if self.credentials.fsuid() != 0 && e.mode & 0o6000 != 0 {
                        fs.set_mode(p, e.mode & !0o6000)?;
                    }
                }
            }
            Err(Error::NotFound) if flags & O_CREAT != 0 => {
                self.change_parent(fs, p)?;
                let (mode, uid, gid) = self.creation_owner(fs, p, mode & !self.mask, false)?;
                fs.create_file_owned(p, mode, uid, gid)?;
            }
            Err(e) => return Err(e.into()),
        }
        let inode = fs.pin(p)?;
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::File(inode),
                offset: 0,
                flags: flags & !(O_CLOEXEC | O_CREAT | O_EXCL | O_TRUNC),
            },
        )?;
        fs.notify_open(Some(inode))?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }
    /// Return a backend release only when the final shared OFD reference dies.
    /// The supervisor must execute it before publishing another user transition.
    pub fn close(&mut self, fs: &mut FileSystem, fd: i32) -> Result<Option<Released>, Errno> {
        let slot = self.description(fd)?;
        let released = self.objects.release(fs, slot)?;
        self.fds[fd as usize] = None;
        self.cloexec[fd as usize] = false;
        Ok(released)
    }
    pub fn close_all(
        &mut self,
        fs: &mut FileSystem,
    ) -> Result<[Option<Released>; OPEN_MAX], Errno> {
        let mut released = [None; OPEN_MAX];
        for (fd, out) in released.iter_mut().enumerate() {
            if self.fds[fd].is_some() {
                *out = self.close(fs, fd as i32)?;
            }
        }
        Ok(released)
    }
    pub fn dup(&mut self, fd: i32) -> Result<i32, Errno> {
        self.dup_from(fd, 0, false)
    }
    pub fn dup2(
        &mut self,
        fs: &mut FileSystem,
        old: i32,
        new: i32,
    ) -> Result<(i32, Option<Released>), Errno> {
        let slot = self.description(old)?;
        if new < 0 || new as usize >= self.fd_limit() {
            return Err(Errno::Badf);
        }
        if old == new {
            return Ok((new, None));
        }
        // Reserve the extra reference before closing the destination. Any
        // representational overflow therefore leaves the destination unchanged.
        self.objects.retain(slot)?;
        let released = if self.fds[new as usize].is_some() {
            match self.close(fs, new) {
                Ok(released) => released,
                Err(error) => {
                    self.objects.release(fs, slot)?;
                    return Err(error);
                }
            }
        } else {
            None
        };
        self.fds[new as usize] = Some(slot);
        self.cloexec[new as usize] = false;
        Ok((new, released))
    }
    pub fn read(&mut self, fs: &mut FileSystem, fd: i32, out: &mut [u8]) -> Result<usize, Errno> {
        let slot = self.description(fd)?;
        let d = self.objects.get(slot)?;
        if d.flags & 3 == O_WRONLY {
            return Err(Errno::Badf);
        }
        let n = match d.object {
            Object::Directory { .. } => return Err(Errno::Isdir),
            Object::File(h) => fs.read_at(
                h,
                usize::try_from(d.offset).map_err(|_| Errno::Overflow)?,
                out,
            )?,
            Object::Null => 0,
            Object::Output => return Err(Errno::Badf),
            Object::Epoll(_) => return Err(Errno::Inval),
            Object::Inotify(_) => return self.inotify_read(fs, fd, out),
            Object::Socket(_)
            | Object::InetSocket(_)
            | Object::Pipe(_)
            | Object::Pty(_)
            | Object::Memfd(_)
            | Object::Timer(_) => {
                return Err(Errno::Nosys);
            }
            Object::Event { counter, semaphore } => {
                if out.len() < 8 {
                    return Err(Errno::Inval);
                }
                if counter == 0 {
                    return Err(Errno::Again);
                }
                let value = if semaphore { 1 } else { counter };
                out[..8].copy_from_slice(&value.to_le_bytes());
                self.objects.update(
                    slot,
                    Description {
                        object: Object::Event {
                            counter: counter - value,
                            semaphore,
                        },
                        ..d
                    },
                )?;
                self.objects.observe_local(
                    slot,
                    (u32::from(counter != value) * epoll::IN) | epoll::OUT,
                    epoll::OUT,
                );
                return Ok(8);
            }
            Object::ReadOnly(_, bytes, _) => {
                let offset = usize::try_from(d.offset)
                    .map_err(|_| Errno::Overflow)?
                    .min(bytes.len());
                let n = out.len().min(bytes.len() - offset);
                out[..n].copy_from_slice(&bytes[offset..offset + n]);
                n
            }
            #[cfg(feature = "full-os")]
            Object::Snapshot(_, len, data) => {
                let end = usize::from(len);
                let offset = usize::try_from(d.offset)
                    .map_err(|_| Errno::Overflow)?
                    .min(end);
                let n = out.len().min(end - offset);
                out[..n].copy_from_slice(&data[offset..offset + n]);
                n
            }
            #[cfg(feature = "native-owner-trial")]
            Object::Runtime(_) => return Err(Errno::Opnotsupp),
        };
        self.objects.update(
            slot,
            Description {
                offset: d.offset + n as u64,
                ..d
            },
        )?;
        Ok(n)
    }
    pub fn write(
        &mut self,
        fs: &mut FileSystem,
        io: &mut impl Console,
        fd: i32,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let slot = self.description(fd)?;
        let d = self.objects.get(slot)?;
        // The network state file is read-only at every layer: a write to an
        // O_RDONLY handle of it is EACCES, not the generic EBADF for a plain
        // read-only file. No offset or backing is touched.
        #[cfg(feature = "full-os")]
        if matches!(d.object, Object::Snapshot(..)) {
            return Err(Errno::Access);
        }
        if d.flags & 3 == O_RDONLY {
            return Err(Errno::Badf);
        }
        if data.is_empty() && !matches!(d.object, Object::Event { .. } | Object::Timer(_)) {
            return Ok(0);
        }
        let mut offset = d.offset;
        let n = match d.object {
            Object::Directory { .. } => return Err(Errno::Isdir),
            Object::File(h) => {
                if d.flags & O_APPEND != 0 {
                    offset = fs.inode_len(h)? as u64;
                }
                let n = self.file_write_len(offset, data.len())?;
                let result = fs.write_at(
                    h,
                    usize::try_from(offset).map_err(|_| Errno::Fbig)?,
                    &data[..n],
                )?;
                if result != 0 && self.credentials.fsuid() != 0 {
                    let mode = fs.inode_info(h)?.2;
                    if mode & 0o6000 != 0 {
                        fs.set_inode_mode(h, mode & !0o6000)?;
                    }
                }
                result
            }
            Object::Null => data.len(),
            Object::Output => io.write(data)?,
            Object::Epoll(_) | Object::Timer(_) | Object::Inotify(_) => return Err(Errno::Inval),
            Object::Socket(_)
            | Object::InetSocket(_)
            | Object::Pipe(_)
            | Object::Pty(_)
            | Object::Memfd(_) => {
                return Err(Errno::Nosys);
            }
            Object::Event { counter, semaphore } => {
                if data.len() != 8 {
                    return Err(Errno::Inval);
                }
                let value = u64::from_le_bytes(data[..8].try_into().map_err(|_| Errno::Inval)?);
                if value == u64::MAX {
                    return Err(Errno::Inval);
                }
                let next = counter
                    .checked_add(value)
                    .filter(|v| *v < u64::MAX)
                    .ok_or(Errno::Again)?;
                self.objects.update(
                    slot,
                    Description {
                        object: Object::Event {
                            counter: next,
                            semaphore,
                        },
                        ..d
                    },
                )?;
                self.objects.observe_local(
                    slot,
                    (u32::from(next != 0) * epoll::IN)
                        | (u32::from(next < u64::MAX - 1) * epoll::OUT),
                    epoll::IN,
                );
                return Ok(8);
            }
            Object::ReadOnly(_, _, _) => return Err(Errno::Access),
            #[cfg(feature = "full-os")]
            Object::Snapshot(..) => return Err(Errno::Access),
            #[cfg(feature = "native-owner-trial")]
            Object::Runtime(_) => return Err(Errno::Opnotsupp),
        };
        if n > data.len() {
            return Err(Errno::Io);
        }
        self.objects.update(
            slot,
            Description {
                offset: offset + n as u64,
                ..d
            },
        )?;
        Ok(n)
    }
    pub fn lseek(
        &mut self,
        fs: &FileSystem,
        fd: i32,
        offset: i64,
        whence: u32,
    ) -> Result<u64, Errno> {
        let slot = self.description(fd)?;
        let d = self.objects.get(slot)?;
        let length = match d.object {
            Object::Directory { .. } if whence == 0 && offset >= 0 => 0,
            Object::File(h) => fs.inode_len(h)? as u64,
            Object::ReadOnly(_, bytes, _) => bytes.len() as u64,
            #[cfg(feature = "full-os")]
            Object::Snapshot(_, len, _) => u64::from(len),
            _ => return Err(Errno::Spipe),
        };
        let base = match whence {
            0 => 0,
            1 => d.offset,
            2 => length,
            _ => return Err(Errno::Inval),
        };
        let next = (base as i64).checked_add(offset).ok_or(Errno::Overflow)?;
        if next < 0 {
            return Err(Errno::Inval);
        }
        self.objects.update(
            slot,
            Description {
                offset: next as u64,
                ..d
            },
        )?;
        Ok(next as u64)
    }
    pub fn unlink(&mut self, fs: &mut FileSystem, path: &str) -> Result<(), Errno> {
        let p = self.resolved_path_with_follow(fs, path, false)?;
        self.unlink_resolved(fs, p)
    }
    pub fn unlink_resolved(&self, fs: &mut FileSystem, p: Path) -> Result<(), Errno> {
        #[cfg(feature = "full-os")]
        if is_protected_netstatus_path(p.as_str()) {
            return Err(Errno::Rofs);
        }
        if p.as_str() == NULL_DEVICE_PATH || pty::reserved_device_path(p.as_str()) {
            self.change_parent(fs, p)?;
            return Err(Errno::Rofs);
        }
        self.check_remove(fs, p)?;
        fs.remove(p, false)?;
        Ok(())
    }
    /// Both paths must first be resolved with final-component nofollow. Keeping
    /// this step separate lets the syscall layer reject immutable boot assets.
    pub fn rename_file_resolved(
        &self,
        fs: &mut FileSystem,
        from: Path,
        to: Path,
        no_replace: bool,
    ) -> Result<(), Errno> {
        #[cfg(feature = "full-os")]
        if is_protected_netstatus_path(from.as_str()) || is_protected_netstatus_path(to.as_str()) {
            return Err(Errno::Rofs);
        }
        if from.as_str() == NULL_DEVICE_PATH
            || to.as_str() == NULL_DEVICE_PATH
            || pty::reserved_device_path(from.as_str())
            || pty::reserved_device_path(to.as_str())
        {
            self.change_parent(fs, from)?;
            self.change_parent(fs, to)?;
            return Err(Errno::Rofs);
        }
        self.check_remove(fs, from)?;
        self.change_parent(fs, to)?;
        if fs.stat(to).is_ok() {
            self.check_remove(fs, to)?;
        }
        fs.rename_file(from, to, no_replace)?;
        Ok(())
    }
    pub fn mkdir(&mut self, fs: &mut FileSystem, path: &str, mode: u16) -> Result<(), Errno> {
        // Creating a directory permits a trailing slash.
        if !path.is_empty() && path.bytes().all(|b| b == b'/') {
            return Err(Errno::Exist);
        }
        let p = self.resolved_path_with_follow(fs, path.trim_end_matches('/'), false)?;
        self.mkdir_resolved(fs, p, mode)
    }
    pub fn mkdir_resolved(&self, fs: &mut FileSystem, p: Path, mode: u16) -> Result<(), Errno> {
        self.change_parent(fs, p)?;
        if p.as_str() == NULL_DEVICE_PATH || pty::reserved_device_path(p.as_str()) {
            return Err(Errno::Exist);
        }
        let (mode, uid, gid) = self.creation_owner(fs, p, mode & !self.mask, true)?;
        fs.mkdir_owned(p, mode, uid, gid)?;
        Ok(())
    }
    pub fn rmdir(&mut self, fs: &mut FileSystem, path: &str) -> Result<(), Errno> {
        if path.split('/').rfind(|c| !c.is_empty()) == Some(".") {
            return Err(Errno::Inval);
        }
        // A trailing slash must not turn the directory-entry removal into a
        // removal of a symbolic link's directory target.
        let path = if path.bytes().all(|b| b == b'/') {
            path
        } else {
            path.trim_end_matches('/')
        };
        let p = self.resolved_path_with_follow(fs, path, false)?;
        self.rmdir_resolved(fs, p)
    }
    pub fn rmdir_resolved(&self, fs: &mut FileSystem, p: Path) -> Result<(), Errno> {
        #[cfg(feature = "full-os")]
        if is_protected_netstatus_path(p.as_str()) {
            return Err(Errno::Rofs);
        }
        if p.as_str() == NULL_DEVICE_PATH || pty::reserved_device_path(p.as_str()) {
            return Err(Errno::Notdir);
        }
        if p == self.root.path || p == self.cwd {
            return Err(Errno::Busy);
        }
        self.check_remove(fs, p)?;
        fs.remove(p, true)?;
        Ok(())
    }
    pub fn chdir(&mut self, fs: &FileSystem, path: &str) -> Result<(), Errno> {
        let p = self.path(fs, path)?;
        if p.as_str() == NULL_DEVICE_PATH || pty::reserved_device_path(p.as_str()) {
            return Err(Errno::Notdir);
        }
        let e = fs.stat(p)?;
        if e.kind != Kind::Directory {
            return Err(Errno::Notdir);
        }
        self.check_entry_access(&e, 1, false)?;
        self.cwd = p;
        self.cwd_identity = fs.identity(p)?;
        Ok(())
    }
    pub fn getcwd(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if !self.root.contains(self.cwd) {
            return Err(Errno::Noent);
        }
        let visible = if self.cwd == self.root.path {
            "/"
        } else if self.root.path == Path::ROOT {
            self.cwd.as_str()
        } else {
            &self.cwd.as_str()[self.root.path.as_str().len()..]
        };
        let b = visible.as_bytes();
        if out.len() <= b.len() {
            return Err(Errno::Range);
        }
        out[..b.len()].copy_from_slice(b);
        out[b.len()] = 0;
        Ok(b.len() + 1)
    }
}
#[cfg(test)]
mod tests;

/// Supervisor requests; the shell cannot supply a program address or arbitrary image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserRequest {
    Run(&'static str),
    Spawn(&'static str),
    Execute(&'static str),
    Pair,
    Kill(Option<u32>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserState {
    Idle,
    Running,
    Waiting,
    Exited,
    Fault,
    Timeout,
    Killed,
}
impl UserState {
    pub fn active(self) -> bool {
        matches!(self, Self::Running | Self::Waiting)
    }
}
#[derive(Clone, Copy, Debug)]
pub struct UserStatus {
    pub pid: u32,
    pub parent_pid: u32,
    pub exit_signal: u32,
    pub state: UserState,
    pub code: u32,
    pub syscalls: u64,
    /// Saved context observed after all CPUs return; not a live CPU sample.
    pub observed_tid: u32,
    pub observed_pc: u64,
    pub observed_sp: u64,
    pub observed_syscall: u64,
    /// Actual x86 root creations, rather than dispatch/preparation calls.
    pub space_rebuilds: u64,
    /// Preparations that retain an existing stopped root.
    pub space_reuses: u64,
    /// Cumulative x86 preparation wall time; observations, never CPU billing.
    pub space_prepare_ns: u64,
    pub space_retire_ns: u64,
    /// Backing-release PTE revocation wall time, disjoint from preparation.
    pub space_revoke_ns: u64,
    pub preemptions: u64,
    pub ai_slices: u64,
    pub cpu_model: u64,
    pub last_slice_ms: u64,
    pub esr: u64,
    pub far: u64,
    pub free_pages: u32,
    pub rank_model: u64,
    pub ai_selections: u64,
    pub guard_selections: u64,
    pub thread_count: u32,
    pub thread_peak: u32,
    pub thread_memory_model: u64,
    pub thread_admissions: u64,
    pub thread_denials: u64,
    pub thread_rank_model: u64,
    pub thread_ai_selections: u64,
    pub thread_guard_selections: u64,
    pub ipc_sent: u64,
    pub ipc_received: u64,
    pub waits: u64,
    pub wakeups: u64,
    pub heap_pages: u32,
    pub heap_free: u32,
    pub heap_model: u64,
    pub heap_peak: u32,
    pub heap_allocations: u32,
    pub heap_peak_allocations: u32,
    pub heap_largest_free: u32,
    pub image_pages: u32,
    pub image_free: u32,
}
impl UserStatus {
    pub const EMPTY: Self = Self {
        pid: 0,
        parent_pid: 0,
        exit_signal: 0,
        state: UserState::Idle,
        code: 0,
        syscalls: 0,
        observed_tid: 0,
        observed_pc: 0,
        observed_sp: 0,
        observed_syscall: 0,
        space_rebuilds: 0,
        space_reuses: 0,
        space_prepare_ns: 0,
        space_retire_ns: 0,
        space_revoke_ns: 0,
        preemptions: 0,
        ai_slices: 0,
        cpu_model: 0,
        last_slice_ms: 0,
        esr: 0,
        far: 0,
        free_pages: usermem::POOL_PAGES,
        rank_model: 0,
        ai_selections: 0,
        guard_selections: 0,
        thread_count: 0,
        thread_peak: 0,
        thread_memory_model: 0,
        thread_admissions: 0,
        thread_denials: 0,
        thread_rank_model: 0,
        thread_ai_selections: 0,
        thread_guard_selections: 0,
        ipc_sent: 0,
        ipc_received: 0,
        waits: 0,
        wakeups: 0,
        heap_pages: 0,
        heap_free: vm::PAGE_COUNT as u32,
        heap_model: 0,
        heap_peak: 0,
        heap_allocations: 0,
        heap_peak_allocations: 0,
        heap_largest_free: vm::PAGE_COUNT as u32,
        image_pages: 0,
        image_free: 0,
    };
}

pub mod linux_abi;

pub mod signal_x86_64;

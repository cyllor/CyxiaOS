//! Actual bounded FD/OFD and pipe resources for the native owner trial.
//!
//! These are the same Process/OpenDescriptions/Pipes used by other native
//! consumers. This module owns no scheduler, VM, capability or filesystem.
//! The kernel keeps prepared descriptors private until its sandbox and native
//! scheduler transaction commit. Linux FD integers are lookup inputs only.
#[cfg(feature = "native-ipc-trial")]
pub mod epoll;
#[cfg(feature = "native-ipc-trial")]
pub mod ipc;
pub mod runtime_file;
#[cfg(feature = "native-ipc-trial")]
mod stream;
#[cfg(feature = "native-ipc-trial")]
pub(crate) use stream::Streams;

use crate::open_description::Handle;
use crate::pipe::Pipes;
use crate::resource_limits::{Limit, NOFILE};
use crate::{Errno, OPEN_MAX, Object, OpenDescriptions, Process, Released};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub source: i32,
    pub destination: i32,
    /// Snapshot from the protected parent's current table, never a caller's
    /// asserted generation. Revalidation detects a close/reuse before commit.
    pub description: u64,
}

pub struct Descriptors<'a> {
    process: Process<'a>,
    #[cfg(feature = "native-ipc-trial")]
    page: Option<stream::GroupPage>,
}

/// One non-copyable native operation reference. A close/reuse of the original
/// FD cannot change this binding or retire the underlying pipe endpoint.
/// The continuation owner must call `finish` on completion, cancellation or
/// actual task retirement; dropping this value is not a backend stop proof.
#[must_use = "native operation references must be explicitly finished"]
pub struct PipeLease<'a> {
    objects: &'a OpenDescriptions,
    handle: Option<Handle>,
    release: Option<(u32, u64)>,
    write: bool,
}

impl PipeLease<'_> {
    fn endpoint(&self) -> Result<(u32, u64), Errno> {
        let handle = self.handle.ok_or(Errno::Badf)?;
        let description = self.objects.get(handle)?;
        let Object::Pipe(pipe) = description.object else {
            return Err(Errno::Badf);
        };
        Ok((self.objects.owner(handle)?, pipe))
    }

    pub fn flags(&self) -> Result<u32, Errno> {
        Ok(self.objects.get(self.handle.ok_or(Errno::Badf)?)?.flags)
    }

    pub fn ready(&self, pipes: &Pipes) -> Result<bool, Errno> {
        let (owner, pipe) = self.endpoint()?;
        let flags = pipes.poll(owner, pipe)?;
        Ok(flags & if self.write { 0x4 | 0x8 } else { 0x1 | 0x10 } != 0)
    }

    pub fn read(&self, pipes: &mut Pipes, bytes: &mut [u8]) -> Result<usize, Errno> {
        if self.write {
            return Err(Errno::Badf);
        }
        let (owner, pipe) = self.endpoint()?;
        let result = pipes.read(owner, pipe, bytes);
        #[cfg(feature = "native-ipc-trial")]
        epoll::observe(self.objects, pipes);
        result
    }

    pub fn write(&self, pipes: &mut Pipes, bytes: &[u8], requested: usize) -> Result<usize, Errno> {
        if !self.write {
            return Err(Errno::Badf);
        }
        let (owner, pipe) = self.endpoint()?;
        let result = pipes.write_prefix(owner, pipe, bytes, requested);
        #[cfg(feature = "native-ipc-trial")]
        epoll::observe(self.objects, pipes);
        result
    }

    /// OFD release and backend close are distinct obligations. If the latter
    /// fails, retain its owner/handle rather than releasing the OFD twice.
    /// Successful completion is idempotent for this lease.
    pub fn finish(&mut self, pipes: &mut Pipes) -> Result<(), Errno> {
        if let Some(handle) = self.handle {
            let released = self.objects.release_operation_without_filesystem(handle)?;
            self.handle = None;
            self.release = match released {
                Some(Released::Pipe { owner, handle }) => Some((owner, handle)),
                None => None,
                _ => return Err(Errno::Io),
            };
        }
        if let Some((owner, handle)) = self.release {
            pipes.close(owner, handle)?;
            self.release = None;
        }
        #[cfg(feature = "native-ipc-trial")]
        epoll::observe(self.objects, pipes);
        Ok(())
    }
}

impl<'a> Descriptors<'a> {
    pub const fn empty(objects: &'a OpenDescriptions, owner: u32) -> Self {
        Self {
            process: Process::empty(objects, owner),
            #[cfg(feature = "native-ipc-trial")]
            page: None,
        }
    }

    /// Apply the signed role ceiling to every allocation, including dup,
    /// SCM_RIGHTS and subsequent exec. Inherited limits may only shrink.
    pub fn restrict_fds(&mut self, limit: usize) -> Result<(), Errno> {
        let limit = self.process.fd_limit().min(limit);
        if limit < 3 || self.process.fds[limit..].iter().any(Option::is_some) {
            return Err(Errno::Access);
        }
        self.process
            .set_resource_limit(NOFILE, Limit::fixed(limit as u64))
    }

    pub fn identity(&self, fd: i32) -> Result<u64, Errno> {
        self.process.description_identity(fd)
    }

    pub fn flags(&self, fd: i32) -> Result<u32, Errno> {
        self.process.flags(fd)
    }

    pub fn set_flags(&mut self, fd: i32, flags: u32) -> Result<(), Errno> {
        self.process.set_flags(fd, flags)
    }

    pub fn close_on_exec(&self, fd: i32) -> Result<bool, Errno> {
        self.process.close_on_exec(fd)
    }

    pub fn set_close_on_exec(&mut self, fd: i32, value: bool) -> Result<(), Errno> {
        self.process.set_close_on_exec(fd, value)
    }

    pub fn dup(&mut self, fd: i32, first: i32, close_on_exec: bool) -> Result<i32, Errno> {
        self.process.dup_from(fd, first, close_on_exec)
    }

    pub fn lease_pipe(&self, fd: i32, write: bool) -> Result<PipeLease<'a>, Errno> {
        let handle = self.process.description(fd)?;
        let description = self.process.objects.get(handle)?;
        if !matches!(description.object, Object::Pipe(_))
            || write && description.flags & 3 == crate::O_RDONLY
            || !write && description.flags & 3 == crate::O_WRONLY
        {
            return Err(Errno::Badf);
        }
        self.process.objects.retain_operation(handle)?;
        Ok(PipeLease {
            objects: self.process.objects,
            handle: Some(handle),
            release: None,
            write,
        })
    }

    /// Pair allocation and FD publication are one serialized native operation.
    /// On a full FD/OFD table the just-created pipe is reclaimed immediately;
    /// no integer escapes before both endpoint descriptors are installed.
    pub fn pipe2(&mut self, pipes: &mut Pipes, flags: u32) -> Result<[i32; 2], Errno> {
        if flags & !(crate::O_NONBLOCK | crate::O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        let owner = self.process.owner;
        let pair = pipes.pair(owner)?;
        match self.process.install_pipe(pair, flags) {
            Ok(fds) => Ok(fds),
            Err(error) => {
                pipes.close(owner, pair[0])?;
                pipes.close(owner, pair[1])?;
                Err(error)
            }
        }
    }

    pub fn read(&self, pipes: &mut Pipes, fd: i32, bytes: &mut [u8]) -> Result<usize, Errno> {
        if self.process.flags(fd)? & 3 == crate::O_WRONLY {
            return Err(Errno::Badf);
        }
        let handle = self.process.pipe(fd)?.ok_or(Errno::Badf)?;
        let result = pipes.read(self.process.backend_owner(fd)?, handle, bytes);
        #[cfg(feature = "native-ipc-trial")]
        epoll::observe(self.process.objects, pipes);
        result
    }

    pub fn write(
        &self,
        pipes: &mut Pipes,
        fd: i32,
        bytes: &[u8],
        requested: usize,
    ) -> Result<usize, Errno> {
        if self.process.flags(fd)? & 3 == crate::O_RDONLY {
            return Err(Errno::Badf);
        }
        let handle = self.process.pipe(fd)?.ok_or(Errno::Badf)?;
        let result = pipes.write_prefix(self.process.backend_owner(fd)?, handle, bytes, requested);
        #[cfg(feature = "native-ipc-trial")]
        epoll::observe(self.process.objects, pipes);
        result
    }

    pub fn ready(&self, pipes: &Pipes, fd: i32, write: bool) -> Result<bool, Errno> {
        let handle = self.process.pipe(fd)?.ok_or(Errno::Badf)?;
        let flags = pipes.poll(self.process.backend_owner(fd)?, handle)?;
        Ok(flags & if write { 0x4 | 0x8 } else { 0x1 | 0x10 } != 0)
    }

    fn native_object(object: Object) -> bool {
        match object {
            Object::Pipe(_) => true,
            Object::Runtime(_) => true,
            #[cfg(feature = "native-ipc-trial")]
            Object::Socket(_) | Object::Epoll(_) => true,
            _ => false,
        }
    }

    /// Never drop a file pin against an invented filesystem or silently
    /// discard a different backend release.
    pub fn close(&mut self, pipes: &mut Pipes, fd: i32) -> Result<(), Errno> {
        let handle = self.process.description(fd)?;
        let native = Self::native_object(self.process.objects.get(handle)?.object);
        #[cfg(feature = "native-ipc-trial")]
        let native = native || self.shared_page(fd).is_ok();
        if !native {
            return Err(Errno::Access);
        }
        let release = self.process.objects.release_without_filesystem(handle)?;
        self.process.fds[fd as usize] = None;
        self.process.cloexec[fd as usize] = false;
        let result = match release {
            #[cfg(feature = "native-ipc-trial")]
            Some(Released::Socket { owner, handle }) => self.close_stream(pipes, owner, handle),
            // This OFD names a VM-owned group page. The source and borrowed
            // Shares remain charged to their VM until native retirement.
            #[cfg(feature = "native-ipc-trial")]
            Some(Released::Memfd { handle }) if self.page.is_some_and(|p| p.epoch == handle) => {
                Ok(())
            }
            Some(Released::Pipe { owner, handle }) => pipes.close(owner, handle),
            None => Ok(()),
            _ => Err(Errno::Io),
        };
        #[cfg(feature = "native-ipc-trial")]
        epoll::observe(self.process.objects, pipes);
        result
    }

    pub fn close_all(&mut self, pipes: &mut Pipes) -> Result<(), Errno> {
        for fd in 0..OPEN_MAX {
            if self.process.fds[fd].is_some() {
                self.close(pipes, fd as i32)?;
            }
        }
        Ok(())
    }

    /// Construct only whitelisted descriptor references. Entire input is
    /// validated before one reference is acquired; remap cycles cannot overwrite
    /// their sources. Fork preserves FD numbers/CLOEXEC; explicit exec mappings
    /// use their destinations and clear CLOEXEC on the newly assigned entry.
    pub fn prepare_child(
        &self,
        child_owner: u32,
        maps: &[Mapping],
        fork: bool,
    ) -> Result<Self, Errno> {
        if child_owner == 0 || child_owner == self.process.owner || maps.len() > OPEN_MAX {
            return Err(Errno::Inval);
        }
        let mut fds = [None; OPEN_MAX];
        let mut flags = [false; OPEN_MAX];
        for map in maps {
            let target = usize::try_from(map.destination)
                .ok()
                .filter(|&fd| fd < self.process.fd_limit())
                .ok_or(Errno::Badf)?;
            if fds[target].is_some() || (fork && map.source != map.destination) {
                return Err(Errno::Inval);
            }
            self.process
                .validate_description_identity(map.source, map.description)?;
            let handle = self.process.description(map.source)?;
            if !Self::native_object(self.process.objects.get(handle)?.object) {
                return Err(Errno::Access);
            }
            fds[target] = Some(handle);
            flags[target] = fork && self.process.close_on_exec(map.source)?;
        }
        self.process.objects.retain_many(&fds)?;
        let mut process = Process::empty(self.process.objects, child_owner);
        process.fds = fds;
        process.cloexec = flags;
        // Native rights are supplied solely by the protected kernel sandbox.
        // POSIX state neither creates nor duplicates those rights.
        process.credentials = self.process.credentials;
        process.resource_limits = self.process.resource_limits;
        process.seccomp = self.process.seccomp.clone();
        process.mask = self.process.mask;
        Ok(Self {
            process,
            #[cfg(feature = "native-ipc-trial")]
            page: None,
        })
    }

    /// A signed same-role Linux child inherits the complete static pipe table.
    /// The launch endpoint's cross-role mapping policy is independent. Reject
    /// a table containing any other capability before retaining references.
    pub fn prepare_linux_fork(&self, child_owner: u32) -> Result<Self, Errno> {
        for handle in self.process.fds.iter().flatten() {
            if !matches!(self.process.objects.get(*handle)?.object, Object::Pipe(_)) {
                return Err(Errno::Access);
            }
        }
        Ok(Self {
            process: self.process.fork_descriptors(child_owner)?,
            #[cfg(feature = "native-ipc-trial")]
            page: None,
        })
    }

    /// Exec unshares the table and closes CLOEXEC using actual OFD references.
    /// The returned table is private; the old table remains intact until the
    /// kernel commits the new image, then calls close_all on the old table.
    pub fn prepare_exec(&self) -> Result<Self, Errno> {
        Ok(Self {
            process: self.process.prepare_exec_descriptors()?,
            #[cfg(feature = "native-ipc-trial")]
            page: self.page,
        })
    }

    pub fn snapshot(&self, maps: &[(i32, i32)], out: &mut [Mapping]) -> Result<(), Errno> {
        if maps.len() != out.len() || maps.len() > OPEN_MAX {
            return Err(Errno::Inval);
        }
        for (&(source, destination), output) in maps.iter().zip(out) {
            *output = Mapping {
                source,
                destination,
                description: self.identity(source)?,
            };
        }
        Ok(())
    }
}

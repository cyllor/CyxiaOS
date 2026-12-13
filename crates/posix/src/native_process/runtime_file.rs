//! Descriptor metadata for a signed immutable FILE runtime. The same
//! Process/OpenDescriptions own names, offsets, flags and operation references
//! as native IPC. A key selects an already verified bundle object; it grants
//! no FILE authority, and the kernel rechecks its original execution token.

use super::Descriptors;
use crate::open_description::Handle;
use crate::{Description, Errno, O_RDONLY, O_WRONLY, Object, OpenDescriptions};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileKey {
    pub generation: u64,
    pub object: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeObject {
    File(FileKey),
    Stream(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub object: RuntimeObject,
    pub offset: u64,
    pub flags: u32,
    pub close_on_exec: bool,
    pub identity: u64,
}

/// The original OFD remains pinned across close and immediate integer reuse.
/// The FILE request/receipt is separately retained by its original native
/// owner. The caller must finish the lease after completion or real drain.
#[must_use = "finish the original runtime FILE operation reference"]
pub struct ReadLease<'a> {
    objects: &'a OpenDescriptions,
    handle: Option<Handle>,
    key: FileKey,
    position: u64,
    advance: bool,
}

impl ReadLease<'_> {
    pub fn key(&self) -> FileKey {
        self.key
    }
    pub fn position(&self) -> u64 {
        self.position
    }
    pub fn identity(&self) -> Result<u64, Errno> {
        Ok(self.handle.ok_or(Errno::Badf)?.identity())
    }

    /// Call only after this fragment was copied to the original stopped
    /// caller. A fault before copying advances neither the OFD nor the lease.
    /// The caller serializes this with other operations on the same table.
    pub fn commit(&mut self, bytes: usize) -> Result<(), Errno> {
        let handle = self.handle.ok_or(Errno::Badf)?;
        let value = self.objects.get(handle)?;
        if !matches!(value.object, Object::Runtime(RuntimeObject::File(key)) if key == self.key)
            || self.advance && value.offset != self.position
        {
            return Err(Errno::Io);
        }
        let position = self
            .position
            .checked_add(bytes as u64)
            .filter(|&value| value <= i64::MAX as u64)
            .ok_or(Errno::Overflow)?;
        if self.advance {
            self.objects.update(
                handle,
                Description {
                    offset: position,
                    ..value
                },
            )?;
        }
        self.position = position;
        Ok(())
    }

    pub fn finish(&mut self) -> Result<(), Errno> {
        if let Some(handle) = self.handle {
            // Runtime metadata has no independent backend resource to close;
            // the actual FILE execution token outlives VM and I/O retirement.
            if self
                .objects
                .release_operation_without_filesystem(handle)?
                .is_some()
            {
                return Err(Errno::Io);
            }
            self.handle = None;
        }
        Ok(())
    }
}

impl<'a> Descriptors<'a> {
    pub fn runtime_view(&self, fd: i32) -> Result<View, Errno> {
        let handle = self.process.description(fd)?;
        let value = self.process.objects.get(handle)?;
        let Object::Runtime(object) = value.object else {
            return Err(Errno::Badf);
        };
        Ok(View {
            object,
            offset: value.offset,
            flags: value.flags,
            close_on_exec: self.process.close_on_exec(fd)?,
            identity: handle.identity(),
        })
    }

    pub fn runtime_descriptors(&self) -> usize {
        self.process
            .fds
            .iter()
            .flatten()
            .filter(|&&handle| {
                self.process
                    .objects
                    .get(handle)
                    .is_ok_and(|value| matches!(value.object, Object::Runtime(_)))
            })
            .count()
    }

    /// Publish all standard streams together before the runtime's first entry.
    /// This does not grant a console capability; writes still use the signed
    /// runtime's bounded output owner and original current authority.
    pub fn install_runtime_stdio(&mut self) -> Result<(), Errno> {
        if (0..3).any(|fd| !self.process.fd_available(fd)) {
            return Err(Errno::Busy);
        }
        let handles = self.process.objects.free_slots::<3>()?;
        for (fd, handle) in handles.into_iter().enumerate() {
            self.process.objects.create(
                handle,
                self.process.owner,
                Description {
                    object: Object::Runtime(RuntimeObject::Stream(fd as u8)),
                    offset: 0,
                    flags: if fd == 0 { O_RDONLY } else { O_WRONLY },
                },
            )?;
            self.process.fds[fd] = Some(handle);
            self.process.cloexec[fd] = false;
        }
        Ok(())
    }

    pub fn open_runtime_file(
        &mut self,
        key: FileKey,
        cloexec: bool,
        limit: usize,
    ) -> Result<i32, Errno> {
        if key.generation == 0 || limit < 3 {
            return Err(Errno::Inval);
        }
        let fd = (0..limit.min(crate::OPEN_MAX))
            .find(|&fd| self.process.fd_available(fd))
            .ok_or(Errno::Mfile)?;
        let [handle] = self.process.objects.free_slots::<1>()?;
        self.process.objects.create(
            handle,
            self.process.owner,
            Description {
                object: Object::Runtime(RuntimeObject::File(key)),
                offset: 0,
                flags: O_RDONLY,
            },
        )?;
        self.process.fds[fd] = Some(handle);
        self.process.cloexec[fd] = cloexec;
        Ok(fd as i32)
    }

    /// Only a verified FILE-runtime caller supplies its signed namespace
    /// bound. Native IPC still allocates through Process::fd_limit and cannot
    /// consume the extended FILE names by invoking the ordinary dup adapter.
    pub fn dup_runtime_file(
        &mut self,
        fd: i32,
        first: i32,
        cloexec: bool,
        limit: usize,
    ) -> Result<i32, Errno> {
        self.runtime_view(fd)?;
        let handle = self.process.description(fd)?;
        let limit = limit.min(crate::OPEN_MAX);
        let first = usize::try_from(first)
            .ok()
            .filter(|&first| first < limit)
            .ok_or(Errno::Inval)?;
        let new = (first..limit)
            .find(|&fd| self.process.fd_available(fd))
            .ok_or(Errno::Mfile)?;
        self.process.objects.retain(handle)?;
        self.process.fds[new] = Some(handle);
        self.process.cloexec[new] = cloexec;
        Ok(new as i32)
    }

    pub fn seek_runtime_file(
        &mut self,
        fd: i32,
        offset: i64,
        whence: u64,
        size: u64,
    ) -> Result<u64, Errno> {
        let handle = self.process.description(fd)?;
        let value = self.process.objects.get(handle)?;
        if !matches!(value.object, Object::Runtime(RuntimeObject::File(_))) {
            return Err(Errno::Spipe);
        }
        // The existing operation-reference count also closes the shared
        // offset gate. No second lock or cursor authority is introduced.
        if self.process.objects.inner.borrow().entry(handle)?.inflight != 0 {
            return Err(Errno::Again);
        }
        let base = match whence {
            0 => 0,
            1 => value.offset,
            2 => size,
            _ => return Err(Errno::Inval),
        };
        let next = i128::from(base) + i128::from(offset);
        if !(0..=i128::from(i64::MAX)).contains(&next) {
            return Err(Errno::Inval);
        }
        self.process.objects.update(
            handle,
            Description {
                offset: next as u64,
                ..value
            },
        )?;
        Ok(next as u64)
    }

    pub fn lease_runtime_read(
        &self,
        fd: i32,
        position: Option<u64>,
    ) -> Result<ReadLease<'a>, Errno> {
        let handle = self.process.description(fd)?;
        let value = self.process.objects.get(handle)?;
        let Object::Runtime(RuntimeObject::File(key)) = value.object else {
            return Err(Errno::Badf);
        };
        if self.process.objects.inner.borrow().entry(handle)?.inflight != 0 {
            return Err(Errno::Again);
        }
        let start = position.unwrap_or(value.offset);
        if start > i64::MAX as u64 {
            return Err(Errno::Inval);
        }
        self.process.objects.retain_operation(handle)?;
        Ok(ReadLease {
            objects: self.process.objects,
            handle: Some(handle),
            key,
            position: start,
            advance: position.is_none(),
        })
    }

    pub fn close_runtime_file(&mut self, fd: i32) -> Result<(), Errno> {
        self.runtime_view(fd)?;
        let handle = self.process.description(fd)?;
        if self
            .process
            .objects
            .release_without_filesystem(handle)?
            .is_some()
        {
            return Err(Errno::Io);
        }
        self.process.fds[fd as usize] = None;
        self.process.cloexec[fd as usize] = false;
        Ok(())
    }

    pub fn close_runtime_files(&mut self) -> Result<(), Errno> {
        for fd in 0..crate::OPEN_MAX {
            if self.runtime_view(fd as i32).is_ok() {
                self.close_runtime_file(fd as i32)?;
            }
        }
        Ok(())
    }
}

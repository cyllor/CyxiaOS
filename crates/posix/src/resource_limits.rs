//! Compatibility resource ceilings only reduce the native envelopes. These
//! values never reserve capacity or authorize new native allocations.
use crate::{Errno, OPEN_MAX};

pub const FSIZE: u32 = 1;
pub const CORE: u32 = 4;
pub const NPROC: u32 = 6;
pub const NOFILE: u32 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub current: u64,
    pub maximum: u64,
}
impl Limit {
    pub const fn fixed(value: u64) -> Self {
        Self {
            current: value,
            maximum: value,
        }
    }
}
#[derive(Clone, Copy)]
pub struct Limits {
    file_size: Limit,
    processes: Limit,
    files: Limit,
}
impl Limits {
    pub const fn new() -> Self {
        Self {
            file_size: Limit::fixed(u64::MAX),
            processes: Limit::fixed(u64::MAX),
            files: Limit::fixed(OPEN_MAX as u64),
        }
    }
    pub const fn get(&self, resource: u32) -> Option<Limit> {
        match resource {
            FSIZE => Some(self.file_size),
            NPROC => Some(self.processes),
            NOFILE => Some(self.files),
            CORE => Some(Limit::fixed(0)),
            _ => None,
        }
    }
    pub fn set(
        &mut self,
        resource: u32,
        next: Limit,
        privileged: bool,
        native_fds: usize,
    ) -> Result<(), Errno> {
        if next.current > next.maximum {
            return Err(Errno::Inval);
        }
        let previous = self.get(resource).ok_or(Errno::Opnotsupp)?;
        if resource == NPROC && next != previous && next != Limit::fixed(0) {
            return Err(Errno::Opnotsupp);
        }
        if next.maximum > previous.maximum && !privileged {
            return Err(Errno::Perm);
        }
        if (resource == NOFILE && next.maximum > native_fds as u64)
            || (resource == CORE && next != Limit::fixed(0))
        {
            return Err(Errno::Perm);
        }
        match resource {
            FSIZE => self.file_size = next,
            NPROC => self.processes = next,
            NOFILE => self.files = next,
            CORE => {}
            _ => return Err(Errno::Opnotsupp),
        }
        Ok(())
    }
    pub const fn file_size(&self) -> u64 {
        self.file_size.current
    }
    pub const fn files(&self) -> u64 {
        self.files.current
    }
    pub const fn processes(&self) -> u64 {
        self.processes.current
    }
    pub fn write_len(&self, offset: u64, length: usize) -> Result<usize, Errno> {
        if length == 0 {
            return Ok(0);
        }
        if offset >= self.file_size.current {
            return Err(Errno::Fbig);
        }
        Ok((self.file_size.current - offset).min(length as u64) as usize)
    }
}

impl crate::Process<'_> {
    pub fn process_creation_denied(&self) -> bool {
        self.credentials.real_uid() != 0
            && !self.credentials.privileged()
            && self.resource_limits.processes() == 0
    }
    pub const fn resource_limits(&self) -> &Limits {
        &self.resource_limits
    }
    pub fn resource_limit(&self, resource: u32) -> Option<Limit> {
        self.resource_limits.get(resource).map(|mut limit| {
            if resource == NOFILE {
                let cap = self.objects.limits().fds_per_process as u64;
                limit.current = limit.current.min(cap);
                limit.maximum = limit.maximum.min(cap);
            }
            limit
        })
    }
    pub fn validate_resource_limit(&self, resource: u32, limit: Limit) -> Result<(), Errno> {
        let mut candidate = self.resource_limits;
        candidate.set(
            resource,
            limit,
            self.credentials.privileged(),
            self.objects.limits().fds_per_process,
        )
    }
    pub fn set_resource_limit(&mut self, resource: u32, limit: Limit) -> Result<(), Errno> {
        self.resource_limits.set(
            resource,
            limit,
            self.credentials.privileged(),
            self.objects.limits().fds_per_process,
        )
    }
    pub fn file_write_len(&self, offset: u64, length: usize) -> Result<usize, Errno> {
        self.resource_limits.write_len(offset, length)
    }
    /// The syscall adapter may stage one bounded RAMFS file write without
    /// changing the short-I/O contracts of pipes, sockets or other backends.
    pub fn is_ramfs_file(&self, fd: i32) -> Result<bool, Errno> {
        Ok(matches!(
            self.objects.get(self.description(fd)?)?.object,
            crate::Object::File(_)
        ))
    }
    pub fn file_write_offset(
        &self,
        fs: &cyxia_ai_fs::FileSystem,
        fd: i32,
    ) -> Result<Option<u64>, Errno> {
        let d = self.objects.get(self.description(fd)?)?;
        if d.flags & 3 == crate::O_RDONLY {
            return Err(Errno::Badf);
        }
        match d.object {
            crate::Object::File(inode) => Ok(Some(if d.flags & crate::O_APPEND != 0 {
                fs.inode_len(inode)? as u64
            } else {
                d.offset
            })),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lowering_is_inherited_and_raising_never_crosses_native_capacity() {
        let mut l = Limits::new();
        l.set(NOFILE, Limit::fixed(1), false, OPEN_MAX).unwrap();
        assert_eq!(
            l.set(NOFILE, Limit::fixed(2), false, OPEN_MAX),
            Err(Errno::Perm)
        );
        assert_eq!(
            l.set(NOFILE, Limit::fixed(OPEN_MAX as u64 + 1), true, OPEN_MAX),
            Err(Errno::Perm)
        );
        l.set(FSIZE, Limit::fixed(3), false, OPEN_MAX).unwrap();
        assert_eq!(l.write_len(1, 4), Ok(2));
        assert_eq!(l.write_len(3, 1), Err(Errno::Fbig));
        assert_eq!(l.write_len(3, 0), Ok(0));
        assert_eq!(
            l.set(
                FSIZE,
                Limit {
                    current: 4,
                    maximum: 3
                },
                true,
                OPEN_MAX
            ),
            Err(Errno::Inval)
        );
        assert_eq!(l.file_size(), 3);
    }
}

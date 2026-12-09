//! Per-process file-domain authorization and stable chroot scope.
//! This RAMFS rejects directory renames. A scope therefore retains its path
//! and unique inode identity; deletion/replacement fails closed, not to a new
//! inode at the same path. No unaccounted filesystem pin is acquired.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct RootScope {
    pub path: Path,
    identity: u64,
}
impl RootScope {
    pub const GLOBAL: Self = Self {
        path: Path::ROOT,
        identity: 1,
    };
    pub fn validate(self, fs: &FileSystem) -> Result<Path, Errno> {
        if fs.identity(self.path)? != self.identity {
            return Err(Errno::Noent);
        }
        Ok(self.path)
    }
    pub fn contains(self, path: Path) -> bool {
        self.path == Path::ROOT
            || path == self.path
            || path
                .as_str()
                .strip_prefix(self.path.as_str())
                .is_some_and(|suffix| suffix.starts_with('/'))
    }
}

impl Process<'_> {
    /// Supervisor-only personality selection. The native Process constructor
    /// retains its historical owner-bit DAC; the Linux personality opts into
    /// Linux UID0 DAC rules within this compatibility domain.
    pub fn enable_linux_credentials(&mut self) {
        self.credentials.enable_linux_dac();
    }
    pub const fn credentials(&self) -> &credentials::Credentials {
        &self.credentials
    }
    pub fn credentials_mut(&mut self) -> &mut credentials::Credentials {
        &mut self.credentials
    }
    pub const fn seccomp(&self) -> &seccomp::State {
        &self.seccomp
    }
    pub fn seccomp_mut(&mut self) -> &mut seccomp::State {
        &mut self.seccomp
    }
    /// The compatibility root never changes the native backend owner.
    pub fn chroot(&mut self, fs: &FileSystem, path: &str) -> Result<(), Errno> {
        if !self.credentials.privileged() {
            return Err(Errno::Perm);
        }
        let path = self.resolved_path(fs, path)?;
        let entry = fs.stat(path)?;
        if entry.kind != Kind::Directory {
            return Err(Errno::Notdir);
        }
        self.check_entry_access(&entry, 1, false)?;
        self.root = RootScope {
            path,
            identity: fs.identity(path)?,
        };
        // Linux chroot does not change cwd or close already-open descriptors.
        // This bounded profile refuses *path traversal* through an old cwd or
        // directory descriptor outside the new scope (EACCES).
        Ok(())
    }
    pub fn fchdir(&mut self, fs: &FileSystem, fd: i32) -> Result<(), Errno> {
        let path = self.directory_path(fs, fd)?;
        let entry = fs.stat(path)?;
        self.check_entry_access(&entry, 1, false)?;
        self.cwd = path;
        self.cwd_identity = fs.identity(path)?;
        Ok(())
    }
    pub fn is_global_root(&self) -> bool {
        self.root.path == Path::ROOT
    }
    pub fn validate_resolved(&self, fs: &FileSystem, path: Path) -> Result<(), Errno> {
        self.root.validate(fs)?;
        if !self.root.contains(path) {
            return Err(Errno::Access);
        }
        Ok(())
    }
    pub(super) fn cwd_path(&self, fs: &FileSystem) -> Result<Path, Errno> {
        self.validate_resolved(fs, self.cwd)?;
        if fs.identity(self.cwd)? != self.cwd_identity {
            return Err(Errno::Noent);
        }
        Ok(self.cwd)
    }
    pub(super) fn check_entry_access(
        &self,
        e: &cyxia_ai_fs::Entry,
        requested: u8,
        real: bool,
    ) -> Result<(), Errno> {
        if self.credentials.allows(
            e.uid,
            e.gid,
            e.mode,
            requested,
            e.kind == Kind::Directory,
            real,
        ) {
            Ok(())
        } else {
            Err(Errno::Access)
        }
    }
    pub fn check_access(&self, info: FileInfo, requested: u8, real: bool) -> Result<(), Errno> {
        if requested & !7 != 0 {
            return Err(Errno::Inval);
        }
        if self.credentials.allows(
            info.uid,
            info.gid,
            info.mode as u16,
            requested,
            info.mode & 0o170000 == 0o040000,
            real,
        ) {
            Ok(())
        } else {
            Err(Errno::Access)
        }
    }
    pub fn path_at_for_access(
        &self,
        fs: &FileSystem,
        fd: i32,
        path: &str,
        follow: bool,
        real: bool,
    ) -> Result<Path, Errno> {
        let root = self.root.validate(fs)?;
        let base = if path.starts_with('/') {
            root
        } else if fd == -100 {
            self.cwd_path(fs)?
        } else {
            self.directory_path(fs, fd)?
        };
        links::resolve(fs, base, root, &self.credentials, path, follow, real)
    }
    pub fn creation_owner(
        &self,
        fs: &FileSystem,
        p: Path,
        mut mode: u16,
        directory: bool,
    ) -> Result<(u16, u32, u32), Errno> {
        let parent = fs.stat(p.parent())?;
        let gid = if parent.mode & 0o2000 != 0 {
            if directory {
                mode |= 0o2000;
            }
            parent.gid
        } else {
            self.credentials.fsgid()
        };
        // Nonprivileged creators cannot turn an unrelated inherited group
        // into executable setgid privilege. set-ID exec is not activated here.
        if !directory && self.credentials.fsuid() != 0 && !self.credentials.in_group(gid) {
            mode &= !0o2000;
        }
        Ok((mode & 0o7777, self.credentials.fsuid(), gid))
    }
    pub(super) fn check_remove(&self, fs: &FileSystem, path: Path) -> Result<(), Errno> {
        self.change_parent(fs, path)?;
        let parent = fs.stat(path.parent())?;
        let entry = fs.stat(path)?;
        if parent.mode & 0o1000 != 0
            && self.credentials.fsuid() != 0
            && self.credentials.fsuid() != parent.uid
            && self.credentials.fsuid() != entry.uid
        {
            return Err(Errno::Perm);
        }
        Ok(())
    }
    pub fn check_unlink_metadata(
        &self,
        fs: &FileSystem,
        path: Path,
        info: FileInfo,
    ) -> Result<(), Errno> {
        self.change_parent(fs, path)?;
        let parent = fs.stat(path.parent())?;
        if parent.mode & 0o1000 != 0
            && self.credentials.fsuid() != 0
            && self.credentials.fsuid() != parent.uid
            && self.credentials.fsuid() != info.uid
        {
            return Err(Errno::Perm);
        }
        Ok(())
    }
    pub fn chmod_mode(&self, info: FileInfo, mode: u16) -> Result<u16, Errno> {
        if !self.credentials.may_chmod(info.uid) {
            return Err(Errno::Perm);
        }
        let mut mode = mode & 0o7777;
        if self.credentials.fsuid() != 0 && !self.credentials.in_group(info.gid) {
            mode &= !0o2000;
        }
        Ok(mode)
    }
    pub fn chmod_resolved(
        &mut self,
        fs: &mut FileSystem,
        path: Path,
        mode: u16,
    ) -> Result<(), Errno> {
        self.validate_resolved(fs, path)?;
        if path.as_str() == NULL_DEVICE_PATH {
            return Err(Errno::Rofs);
        }
        let mode = self.chmod_mode(self.stat_resolved(fs, path)?, mode)?;
        fs.set_mode(path, mode)?;
        Ok(())
    }
    pub fn chown(
        &mut self,
        fs: &mut FileSystem,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        let p = self.resolved_path(fs, path)?;
        self.chown_resolved(fs, p, uid, gid)
    }
    pub fn chown_ids(
        &self,
        info: FileInfo,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(u32, u32), Errno> {
        if uid == Some(u32::MAX) || gid == Some(u32::MAX) {
            return Err(Errno::Inval);
        }
        if self.credentials.fsuid() != 0
            && (self.credentials.fsuid() != info.uid
                || uid.is_some_and(|uid| uid != info.uid)
                || gid.is_some_and(|gid| gid != info.gid && !self.credentials.in_group(gid)))
        {
            return Err(Errno::Perm);
        }
        Ok((uid.unwrap_or(info.uid), gid.unwrap_or(info.gid)))
    }
    pub fn chown_resolved(
        &mut self,
        fs: &mut FileSystem,
        path: Path,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        self.validate_resolved(fs, path)?;
        if path.as_str() == NULL_DEVICE_PATH {
            return Err(Errno::Rofs);
        }
        let info = self.stat_resolved(fs, path)?;
        let (uid, gid) = self.chown_ids(info, uid, gid)?;
        fs.set_owner(path, uid, gid)?;
        if info.mode & 0o170000 == 0o100000 {
            fs.set_mode(path, info.mode as u16 & !0o6000)?;
        }
        Ok(())
    }
    pub fn fchown(
        &mut self,
        fs: &mut FileSystem,
        fd: i32,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        let info = self.fstat(fs, fd)?;
        let (uid, gid) = self.chown_ids(info, uid, gid)?;
        match self.objects.get(self.description(fd)?)?.object {
            Object::File(h) | Object::Directory { inode: Some(h), .. } => {
                fs.set_inode_owner(h, uid, gid)?;
                if info.mode & 0o170000 == 0o100000 {
                    fs.set_inode_mode(h, info.mode as u16 & !0o6000)?;
                }
                Ok(())
            }
            Object::Directory { inode: None, .. } => {
                fs.set_owner(Path::ROOT, uid, gid).map_err(Into::into)
            }
            _ => Err(Errno::Opnotsupp),
        }
    }
    pub(super) fn chmod_checked(
        &mut self,
        fs: &mut FileSystem,
        fd: i32,
        mode: u16,
    ) -> Result<(), Errno> {
        let mode = self.chmod_mode(self.fstat(fs, fd)?, mode)?;
        match self.objects.get(self.description(fd)?)?.object {
            Object::File(h) | Object::Directory { inode: Some(h), .. } => {
                fs.set_inode_mode(h, mode).map_err(Into::into)
            }
            Object::Directory { inode: None, .. } => {
                fs.set_mode(Path::ROOT, mode).map_err(Into::into)
            }
            _ => Err(Errno::Rofs),
        }
    }
}

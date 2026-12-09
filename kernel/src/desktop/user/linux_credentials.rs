//! Linux file-domain identity and metadata syscalls. All mutation uses the
//! protected Process, never the numeric native resource owner or user pointers.
use super::{Call, Errno, FileSystem, Runner, fd};
use cyxia_posix::{credentials::GROUPS_MAX, resource_limits::Limit};

impl Runner {
    pub(super) fn linux_credentials(
        &mut self,
        fs: &mut FileSystem,
        call: Call,
        args: [u64; 6],
    ) -> Option<Result<u64, Errno>> {
        if !matches!(
            call,
            Call::Getuid
                | Call::Geteuid
                | Call::Getgid
                | Call::Getegid
                | Call::Getresuid
                | Call::Getresgid
                | Call::Getgroups
                | Call::Setgroups
                | Call::Setuid
                | Call::Setgid
                | Call::Setreuid
                | Call::Setregid
                | Call::Setresuid
                | Call::Setresgid
                | Call::Setfsuid
                | Call::Setfsgid
                | Call::Chroot
                | Call::Fchdir
                | Call::Fchown
                | Call::Fchownat
                | Call::Fchmod
                | Call::Fchmodat
                | Call::Fchmodat2
                | Call::Faccessat
                | Call::Faccessat2
                | Call::Getrlimit
                | Call::Setrlimit
                | Call::Prlimit64
        ) {
            return None;
        }
        Some(self.linux_credential_call(fs, call, args))
    }
    fn linux_credential_call(
        &mut self,
        fs: &mut FileSystem,
        call: Call,
        args: [u64; 6],
    ) -> Result<u64, Errno> {
        let [a, b, c, d, e, _] = args;
        let ids = *self.process.credentials();
        // The current Process credential profile is single-threaded at every
        // mutation. Do not impersonate Linux's raw per-thread credential calls
        // by silently changing all siblings; libc's NPTL rendezvous is separate.
        if matches!(
            call,
            Call::Setuid
                | Call::Setgid
                | Call::Setreuid
                | Call::Setregid
                | Call::Setresuid
                | Call::Setresgid
                | Call::Setfsuid
                | Call::Setfsgid
                | Call::Setgroups
        ) && core::iter::once(&self.thread)
            .chain(self.threads.parked.iter())
            .filter(|thread| thread.active)
            .count()
            != 1
        {
            return Err(Errno::Opnotsupp);
        }
        match call {
            Call::Getuid => Ok(ids.real_uid() as u64),
            Call::Geteuid => Ok(ids.effective_uid() as u64),
            Call::Getgid => Ok(ids.real_gid() as u64),
            Call::Getegid => Ok(ids.effective_gid() as u64),
            Call::Getresuid | Call::Getresgid => {
                let values = if call == Call::Getresuid {
                    ids.uids()
                } else {
                    ids.gids()
                };
                for (address, value) in [a, b, c].into_iter().zip(values) {
                    self.copy_to(address, &value.to_le_bytes())?;
                }
                Ok(0)
            }
            Call::Getgroups => {
                let size = a as i32;
                if size < 0 || (size != 0 && (size as usize) < ids.groups().len()) {
                    return Err(Errno::Inval);
                }
                if size != 0 && !ids.groups().is_empty() {
                    let mut bytes = [0; GROUPS_MAX * 4];
                    for (chunk, value) in bytes.chunks_exact_mut(4).zip(ids.groups()) {
                        chunk.copy_from_slice(&value.to_le_bytes());
                    }
                    self.copy_to(b, &bytes[..ids.groups().len() * 4])?;
                }
                Ok(ids.groups().len() as u64)
            }
            Call::Setgroups => {
                if !ids.privileged() {
                    return Err(Errno::Perm);
                }
                if a > GROUPS_MAX as u64 {
                    return Err(Errno::Inval);
                }
                let n = a as usize;
                let mut bytes = [0; GROUPS_MAX * 4];
                if n != 0 {
                    self.copy_from(b, &mut bytes[..n * 4])?;
                }
                let mut groups = [0; GROUPS_MAX];
                for (value, chunk) in groups.iter_mut().zip(bytes.chunks_exact(4)).take(n) {
                    *value = u32::from_le_bytes(chunk.try_into().unwrap());
                }
                self.process.credentials_mut().set_groups(&groups[..n])?;
                Ok(0)
            }
            Call::Setuid => self.process.credentials_mut().setuid(a as u32).map(|()| 0),
            Call::Setgid => self.process.credentials_mut().setgid(a as u32).map(|()| 0),
            Call::Setreuid => self
                .process
                .credentials_mut()
                .setreuid(a as u32, b as u32)
                .map(|()| 0),
            Call::Setregid => self
                .process
                .credentials_mut()
                .setregid(a as u32, b as u32)
                .map(|()| 0),
            Call::Setresuid => self
                .process
                .credentials_mut()
                .setresuid(a as u32, b as u32, c as u32)
                .map(|()| 0),
            Call::Setresgid => self
                .process
                .credentials_mut()
                .setresgid(a as u32, b as u32, c as u32)
                .map(|()| 0),
            Call::Setfsuid => Ok(self.process.credentials_mut().setfsuid(a as u32) as u64),
            Call::Setfsgid => Ok(self.process.credentials_mut().setfsgid(a as u32) as u64),
            Call::Fchdir => self.process.fchdir(fs, fd(a)?).map(|()| 0),
            Call::Chroot => {
                let mut path = [0; 96];
                let n = self.path(a, &mut path)?;
                self.process.chroot(
                    fs,
                    core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?,
                )?;
                Ok(0)
            }
            Call::Fchown => {
                if let Some(result) = self.pty_chown_fd(fd(a)?, changed_id(b), changed_id(c)) {
                    return result;
                }
                self.process
                    .fchown(fs, fd(a)?, changed_id(b), changed_id(c))
                    .map(|()| 0)
            }
            Call::Fchownat | Call::Fchmodat | Call::Fchmodat2 => {
                let changing_owner = call == Call::Fchownat;
                let flags = if changing_owner {
                    e
                } else if call == Call::Fchmodat2 {
                    d
                } else {
                    0
                };
                if flags & !(0x100 | 0x1000) != 0 {
                    return Err(Errno::Inval);
                }
                let mut path = [0; 96];
                let n = self.path(b, &mut path)?;
                let path = core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?;
                if n == 0 && flags & 0x1000 != 0 && a as i32 != -100 {
                    let pty = if changing_owner {
                        self.pty_chown_fd(fd(a)?, changed_id(c), changed_id(d))
                    } else {
                        self.pty_chmod_fd(fd(a)?, c as u16)
                    };
                    if let Some(result) = pty {
                        return result;
                    }
                    return if changing_owner {
                        self.process
                            .fchown(fs, fd(a)?, changed_id(c), changed_id(d))
                            .map(|()| 0)
                    } else {
                        self.process.fchmod(fs, fd(a)?, c as u16).map(|()| 0)
                    };
                }
                let path = if n == 0 && flags & 0x1000 != 0 {
                    "."
                } else {
                    path
                };
                let resolved =
                    self.process
                        .path_at_with_follow(fs, a as i32, path, flags & 0x100 == 0)?;
                if self.readonly_asset(resolved).is_some() {
                    return Err(Errno::Rofs);
                }
                if let Some(info) = self.pty_path_stat(resolved.as_str()) {
                    let info = info?;
                    let index = super::super::pty::slave_index(resolved.as_str())
                        .map_err(|_| Errno::Rofs)?;
                    if changing_owner {
                        let (uid, gid) =
                            self.process.chown_ids(info, changed_id(c), changed_id(d))?;
                        super::super::pty::with(|p| p.set_owner(index, uid, gid))?;
                    } else {
                        let mode = self.process.chmod_mode(info, c as u16)?;
                        super::super::pty::with(|p| p.set_mode(index, mode))?;
                    }
                    return Ok(0);
                }
                match super::super::unix::inspect(|s| s.pathname_stat(resolved.as_str().as_bytes()))
                {
                    Ok(info) => {
                        if changing_owner {
                            let (uid, gid) =
                                self.process.chown_ids(info, changed_id(c), changed_id(d))?;
                            super::super::unix::with(|s| {
                                s.pathname_chown(resolved.as_str().as_bytes(), uid, gid)
                            })?;
                        } else {
                            let mode = self.process.chmod_mode(info, c as u16)?;
                            super::super::unix::with(|s| {
                                s.pathname_chmod(resolved.as_str().as_bytes(), mode)
                            })?;
                        }
                    }
                    Err(Errno::Noent) => {
                        if changing_owner {
                            self.process.chown_resolved(
                                fs,
                                resolved,
                                changed_id(c),
                                changed_id(d),
                            )?;
                        } else {
                            if self.process.stat_resolved(fs, resolved)?.mode & 0o170000 == 0o120000
                            {
                                return Err(Errno::Opnotsupp);
                            }
                            self.process.chmod_resolved(fs, resolved, c as u16)?;
                        }
                    }
                    Err(error) => return Err(error),
                }
                Ok(0)
            }
            Call::Fchmod => {
                if let Some(result) = self.pty_chmod_fd(fd(a)?, b as u16) {
                    return result;
                }
                self.process.fchmod(fs, fd(a)?, b as u16).map(|()| 0)
            }
            Call::Faccessat | Call::Faccessat2 => {
                let flags = if call == Call::Faccessat2 { d } else { 0 };
                if c & !7 != 0 || flags & !(0x100 | 0x200 | 0x1000) != 0 {
                    return Err(Errno::Inval);
                }
                let real = flags & 0x200 == 0;
                let mut path = [0; 96];
                let n = self.path(b, &mut path)?;
                let path = core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?;
                if n == 0 && flags & 0x1000 != 0 {
                    let info = if a as i32 == -100 {
                        self.process.stat_empty_at(fs, -100)?
                    } else {
                        self.descriptor_stat(fs, fd(a)?)?
                    };
                    return self.process.check_access(info, c as u8, real).map(|()| 0);
                }
                if self.process.is_global_root() && cyxia_posix::devfd::parse(path).is_some() {
                    let anchor = self
                        .process
                        .path_at_for_access(fs, -100, "/dev", true, real)?;
                    self.process
                        .check_access(self.resolved_stat(fs, anchor)?, 1, real)?;
                    if let Some(result) = self.descriptor_path_access(fs, path, c) {
                        return result.map(|()| 0);
                    }
                }
                let resolved = self.process.path_at_for_access(
                    fs,
                    a as i32,
                    path,
                    flags & 0x100 == 0,
                    real,
                )?;
                self.process
                    .check_access(self.resolved_stat(fs, resolved)?, c as u8, real)?;
                Ok(0)
            }
            Call::Getrlimit | Call::Setrlimit | Call::Prlimit64 => {
                let (resource, new, old) = match call {
                    Call::Getrlimit => (a, 0, b),
                    Call::Setrlimit => (a, b, 0),
                    _ => {
                        if a != 0 && a != self.status.pid as u64 {
                            return Err(Errno::Srch);
                        }
                        (b, c, d)
                    }
                };
                if resource > 15 {
                    return Err(Errno::Inval);
                }
                let supported = self.process.resource_limit(resource as u32);
                let previous = supported.unwrap_or_else(|| {
                    Limit::fixed(match resource {
                        3 => (super::super::super::exec_memory::STACK_PAGES * 4096) as u64,
                        11 => 64,
                        _ => u64::MAX,
                    })
                });
                let proposed = if new != 0 {
                    let mut bytes = [0; 16];
                    self.copy_from(new, &mut bytes)?;
                    let next = Limit {
                        current: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                        maximum: u64::from_le_bytes(bytes[8..].try_into().unwrap()),
                    };
                    if next.current > next.maximum {
                        return Err(Errno::Inval);
                    }
                    if supported.is_some() {
                        self.process
                            .validate_resource_limit(resource as u32, next)?;
                    } else if next != previous {
                        return Err(Errno::Opnotsupp);
                    }
                    Some(next)
                } else {
                    None
                };
                if old != 0 {
                    let mut bytes = [0; 16];
                    bytes[..8].copy_from_slice(&previous.current.to_le_bytes());
                    bytes[8..].copy_from_slice(&previous.maximum.to_le_bytes());
                    self.copy_to(old, &bytes)?;
                }
                if let Some(next) = proposed.filter(|_| supported.is_some()) {
                    self.process.set_resource_limit(resource as u32, next)?;
                }
                Ok(0)
            }
            _ => Err(Errno::Nosys),
        }
    }
}

fn changed_id(value: u64) -> Option<u32> {
    let id = value as u32;
    (id != u32::MAX).then_some(id)
}

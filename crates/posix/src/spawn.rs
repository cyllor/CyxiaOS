//! Explicit spawn table construction over shared open descriptions.
//! All sources are validated before reference acquisition; FD flags are private.
use super::open_description::Handle;
use super::{Description, Errno, O_RDWR, OPEN_MAX, Object, Process};
use cyxia_ai_fs::FileSystem;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub source: i32,
    pub target: i32,
}

struct Prepared {
    fds: [Option<Handle>; OPEN_MAX],
    cwd: cyxia_ai_fs::Path,
    cwd_identity: u64,
    nulls: [Handle; OPEN_MAX],
    consoles: [Handle; OPEN_MAX],
}

impl<'a> Process<'a> {
    /// Copy a fork child's descriptor table without duplicating open descriptions.
    /// Offsets/status flags and backend lifetime remain shared; descriptor flags,
    /// cwd and umask are copied. This neither creates a task nor grants its PID.
    /// The supervisor must admit a distinct child identity before publication and
    /// explicitly close this table if any later child preparation step fails.
    pub fn fork_descriptors(&self, child_owner: u32) -> Result<Self, Errno> {
        if self.owner == 0 || child_owner == 0 || child_owner == self.owner {
            return Err(Errno::Inval);
        }
        self.objects.retain_many(&self.fds)?;
        Ok(Self {
            fds: self.fds,
            objects: self.objects,
            owner: child_owner,
            cwd: self.cwd,
            cwd_identity: self.cwd_identity,
            root: self.root,
            credentials: self.credentials,
            resource_limits: self.resource_limits,
            seccomp: self.seccomp.clone(),
            mask: self.mask,
            cloexec: self.cloexec,
        })
    }

    /// Stage the FD table for an exec transaction, leaving the old table intact.
    /// The returned process retains the same owner/cwd/umask and only !CLOEXEC
    /// descriptors. Before exec's commit point, abort by explicitly closing this
    /// candidate. At commit, replace the process table and drain the old table,
    /// handling each backend release before user execution resumes. A cleanup
    /// error after commit cannot be reported as an unchanged old executable.
    pub fn prepare_exec_descriptors(&self) -> Result<Self, Errno> {
        if self.owner == 0 {
            return Err(Errno::Inval);
        }
        let mut fds = self.fds;
        for (fd, close) in fds.iter_mut().zip(self.cloexec) {
            if close {
                *fd = None;
            }
        }
        self.objects.retain_many(&fds)?;
        let mut credentials = self.credentials;
        credentials.after_exec();
        Ok(Self {
            fds,
            objects: self.objects,
            owner: self.owner,
            cwd: self.cwd,
            cwd_identity: self.cwd_identity,
            root: self.root,
            credentials,
            resource_limits: self.resource_limits,
            seccomp: self.seccomp.clone(),
            mask: self.mask,
            cloexec: [false; OPEN_MAX],
        })
    }

    fn prepare_spawn(
        &self,
        fs: &FileSystem,
        cwd: Option<&str>,
        mappings: &[Mapping],
    ) -> Result<Prepared, Errno> {
        let limit = self.fd_limit();
        if mappings.len() > limit {
            return Err(Errno::Inval);
        }
        let mut directory = Self::empty(self.objects, self.owner);
        directory.cwd = self.cwd;
        directory.cwd_identity = self.cwd_identity;
        directory.root = self.root;
        directory.credentials = self.credentials;
        if let Some(cwd) = cwd {
            directory.chdir(fs, cwd)?;
        }
        let mut prepared = Prepared {
            fds: [None; OPEN_MAX],
            cwd: directory.cwd,
            cwd_identity: directory.cwd_identity,
            nulls: [Handle {
                slot: 0,
                generation: 0,
            }; OPEN_MAX],
            consoles: [Handle {
                slot: 0,
                generation: 0,
            }; OPEN_MAX],
        };
        let mut used = [false; OPEN_MAX];
        let mut null_count = 0;
        let mut console_count = 0;
        for map in mappings {
            let target = usize::try_from(map.target)
                .ok()
                .filter(|v| *v < limit)
                .ok_or(Errno::Badf)?;
            if used[target] {
                return Err(Errno::Inval);
            }
            used[target] = true;
            if map.source == -1 {
                continue;
            }
            if map.source == -2 {
                null_count += 1;
                continue;
            }
            if map.source == -3 {
                console_count += 1;
                continue;
            }
            let handle = self.description(map.source)?;
            self.objects
                .references(handle)?
                .checked_add(OPEN_MAX as u16)
                .ok_or(Errno::Overflow)?;
            prepared.fds[target] = Some(handle);
        }
        // Select distinct free generations for both kinds in one inventory scan.
        let total = null_count + console_count;
        self.objects.free_into(&mut prepared.nulls[..total])?;
        prepared.consoles[..console_count].copy_from_slice(&prepared.nulls[null_count..total]);
        Ok(prepared)
    }
    /// Validate before process admission/publication. No references are acquired.
    /// Commit validates again under the same serialized supervisor execution.
    pub fn validate_spawn_descriptors(
        &self,
        fs: &FileSystem,
        cwd: Option<&str>,
        mappings: &[Mapping],
    ) -> Result<(), Errno> {
        self.prepare_spawn(fs, cwd, mappings).map(|_| ())
    }
    /// Read only from the parent table, so remapping cycles do not overwrite
    /// sources. Omissions/-1 close; -2 creates an independent /dev/null OFD.
    /// The returned table owns references and must be closed on launch failure.
    pub fn spawn_descriptors(
        &self,
        fs: &FileSystem,
        cwd: Option<&str>,
        mappings: &[Mapping],
        child_owner: u32,
    ) -> Result<Self, Errno> {
        if child_owner == 0 {
            return Err(Errno::Inval);
        }
        let prepared = self.prepare_spawn(fs, cwd, mappings)?;
        let mut child = Self::empty(self.objects, child_owner);
        child.cwd = prepared.cwd;
        child.cwd_identity = prepared.cwd_identity;
        child.root = self.root;
        child.credentials = self.credentials;
        child.credentials.after_exec();
        child.resource_limits = self.resource_limits;
        child.seccomp = self.seccomp.clone();
        child.mask = self.mask;
        // No callbacks/interleaving from preflight through commit. Each create
        // uses a distinct free generation; retain cannot overflow after preflight.
        for handle in prepared.fds.iter().flatten() {
            self.objects.retain(*handle)?;
        }
        child.fds = prepared.fds;
        for (map, handle) in mappings
            .iter()
            .filter(|m| m.source == -2)
            .zip(prepared.nulls)
        {
            self.objects.create(
                handle,
                child_owner,
                Description {
                    object: Object::Null,
                    offset: 0,
                    flags: O_RDWR,
                },
            )?;
            child.fds[map.target as usize] = Some(handle);
        }
        // -3: console stdio (fd0 Null, fd1/2 Output), matching Process::new.
        for (map, handle) in mappings
            .iter()
            .filter(|m| m.source == -3)
            .zip(prepared.consoles)
        {
            let is_stdin = map.target == 0;
            self.objects.create(
                handle,
                child_owner,
                Description {
                    object: if is_stdin {
                        Object::Null
                    } else {
                        Object::Output
                    },
                    offset: 0,
                    flags: if is_stdin {
                        super::O_RDONLY
                    } else {
                        super::O_WRONLY
                    },
                },
            )?;
            child.fds[map.target as usize] = Some(handle);
        }
        Ok(child)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDWR};

    struct Sink;
    impl crate::Console for Sink {
        fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
            Ok(bytes.len())
        }
    }

    #[test]
    fn fork_inherits_offsets_and_status_flags_but_not_the_descriptor_table() {
        let mut fs = FileSystem::new();
        let objects = crate::OpenDescriptions::new();
        let mut parent = Process::new(&objects, 10).unwrap();
        parent.mkdir(&mut fs, "/work", 0o755).unwrap();
        parent.chdir(&fs, "/work").unwrap();
        parent.umask(0o077);
        let file = parent
            .open(&mut fs, "data", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
            .unwrap();
        parent.write(&mut fs, &mut Sink, file, b"abcdef").unwrap();
        parent.lseek(&fs, file, 0, 0).unwrap();
        let alias = parent.dup(file).unwrap();
        let before = objects.snapshot();
        let mut child = parent.fork_descriptors(11).unwrap();
        assert_eq!(objects.snapshot().live, before.live);
        assert_eq!(objects.snapshot().references, 2 * before.references);
        assert_eq!(
            child.description_identity(file),
            parent.description_identity(alias)
        );
        assert_eq!(child.backend_owner(file), Ok(10));
        assert_eq!(child.close_on_exec(file), Ok(true));
        assert_eq!(child.close_on_exec(alias), Ok(false));
        child.set_close_on_exec(file, false).unwrap();
        assert_eq!(parent.close_on_exec(file), Ok(true));
        child
            .set_flags(alias, O_NONBLOCK | crate::O_APPEND)
            .unwrap();
        assert_eq!(
            parent.flags(file),
            Ok(O_RDWR | O_NONBLOCK | crate::O_APPEND)
        );
        let mut bytes = [0; 2];
        assert_eq!(child.read(&mut fs, file, &mut bytes), Ok(2));
        assert_eq!(&bytes, b"ab");
        assert_eq!(parent.read(&mut fs, alias, &mut bytes), Ok(2));
        assert_eq!(&bytes, b"cd");
        assert_eq!(child.read(&mut fs, alias, &mut bytes), Ok(2));
        assert_eq!(&bytes, b"ef");
        child.close(&mut fs, file).unwrap();
        assert!(parent.fstat(&fs, file).is_ok());
        child.chdir(&fs, "/").unwrap();
        assert_eq!(child.umask(0o022), 0o077);
        assert_eq!(parent.current_umask(), 0o077);
        let mut path = [0; 96];
        assert_eq!(parent.getcwd(&mut path), Ok(6));
        assert_eq!(&path[..6], b"/work\0");
        parent.close_all(&mut fs).unwrap();
        child.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().references, 0);
    }

    #[test]
    fn fork_needs_no_new_ofd_and_invalid_child_identity_has_no_effect() {
        let objects = crate::OpenDescriptions::new();
        objects
            .set_boot_limits(crate::limits::ObjectProfile {
                open_descriptions: 3,
                ..crate::limits::PROFILE
            })
            .unwrap();
        let mut parent = Process::new(&objects, 10).unwrap();
        let before = objects.snapshot();
        assert!(matches!(parent.fork_descriptors(0), Err(Errno::Inval)));
        assert!(matches!(parent.fork_descriptors(10), Err(Errno::Inval)));
        assert_eq!(objects.snapshot(), before);
        let mut child = parent.fork_descriptors(11).unwrap();
        assert_eq!(objects.snapshot().live, 3);
        assert_eq!(objects.snapshot().references, 6);
        let mut fs = FileSystem::new();
        parent.close_all(&mut fs).unwrap();
        child.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().live, 0);
    }

    #[test]
    fn fork_and_exec_alias_overflow_do_not_retain_an_earlier_prefix() {
        let mut fs = FileSystem::new();
        let objects = crate::OpenDescriptions::new();
        let mut parent = Process::new(&objects, 10).unwrap();
        let fd = parent
            .open(&mut fs, "/data", O_CREAT | O_RDWR, 0o600)
            .unwrap();
        let alias = parent.dup(fd).unwrap();
        let handle = parent.description(fd).unwrap();
        objects.inner.borrow_mut().entries[handle.slot].references = u16::MAX - 1;
        let before = objects.snapshot();
        assert!(matches!(parent.fork_descriptors(11), Err(Errno::Overflow)));
        assert_eq!(objects.snapshot(), before);
        assert!(matches!(
            parent.prepare_exec_descriptors(),
            Err(Errno::Overflow)
        ));
        assert_eq!(objects.snapshot(), before);
        assert_eq!(
            parent.description_identity(alias),
            parent.description_identity(fd)
        );
        objects.inner.borrow_mut().entries[handle.slot].references = 2;
        parent.close_all(&mut fs).unwrap();
    }

    #[test]
    fn exec_preparation_preserves_the_old_table_and_abort_releases_only_its_reservations() {
        let objects = crate::OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut parent = Process::new(&objects, 10).unwrap();
        let [read, write] = parent.install_pipe([256, 257], O_CLOEXEC).unwrap();
        let alias = parent.dup(read).unwrap();
        parent.umask(0o077);
        let before = objects.snapshot();
        let mut prepared = parent.prepare_exec_descriptors().unwrap();
        assert_eq!(prepared.owner, parent.owner);
        assert_eq!(prepared.current_umask(), 0o077);
        assert_eq!(prepared.pipe(read), Err(Errno::Badf));
        assert_eq!(prepared.pipe(write), Err(Errno::Badf));
        assert_eq!(prepared.pipe(alias), Ok(Some(256)));
        assert_eq!(parent.close_on_exec(read), Ok(true));
        assert_eq!(parent.close_on_exec(write), Ok(true));
        assert!(
            prepared
                .close_all(&mut fs)
                .unwrap()
                .iter()
                .all(Option::is_none)
        );
        assert_eq!(objects.snapshot(), before);
        assert_eq!(parent.pipe(read), Ok(Some(256)));
        parent.close_all(&mut fs).unwrap();
    }

    #[test]
    fn exec_commit_keeps_shared_aliases_and_releases_cloexec_backends_exactly_once() {
        let objects = crate::OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut process = Process::new(&objects, 10).unwrap();
        let [read, write] = process.install_pipe([256, 257], O_CLOEXEC).unwrap();
        let alias = process.dup(read).unwrap();
        let prepared = process.prepare_exec_descriptors().unwrap();
        let mut old = core::mem::replace(&mut process, prepared);
        assert_eq!(process.pipe(read), Err(Errno::Badf));
        assert_eq!(process.pipe(write), Err(Errno::Badf));
        assert_eq!(process.pipe(alias), Ok(Some(256)));
        let released = old.close_all(&mut fs).unwrap();
        let mut actual = released.iter().flatten();
        assert_eq!(
            actual.next(),
            Some(&crate::Released::Pipe {
                owner: 10,
                handle: 257
            })
        );
        assert_eq!(actual.next(), None);
        assert_eq!(
            process.close(&mut fs, alias),
            Ok(Some(crate::Released::Pipe {
                owner: 10,
                handle: 256
            }))
        );
        assert!(old.close_all(&mut fs).unwrap().iter().all(Option::is_none));
        process.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().references, 0);
    }

    #[test]
    fn mappings_preserve_aliases_cwd_and_parent_without_unrequested_inheritance() {
        let mut fs = FileSystem::new();
        let objects = crate::OpenDescriptions::new();
        let mut parent = Process::new(&objects, 1).unwrap();
        parent.mkdir(&mut fs, "/work", 0o755).unwrap();
        parent.chdir(&fs, "/work").unwrap();
        let [r, w] = parent
            .install_pipe([256, 257], O_CLOEXEC | O_NONBLOCK)
            .unwrap();
        let child = parent
            .spawn_descriptors(
                &fs,
                None,
                &[
                    Mapping {
                        source: r,
                        target: 1,
                    },
                    Mapping {
                        source: r,
                        target: 2,
                    },
                    Mapping {
                        source: -2,
                        target: 0,
                    },
                ],
                2,
            )
            .unwrap();
        assert_eq!(child.pipe(1), Ok(Some(256)));
        assert_eq!(child.pipe(2), Ok(Some(256)));
        assert_eq!(child.last_reference(1), Ok(false));
        assert_eq!(child.close_on_exec(1), Ok(false));
        assert_eq!(child.pipe(w), Err(Errno::Badf));
        assert_eq!(child.backend_owner(1), Ok(1));
        assert_eq!(parent.close_on_exec(r), Ok(true));
        let mut path = [0; 96];
        assert_eq!(child.getcwd(&mut path), Ok(6));
        assert_eq!(&path[..6], b"/work\0");
    }
    #[test]
    fn mixed_new_descriptions_use_distinct_slots_or_reject_before_commit() {
        let mut fs = FileSystem::new();
        for capacity in [4, 5] {
            let objects = crate::OpenDescriptions::new();
            let mut profile = objects.limits();
            profile.open_descriptions = capacity;
            objects.set_boot_limits(profile).unwrap();
            let parent = Process::new(&objects, 1).unwrap();
            let baseline = objects.snapshot();
            let maps = [
                Mapping {
                    source: -3,
                    target: 0,
                },
                Mapping {
                    source: -2,
                    target: 1,
                },
                Mapping {
                    source: 2,
                    target: 2,
                },
            ];
            let prepared = parent.validate_spawn_descriptors(&fs, None, &maps);
            assert_eq!(objects.snapshot(), baseline);
            if capacity == 4 {
                assert_eq!(prepared, Err(Errno::Mfile));
                assert!(matches!(
                    parent.spawn_descriptors(&fs, None, &maps, 2),
                    Err(Errno::Mfile)
                ));
            } else {
                prepared.unwrap();
                let mut child = parent.spawn_descriptors(&fs, None, &maps, 2).unwrap();
                assert_ne!(
                    child.description(0).unwrap().slot,
                    child.description(1).unwrap().slot
                );
                assert_eq!(
                    child.description(2).unwrap().slot,
                    parent.description(2).unwrap().slot
                );
                assert_eq!(objects.snapshot().live, baseline.live + 2);
                let _ = child.close_all(&mut fs).unwrap();
            }
            assert_eq!(objects.snapshot(), baseline);
        }
    }
    #[test]
    fn invalid_maps_fail_without_parent_mutation() {
        let mut fs = FileSystem::new();
        let objects = crate::OpenDescriptions::new();
        let mut parent = Process::new(&objects, 1).unwrap();
        let file = parent
            .open(&mut fs, "/file", O_CREAT | O_RDWR, 0o600)
            .unwrap();
        assert!(matches!(
            parent.spawn_descriptors(
                &fs,
                None,
                &[Mapping {
                    source: 100,
                    target: 0
                }],
                2
            ),
            Err(Errno::Badf)
        ));
        assert!(matches!(
            parent.spawn_descriptors(
                &fs,
                None,
                &[
                    Mapping {
                        source: 1,
                        target: 0
                    },
                    Mapping {
                        source: 2,
                        target: 0
                    }
                ],
                2
            ),
            Err(Errno::Inval)
        ));
        assert!(matches!(
            parent.spawn_descriptors(&fs, Some("/missing"), &[], 2),
            Err(Errno::Noent)
        ));
        assert!(parent.fstat(&fs, file).is_ok());
        assert_eq!(parent.flags(1), Ok(crate::O_WRONLY));
    }
}

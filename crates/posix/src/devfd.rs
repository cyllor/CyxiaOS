//! Bounded descriptor-path namespace for the Bash stream-dup target profile.
//!
//! This is an explicit fdesc-style stream-dup profile, not Linux procfs reopen
//! semantics. Pipe, null, output and PTY aliases retain the existing OFD and its
//! backend owner. Regular files, memfd, directories, sockets and other anonymous
//! objects cannot be opened here: they need a separate reopen/lifetime contract.
//! Only canonical absolute paths are recognized. No procfs, link text, directory
//! enumeration, relative openat, or independent OFD status flags are claimed.
use super::{
    Errno, FileInfo, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, Object, Process,
};
use cyxia_ai_fs::FileSystem;

/// Target builds may bind Bash's dev-fd configure cache only to this profile.
pub const PROFILE_ID: &str = "cyxia-devfd-stream-dup-v1";
pub const DIRECTORY_INFO: FileInfo = FileInfo {
    inode: 0x2_0000,
    size: 0,
    // Search permits descriptor lookup; read/listing is deliberately absent.
    mode: 0o040111,
    links: 2,

    uid: 0,

    gid: 0,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    Directory,
    Descriptor(i32),
}

impl Node {
    /// Following an alias must obtain real descriptor metadata from its backend.
    /// The callback lets the kernel supply memfd metadata held outside RAMFS.
    pub fn stat(
        self,
        follow: bool,
        descriptor: impl FnOnce(i32) -> Result<FileInfo, Errno>,
    ) -> Result<FileInfo, Errno> {
        match self {
            Self::Directory => Ok(DIRECTORY_INFO),
            Self::Descriptor(fd) if follow => descriptor(fd),
            Self::Descriptor(_) => Err(Errno::Opnotsupp),
        }
    }
}

/// None is outside the namespace. Some(Err) is a reserved, invalid name and
/// must not fall back to RAMFS creation, including malformed descriptor numbers.
pub fn parse(path: &str) -> Option<Result<Node, Errno>> {
    if !reserved(path) {
        return None;
    }
    if path.len() >= cyxia_ai_fs::PATH_BYTES {
        return Some(Err(Errno::Nametoolong));
    }
    if path == "/dev/fd" || path == "/dev/fd/" {
        return Some(Ok(Node::Directory));
    }
    for (name, fd) in [("/dev/stdin", 0), ("/dev/stdout", 1), ("/dev/stderr", 2)] {
        if path == name {
            return Some(Ok(Node::Descriptor(fd)));
        }
        if path
            .strip_prefix(name)
            .is_some_and(|suffix| suffix.starts_with('/'))
        {
            return Some(Err(Errno::Notdir));
        }
    }
    let number = path.strip_prefix("/dev/fd/")?;
    if number.is_empty() {
        return Some(Ok(Node::Directory));
    }
    let mut fd = 0i32;
    for (position, byte) in number.bytes().enumerate() {
        if byte == b'/' && position != 0 {
            return Some(Err(Errno::Notdir));
        }
        if !byte.is_ascii_digit() {
            return Some(Err(Errno::Noent));
        }
        fd = match fd
            .checked_mul(10)
            .and_then(|value| value.checked_add(i32::from(byte - b'0')))
        {
            Some(value) => value,
            None => return Some(Err(Errno::Noent)),
        };
    }
    Some(Ok(Node::Descriptor(fd)))
}

/// Mutations must not create shadow RAMFS entries for this virtual namespace.
pub fn reserved(path: &str) -> bool {
    ["/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"]
        .iter()
        .any(|name| {
            path == *name
                || path
                    .strip_prefix(name)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        })
}

fn stream(object: Object) -> bool {
    matches!(
        object,
        Object::Pipe(_) | Object::Null | Object::Output | Object::Pty(_)
    )
}

impl Process<'_> {
    /// Resolve only this profile's literal absolute names. Root and /dev search
    /// permissions are checked by the ordinary path walker before a live FD is
    /// inspected. The caller must serialize this lookup with descriptor changes.
    pub fn descriptor_path_node(&self, fs: &FileSystem, path: &str) -> Option<Result<Node, Errno>> {
        if !self.is_global_root() {
            return None;
        }
        let parsed = parse(path)?;
        Some((|| {
            let anchor = self.resolved_path_with_follow(fs, "/dev/fd", false)?;
            if anchor.as_str() != "/dev/fd" {
                // A redirected /dev is not this profile's mounted namespace.
                return Err(Errno::Opnotsupp);
            }
            let node = parsed?;
            if let Node::Descriptor(fd) = node {
                self.description_identity(fd).map_err(|error| {
                    if error == Errno::Badf {
                        Errno::Noent
                    } else {
                        error
                    }
                })?;
            }
            Ok(node)
        })())
    }

    /// Atomically install a duplicate of an existing stream descriptor. Its
    /// access and status modes must already match: never widen, narrow or mutate
    /// a shared OFD to pretend this was Linux's independent-description reopen.
    /// O_CREAT/O_TRUNC have no effect on these non-regular streams; O_EXCL with
    /// O_CREAT still rejects the existing entry. Only CLOEXEC is a new FD flag.
    pub fn open_descriptor_path(
        &mut self,
        fs: &FileSystem,
        path: &str,
        flags: u32,
    ) -> Option<Result<i32, Errno>> {
        let node = self.descriptor_path_node(fs, path)?;
        Some((|| {
            let node = node?;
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
            if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                return Err(Errno::Exist);
            }
            let Node::Descriptor(fd) = node else {
                return Err(Errno::Opnotsupp);
            };
            if flags & O_NOFOLLOW != 0 {
                return Err(Errno::Loop);
            }
            let description = self.objects.get(self.description(fd)?)?;
            if flags & O_DIRECTORY != 0 && !matches!(description.object, Object::Directory { .. }) {
                return Err(Errno::Notdir);
            }
            if !stream(description.object) {
                return Err(Errno::Opnotsupp);
            }
            let access = description.flags & 3;
            if access != flags & 3 {
                return Err(if access == O_RDWR {
                    Errno::Opnotsupp
                } else {
                    Errno::Access
                });
            }
            if (description.flags ^ flags) & (O_APPEND | O_NONBLOCK) != 0 {
                return Err(Errno::Opnotsupp);
            }
            self.dup_from(fd, 0, flags & O_CLOEXEC != 0)
        })())
    }

    /// Check capabilities of this live descriptor alias, not generic inode
    /// permission bits (a 0600 pipe read end is not writable). F_OK only checks
    /// existence; unimplemented reopen object kinds fail nonzero mode queries.
    pub fn access_descriptor_path(
        &self,
        fs: &FileSystem,
        path: &str,
        mode: u64,
    ) -> Option<Result<(), Errno>> {
        let node = self.descriptor_path_node(fs, path)?;
        Some((|| {
            let node = node?;
            if mode & !7 != 0 {
                return Err(Errno::Inval);
            }
            if mode == 0 {
                return Ok(());
            }
            let Node::Descriptor(fd) = node else {
                return if mode & !1 == 0 {
                    Ok(())
                } else {
                    Err(Errno::Access)
                };
            };
            let description = self.objects.get(self.description(fd)?)?;
            if !stream(description.object) {
                return Err(Errno::Opnotsupp);
            }
            let access = description.flags & 3;
            if mode & 1 != 0
                || mode & 4 != 0 && access == O_WRONLY
                || mode & 2 != 0 && access == O_RDONLY
            {
                return Err(Errno::Access);
            }
            Ok(())
        })())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Console, O_CLOEXEC, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
        OpenDescriptions, Process, Released,
    };
    use cyxia_ai_fs::FileSystem;

    struct Sink;
    impl Console for Sink {
        fn write(&mut self, bytes: &[u8]) -> Result<usize, crate::Errno> {
            Ok(bytes.len())
        }
    }
    fn filesystem() -> FileSystem {
        let mut fs = FileSystem::new();
        fs.mkdir(cyxia_ai_fs::Path::resolve(cyxia_ai_fs::Path::ROOT, "/dev").unwrap())
            .unwrap();
        fs
    }

    #[test]
    fn descriptor_names_are_bounded_and_reserved_even_when_malformed() {
        assert_eq!(parse("/dev/fd"), Some(Ok(Node::Directory)));
        assert_eq!(parse("/dev/fd/"), Some(Ok(Node::Directory)));
        assert_eq!(parse("/dev/fd/12"), Some(Ok(Node::Descriptor(12))));
        assert_eq!(parse("/dev/stdin"), Some(Ok(Node::Descriptor(0))));
        assert_eq!(parse("/dev/stdout"), Some(Ok(Node::Descriptor(1))));
        assert_eq!(parse("/dev/stderr"), Some(Ok(Node::Descriptor(2))));
        for path in [
            "/dev/fd/-1",
            "/dev/fd/+1",
            "/dev/fd/1x",
            "/dev/fd/2147483648",
            "/dev/fd/99999999999999999999999999999999999999",
            "/dev/fd/../null",
        ] {
            assert!(reserved(path));
            assert_eq!(parse(path), Some(Err(crate::Errno::Noent)));
        }
        assert_eq!(parse("/dev/fd/1/"), Some(Err(crate::Errno::Notdir)));
        assert_eq!(parse("/dev/stdout/child"), Some(Err(crate::Errno::Notdir)));
        for path in [
            "dev/fd/1",
            "/dev/fdx/1",
            "/dev/stdoutx",
            "/proc/self/fd/1",
            "/tmp/data",
        ] {
            assert_eq!(parse(path), None);
            assert!(!reserved(path));
        }
        let mut too_long = [b'0'; cyxia_ai_fs::PATH_BYTES];
        too_long[..8].copy_from_slice(b"/dev/fd/");
        assert_eq!(
            parse(core::str::from_utf8(&too_long).unwrap()),
            Some(Err(crate::Errno::Nametoolong))
        );
    }

    #[test]
    fn stream_aliases_share_the_live_ofd_and_own_their_cloexec_flag() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        let [read, write] = process.install_pipe([256, 257], O_CLOEXEC).unwrap();
        assert_eq!([read, write], [3, 4]);
        let before = objects.snapshot();
        let read_alias = process
            .open_descriptor_path(&fs, "/dev/fd/3", O_RDONLY)
            .unwrap()
            .unwrap();
        let write_alias = process
            .open_descriptor_path(&fs, "/dev/fd/4", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC)
            .unwrap()
            .unwrap();
        assert_eq!(
            process.description_identity(read_alias),
            process.description_identity(read)
        );
        assert_eq!(
            process.description_identity(write_alias),
            process.description_identity(write)
        );
        assert_eq!(process.backend_owner(write_alias), Ok(10));
        assert_eq!(process.close_on_exec(read), Ok(true));
        assert_eq!(process.close_on_exec(read_alias), Ok(false));
        assert_eq!(process.close_on_exec(write_alias), Ok(true));
        assert_eq!(objects.snapshot().live, before.live);
        assert_eq!(objects.snapshot().references, before.references + 2);
        process.set_flags(read_alias, O_NONBLOCK).unwrap();
        assert_eq!(process.flags(read), Ok(O_RDONLY | O_NONBLOCK));
        assert_eq!(process.close(&mut fs, read), Ok(None));
        assert_eq!(
            process.close(&mut fs, read_alias),
            Ok(Some(Released::Pipe {
                owner: 10,
                handle: 256
            }))
        );
        assert_eq!(process.close(&mut fs, write_alias), Ok(None));
        assert_eq!(
            process.close(&mut fs, write),
            Ok(Some(Released::Pipe {
                owner: 10,
                handle: 257
            }))
        );
        process.close_all(&mut fs).unwrap();
        assert_eq!(objects.snapshot().references, 0);
    }

    #[test]
    fn unsupported_modes_flags_and_regular_reopen_never_modify_state() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        process.install_pipe([256, 257], 0).unwrap();
        let before = objects.snapshot();
        for (flags, error) in [
            (O_WRONLY, crate::Errno::Access),
            (O_RDWR, crate::Errno::Access),
            (3, crate::Errno::Inval),
            (1 << 30, crate::Errno::Inval),
            (O_NONBLOCK, crate::Errno::Opnotsupp),
            (crate::O_APPEND, crate::Errno::Opnotsupp),
            (crate::O_DIRECTORY, crate::Errno::Notdir),
            (crate::O_NOFOLLOW, crate::Errno::Loop),
            (O_CREAT | O_EXCL, crate::Errno::Exist),
        ] {
            assert_eq!(
                process.open_descriptor_path(&fs, "/dev/fd/3", flags),
                Some(Err(error))
            );
            assert_eq!(objects.snapshot(), before);
        }
        let file = process
            .open(&mut fs, "/data", O_RDWR | O_CREAT, 0o600)
            .unwrap();
        assert_eq!(file, 5);
        process
            .write(&mut fs, &mut Sink, file, b"not truncated")
            .unwrap();
        let before = objects.snapshot();
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/fd/5", O_RDWR | O_TRUNC),
            Some(Err(crate::Errno::Opnotsupp))
        );
        assert_eq!(objects.snapshot(), before);
        assert_eq!(process.fstat(&fs, file).unwrap().size, 13);
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/fd/5", 0),
            Some(Ok(()))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/fd/5", 4),
            Some(Err(crate::Errno::Opnotsupp))
        );
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn aliases_follow_current_descriptor_generation_and_closed_names_disappear() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        let [read, write] = process.install_pipe([256, 257], 0).unwrap();
        let alias = process
            .open_descriptor_path(&fs, "/dev/fd/3", O_RDONLY)
            .unwrap()
            .unwrap();
        let old_identity = process.description_identity(alias).unwrap();
        process.close(&mut fs, read).unwrap();
        assert_eq!(
            process.descriptor_path_node(&fs, "/dev/fd/3"),
            Some(Err(crate::Errno::Noent))
        );
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/fd/3", O_CREAT),
            Some(Err(crate::Errno::Noent))
        );
        process.close(&mut fs, write).unwrap();
        assert_eq!(process.install_pipe([512, 513], 0), Ok([3, 4]));
        let replacement = process
            .open_descriptor_path(&fs, "/dev/fd/3", O_RDONLY)
            .unwrap()
            .unwrap();
        assert_ne!(
            process.description_identity(replacement).unwrap(),
            old_identity
        );
        assert_eq!(process.pipe(alias), Ok(Some(256)));
        assert_eq!(process.pipe(replacement), Ok(Some(512)));
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn standard_stream_access_uses_descriptor_direction_and_namespace_is_search_only() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stdin", 4),
            Some(Ok(()))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stdin", 2),
            Some(Err(crate::Errno::Access))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stdout", 2),
            Some(Ok(()))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stdout", 4),
            Some(Err(crate::Errno::Access))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stderr", 1),
            Some(Err(crate::Errno::Access))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stdin", 8),
            Some(Err(crate::Errno::Inval))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/fd", 1),
            Some(Ok(()))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/fd", 4),
            Some(Err(crate::Errno::Access))
        );
        assert_eq!(DIRECTORY_INFO.mode, 0o040111);
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/fd", O_RDONLY),
            Some(Err(crate::Errno::Opnotsupp))
        );
        let input = process
            .open_descriptor_path(&fs, "/dev/stdin", O_RDONLY)
            .unwrap()
            .unwrap();
        let output = process
            .open_descriptor_path(&fs, "/dev/stdout", O_WRONLY)
            .unwrap()
            .unwrap();
        assert_eq!(
            process.description_identity(input),
            process.description_identity(0)
        );
        assert_eq!(
            process.description_identity(output),
            process.description_identity(1)
        );
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn virtual_namespace_does_not_bypass_real_parent_search_permission() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        process.chmod(&mut fs, "/dev", 0o600).unwrap();
        let before = objects.snapshot();
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/stdout", O_WRONLY),
            Some(Err(crate::Errno::Access))
        );
        assert_eq!(
            process.descriptor_path_node(&fs, "/dev/fd/0"),
            Some(Err(crate::Errno::Access))
        );
        assert_eq!(objects.snapshot(), before);
        process.chmod(&mut fs, "/dev", 0o755).unwrap();
        let empty_fs = FileSystem::new();
        assert_eq!(
            process.descriptor_path_node(&empty_fs, "/dev/stdin"),
            Some(Err(crate::Errno::Noent))
        );
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn full_descriptor_table_fails_without_taking_an_ofd_reference() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        while process.dup(0).is_ok() {}
        let before = objects.snapshot();
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/stdin", O_RDONLY),
            Some(Err(crate::Errno::Mfile))
        );
        assert_eq!(objects.snapshot(), before);
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn followed_stat_uses_real_metadata_and_nofollow_never_fabricates_a_link() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        process.install_pipe([256, 257], 0).unwrap();
        let node = process
            .descriptor_path_node(&fs, "/dev/fd/3")
            .unwrap()
            .unwrap();
        let info = node.stat(true, |fd| process.fstat(&fs, fd)).unwrap();
        assert_eq!(info, process.fstat(&fs, 3).unwrap());
        assert_eq!(info.mode, 0o010600);
        assert_eq!(
            node.stat(false, |_| panic!("nofollow must not inspect the target")),
            Err(crate::Errno::Opnotsupp)
        );
        assert_eq!(
            Node::Directory.stat(false, |_| panic!("directory has no target")),
            Ok(DIRECTORY_INFO)
        );
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn pty_dup_requires_exact_mode_and_status_without_changing_the_source() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        assert_eq!(process.install_pty(300, O_NONBLOCK), Ok(3));
        let before = objects.snapshot();
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/fd/3", O_RDONLY | O_NONBLOCK),
            Some(Err(crate::Errno::Opnotsupp))
        );
        assert_eq!(
            process.open_descriptor_path(&fs, "/dev/fd/3", O_RDWR),
            Some(Err(crate::Errno::Opnotsupp))
        );
        assert_eq!(objects.snapshot(), before);
        let alias = process
            .open_descriptor_path(&fs, "/dev/fd/3", O_RDWR | O_NONBLOCK)
            .unwrap()
            .unwrap();
        assert_eq!(process.pty(alias), Ok(Some(300)));
        assert_eq!(process.flags(3), Ok(O_RDWR | O_NONBLOCK));
        process.close_all(&mut fs).unwrap();
    }

    #[test]
    fn an_invalid_ofd_generation_is_not_reported_as_an_existing_path() {
        let mut fs = filesystem();
        let objects = OpenDescriptions::new();
        let mut process = Process::new(&objects, 10).unwrap();
        let original = process.fds[0].unwrap();
        process.fds[0] = Some(crate::open_description::Handle::new(
            original.slot(),
            original.generation() + 1,
        ));
        let before = objects.snapshot();
        assert_eq!(
            process.descriptor_path_node(&fs, "/dev/stdin"),
            Some(Err(Errno::Noent))
        );
        assert_eq!(
            process.access_descriptor_path(&fs, "/dev/stdin", 0),
            Some(Err(Errno::Noent))
        );
        assert_eq!(objects.snapshot(), before);
        process.fds[0] = Some(original);
        process.close_all(&mut fs).unwrap();
    }
}

use cyxia_ai_fs::{FileSystem, Path};
use cyxia_posix::{Errno, O_CREAT, O_RDONLY, O_RDWR, OpenDescriptions, Process};

fn path(s: &str) -> Path {
    Path::resolve(Path::ROOT, s).unwrap()
}

#[test]
fn permanent_drop_cannot_restore_root_or_change_other_owners() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 41).unwrap();
    p.enable_linux_credentials();
    p.mkdir(&mut fs, "/home", 0o755).unwrap();
    p.mkdir(&mut fs, "/home/alice", 0o700).unwrap();
    p.chown(&mut fs, "/home/alice", Some(1000), Some(100))
        .unwrap();
    p.credentials_mut().set_groups(&[100, 200]).unwrap();
    p.credentials_mut().setgid(100).unwrap();
    p.credentials_mut().setuid(1000).unwrap();
    assert_eq!(p.credentials_mut().setuid(0), Err(Errno::Perm));
    assert_eq!(p.credentials_mut().set_groups(&[]), Err(Errno::Perm));
    assert_eq!(p.chmod(&mut fs, "/home", 0o777), Err(Errno::Perm));
    assert_eq!(
        p.open(&mut fs, "/root-owned", O_CREAT | O_RDWR, 0o666),
        Err(Errno::Access)
    );
    let fd = p
        .open(&mut fs, "/home/alice/data", O_CREAT | O_RDWR, 0o600)
        .unwrap();
    let info = p.fstat(&fs, fd).unwrap();
    assert_eq!((info.uid, info.gid), (1000, 100));
    assert_eq!(p.backend_owner(fd), Ok(41));
    p.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn owner_group_other_selection_and_open_description_lifetime() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut root = Process::new(&objects, 1).unwrap();
    root.enable_linux_credentials();
    let file = root
        .open(&mut fs, "/secret", O_CREAT | O_RDWR, 0o640)
        .unwrap();
    root.chown(&mut fs, "/secret", Some(1000), Some(200))
        .unwrap();
    let mut child = root.fork_descriptors(2).unwrap();
    child.credentials_mut().set_groups(&[200]).unwrap();
    child.credentials_mut().setgid(300).unwrap();
    child.credentials_mut().setuid(1001).unwrap();
    assert!(child.open(&mut fs, "/secret", O_RDONLY, 0).is_ok());
    assert_eq!(
        child.open(&mut fs, "/secret", O_RDWR, 0),
        Err(Errno::Access)
    );
    root.chmod(&mut fs, "/secret", 0).unwrap();
    assert_eq!(
        child.open(&mut fs, "/secret", O_RDONLY, 0),
        Err(Errno::Access)
    );
    assert_eq!(child.fchmod(&mut fs, file, 0o666), Err(Errno::Perm));
    // Already-open descriptors keep their granted access across UID changes.
    assert_eq!(child.read(&mut fs, file, &mut [0; 1]), Ok(0));
    child.close_all(&mut fs).unwrap();
    root.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn jail_clamps_dotdot_absolute_symlinks_and_inherited_directory_fds() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 7).unwrap();
    p.enable_linux_credentials();
    p.mkdir(&mut fs, "/jail", 0o755).unwrap();
    p.mkdir(&mut fs, "/outside", 0o755).unwrap();
    fs.write(path("/outside/secret"), b"secret", false).unwrap();
    let outside = p.open(&mut fs, "/outside", O_RDONLY, 0).unwrap();
    p.symlink_at(&mut fs, "/outside/secret", -100, "/jail/link")
        .unwrap();
    p.chroot(&fs, "/jail").unwrap();
    assert_eq!(p.resolved_path(&fs, "relative"), Err(Errno::Access));
    p.chdir(&fs, "/").unwrap();
    assert_eq!(p.resolved_path(&fs, "/../../"), Ok(path("/jail")));
    assert_eq!(p.open(&mut fs, "/link", O_RDONLY, 0), Err(Errno::Noent));
    assert_eq!(p.path_at(&fs, outside, "secret"), Err(Errno::Access));
    let child = p.fork_descriptors(8).unwrap();
    assert_eq!(child.resolved_path(&fs, "/"), Ok(path("/jail")));
    // Removing and recreating the name must never replace the process's root.
    fs.remove(path("/jail/link"), false).unwrap();
    fs.remove(path("/jail"), true).unwrap();
    fs.mkdir(path("/jail")).unwrap();
    assert_eq!(p.resolved_path(&fs, "/"), Err(Errno::Noent));
}

#[test]
fn sticky_directory_protects_other_owners_and_checkpoint_keeps_identities() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 17).unwrap();
    p.enable_linux_credentials();
    p.umask(0);
    p.mkdir(&mut fs, "/tmp", 0o1777).unwrap();
    let f = p
        .open(&mut fs, "/tmp/other", O_CREAT | O_RDWR, 0o600)
        .unwrap();
    p.chown(&mut fs, "/tmp/other", Some(1002), Some(200))
        .unwrap();
    p.close(&mut fs, f).unwrap();
    p.credentials_mut().setuid(1001).unwrap();
    assert_eq!(p.unlink(&mut fs, "/tmp/other"), Err(Errno::Perm));
    assert_eq!(
        p.rename_file_resolved(&mut fs, path("/tmp/other"), path("/tmp/moved"), false),
        Err(Errno::Perm)
    );
    let mut bytes = vec![0; cyxia_ai_fs::checkpoint::MAX_BYTES];
    let n = fs.write_snapshot(&mut bytes).unwrap();
    assert_eq!(&bytes[8..12], &3u32.to_le_bytes());
    let mut restored = FileSystem::new();
    restored.restore_snapshot(&bytes[..n]).unwrap();
    let info = restored.stat(path("/tmp/other")).unwrap();
    assert_eq!((info.uid, info.gid, info.mode), (1002, 200, 0o600));
}

#[test]
fn linux_root_dac_is_explicit_and_does_not_change_native_process_authority() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 91).unwrap();
    fs.create_file(path("/closed"), 0).unwrap();
    assert_eq!(p.open(&mut fs, "/closed", O_RDONLY, 0), Err(Errno::Access));
    p.enable_linux_credentials();
    let fd = p.open(&mut fs, "/closed", O_RDONLY, 0).unwrap();
    assert_eq!(p.backend_owner(fd), Ok(91));
    assert_eq!(
        p.check_access(p.fstat(&fs, fd).unwrap(), 1, false),
        Err(Errno::Access)
    );
    p.close_all(&mut fs).unwrap();
}

#[test]
fn real_access_ids_and_setgid_creation_are_not_effective_identity_aliases() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 92).unwrap();
    p.enable_linux_credentials();
    p.mkdir(&mut fs, "/group", 0o2770).unwrap();
    p.chown(&mut fs, "/group", Some(1000), Some(222)).unwrap();
    p.credentials_mut().set_groups(&[222]).unwrap();
    p.credentials_mut().setgid(111).unwrap();
    p.credentials_mut().setresuid(2000, 1000, 1000).unwrap();
    let fd = p
        .open(&mut fs, "/group/file", O_CREAT | O_RDWR, 0o600)
        .unwrap();
    let info = p.fstat(&fs, fd).unwrap();
    assert_eq!((info.uid, info.gid), (1000, 222));
    assert_eq!(p.check_access(info, 4, true), Err(Errno::Access));
    assert_eq!(p.check_access(info, 4, false), Ok(()));
    p.mkdir(&mut fs, "/group/child", 0o770).unwrap();
    let child = p.stat(&fs, "/group/child").unwrap();
    assert_eq!(child.gid, 222);
    assert_ne!(child.mode & 0o2000, 0);
    p.close_all(&mut fs).unwrap();
}

#[test]
fn resource_limits_restrict_new_descriptors_without_revoking_old_ones() {
    use cyxia_posix::resource_limits::{FSIZE, Limit, NOFILE, NPROC};
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 94).unwrap();
    p.enable_linux_credentials();
    let fd = p.open(&mut fs, "/file", O_CREAT | O_RDWR, 0o600).unwrap();
    p.set_resource_limit(NOFILE, Limit::fixed(1)).unwrap();
    assert_eq!(p.dup(fd), Err(Errno::Mfile));
    assert_eq!(
        p.open(&mut fs, "/other", O_CREAT | O_RDWR, 0o600),
        Err(Errno::Mfile)
    );
    assert!(p.fstat(&fs, fd).is_ok());
    assert_eq!(p.file_write_len(0, 1), Ok(1));
    p.set_resource_limit(FSIZE, Limit::fixed(0)).unwrap();
    assert_eq!(p.file_write_len(0, 1), Err(Errno::Fbig));
    p.set_resource_limit(NPROC, Limit::fixed(0)).unwrap();
    assert!(!p.process_creation_denied());
    p.credentials_mut().setuid(1000).unwrap();
    assert!(p.process_creation_denied());
    assert_eq!(
        p.set_resource_limit(NOFILE, Limit::fixed(2)),
        Err(Errno::Perm)
    );
    let mut child = p.fork_descriptors(95).unwrap();
    assert_eq!(child.resource_limit(FSIZE), Some(Limit::fixed(0)));
    assert!(child.process_creation_denied());
    child.close_all(&mut fs).unwrap();
    p.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn unix_peer_credentials_are_creation_and_connection_snapshots() {
    use cyxia_posix::{credentials::Credentials, unix::UnixSockets};
    let mut sockets = UnixSockets::new();
    let mut server = Credentials::root();
    server.setgid(200).unwrap();
    server.setuid(1000).unwrap();
    let listener = sockets
        .socket_with_credentials(12, server.peer(12))
        .unwrap();
    sockets
        .bind_owned(12, listener, b"/sock", 0o077, 1000, 200)
        .unwrap();
    sockets
        .listen_with_credentials(12, listener, 1, server.peer(12))
        .unwrap();
    let mut client = Credentials::root();
    client.setgid(201).unwrap();
    client.setuid(1001).unwrap();
    let endpoint = sockets
        .socket_with_credentials(22, client.peer(22))
        .unwrap();
    assert_eq!(
        sockets.connect_with_credentials(22, endpoint, b"/sock", 23, &client),
        Err(Errno::Access)
    );
    sockets.pathname_chmod(b"/sock", 0o666).unwrap();
    sockets
        .connect_with_credentials(22, endpoint, b"/sock", 23, &client)
        .unwrap();
    let accepted = sockets.accept_for(12, listener, 14).unwrap();
    assert_eq!(sockets.peer_credentials(14, accepted), Ok(client.peer(23)));
    assert_eq!(sockets.peer_credentials(22, endpoint), Ok(server.peer(12)));
    let pair = sockets
        .socketpair_with_credentials(31, client.peer(31))
        .unwrap();
    assert_eq!(sockets.peer_credentials(31, pair[0]), Ok(client.peer(31)));
    assert_eq!(sockets.peer_credentials(99, pair[0]), Err(Errno::Badf));
    sockets.close(12, listener).unwrap();
    assert_eq!(sockets.peer_credentials(22, endpoint), Ok(server.peer(12)));
}

#[test]
fn exec_refreshes_saved_ids_without_resetting_scope_or_filter() {
    use cyxia_posix::{
        credentials::UNCHANGED,
        seccomp::{Instruction, RET_ALLOW},
    };
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut p = Process::new(&objects, 97).unwrap();
    p.enable_linux_credentials();
    p.mkdir(&mut fs, "/jail", 0o755).unwrap();
    p.chroot(&fs, "/jail").unwrap();
    p.chdir(&fs, "/").unwrap();
    p.seccomp_mut().set_no_new_privs(1).unwrap();
    p.seccomp_mut()
        .install(&[Instruction::new(6, 0, 0, RET_ALLOW)])
        .unwrap();
    p.credentials_mut().setresuid(1000, 1000, 0).unwrap();
    let mut candidate = p.prepare_exec_descriptors().unwrap();
    assert_eq!(candidate.credentials().uids(), [1000; 3]);
    assert_eq!(p.credentials().saved_uid(), 0);
    assert_eq!(
        candidate
            .credentials_mut()
            .setresuid(UNCHANGED, 0, UNCHANGED),
        Err(Errno::Perm)
    );
    assert!(candidate.seccomp().no_new_privs());
    assert_eq!(candidate.seccomp().filter_count(), 1);
    assert_eq!(candidate.resolved_path(&fs, "/"), Ok(path("/jail")));
    candidate.close_all(&mut fs).unwrap();
    p.close_all(&mut fs).unwrap();
}

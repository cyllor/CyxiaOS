#![cfg(feature = "native-owner-trial")]
use cyxia_posix::native_process::{Descriptors, Mapping};
use cyxia_posix::pipe::Pipes;
use cyxia_posix::{Errno, O_CLOEXEC, O_NONBLOCK, OpenDescriptions};

#[test]
fn native_fork_whitelist_really_removes_fds_and_keeps_ofd_identity() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut parent = Descriptors::empty(&objects, 0x102);
    let [read, write] = parent.pipe2(&mut pipes, O_CLOEXEC).unwrap();
    let map = Mapping {
        source: read,
        destination: read,
        description: parent.identity(read).unwrap(),
    };
    let mut child = parent.prepare_child(0x120, &[map], true).unwrap();
    assert_eq!(child.identity(read), parent.identity(read));
    assert_eq!(child.identity(write), Err(Errno::Badf));
    assert_eq!(child.close_on_exec(read), Ok(true));
    parent.set_flags(read, O_NONBLOCK).unwrap();
    assert_ne!(child.flags(read).unwrap() & O_NONBLOCK, 0);
    parent.write(&mut pipes, write, b"ipc", 3).unwrap();
    let mut bytes = [0; 3];
    assert_eq!(child.read(&mut pipes, read, &mut bytes), Ok(3));
    assert_eq!(&bytes, b"ipc");
    child.close_all(&mut pipes).unwrap();
    assert!(parent.identity(read).is_ok());
    parent.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().live, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

#[test]
fn stale_or_ambiguous_inheritance_has_no_reference_side_effect() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut parent = Descriptors::empty(&objects, 7);
    let [read, write] = parent.pipe2(&mut pipes, 0).unwrap();
    let before = objects.snapshot();
    let map = Mapping {
        source: read,
        destination: read,
        description: parent.identity(read).unwrap(),
    };
    assert!(matches!(
        parent.prepare_child(8, &[map, map], true),
        Err(Errno::Inval)
    ));
    assert!(matches!(
        parent.prepare_child(
            8,
            &[Mapping {
                description: map.description + 1,
                ..map
            }],
            true
        ),
        Err(Errno::Badf)
    ));
    assert!(matches!(
        parent.prepare_child(
            8,
            &[Mapping {
                destination: write,
                ..map
            }],
            true
        ),
        Err(Errno::Inval)
    ));
    assert_eq!(objects.snapshot(), before);
    parent.close_all(&mut pipes).unwrap();
}

#[test]
fn exec_cloexec_and_explicit_remap_keep_correct_backend_lifetime() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut parent = Descriptors::empty(&objects, 7);
    let [read, write] = parent.pipe2(&mut pipes, O_CLOEXEC).unwrap();
    parent.set_close_on_exec(write, false).unwrap();
    let mut replacement = parent.prepare_exec().unwrap();
    assert_eq!(replacement.identity(read), Err(Errno::Badf));
    assert_eq!(replacement.identity(write), parent.identity(write));
    let map = Mapping {
        source: read,
        destination: 5,
        description: parent.identity(read).unwrap(),
    };
    let mut child = parent.prepare_child(8, &[map], false).unwrap();
    assert_eq!(child.close_on_exec(5), Ok(false));
    parent.close_all(&mut pipes).unwrap();
    replacement.write(&mut pipes, write, b"x", 1).unwrap();
    assert_eq!(child.read(&mut pipes, 5, &mut [0]), Ok(1));
    child.close_all(&mut pipes).unwrap();
    assert_eq!(
        replacement.write(&mut pipes, write, b"x", 1),
        Err(Errno::Pipe)
    );
    replacement.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn blocked_read_retains_original_ofd_across_close_and_fd_reuse() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut process = Descriptors::empty(&objects, 7);
    let [read, write] = process.pipe2(&mut pipes, 0).unwrap();
    let old = process.identity(read).unwrap();
    let mut pending = process.lease_pipe(read, false).unwrap();
    assert_eq!(objects.snapshot().inflight_references, 1);
    assert_eq!(pending.read(&mut pipes, &mut [0]), Err(Errno::Again));
    process.close(&mut pipes, read).unwrap();
    let [new_read, new_write] = process.pipe2(&mut pipes, 0).unwrap();
    assert_eq!(new_read, read);
    assert_ne!(process.identity(new_read).unwrap(), old);
    process.write(&mut pipes, new_write, b"n", 1).unwrap();
    assert_eq!(pending.ready(&pipes), Ok(false));
    process.write(&mut pipes, write, b"o", 1).unwrap();
    assert_eq!(pending.ready(&pipes), Ok(true));
    let mut out = [0];
    assert_eq!(pending.read(&mut pipes, &mut out), Ok(1));
    assert_eq!(out, *b"o");
    assert_eq!(process.read(&mut pipes, new_read, &mut out), Ok(1));
    assert_eq!(out, *b"n");
    pending.finish(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().inflight_references, 0);
    assert_eq!(process.write(&mut pipes, write, b"x", 1), Err(Errno::Pipe));
    process.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

#[test]
fn last_fd_close_does_not_close_inflight_writer_and_completion_releases_once() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut process = Descriptors::empty(&objects, 8);
    let [read, write] = process.pipe2(&mut pipes, 0).unwrap();
    let mut pending = process.lease_pipe(write, true).unwrap();
    process.close(&mut pipes, write).unwrap();
    assert_eq!(process.read(&mut pipes, read, &mut [0]), Err(Errno::Again));
    pending.write(&mut pipes, b"x", 1).unwrap();
    let mut out = [0];
    assert_eq!(process.read(&mut pipes, read, &mut out), Ok(1));
    assert_eq!(out, *b"x");
    pending.finish(&mut pipes).unwrap();
    let after = objects.snapshot();
    pending.finish(&mut pipes).unwrap();
    assert_eq!(objects.snapshot(), after);
    assert_eq!(pending.write(&mut pipes, b"x", 1), Err(Errno::Badf));
    assert_eq!(process.read(&mut pipes, read, &mut out), Ok(0));
    process.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn rejected_lease_is_side_effect_free_and_flags_remain_shared() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut process = Descriptors::empty(&objects, 9);
    let [read, write] = process.pipe2(&mut pipes, 0).unwrap();
    let before = objects.snapshot();
    assert!(matches!(process.lease_pipe(read, true), Err(Errno::Badf)));
    assert!(matches!(process.lease_pipe(write, false), Err(Errno::Badf)));
    assert!(matches!(process.lease_pipe(99, true), Err(Errno::Badf)));
    assert_eq!(objects.snapshot(), before);
    let mut pending = process.lease_pipe(read, false).unwrap();
    process.set_flags(read, O_NONBLOCK).unwrap();
    assert_ne!(pending.flags().unwrap() & O_NONBLOCK, 0);
    pending.finish(&mut pipes).unwrap();
    process.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn signed_role_limit_survives_fork_dup_and_exec_without_requiring_ipc() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut parent = Descriptors::empty(&objects, 7);
    parent.restrict_fds(6).unwrap();
    let [read, write] = parent.pipe2(&mut pipes, 0).unwrap();
    let high = parent.dup(read, 4, false).unwrap();
    assert_eq!(parent.restrict_fds(3), Err(Errno::Access));
    assert_eq!(parent.identity(high), parent.identity(read));

    let map = Mapping {
        source: read,
        destination: read,
        description: parent.identity(read).unwrap(),
    };
    let mut child = parent.prepare_child(8, &[map], true).unwrap();
    assert_eq!(child.identity(write), Err(Errno::Badf));
    assert_eq!(child.identity(high), Err(Errno::Badf));
    child.restrict_fds(3).unwrap();
    child.restrict_fds(6).unwrap();
    let mut replacement = child.prepare_exec().unwrap();
    child.close_all(&mut pipes).unwrap();
    for fd in 1..3 {
        assert_eq!(replacement.dup(read, 0, false), Ok(fd));
    }
    assert_eq!(replacement.dup(read, 0, false), Err(Errno::Mfile));
    assert_eq!(parent.dup(write, 5, false), Ok(5));
    replacement.close_all(&mut pipes).unwrap();
    parent.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().live, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

#[test]
fn linux_fork_copies_sparse_fd_table_but_shares_pipe_handles_and_flags() {
    use cyxia_posix::native_process::runtime_file::FileKey;

    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut parent = Descriptors::empty(&objects, 7);
    parent.restrict_fds(6).unwrap();
    let [read, write] = parent.pipe2(&mut pipes, O_CLOEXEC).unwrap();
    let duplicate = parent.dup(write, 5, false).unwrap();
    let before = objects.snapshot();
    assert!(matches!(parent.prepare_linux_fork(7), Err(Errno::Inval)));
    assert_eq!(objects.snapshot(), before);

    // A later unsupported FD must not retain the earlier pipe references.
    let key = FileKey {
        generation: 1,
        object: 2,
    };
    let file = parent.open_runtime_file(key, true, 6).unwrap();
    let mixed = objects.snapshot();
    assert!(matches!(parent.prepare_linux_fork(8), Err(Errno::Access)));
    assert_eq!(objects.snapshot(), mixed);
    parent.close_runtime_file(file).unwrap();

    let mut child = parent.prepare_linux_fork(8).unwrap();
    assert_eq!(objects.snapshot().references, 2 * before.references);
    assert_eq!(objects.snapshot().live, before.live);
    assert_eq!(child.identity(read), parent.identity(read));
    assert_eq!(child.identity(duplicate), parent.identity(write));
    assert_eq!(child.identity(4), Err(Errno::Badf));
    assert_eq!(child.close_on_exec(write), Ok(true));
    assert_eq!(child.close_on_exec(duplicate), Ok(false));
    assert_eq!(child.dup(read, 5, false), Err(Errno::Mfile));
    child.set_close_on_exec(write, false).unwrap();
    assert_eq!(parent.close_on_exec(write), Ok(true));
    child.set_flags(duplicate, O_NONBLOCK).unwrap();
    assert_ne!(parent.flags(write).unwrap() & O_NONBLOCK, 0);
    child.close(&mut pipes, read).unwrap();
    parent.close(&mut pipes, write).unwrap();
    parent.close(&mut pipes, duplicate).unwrap();
    child.write(&mut pipes, write, b"f", 1).unwrap();
    child.close_all(&mut pipes).unwrap();
    let mut byte = [0];
    assert_eq!(parent.read(&mut pipes, read, &mut byte), Ok(1));
    assert_eq!(byte, *b"f");
    assert_eq!(parent.read(&mut pipes, read, &mut byte), Ok(0));
    parent.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

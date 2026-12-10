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

#![cfg(feature = "full-os")]
//! Per-open immutable snapshot semantics of the `/proc/cyxia/network` v1
//! backing object (the Kernel resolves the pathname; this layer owns the OFD).
use cyxia_ai_fs::FileSystem;
use cyxia_posix::{
    Console, Errno, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY, OpenDescriptions, Process,
};

const INODE: u64 = 0x3_0000;
const ABSENT: &[u8] = b"CYXIA_NET v1 stack=absent device=absent ipv4=none prefix=none gateway=none source=none dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0\n";
const WIRED: &[u8] = b"CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none endpoints=2 active=1 pending=0 draining=0 denied=3\n";

struct Sink;
impl Console for Sink {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        Ok(bytes.len())
    }
}

#[test]
fn each_open_is_an_immutable_snapshot_with_its_own_offset() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut process = Process::new(&objects, 1).unwrap();
    let a = process.open_snapshot(INODE, ABSENT, O_RDONLY).unwrap();
    let b = process.open_snapshot(INODE, WIRED, O_RDONLY).unwrap();
    let info = process.fstat(&fs, a).unwrap();
    assert_eq!(info.inode, INODE);
    assert_eq!(info.size, ABSENT.len() as u64);
    assert_eq!(info.mode, 0o100444);
    assert_eq!((info.uid, info.gid, info.links), (0, 0, 1));
    assert_eq!(process.fstat(&fs, b).unwrap().size, WIRED.len() as u64);
    assert!(process.is_snapshot(a).unwrap() && process.is_snapshot(b).unwrap());
    assert!(!process.is_snapshot(0).unwrap());

    // b's read does not disturb a's offset.
    let mut first = [0u8; 8];
    assert_eq!(process.read(&mut fs, a, &mut first).unwrap(), 8);
    assert_eq!(&first, b"CYXIA_NE");
    let mut all = [0u8; 256];
    let n = process.read(&mut fs, b, &mut all).unwrap();
    assert_eq!(&all[..n], WIRED);
    assert_eq!(process.read(&mut fs, b, &mut all).unwrap(), 0, "EOF is 0");
    let n = process.read(&mut fs, a, &mut all).unwrap();
    assert_eq!(&all[..n], &ABSENT[8..]);
    assert_eq!(process.read(&mut fs, a, &mut all).unwrap(), 0, "EOF is 0");

    // SEEK_END uses the snapshot length, and seeking back re-reads from there.
    assert_eq!(process.lseek(&fs, a, 0, 2).unwrap(), ABSENT.len() as u64);
    assert_eq!(process.read(&mut fs, a, &mut all).unwrap(), 0);
    assert_eq!(process.lseek(&fs, a, 5, 0).unwrap(), 5);
    let n = process.read(&mut fs, a, &mut all[..4]).unwrap();
    assert_eq!(&all[..n], &ABSENT[5..9]);
    assert!(process.lseek(&fs, a, -1, 0).is_err());

    process.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn dup_shares_one_snapshot_and_offset_like_an_ordinary_ofd() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut process = Process::new(&objects, 1).unwrap();
    let fd = process.open_snapshot(INODE, ABSENT, O_RDONLY).unwrap();
    let dup = process.dup(fd).unwrap();
    assert_ne!(fd, dup);
    let mut chunk = [0u8; 4];
    assert_eq!(process.read(&mut fs, dup, &mut chunk).unwrap(), 4);
    assert_eq!(&chunk, b"CYXI");
    let mut rest = [0u8; 256];
    let n = process.read(&mut fs, fd, &mut rest).unwrap();
    assert_eq!(n, ABSENT.len() - 4, "the shared offset continues at 4");
    process.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn writes_and_truncation_are_eacces_and_never_move_the_offset() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut process = Process::new(&objects, 1).unwrap();
    let fd = process.open_snapshot(INODE, ABSENT, O_RDONLY).unwrap();
    let before = process.fstat(&fs, fd).unwrap();
    let mut sink = Sink;
    assert_eq!(
        process.write(&mut fs, &mut sink, fd, b"x"),
        Err(Errno::Access)
    );
    assert_eq!(process.fstat(&fs, fd).unwrap(), before);
    assert_eq!(process.lseek(&fs, fd, 0, 1).unwrap(), 0, "offset unchanged");
    let mut chunk = [0u8; 8];
    assert_eq!(process.read(&mut fs, fd, &mut chunk).unwrap(), 8);

    for flags in [O_WRONLY, O_RDWR, O_RDONLY | O_TRUNC, O_RDONLY | O_CREAT] {
        assert_eq!(
            process.open_snapshot(INODE, ABSENT, flags),
            Err(Errno::Access),
            "flags {flags:#x}"
        );
    }
    assert_eq!(
        process.open_snapshot(INODE, ABSENT, O_RDONLY | O_DIRECTORY),
        Err(Errno::Notdir)
    );
    assert_eq!(
        process.open_snapshot(INODE, ABSENT, O_RDONLY | O_APPEND),
        Err(Errno::Inval)
    );
    assert_eq!(
        process
            .open_snapshot(INODE, ABSENT, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
            .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        process.open_snapshot(INODE, &[0u8; 257], O_RDONLY),
        Err(Errno::Inval)
    );
    process.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn reader_is_not_allowed_to_modify_the_shared_description() {
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut process = Process::new(&objects, 1).unwrap();
    let fd = process
        .open_snapshot(INODE, ABSENT, O_RDONLY | O_CLOEXEC)
        .unwrap();
    assert!(process.close_on_exec(fd).unwrap());
    process.set_flags(fd, O_NONBLOCK).unwrap();
    // Access mode / truncate bits are ignored by F_SETFL, never upgraded.
    process.set_flags(fd, O_WRONLY).unwrap();
    assert_eq!(process.flags(fd).unwrap() & 3, O_RDONLY);
    assert_eq!(
        process.write(&mut fs, &mut Sink, fd, b"x"),
        Err(Errno::Access)
    );
    assert!(process.fstat(&fs, fd).is_ok());
    assert_eq!(process.is_snapshot(i32::MAX), Err(Errno::Badf));
    process.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

#[test]
fn generic_posix_mutations_also_refuse_the_network_state_namespace() {
    use cyxia_ai_fs::Path;
    assert!(cyxia_posix::is_protected_netstatus_path("/proc"));
    assert!(cyxia_posix::is_protected_netstatus_path("/proc/cyxia"));
    assert!(cyxia_posix::is_protected_netstatus_path(
        "/proc/cyxia/network"
    ));
    assert!(cyxia_posix::is_protected_netstatus_path(
        "/proc/cyxia/network/child"
    ));
    assert!(cyxia_posix::is_protected_netstatus_path(
        "/proc/cyxia/network-config"
    ));
    assert!(!cyxia_posix::is_protected_netstatus_path(
        "/proc/cyxia/other"
    ));
    assert!(!cyxia_posix::is_protected_netstatus_path(
        "/proc/cyxia/networkx"
    ));
    assert!(!cyxia_posix::is_protected_netstatus_path("/tmp/proc"));

    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut process = Process::new(&objects, 1).unwrap();
    let net = Path::resolve(Path::ROOT, "/proc/cyxia/network").unwrap();
    let tmp = Path::resolve(Path::ROOT, "/tmp").unwrap();
    assert_eq!(process.unlink_resolved(&mut fs, net), Err(Errno::Rofs));
    assert_eq!(process.rmdir_resolved(&mut fs, net), Err(Errno::Rofs));
    assert_eq!(
        process.unlink_resolved(&mut fs, Path::resolve(Path::ROOT, "/proc").unwrap()),
        Err(Errno::Rofs)
    );
    assert_eq!(
        process.rename_file_resolved(&mut fs, net, tmp, false),
        Err(Errno::Rofs)
    );
    assert_eq!(
        process.rename_file_resolved(&mut fs, tmp, net, false),
        Err(Errno::Rofs)
    );
    process.close_all(&mut fs).unwrap();
}

#[test]
fn config_snapshot_can_open_for_write_but_posix_still_denies_writes() {
    const CONFIG_INODE: u64 = 0x3_0001;
    const CFG: &[u8] = b"CYXIA_NETCFG v1 mode=dhcp\n";
    let objects = OpenDescriptions::new();
    let mut fs = FileSystem::new();
    let mut process = Process::new(&objects, 1).unwrap();
    // The read-only status snapshot keeps its O_WRONLY refusal.
    assert_eq!(
        process.open_snapshot(INODE, ABSENT, O_WRONLY),
        Err(Errno::Access)
    );
    let fd = process
        .open_config_snapshot(CONFIG_INODE, CFG, O_WRONLY)
        .unwrap();
    assert_eq!(process.snapshot_inode(fd).unwrap(), Some(CONFIG_INODE));
    assert_eq!(process.fstat(&fs, fd).unwrap().size, CFG.len() as u64);
    // posix has no launch authority: its own write path is still EACCES.
    // Only the kernel Runner intercepts this snapshot inode for the control write.
    let mut sink = Sink;
    assert_eq!(
        process.write(&mut fs, &mut sink, fd, b"x"),
        Err(Errno::Access)
    );
    for flag in [O_TRUNC, O_CREAT, O_APPEND, O_DIRECTORY] {
        assert_eq!(
            process.open_config_snapshot(CONFIG_INODE, CFG, O_WRONLY | flag),
            Err(if flag == O_DIRECTORY {
                Errno::Notdir
            } else {
                Errno::Access
            }),
        );
    }
    let mut buf = [0u8; 64];
    let rd = process
        .open_config_snapshot(CONFIG_INODE, CFG, O_RDONLY)
        .unwrap();
    assert_eq!(process.read(&mut fs, rd, &mut buf).unwrap(), CFG.len());
    assert_eq!(&buf[..CFG.len()], CFG);
    assert_eq!(process.snapshot_inode(rd).unwrap(), Some(CONFIG_INODE));
    process.close_all(&mut fs).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

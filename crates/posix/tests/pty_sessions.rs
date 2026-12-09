//! Independent terminal opens, session authority and bounded signal lifetimes.
use cyxia_posix::{
    Errno, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
    pty::{PTYS, Ptys, Termios},
};

fn pair(p: &mut Ptys) -> (u64, u64) {
    let m = p.open_master_owned(10, 0, 1000, 1000).unwrap();
    p.lock(10, m, false).unwrap();
    let s = p.open_slave(10, p.number(10, m).unwrap(), 0).unwrap();
    (m, s)
}

#[test]
fn terminal_modes_preserve_independent_baud_fields_and_real_erase() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    let mut modes = Termios::DEFAULT;
    // musl cfsetispeed uses Linux CIBAUD at bits 16.., separately from
    // cfsetospeed/CBAUD. PTYs store these virtual terminal attributes.
    modes.control = (modes.control & !0x100f) | 14 | (13 << 16);
    modes.cc[2] = 8; // negotiate Backspace instead of the default DEL
    p.set_termios(10, s, modes, false, false).unwrap();
    assert_eq!(p.termios(10, m), Ok(modes));
    assert_eq!(p.termios(10, s), Ok(modes));
    p.write(10, m, b"helx\x08lo\r").unwrap();
    let mut bytes = [0; 16];
    let n = p.read(10, s, &mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"hello\n");
    let n = p.read(10, m, &mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"helx\x08 \x08lo\r\n");
    // This support must not silently enable hardware flow control.
    let mut unsupported = modes;
    unsupported.control |= 0x8000_0000; // CRTSCTS
    assert_eq!(
        p.set_termios(10, s, unsupported, false, false),
        Err(Errno::Inval)
    );
    assert_eq!(p.termios(10, s), Ok(modes));
    p.close(10, s).unwrap();
    p.close(10, m).unwrap();
    assert_eq!(p.free(), PTYS);
}

#[test]
fn independent_slave_opens_have_separate_modes_flags_and_lifetimes() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    let n = p.number(10, m).unwrap();
    let read = p.open_slave_mode(10, n, O_RDONLY | O_NONBLOCK).unwrap();
    let write = p.open_slave_mode(10, n, O_WRONLY).unwrap();
    assert_ne!(read, s);
    assert_ne!(write, s);
    assert_eq!(p.stat(10, read), p.stat(10, write));
    p.set_flags(10, read, 0).unwrap();
    assert_eq!(p.flags(10, read), Ok(O_RDONLY));
    assert_eq!(p.flags(10, s), Ok(O_RDWR));
    assert_eq!(p.flags(10, write), Ok(O_WRONLY));
    assert_eq!(p.write(10, read, b"forbidden"), Err(Errno::Badf));
    assert_eq!(p.read(10, write, &mut [0]), Err(Errno::Badf));
    p.close(10, read).unwrap();
    p.close(10, write).unwrap();
    p.write(10, m, b"line\n").unwrap();
    let mut out = [0; 5];
    assert_eq!(p.read(10, s, &mut out), Ok(5));
    assert_eq!(&out, b"line\n");
    p.close(10, s).unwrap();
    p.close(10, m).unwrap();
    assert_eq!(p.snapshot().endpoints, 0);
    assert_eq!(p.free(), PTYS);
}

#[test]
fn endpoint_capacity_exhaustion_and_reuse_do_not_invalidate_live_fds() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    let mut opens = [0; 30];
    for h in &mut opens {
        *h = p.open_slave(10, 0, 0).unwrap();
    }
    assert_eq!(p.open_slave(10, 0, 0), Err(Errno::Nospc));
    let stale = opens[0];
    p.close(10, stale).unwrap();
    let fresh = p.open_slave(10, 0, 0).unwrap();
    assert_ne!(fresh, stale);
    assert_eq!(p.read(10, stale, &mut [0]), Err(Errno::Badf));
    assert_eq!(p.termios(10, s), Ok(Termios::DEFAULT));
    p.close(10, fresh).unwrap();
    for h in &opens[1..] {
        p.close(10, *h).unwrap();
    }
    p.close(10, s).unwrap();
    p.close(10, m).unwrap();
    assert_eq!(p.free(), PTYS);
}

#[test]
fn session_claims_cannot_steal_a_tty_or_claim_two_ttys() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    assert_eq!(p.claim(10, s, 21, 20, 20), Err(Errno::Perm));
    p.claim(10, s, 20, 20, 20).unwrap();
    assert_eq!(p.claim(10, s, 30, 30, 30), Err(Errno::Perm));
    let second = p.open_master(10, 0).unwrap();
    p.lock(10, second, false).unwrap();
    let second_slave = p.open_slave(10, p.number(10, second).unwrap(), 0).unwrap();
    assert_eq!(p.claim(10, second_slave, 20, 20, 20), Err(Errno::Perm));
    assert_eq!(p.controlling_index(20), Ok(0));
    assert_eq!(p.controlling_index(30), Err(Errno::Nxio));
    assert_eq!(p.set_foreground(10, s, 30, 30), Err(Errno::Notty));
    p.set_foreground(10, s, 20, 24).unwrap();
    p.claim(10, s, 20, 20, 20).unwrap(); // idempotent claim preserves foreground
    assert_eq!(p.foreground(10, m), Ok(24));
}

#[test]
fn generated_signals_remain_bound_to_the_original_session_and_group() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    p.claim(10, s, 20, 20, 20).unwrap();
    p.set_foreground(10, s, 20, 24).unwrap();
    p.write(10, m, &[3]).unwrap();
    assert_eq!(p.set_foreground(10, s, 20, 25), Err(Errno::Again));
    assert_eq!(p.take_group_signal(), Some((20, 24, 2)));
    p.set_foreground(10, s, 20, 25).unwrap();
    p.set_winsize(10, m, [31, 97, 0, 0]).unwrap();
    assert_eq!(p.take_group_signal(), Some((20, 25, 28)));
    assert_eq!(p.take_group_signal(), None);
}

#[test]
fn session_leader_exit_sends_hup_cont_without_discarding_pending_winch() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    p.claim(10, s, 20, 20, 20).unwrap();
    p.set_foreground(10, s, 20, 24).unwrap();
    p.release_actor(24); // a foreground group leader is not the session owner
    assert_eq!(p.controlling_index(20), Ok(0));
    p.set_winsize(10, m, [31, 97, 0, 0]).unwrap();
    p.release_actor(20);
    assert_eq!(p.controlling_index(20), Err(Errno::Nxio));
    p.close(10, s).unwrap();
    p.close(10, m).unwrap();
    assert_eq!(p.free(), PTYS - 1); // notification target survives endpoint cleanup
    for signal in [1, 18, 28] {
        assert_eq!(p.take_group_signal(), Some((20, 24, signal)));
    }
    assert_eq!(p.take_group_signal(), None);
    assert_eq!(p.free(), PTYS);
    assert_eq!(p.snapshot().sessions, 0);
}

#[test]
fn vintr_vquit_vsusp_are_real_signals_and_echoctl_is_real_transformation() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    p.claim(10, s, 20, 20, 20).unwrap();
    for (byte, signal, echo) in [(3, 2, b"^C"), (28, 3, b"^\\"), (26, 20, b"^Z")] {
        p.write(10, m, &[byte]).unwrap();
        assert_eq!(p.take_group_signal(), Some((20, 20, signal)));
        let mut out = [0; 8];
        assert_eq!(p.read(10, m, &mut out), Ok(2));
        assert_eq!(&out[..2], echo);
    }
    p.write(10, m, &[1, 127, b'x', b'\n']).unwrap();
    let mut echo = [0; 32];
    let n = p.read(10, m, &mut echo).unwrap();
    assert_eq!(&echo[..n], b"^A\x08 \x08\x08 \x08x\r\n");
    let mut line = [0; 16];
    assert_eq!(p.read(10, s, &mut line), Ok(2));
    assert_eq!(&line[..2], b"x\n");
}

#[test]
fn slave_metadata_is_shared_by_opens_but_reset_on_terminal_reuse() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    p.set_owner(0, 123, 456).unwrap();
    p.set_mode(0, 0o620).unwrap();
    let info = p.stat(10, s).unwrap();
    assert_eq!((info.uid, info.gid, info.mode), (123, 456, 0o020620));
    assert_eq!(p.slave_info(0), Ok(info));
    p.close(10, s).unwrap();
    p.close(10, m).unwrap();
    assert_eq!(p.slave_info(0), Err(Errno::Noent));
    let (_, s2) = pair(&mut p);
    let fresh = p.stat(10, s2).unwrap();
    assert_ne!(info.inode, fresh.inode);
    assert_eq!((fresh.uid, fresh.gid, fresh.mode), (1000, 1000, 0o020600));
}

#[test]
fn interrupt_flush_can_break_full_output_backpressure() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    p.claim(10, s, 20, 20, 20).unwrap();
    p.write(10, s, &[b'x'; cyxia_posix::pty::CAPACITY]).unwrap();
    assert_eq!(p.write(10, m, &[3]), Ok(1));
    assert_eq!(p.take_group_signal(), Some((20, 20, 2)));
    let mut out = [0; 8];
    assert_eq!(p.read(10, m, &mut out), Ok(2));
    assert_eq!(&out[..2], b"^C");
}

#[test]
fn ramfs_mutations_and_symlinks_cannot_shadow_terminal_device_leaves() {
    use cyxia_ai_fs::{FileSystem, Path};
    use cyxia_posix::{O_CREAT, OpenDescriptions, Process};
    let mut fs = FileSystem::new();
    let objects = OpenDescriptions::new();
    let mut process = Process::new(&objects, 1).unwrap();
    process.mkdir(&mut fs, "/dev", 0o755).unwrap();
    process.mkdir(&mut fs, "/dev/pts", 0o755).unwrap();
    for name in ["/dev/ptmx", "/dev/tty", "/dev/pts/0"] {
        assert_eq!(
            process.open(&mut fs, name, O_CREAT | O_RDWR, 0o600),
            Err(Errno::Exist)
        );
        assert_eq!(
            process.symlink_at(&mut fs, "/outside", -100, name),
            Err(Errno::Exist)
        );
        assert_eq!(process.mkdir(&mut fs, name, 0o755), Err(Errno::Exist));
        assert_eq!(process.unlink(&mut fs, name), Err(Errno::Rofs));
    }
    // A legacy checkpoint can contain a stale shadow. The terminal namespace
    // still resolves its own leaf instead of following that saved symlink.
    let leaf = Path::resolve(Path::ROOT, "/dev/pts/0").unwrap();
    fs.symlink_owned(leaf, "/outside", 0, 0).unwrap();
    assert_eq!(process.resolved_path(&fs, "/dev/pts/0"), Ok(leaf));
    assert_eq!(
        process.resolved_path(&fs, "/dev/pts/0/child"),
        Err(Errno::Notdir)
    );
}

#[test]
fn descriptor_metadata_changes_target_the_correct_side_after_path_unlink() {
    let mut p = Ptys::new();
    let (m, s) = pair(&mut p);
    p.set_owner_handle(10, m, 77, 88).unwrap();
    p.set_mode_handle(10, m, 0o640).unwrap();
    let master = p.stat(10, m).unwrap();
    let slave = p.stat(10, s).unwrap();
    assert_eq!((master.uid, master.gid, master.mode), (77, 88, 0o020640));
    assert_eq!((slave.uid, slave.gid, slave.mode), (1000, 1000, 0o020600));
    p.close(10, m).unwrap();
    assert_eq!(p.slave_info(0), Err(Errno::Noent));
    p.set_owner_handle(10, s, 123, 456).unwrap();
    p.set_mode_handle(10, s, 0o620).unwrap();
    let held = p.stat(10, s).unwrap();
    assert_eq!(held.links, 0);
    assert_eq!((held.uid, held.gid, held.mode), (123, 456, 0o020620));
    p.close(10, s).unwrap();
    assert_eq!(p.free(), PTYS);
}

//! PTY endpoints keep one backend lifetime while SCM_RIGHTS shares their OFD.
use cyxia_ai_fs::FileSystem;
use cyxia_posix::{
    Errno, O_CLOEXEC, O_NONBLOCK, OpenDescriptions, Process, Released,
    ancillary::Reclaimed,
    pty::{ECHO, Ptys, Termios},
    unix::UnixSockets,
};

fn fixture(test: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap();
}

// Match the kernel's two-phase cleanup: finish Unix/OFD reclamation before
// entering the PTY pool, using the original backend owner in the release.
fn reclaim(
    objects: &OpenDescriptions,
    fs: &mut FileSystem,
    sockets: &mut UnixSockets,
    ptys: &mut Ptys,
    released: Option<Released>,
) -> Reclaimed {
    let result = objects
        .reclaim_socket_rights(fs, sockets, released, &[], false)
        .unwrap();
    for effect in result.external.iter().flatten() {
        match *effect {
            Released::Pty { owner, handle } => ptys.close(owner, handle).unwrap(),
            other => panic!("unexpected external release: {other:?}"),
        }
    }
    result
}

#[test]
fn transferred_pty_ofds_survive_sender_exit_and_release_only_at_last_close() {
    fixture(|| {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sockets = UnixSockets::new();
        let mut ptys = Ptys::new();
        let initial_objects = objects.snapshot();
        let initial_sockets = sockets.capacity();
        let initial_ptys = ptys.snapshot();
        let mut sender = Process::empty(&objects, 10);
        let [tx, rx] = sockets.socketpair(10).unwrap();
        let tx_fd = sender.install_socket(tx.raw(), 0).unwrap();
        let rx_fd = sender.install_socket(rx.raw(), 0).unwrap();
        let mut receiver = sender.fork_descriptors(20).unwrap();
        assert_eq!(sender.close(&mut fs, rx_fd), Ok(None));
        assert_eq!(receiver.close(&mut fs, tx_fd), Ok(None));

        // Open after fork: the receiver has no inherited PTY reference.
        let master = ptys.open_master(10, 0).unwrap();
        ptys.lock(10, master, false).unwrap();
        let slave = ptys
            .open_slave(10, ptys.number(10, master).unwrap(), 0)
            .unwrap();
        let master_fd = sender.install_pty(master, O_CLOEXEC).unwrap();
        let slave_fd = sender.install_pty(slave, O_CLOEXEC).unwrap();
        let identities = [
            sender.description_identity(master_fd).unwrap(),
            sender.description_identity(slave_fd).unwrap(),
        ];
        let ticket = sender
            .stage_rights(&[master_fd, slave_fd, master_fd])
            .unwrap();
        assert_eq!(sockets.write_message(10, tx, b"F", Some(ticket)), Ok(1));
        objects.commit_rights(ticket).unwrap();
        ptys.release_actor(10);
        for released in sender.close_all(&mut fs).unwrap() {
            let result = reclaim(&objects, &mut fs, &mut sockets, &mut ptys, released);
            assert!(result.external.iter().all(Option::is_none));
        }
        assert_eq!(objects.snapshot().fd_references, 1); // receive socket only
        assert_eq!(objects.snapshot().inflight_references, 3);
        assert_eq!(ptys.snapshot().endpoints, 2);

        let mut byte = [0];
        assert_eq!(
            sockets.read_message(10, rx, &mut byte),
            Ok((1, Some(ticket)))
        );
        assert_eq!(&byte, b"F");
        let got = receiver.receive_rights(&mut fs, ticket, 3, true).unwrap();
        assert_eq!(
            (got.count, got.original_count, got.truncated),
            (3, 3, false)
        );
        assert!(got.released.iter().all(Option::is_none));
        assert_eq!(objects.snapshot().inflight_references, 0);
        assert_eq!(ptys.snapshot().endpoints, 2); // no reopen or extra holder
        for (fd, identity) in got.fds[..3]
            .iter()
            .zip([identities[0], identities[1], identities[0]])
        {
            assert_eq!(receiver.description_identity(*fd), Ok(identity));
            assert_eq!(receiver.backend_owner(*fd), Ok(10));
            assert_eq!(receiver.close_on_exec(*fd), Ok(true));
        }
        receiver.set_flags(got.fds[0], O_NONBLOCK).unwrap();
        assert_eq!(receiver.flags(got.fds[0]), receiver.flags(got.fds[2]));
        receiver.set_close_on_exec(got.fds[0], false).unwrap();
        assert_eq!(receiver.close_on_exec(got.fds[2]), Ok(true));

        // Kernel I/O uses the OFD's stable backend owner, not receiver PID 20.
        let owner = receiver.backend_owner(got.fds[0]).unwrap();
        assert_eq!(ptys.write(20, master, b"denied"), Err(Errno::Badf));
        let mut termios = Termios::DEFAULT;
        termios.local &= !ECHO;
        ptys.set_termios(owner, slave, termios, false, false)
            .unwrap();
        assert_eq!(ptys.write(owner, master, b"line\n"), Ok(5));
        let mut bytes = [0; 5];
        assert_eq!(ptys.read(owner, slave, &mut bytes), Ok(5));
        assert_eq!(&bytes, b"line\n");
        assert_eq!(receiver.close(&mut fs, got.fds[0]), Ok(None));
        assert_eq!(ptys.snapshot().endpoints, 2);
        let received_master = receiver.pty(got.fds[2]).unwrap().unwrap();
        assert_eq!(ptys.write(owner, slave, b"reply"), Ok(5));
        assert_eq!(ptys.read(owner, received_master, &mut bytes), Ok(5));
        assert_eq!(&bytes, b"reply");

        for (fd, handle) in [(got.fds[1], slave), (got.fds[2], master)] {
            let released = receiver.close(&mut fs, fd).unwrap();
            assert_eq!(released, Some(Released::Pty { owner: 10, handle }));
            let result = reclaim(&objects, &mut fs, &mut sockets, &mut ptys, released);
            assert_eq!(result.external.iter().flatten().count(), 1);
        }
        let released = receiver.close(&mut fs, rx_fd).unwrap();
        reclaim(&objects, &mut fs, &mut sockets, &mut ptys, released);
        assert_eq!(objects.snapshot(), initial_objects);
        assert_eq!(sockets.capacity(), initial_sockets);
        assert_eq!(ptys.snapshot(), initial_ptys);
    });
}

#[test]
fn closing_receive_queue_discards_inflight_pty_rights_and_reclaims_both_endpoints() {
    fixture(|| {
        let objects = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut sockets = UnixSockets::new();
        let mut ptys = Ptys::new();
        let initial_objects = objects.snapshot();
        let initial_sockets = sockets.capacity();
        let initial_ptys = ptys.snapshot();
        let mut sender = Process::empty(&objects, 10);
        let [tx, rx] = sockets.socketpair(10).unwrap();
        let tx_fd = sender.install_socket(tx.raw(), 0).unwrap();
        let rx_fd = sender.install_socket(rx.raw(), 0).unwrap();
        let mut receiver = sender.fork_descriptors(20).unwrap();
        assert_eq!(sender.close(&mut fs, rx_fd), Ok(None));
        assert_eq!(receiver.close(&mut fs, tx_fd), Ok(None));
        let master = ptys.open_master(10, 0).unwrap();
        ptys.lock(10, master, false).unwrap();
        let slave = ptys
            .open_slave(10, ptys.number(10, master).unwrap(), 0)
            .unwrap();
        let master_fd = sender.install_pty(master, 0).unwrap();
        let slave_fd = sender.install_pty(slave, 0).unwrap();
        let ticket = sender
            .stage_rights(&[master_fd, slave_fd, master_fd])
            .unwrap();
        assert_eq!(sockets.write_message(10, tx, b"F", Some(ticket)), Ok(1));
        objects.commit_rights(ticket).unwrap();
        ptys.release_actor(10);
        for released in sender.close_all(&mut fs).unwrap() {
            reclaim(&objects, &mut fs, &mut sockets, &mut ptys, released);
        }
        assert_eq!(ptys.snapshot().endpoints, 2);
        assert_eq!(objects.snapshot().inflight_references, 3);

        let released = receiver.close(&mut fs, rx_fd).unwrap();
        let result = reclaim(&objects, &mut fs, &mut sockets, &mut ptys, released);
        assert_eq!(
            (result.messages, result.references, result.cancelled),
            (1, 3, 0)
        );
        assert_eq!(result.external.iter().flatten().count(), 2);
        for handle in [master, slave] {
            assert!(
                result
                    .external
                    .contains(&Some(Released::Pty { owner: 10, handle }))
            );
        }
        assert_eq!(result.receipts.iter().flatten().count(), 1);
        assert_eq!(result.receipts[0].as_ref().unwrap().references, 3);
        assert!(!result.receipts[0].as_ref().unwrap().cancelled);
        assert_eq!(objects.rights_count(ticket), Err(Errno::Badf));
        assert_eq!(ptys.write(10, master, b"stale"), Err(Errno::Badf));
        assert_eq!(ptys.read(10, slave, &mut [0]), Err(Errno::Badf));
        assert_eq!(objects.snapshot(), initial_objects);
        assert_eq!(sockets.capacity(), initial_sockets);
        assert_eq!(ptys.snapshot(), initial_ptys);
    });
}

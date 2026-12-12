#![cfg(feature = "native-ipc-trial")]

use cyxia_posix::native_process::{Descriptors, Mapping};
use cyxia_posix::pipe::{CAPACITY, Pipes};
use cyxia_posix::{Errno, O_CLOEXEC, O_NONBLOCK, OpenDescriptions};

fn mapping(table: &Descriptors<'_>, source: i32, destination: i32) -> Mapping {
    Mapping {
        source,
        destination,
        description: table.identity(source).unwrap(),
    }
}

fn drained(objects: &OpenDescriptions, pipes: &Pipes) {
    let snapshot = objects.snapshot();
    assert_eq!(snapshot.references, 0);
    assert_eq!(snapshot.live, 0);
    assert_eq!(snapshot.inflight_messages, 0);
    assert_eq!(snapshot.staged_messages, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

#[test]
fn launch_whitelist_and_rights_keep_the_original_ofd_after_sender_reuse() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut browser = Descriptors::empty(&objects, 11);
    let [local, remote] = browser
        .socketpair(&mut pipes, O_CLOEXEC | O_NONBLOCK)
        .unwrap();
    let [read, write] = browser.pipe2(&mut pipes, 0).unwrap();
    let sent = browser.identity(write).unwrap();
    let mut zygote = browser
        .prepare_child(12, &[mapping(&browser, remote, 7)], false)
        .unwrap();
    assert_eq!(zygote.close_on_exec(7), Ok(false));
    assert_eq!(zygote.identity(write), Err(Errno::Badf));
    let mut renderer = zygote
        .prepare_child(13, &[mapping(&zygote, 7, 7)], true)
        .unwrap();
    zygote.close_all(&mut pipes).unwrap();
    browser.close(&mut pipes, remote).unwrap();
    assert_eq!(renderer.poll(&pipes, 7).unwrap() & 5, 4);
    assert_eq!(
        browser.sendmsg(&mut pipes, local, b"send", &[write, write]),
        Ok(4)
    );
    browser.close(&mut pipes, write).unwrap();
    assert_eq!(browser.dup(read, write, false), Ok(write));
    assert_ne!(browser.identity(write).unwrap(), sent);
    assert_eq!(objects.snapshot().inflight_references, 2);
    assert_eq!(renderer.poll(&pipes, 7).unwrap() & 5, 5);
    let mut scratch = [0; 16];
    let n = renderer
        .recvmsg(
            &mut pipes,
            7,
            &mut scratch,
            2,
            true,
            |data, fds, truncated| {
                assert_eq!(data, b"send");
                assert_eq!(fds, &[0, 1]);
                assert!(!truncated);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(n, 4);
    assert_eq!(objects.snapshot().inflight_references, 0);
    assert_eq!(renderer.identity(0), Ok(sent));
    assert_eq!(renderer.identity(1), Ok(sent));
    assert_eq!(renderer.close_on_exec(1), Ok(true));
    assert_eq!(renderer.write(&mut pipes, 1, b"ok", 2), Ok(2));
    assert_eq!(browser.read(&mut pipes, read, &mut scratch), Ok(2));
    assert_eq!(&scratch[..2], b"ok");
    let mut next = renderer.prepare_exec().unwrap();
    renderer.close_all(&mut pipes).unwrap();
    assert_eq!(next.identity(0), Err(Errno::Badf));
    assert_eq!(next.sendmsg(&mut pipes, 7, b"reply", &[]), Ok(5));
    next.close_all(&mut pipes).unwrap();
    assert_eq!(browser.poll(&pipes, local).unwrap() & 0x2011, 0x2011);
    assert_eq!(
        browser.recvmsg(&mut pipes, local, &mut scratch, 0, false, |data, _, _| {
            assert_eq!(data, b"reply");
            Ok(())
        }),
        Ok(5)
    );
    assert_eq!(
        browser.recvmsg(&mut pipes, local, &mut scratch, 0, false, |_, _, _| Ok(())),
        Ok(0)
    );
    browser.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
}

#[test]
fn invalid_control_and_failed_publish_leave_the_ticket_and_bytes_untouched() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut owner = Descriptors::empty(&objects, 1);
    let [a, b] = owner.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    let [r, w] = owner.pipe2(&mut pipes, 0).unwrap();
    let before = objects.snapshot();
    assert_eq!(
        owner.sendmsg(&mut pipes, a, b"x", &[r, 91]),
        Err(Errno::Badf)
    );
    assert_eq!(
        owner.sendmsg(&mut pipes, a, b"x", &[r, b]),
        Err(Errno::Access)
    );
    assert_eq!(owner.sendmsg(&mut pipes, a, b"", &[r]), Err(Errno::Inval));
    assert_eq!(objects.snapshot(), before);
    assert_eq!(owner.poll(&pipes, b).unwrap() & 1, 0);
    owner.sendmsg(&mut pipes, a, b"plain", &[]).unwrap();
    owner.sendmsg(&mut pipes, a, b"one", &[w]).unwrap();
    owner.sendmsg(&mut pipes, a, b"after", &[]).unwrap();
    let pending = objects.snapshot();
    assert_eq!(
        owner.sendmsg(&mut pipes, a, b"two", &[w]),
        Err(Errno::Again)
    );
    let mut scratch = [0; 32];
    assert_eq!(
        owner.recvmsg(&mut pipes, b, &mut scratch, 8, false, |data, fds, trunc| {
            assert_eq!(data, b"plain");
            assert!(fds.is_empty());
            assert!(!trunc);
            Ok(())
        }),
        Ok(5)
    );
    assert_eq!(
        owner.recvmsg(&mut pipes, b, &mut scratch, 8, false, |data, fds, _| {
            assert_eq!(data, b"one");
            assert_eq!(fds, &[4]);
            Err(Errno::Fault)
        }),
        Err(Errno::Fault)
    );
    assert_eq!(owner.identity(4), Err(Errno::Badf));
    assert_eq!(objects.snapshot(), pending);
    assert_eq!(
        owner.recvmsg(
            &mut pipes,
            b,
            &mut scratch[..1],
            8,
            false,
            |data, fds, _| {
                assert_eq!(data, b"o");
                assert_eq!(fds, &[4]);
                Ok(())
            }
        ),
        Ok(1)
    );
    assert_eq!(owner.identity(4), owner.identity(w));
    assert_eq!(
        owner.recvmsg(&mut pipes, b, &mut scratch, 8, false, |data, fds, _| {
            assert_eq!(data, b"neafter");
            assert!(fds.is_empty());
            Ok(())
        }),
        Ok(7)
    );
    assert_eq!(
        owner.recvmsg(&mut pipes, b, &mut scratch, 8, false, |_, _, _| panic!()),
        Err(Errno::Again)
    );
    owner.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
}

#[test]
fn role_fd_limit_truncates_aliases_and_last_close_discards_unread_rights() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut owner = Descriptors::empty(&objects, 1);
    let [a, b] = owner.socketpair(&mut pipes, 0).unwrap();
    let [r, w] = owner.pipe2(&mut pipes, 0).unwrap();
    assert_eq!(owner.restrict_fds(3), Err(Errno::Access));
    let mut peer = owner
        .prepare_child(2, &[mapping(&owner, b, 0)], false)
        .unwrap();
    peer.restrict_fds(3).unwrap();
    peer.restrict_fds(16).unwrap();
    owner.close(&mut pipes, b).unwrap();
    owner.sendmsg(&mut pipes, a, b"x", &[r, r, r, w]).unwrap();
    assert_eq!(
        peer.recvmsg(&mut pipes, 0, &mut [0; 1], 8, false, |_, fds, trunc| {
            assert_eq!(fds, &[1, 2]);
            assert!(trunc);
            Ok(())
        }),
        Ok(1)
    );
    assert_eq!(peer.dup(0, 0, false), Err(Errno::Mfile));
    assert_eq!(peer.identity(3), Err(Errno::Badf));
    assert_eq!(objects.snapshot().inflight_references, 0);
    owner.sendmsg(&mut pipes, a, b"y", &[r, w]).unwrap();
    owner.close(&mut pipes, r).unwrap();
    owner.close(&mut pipes, w).unwrap();
    assert_eq!(objects.snapshot().inflight_references, 2);
    peer.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().inflight_references, 0);
    assert_eq!(owner.sendmsg(&mut pipes, a, b"z", &[]), Err(Errno::Pipe));
    owner.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
}

#[test]
fn ipc_and_descriptor_quotas_fail_before_publication_and_generation_reuse() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    pipes.set_boot_limit(3).unwrap();
    let mut owner = Descriptors::empty(&objects, 1);
    let [a, b] = owner.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    let stale = mapping(&owner, a, a);
    let before = objects.snapshot();
    assert_eq!(owner.socketpair(&mut pipes, 0), Err(Errno::Nospc));
    assert_eq!(objects.snapshot(), before);
    owner.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
    owner.restrict_fds(3).unwrap();
    assert_eq!(owner.socketpair(&mut pipes, 0), Ok([a, b]));
    assert_eq!(owner.socketpair(&mut pipes, 0), Err(Errno::Mfile));
    assert!(matches!(
        owner.prepare_child(2, &[stale], true),
        Err(Errno::Badf)
    ));
    assert_eq!(owner.poll(&pipes, b).unwrap() & 1, 0);
    owner.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
}

#[test]
fn ring_wrap_full_pressure_and_rx_without_control_do_not_leak() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut owner = Descriptors::empty(&objects, 1);
    let [a, b] = owner.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    let [r, w] = owner.pipe2(&mut pipes, 0).unwrap();
    let mut bytes = [9; CAPACITY];
    owner.sendmsg(&mut pipes, a, &bytes, &[]).unwrap();
    assert_eq!(owner.poll(&pipes, a).unwrap() & 4, 0);
    assert_eq!(
        owner.sendmsg(&mut pipes, a, b"blocked", &[w]),
        Err(Errno::Again)
    );
    assert_eq!(objects.snapshot().inflight_messages, 0);
    owner
        .recvmsg(
            &mut pipes,
            b,
            &mut bytes[..CAPACITY - 2],
            0,
            false,
            |_, _, _| Ok(()),
        )
        .unwrap();
    owner.sendmsg(&mut pipes, a, b"new", &[]).unwrap();
    owner
        .recvmsg(&mut pipes, b, &mut bytes, 0, false, |data, _, _| {
            assert_eq!(data, b"\x09\x09new");
            Ok(())
        })
        .unwrap();
    owner.sendmsg(&mut pipes, a, b"last", &[w]).unwrap();
    owner.close(&mut pipes, w).unwrap();
    owner.close(&mut pipes, a).unwrap();
    assert_eq!(owner.poll(&pipes, r).unwrap() & 0x10, 0);
    owner
        .recvmsg(&mut pipes, b, &mut bytes, 0, false, |data, fds, trunc| {
            assert_eq!(data, b"last");
            assert!(fds.is_empty());
            assert!(trunc);
            Ok(())
        })
        .unwrap();
    assert_eq!(owner.poll(&pipes, r).unwrap() & 0x10, 0x10);
    owner.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
}

#[test]
fn signed_page_requires_the_transferred_description_and_a_matching_receiver() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut browser = Descriptors::empty(&objects, 11);
    browser.install_group_page(4, 99).unwrap();
    let [read, write] = browser.pipe2(&mut pipes, 0).unwrap();
    let [local, remote] = browser.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    let original = browser.identity(4).unwrap();
    assert_eq!(browser.shared_page(4), Ok((11, 99)));
    assert!(matches!(
        browser.prepare_child(12, &[mapping(&browser, 4, 4)], false),
        Err(Errno::Access)
    ));
    assert_eq!(
        browser.sendmsg(&mut pipes, local, b"c", &[4, 4]),
        Err(Errno::Access)
    );
    assert_eq!(browser.sendmsg(&mut pipes, local, b"c", &[write, 4]), Ok(1));
    browser.close(&mut pipes, write).unwrap();
    browser.close(&mut pipes, 4).unwrap();
    assert_eq!(browser.dup(read, 4, false), Ok(4));
    assert_eq!(browser.shared_page(4), Err(Errno::Badf));
    let mut zygote = browser
        .prepare_child(12, &[mapping(&browser, remote, 7)], false)
        .unwrap();
    let mut scratch = [0; 1];
    assert_eq!(
        zygote.recvmsg(&mut pipes, 7, &mut scratch, 2, true, |_, _, _| panic!()),
        Err(Errno::Access)
    );
    let mut renderer = zygote
        .prepare_child(13, &[mapping(&zygote, 7, 7)], true)
        .unwrap();
    assert_eq!(renderer.authorize_page_receiver(11, 98), Err(Errno::Access));
    assert_eq!(renderer.authorize_page_receiver(12, 99), Err(Errno::Access));
    assert_eq!(renderer.authorize_page_receiver(11, 99), Ok(true));
    assert_eq!(renderer.shared_page(1), Err(Errno::Badf));
    assert_eq!(
        renderer.recvmsg(&mut pipes, 7, &mut scratch, 2, true, |_, _, _| Err(
            Errno::Fault
        )),
        Err(Errno::Fault)
    );
    assert_eq!(renderer.queued_rights(), 2);
    assert_eq!(
        renderer.recvmsg(
            &mut pipes,
            7,
            &mut scratch,
            2,
            true,
            |bytes, fds, truncated| {
                assert_eq!(bytes, b"c");
                assert_eq!(fds, &[0, 1]);
                assert!(!truncated);
                Ok(())
            }
        ),
        Ok(1)
    );
    assert_eq!(renderer.identity(1), Ok(original));
    assert_eq!(renderer.shared_page(1), Ok((11, 99)));
    assert_eq!(renderer.close_on_exec(1), Ok(true));
    assert_eq!(
        renderer.sendmsg(&mut pipes, 7, b"r", &[1]),
        Err(Errno::Access)
    );
    assert_eq!(renderer.dup(1, 2, true), Ok(2));
    renderer.close(&mut pipes, 1).unwrap();
    assert_eq!(renderer.shared_page(1), Err(Errno::Badf));
    assert_eq!(renderer.shared_page(2), Ok((11, 99)));
    renderer.close_all(&mut pipes).unwrap();
    zygote.close_all(&mut pipes).unwrap();
    browser.close_all(&mut pipes).unwrap();
    drained(&objects, &pipes);
}

#[test]
fn queued_group_page_retires_on_truncation_or_unread_socket_close() {
    for truncate in [false, true] {
        let objects = OpenDescriptions::new();
        let mut pipes = Pipes::new();
        let mut browser = Descriptors::empty(&objects, 11);
        browser.install_group_page(4, 7).unwrap();
        let [local, remote] = browser.socketpair(&mut pipes, O_NONBLOCK).unwrap();
        let mut target = browser
            .prepare_child(15, &[mapping(&browser, remote, 3)], false)
            .unwrap();
        browser.close(&mut pipes, remote).unwrap();
        assert_eq!(browser.sendmsg(&mut pipes, local, b"x", &[4]), Ok(1));
        browser.close_all(&mut pipes).unwrap();
        if truncate {
            assert_eq!(target.authorize_page_receiver(11, 7), Ok(true));
            assert_eq!(
                target.recvmsg(&mut pipes, 3, &mut [0], 0, true, |_, fds, truncated| {
                    assert!(fds.is_empty() && truncated);
                    Ok(())
                }),
                Ok(1)
            );
        }
        target.close_all(&mut pipes).unwrap();
        drained(&objects, &pipes);
    }
}

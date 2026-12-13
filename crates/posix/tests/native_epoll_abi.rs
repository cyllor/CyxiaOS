#![cfg(feature = "native-ipc-trial")]

use cyxia_posix::epoll::{EDGE, HUP, IN, ONESHOT, RDHUP};
use cyxia_posix::native_process::{Descriptors, Mapping, epoll::Epoll, ipc::UserMemory};
use cyxia_posix::pipe::Pipes;
use cyxia_posix::{Errno, O_CLOEXEC, O_NONBLOCK, OpenDescriptions};
use std::cell::{Cell, RefCell};

struct Memory {
    bytes: RefCell<[u8; 4096]>,
    fail_write: Cell<bool>,
}

impl Memory {
    fn new() -> Self {
        Self {
            bytes: RefCell::new([0; 4096]),
            fail_write: Cell::new(false),
        }
    }
    fn range(address: u64, len: usize) -> Result<std::ops::Range<usize>, Errno> {
        let end = address.checked_add(len as u64).ok_or(Errno::Fault)?;
        if address == 0 || end > 4096 {
            return Err(Errno::Fault);
        }
        Ok(address as usize..end as usize)
    }

    fn event(&self, address: u64, events: u32, data: u64) {
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&events.to_le_bytes());
        bytes[4..8].fill(0xa5); // Caller padding is not a field or authority.
        bytes[8..].copy_from_slice(&data.to_le_bytes());
        self.write(address, &bytes).unwrap();
    }

    fn received(&self, address: u64) -> (u32, u64) {
        let mut bytes = [0u8; 16];
        self.read(address, &mut bytes).unwrap();
        assert_eq!(&bytes[4..8], &[0; 4]);
        (
            u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..].try_into().unwrap()),
        )
    }
}

impl UserMemory for Memory {
    fn read(&self, address: u64, bytes: &mut [u8]) -> Result<(), Errno> {
        bytes.copy_from_slice(&self.bytes.borrow()[Self::range(address, bytes.len())?]);
        Ok(())
    }
    fn writable(&self, address: u64, count: usize) -> Result<(), Errno> {
        Self::range(address, count).map(|_| ())
    }
    fn write(&self, address: u64, bytes: &[u8]) -> Result<(), Errno> {
        if self.fail_write.get() {
            return Err(Errno::Fault);
        }
        self.bytes.borrow_mut()[Self::range(address, bytes.len())?].copy_from_slice(bytes);
        Ok(())
    }
}

fn regs(nr: u64, args: &[u64]) -> [u64; 31] {
    let mut regs = [0; 31];
    regs[..args.len()].copy_from_slice(args);
    regs[8] = nr;
    regs
}

fn create(fds: &mut Descriptors<'_>, pipes: &mut Pipes, memory: &Memory, flags: u32) -> i32 {
    fds.local_ipc(pipes, memory, &regs(20, &[flags.into()]))
        .unwrap() as i32
}

fn ctl(
    fds: &mut Descriptors<'_>,
    pipes: &mut Pipes,
    memory: &Memory,
    epfd: i32,
    op: u64,
    fd: i32,
    events: u32,
    data: u64,
) -> Result<i64, Errno> {
    memory.event(32, events, data);
    fds.local_ipc(pipes, memory, &regs(21, &[epfd as u64, op, fd as u64, 32]))
}

fn wait_now(
    fds: &mut Descriptors<'_>,
    pipes: &mut Pipes,
    memory: &Memory,
    epfd: i32,
    maximum: u64,
) -> Result<i64, Errno> {
    fds.local_ipc(pipes, memory, &regs(22, &[epfd as u64, 128, maximum, 0]))
}

fn clean(fds: &mut Descriptors<'_>, pipes: &mut Pipes, objects: &OpenDescriptions) {
    fds.close_all(pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
    assert_eq!(objects.snapshot().live, 0);
    assert_eq!(objects.snapshot().epolls, 0);
    assert_eq!(objects.snapshot().watches, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

#[test]
fn native_epoll_create_empty_wait_and_final_close_use_the_existing_pool() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let ep = fds
        .local_ipc(&mut pipes, &memory, &regs(20, &[O_CLOEXEC.into()]))
        .unwrap();
    assert_eq!(fds.close_on_exec(ep as i32), Ok(true));
    assert_eq!(objects.snapshot().epolls, 1);
    assert_eq!(
        fds.local_ipc(&mut pipes, &memory, &regs(22, &[ep as u64, 128, 1, 0])),
        Ok(0)
    );
    fds.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().epolls, 0);
    assert_eq!(objects.snapshot().live, 0);
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn level_delivery_preserves_aarch64_event_stride_and_full_width_data() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r, w] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    let data = 0x1234_5678_9abc_def0;
    assert_eq!(
        ctl(&mut fds, &mut pipes, &memory, ep, 1, r, IN, data),
        Ok(0)
    );
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    fds.write(&mut pipes, w, b"ab", 2).unwrap();
    for _ in 0..3 {
        assert_eq!(fds.poll(&pipes, ep), Ok(1));
        assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
        assert_eq!(memory.received(128), (IN, data));
    }
    let mut bytes = [0; 2];
    assert_eq!(fds.read(&mut pipes, r, &mut bytes), Ok(2));
    assert_eq!(bytes, *b"ab");
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    clean(&mut fds, &mut pipes, &objects);
}

#[test]
fn edge_observes_pipe_lease_drain_and_refill_between_waits() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r, w] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    ctl(&mut fds, &mut pipes, &memory, ep, 1, r, IN | EDGE, 7).unwrap();
    let mut read = fds.lease_pipe(r, false).unwrap();
    let mut write = fds.lease_pipe(w, true).unwrap();
    assert_eq!(write.write(&mut pipes, b"a", 1), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    assert_eq!(read.read(&mut pipes, &mut [0; 1]), Ok(1));
    assert_eq!(write.write(&mut pipes, b"b", 1), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    // The original read lease keeps its OFD/watch live after numeric close.
    fds.close(&mut pipes, r).unwrap();
    assert_eq!(objects.snapshot().watches, 1);
    read.finish(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().watches, 0);
    write.finish(&mut pipes).unwrap();
    clean(&mut fds, &mut pipes, &objects);
}

#[test]
fn stream_edges_follow_real_data_changes_and_peer_shutdown() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [a, b] = fds.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    ctl(
        &mut fds,
        &mut pipes,
        &memory,
        ep,
        1,
        b,
        IN | RDHUP | EDGE,
        8,
    )
    .unwrap();
    assert_eq!(fds.sendmsg(&mut pipes, a, b"a", &[]), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    let mut bytes = [0; 1];
    assert_eq!(
        fds.recvmsg(&mut pipes, b, &mut bytes, 0, false, |_, _, _| Ok(())),
        Ok(1)
    );
    fds.sendmsg(&mut pipes, a, b"b", &[]).unwrap();
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    fds.recvmsg(&mut pipes, b, &mut bytes, 0, false, |_, _, _| Ok(()))
        .unwrap();
    fds.close(&mut pipes, a).unwrap();
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(
        memory.received(128).0 & (IN | HUP | RDHUP),
        IN | HUP | RDHUP
    );
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    clean(&mut fds, &mut pipes, &objects);
}

#[test]
fn oneshot_commits_only_after_copyout_and_mod_rearms_the_subscription() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r, w] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    ctl(&mut fds, &mut pipes, &memory, ep, 1, r, IN | ONESHOT, 11).unwrap();
    fds.write(&mut pipes, w, b"x", 1).unwrap();
    let mut wait = Epoll::capture(&fds, &memory, &regs(22, &[ep as u64, 128, 1, 0]), 0).unwrap();
    for _ in 0..3 {
        assert_eq!(wait.ready(&fds, &pipes, 0), Ok(true));
        assert_eq!(fds.poll(&pipes, ep), Ok(1));
    }
    memory.fail_write.set(true);
    assert_eq!(
        wait.publish(&mut fds, &pipes, &memory, 0),
        Err(Errno::Fault)
    );
    assert_eq!(wait.ready(&fds, &pipes, 0), Ok(true));
    memory.fail_write.set(false);
    assert_eq!(wait.publish(&mut fds, &pipes, &memory, 0), Ok(Some(1)));
    wait.finish(&fds).unwrap();
    assert_eq!(memory.received(128), (IN, 11));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    assert_eq!(objects.snapshot().watches, 1);
    let new_data = 0xffff_0000_0000_0012;
    ctl(
        &mut fds,
        &mut pipes,
        &memory,
        ep,
        3,
        r,
        IN | ONESHOT,
        new_data,
    )
    .unwrap();
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(memory.received(128), (IN, new_data));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    clean(&mut fds, &mut pipes, &objects);
}

#[test]
fn closed_epfd_keeps_the_accepted_wait_separate_from_the_reused_descriptor() {
    for replacement_is_epoll in [false, true] {
        let objects = OpenDescriptions::new();
        let mut fds = Descriptors::empty(&objects, 1);
        let mut pipes = Pipes::new();
        let memory = Memory::new();
        let ep = create(&mut fds, &mut pipes, &memory, 0);
        let mut wait =
            Epoll::capture(&fds, &memory, &regs(22, &[ep as u64, 128, 1, u64::MAX]), 1).unwrap();
        let old = fds.identity(ep).unwrap();
        fds.close(&mut pipes, ep).unwrap();
        assert_eq!(wait.ready(&fds, &pipes, 2), Ok(false));
        assert_eq!(objects.snapshot().inflight_references, 1);
        let fresh = if replacement_is_epoll {
            create(&mut fds, &mut pipes, &memory, 0)
        } else {
            fds.pipe2(&mut pipes, 0).unwrap()[0]
        };
        assert_eq!(fresh, ep);
        assert_ne!(fds.identity(fresh).unwrap(), old);
        assert_eq!(wait.ready(&fds, &pipes, 3), Ok(false));
        assert_eq!(wait.publish(&mut fds, &pipes, &memory, 3), Ok(None));
        wait.finish(&fds).unwrap();
        wait.finish(&fds).unwrap();
        assert_eq!(wait.ready(&fds, &pipes, 4), Err(Errno::Badf));
        assert_eq!(objects.snapshot().inflight_references, 0);
        clean(&mut fds, &mut pipes, &objects);
    }
}

#[test]
fn absolute_deadline_and_readiness_race_do_not_restart_a_wait() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r, w] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    ctl(&mut fds, &mut pipes, &memory, ep, 1, r, IN, 44).unwrap();
    let mut wait = Epoll::capture(
        &fds,
        &memory,
        &regs(22, &[ep as u64, 128, 1, 5]),
        10_000_000,
    )
    .unwrap();
    for now in [10_000_000, 12_000_000, 14_999_999] {
        assert_eq!(wait.ready(&fds, &pipes, now), Ok(false));
        assert_eq!(wait.publish(&mut fds, &pipes, &memory, now), Ok(None));
    }
    assert_eq!(wait.ready(&fds, &pipes, 15_000_000), Ok(true));
    assert_eq!(
        wait.publish(&mut fds, &pipes, &memory, 15_000_000),
        Ok(Some(0))
    );
    wait.finish(&fds).unwrap();
    for negative in [u64::from(u32::MAX), u64::MAX] {
        let mut wait =
            Epoll::capture(&fds, &memory, &regs(22, &[ep as u64, 128, 1, negative]), 1).unwrap();
        assert_eq!(wait.ready(&fds, &pipes, u64::MAX), Ok(false));
        // Event arrives after capture, before a scheduler enrollment attempt.
        fds.write(&mut pipes, w, b"x", 1).unwrap();
        assert_eq!(wait.ready(&fds, &pipes, 2), Ok(true));
        assert_eq!(wait.publish(&mut fds, &pipes, &memory, 2), Ok(Some(1)));
        wait.finish(&fds).unwrap();
        fds.read(&mut pipes, r, &mut [0; 1]).unwrap();
    }
    assert!(matches!(
        Epoll::capture(&fds, &memory, &regs(22, &[ep as u64, 128, 1, 1]), u64::MAX),
        Err(Errno::Inval)
    ));
    clean(&mut fds, &mut pipes, &objects);
}

#[test]
fn invalid_arguments_and_del_do_not_consume_a_live_interest() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r, w] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    ctl(&mut fds, &mut pipes, &memory, ep, 1, r, IN | ONESHOT, 19).unwrap();
    fds.write(&mut pipes, w, b"x", 1).unwrap();
    let before = objects.snapshot();
    for (args, error) in [
        ([ep as u64, 128, 0, 0, 0, 8], Errno::Inval),
        ([ep as u64, 128, 17, 0, 0, 8], Errno::Inval),
        ([ep as u64, 0, 1, 0, 0, 8], Errno::Fault),
        ([ep as u64, u64::MAX, 1, 0, 0, 8], Errno::Fault),
        ([ep as u64, 128, 1, 0, 32, 8], Errno::Opnotsupp),
    ] {
        assert_eq!(
            fds.local_ipc(&mut pipes, &memory, &regs(22, &args)),
            Err(error)
        );
    }
    for op in [0, 4, u64::MAX] {
        assert_eq!(
            fds.local_ipc(
                &mut pipes,
                &memory,
                &regs(21, &[ep as u64, op, r as u64, 0])
            ),
            Err(Errno::Inval)
        );
    }
    assert_eq!(
        fds.local_ipc(&mut pipes, &memory, &regs(21, &[ep as u64, 3, r as u64, 0])),
        Err(Errno::Fault)
    );
    assert_eq!(objects.snapshot(), before);
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    // DEL does not read its intentionally invalid event pointer.
    assert_eq!(
        fds.local_ipc(
            &mut pipes,
            &memory,
            &regs(21, &[ep as u64, 2, r as u64, u64::MAX])
        ),
        Ok(0)
    );
    assert_eq!(objects.snapshot().watches, 0);
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(0));
    assert_eq!(
        fds.local_ipc(&mut pipes, &memory, &regs(20, &[1])),
        Err(Errno::Inval)
    );
    clean(&mut fds, &mut pipes, &objects);
}

#[test]
fn inherited_interests_keep_original_backends_and_exec_closes_only_cloexec() {
    let objects = OpenDescriptions::new();
    let mut parent = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r, w] = parent.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut parent, &mut pipes, &memory, 0);
    let cloexec = create(&mut parent, &mut pipes, &memory, O_CLOEXEC);
    ctl(&mut parent, &mut pipes, &memory, ep, 1, r, IN | EDGE, 55).unwrap();
    let mut old_wait = Epoll::capture(
        &parent,
        &memory,
        &regs(22, &[ep as u64, 128, 1, u64::MAX]),
        1,
    )
    .unwrap();
    let maps: Vec<Mapping> = [r, ep, cloexec]
        .iter()
        .map(|&fd| Mapping {
            source: fd,
            destination: fd,
            description: parent.identity(fd).unwrap(),
        })
        .collect();
    let mut child = parent.prepare_child(2, &maps, true).unwrap();
    assert_eq!(old_wait.ready(&child, &pipes, 2), Err(Errno::Access));
    parent.close(&mut pipes, r).unwrap();
    parent.close(&mut pipes, ep).unwrap();
    parent.close(&mut pipes, cloexec).unwrap();
    // Observers resolve weak OFDs, even though the registering names are gone.
    parent.write(&mut pipes, w, b"x", 1).unwrap();
    assert_eq!(wait_now(&mut child, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(memory.received(128), (IN, 55));
    let mut exec = child.prepare_exec().unwrap();
    assert_eq!(exec.identity(cloexec), Err(Errno::Badf));
    assert_eq!(exec.identity(ep), child.identity(ep));
    child.close_all(&mut pipes).unwrap();
    exec.read(&mut pipes, r, &mut [0; 1]).unwrap();
    parent.write(&mut pipes, w, b"y", 1).unwrap();
    assert_eq!(wait_now(&mut exec, &mut pipes, &memory, ep, 1), Ok(1));
    exec.close_all(&mut pipes).unwrap();
    old_wait.finish(&parent).unwrap();
    clean(&mut parent, &mut pipes, &objects);
}

#[test]
fn failed_prefix_copy_preserves_fairness_and_all_other_ready_candidates() {
    let objects = OpenDescriptions::new();
    let mut fds = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [r0, w0] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let [r1, w1] = fds.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    let ep = create(&mut fds, &mut pipes, &memory, 0);
    ctl(&mut fds, &mut pipes, &memory, ep, 1, r0, IN | ONESHOT, 60).unwrap();
    ctl(&mut fds, &mut pipes, &memory, ep, 1, r1, IN | ONESHOT, 61).unwrap();
    fds.write(&mut pipes, w0, b"a", 1).unwrap();
    fds.write(&mut pipes, w1, b"b", 1).unwrap();
    memory.fail_write.set(true);
    assert_eq!(
        wait_now(&mut fds, &mut pipes, &memory, ep, 1),
        Err(Errno::Fault)
    );
    memory.fail_write.set(false);
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(memory.received(128), (IN, 60));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 1), Ok(1));
    assert_eq!(memory.received(128), (IN, 61));
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 2), Ok(0));
    for (fd, data) in [(r0, 70), (r1, 71)] {
        ctl(&mut fds, &mut pipes, &memory, ep, 3, fd, IN | ONESHOT, data).unwrap();
    }
    assert_eq!(wait_now(&mut fds, &mut pipes, &memory, ep, 2), Ok(2));
    assert_eq!(memory.received(128), (IN, 70));
    assert_eq!(memory.received(144), (IN, 71));
    clean(&mut fds, &mut pipes, &objects);
}

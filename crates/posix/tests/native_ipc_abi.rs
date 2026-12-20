#![cfg(feature = "native-ipc-trial")]

use cyxia_posix::native_process::{Descriptors, ipc::UserMemory};
use cyxia_posix::pipe::Pipes;
use cyxia_posix::{Errno, O_CLOEXEC, O_NONBLOCK, OpenDescriptions};
use std::cell::{Cell, RefCell};
use std::ops::Range;

struct Memory {
    bytes: RefCell<[u8; 4096]>,
    fail_write: Cell<Option<(u64, Errno)>>,
}

impl Memory {
    fn new() -> Self {
        Self {
            bytes: RefCell::new([0; 4096]),
            fail_write: Cell::new(None),
        }
    }
    fn range(address: u64, length: usize) -> Result<Range<usize>, Errno> {
        let end = address.checked_add(length as u64).ok_or(Errno::Fault)?;
        if address == 0 || end > 4096 {
            return Err(Errno::Fault);
        }
        Ok(address as usize..end as usize)
    }
    fn set(&self, address: u64, value: u64) {
        self.write(address, &value.to_le_bytes()).unwrap();
    }
    fn get(&self, address: u64) -> u64 {
        let mut bytes = [0; 8];
        self.read(address, &mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    }
    fn vector_pair(&self, first: u64, second: u64) {
        self.set(116, 200);
        self.set(124, 2);
        self.set(200, first);
        self.set(208, 2);
        self.set(216, second);
        self.set(224, 3);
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
        if let Some((_, error)) = self.fail_write.get().filter(|(at, _)| *at == address) {
            return Err(error);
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

#[test]
fn copyout_abort_does_not_publish_a_half_pair_or_lose_a_right() {
    let objects = OpenDescriptions::new();
    let mut descriptors = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let pair = regs(199, &[1, u64::from(1 | O_CLOEXEC | O_NONBLOCK), 0, 24]);
    memory.fail_write.set(Some((24, Errno::Fault)));
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &pair),
        Err(Errno::Fault)
    );
    assert_eq!(pipes.free(), pipes.capacity());
    assert_eq!(objects.snapshot().live, 0);
    memory.fail_write.set(None);
    assert_eq!(descriptors.local_ipc(&mut pipes, &memory, &pair), Ok(0));
    assert_eq!(memory.get(24), 1 << 32);
    assert_eq!(descriptors.close_on_exec(0), Ok(true));
    let [_, w] = descriptors.pipe2(&mut pipes, 0).unwrap();
    memory.vector_pair(256, 272);
    memory.write(256, b"ab").unwrap();
    memory.write(272, b"cde").unwrap();
    memory.set(132, 320);
    memory.set(140, 24);
    memory.set(320, 20);
    memory.set(328, (1 << 32) | 1);
    memory.set(336, w as u64);
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &regs(211, &[0, 100, 0x4000])),
        Ok(5)
    );
    let identity = descriptors.identity(w).unwrap();
    descriptors.close(&mut pipes, w).unwrap();
    memory.vector_pair(400, 416);
    memory.set(132, 512);
    let recv = regs(212, &[1, 100, 0x40000000]);
    // Even an EAGAIN after writing the payload or control must leave the
    // message and its ticket available for a fresh userspace recvmsg.
    let before = objects.snapshot();
    for (at, error) in [
        (512, Errno::Fault),
        (512, Errno::Again),
        (140, Errno::Again),
    ] {
        memory.fail_write.set(Some((at, error)));
        assert_eq!(
            descriptors.local_ipc(&mut pipes, &memory, &recv),
            Err(error)
        );
        assert_eq!(&memory.bytes.borrow()[400..402], b"ab");
        assert_eq!(objects.snapshot(), before);
        assert_eq!(descriptors.queued_rights(), 1);
        assert_eq!(descriptors.identity(w), Err(Errno::Badf));
    }
    memory.fail_write.set(None);
    assert_eq!(descriptors.local_ipc(&mut pipes, &memory, &recv), Ok(5));
    assert_eq!(&memory.bytes.borrow()[400..402], b"ab");
    assert_eq!(&memory.bytes.borrow()[416..419], b"cde");
    assert_eq!(memory.get(512), 20);
    assert_eq!(memory.get(520), (1 << 32) | 1);
    assert_eq!(memory.get(528), w as u64);
    assert_eq!(memory.get(140), 24);
    assert_eq!(memory.get(148), 0);
    assert_eq!(descriptors.identity(w), Ok(identity));
    assert_eq!(descriptors.close_on_exec(w), Ok(true));
    assert_eq!(descriptors.queued_rights(), 0);
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &recv),
        Err(Errno::Again)
    );
    descriptors.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
    assert_eq!(pipes.free(), pipes.capacity());
}

#[test]
fn reject_invalid_control_vectors_and_modes_before_sending() {
    let objects = OpenDescriptions::new();
    let mut descriptors = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    for (args, error) in [
        ([2, 1, 0, 16], Errno::Afnotsupport),
        ([1, 2, 0, 16], Errno::Protonosupport),
        ([1, 1, 6, 16], Errno::Protonosupport),
        ([1, 1, 0, u64::MAX], Errno::Fault),
    ] {
        assert_eq!(
            descriptors.local_ipc(&mut pipes, &memory, &regs(199, &args)),
            Err(error)
        );
    }
    assert_eq!(pipes.free(), pipes.capacity());
    descriptors.socketpair(&mut pipes, 0).unwrap();
    memory.vector_pair(256, 272);
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &regs(211, &[0, 100, 0])),
        Err(Errno::Opnotsupp)
    );
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &regs(212, &[1, 100, 0x42])),
        Err(Errno::Opnotsupp)
    );
    let send = regs(211, &[0, 100, 0x40]);
    let before = objects.snapshot();
    for (address, invalid, error) in [
        (100, 1, Errno::Opnotsupp),
        (124, 5, Errno::Inval),
        (216, u64::MAX, Errno::Fault),
        (140, 193, Errno::Inval),
        (140, 24, Errno::Fault),
    ] {
        let old = memory.get(address);
        memory.set(address, invalid);
        assert_eq!(
            descriptors.local_ipc(&mut pipes, &memory, &send),
            Err(error)
        );
        memory.set(address, old);
    }
    memory.set(132, 320);
    memory.set(140, 24);
    memory.set(320, 17);
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &send),
        Err(Errno::Inval)
    );
    assert_eq!(objects.snapshot(), before);
    assert_eq!(descriptors.poll(&pipes, 1).unwrap() & 1, 0);
    descriptors.close_all(&mut pipes).unwrap();
}

#[test]
fn ppoll_read_write_ready_masks_and_ctrunc() {
    let objects = OpenDescriptions::new();
    let mut descriptors = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    descriptors.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    memory.set(64, (1 << 32) | 1);
    memory.set(72, 99);
    memory.set(80, u64::MAX);
    let poll = regs(73, &[64, 3, 88, 0, 8]);
    assert_eq!(descriptors.local_ipc(&mut pipes, &memory, &poll), Ok(1));
    assert_eq!(memory.get(64) >> 48, 0);
    assert_eq!(memory.get(72) >> 48, 0x20);
    assert_eq!(memory.get(80) >> 48, 0);
    memory.set(88, 1);
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &poll),
        Err(Errno::Opnotsupp)
    );
    memory.set(88, 0);
    memory.write(512, b"bytes").unwrap();
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &regs(64, &[0, 512, 5])),
        Ok(5)
    );
    assert_eq!(descriptors.local_ipc(&mut pipes, &memory, &poll), Ok(2));
    assert_eq!(memory.get(64) >> 48, 1);
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &regs(63, &[1, 560, 5])),
        Ok(5)
    );
    assert_eq!(&memory.bytes.borrow()[560..565], b"bytes");
    memory.vector_pair(256, 272);
    let [r, _] = descriptors.pipe2(&mut pipes, 0).unwrap();
    descriptors.sendmsg(&mut pipes, 0, b"data", &[r]).unwrap();
    assert_eq!(
        descriptors.local_ipc(&mut pipes, &memory, &regs(212, &[1, 100, 0])),
        Ok(4)
    );
    assert_eq!(memory.get(140), 0);
    assert_eq!(memory.get(148), 8);
    assert_eq!(descriptors.queued_rights(), 0);
    descriptors.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn receiving_a_protected_page_checks_role_before_user_memory() {
    let objects = OpenDescriptions::new();
    let mut pipes = Pipes::new();
    let mut owner = Descriptors::empty(&objects, 1);
    let [a, b] = owner.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    owner.install_group_page(4, 99).unwrap();
    let mapping = cyxia_posix::native_process::Mapping {
        source: b,
        destination: b,
        description: owner.identity(b).unwrap(),
    };
    let mut carrier = owner.prepare_child(2, &[mapping], false).unwrap();
    owner.sendmsg(&mut pipes, a, b"x", &[4]).unwrap();
    let before = objects.snapshot();
    let mem = Memory::new();
    // A malformed iov in the unauthorized intermediate process must not
    // be read, even though the incoming message is present and readable.
    assert_eq!(
        carrier.local_ipc(&mut pipes, &mem, &regs(212, &[b as u64, 0, 0x40000000])),
        Err(Errno::Access)
    );
    assert_eq!(before, objects.snapshot());
    let mut renderer = carrier.prepare_child(3, &[mapping], true).unwrap();
    renderer.authorize_page_receiver(1, 99).unwrap();
    assert_eq!(
        renderer.local_ipc(&mut pipes, &mem, &regs(212, &[b as u64, 0, 0x40000000])),
        Err(Errno::Fault)
    );
    assert_eq!(renderer.queued_rights(), 1);
    renderer.close_all(&mut pipes).unwrap();
    carrier.close_all(&mut pipes).unwrap();
    owner.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn parked_ppoll_uses_the_admitted_stream_and_deadline() {
    use cyxia_posix::native_process::ipc::Poll;
    let objects = OpenDescriptions::new();
    let mut browser = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [a, b] = browser.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    let mut sender = browser
        .prepare_child(
            2,
            &[cyxia_posix::native_process::Mapping {
                source: a,
                destination: a,
                description: browser.identity(a).unwrap(),
            }],
            false,
        )
        .unwrap();
    browser.close(&mut pipes, a).unwrap();
    memory.set(64, (1 << 32) | b as u64);
    memory.set(96, 20);
    let calls = regs(73, &[64, 1, 88, 0, 8]);
    let p = Poll::capture(&browser, &memory, &calls, 100).unwrap();
    assert_eq!(p.ready(&browser, &pipes, 119), Ok(false));
    assert_eq!(p.ready(&sender, &pipes, 119), Err(Errno::Access));
    memory.set(64, (4 << 32) | 777);
    memory.set(96, 1);
    assert_eq!(p.publish(&browser, &pipes, &memory, 119), Ok(None));
    assert_eq!(memory.get(64), (4 << 32) | 777);
    assert_eq!(p.ready(&browser, &pipes, 120), Ok(true));
    assert_eq!(p.publish(&browser, &pipes, &memory, 120), Ok(Some(0)));
    assert_eq!(memory.get(64), (4 << 32) | 777);
    memory.set(64, (1 << 32) | b as u64);
    let p = Poll::capture(&browser, &memory, &calls, 200).unwrap();
    assert_eq!(p.ready(&browser, &pipes, 200), Ok(false));
    sender.sendmsg(&mut pipes, a, b"X", &[]).unwrap();
    assert_eq!(p.ready(&browser, &pipes, 200), Ok(true));
    assert_eq!(p.publish(&browser, &pipes, &memory, 200), Ok(Some(1)));
    assert_eq!(memory.get(64) >> 48, 1);
    browser.close(&mut pipes, b).unwrap();
    browser.pipe2(&mut pipes, 0).unwrap();
    assert_eq!(p.publish(&browser, &pipes, &memory, 200), Ok(Some(1)));
    assert_eq!(memory.get(64) >> 48, 0x20);
    browser.close_all(&mut pipes).unwrap();
    sender.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn null_timeout_sleeps_until_hangup_and_invalid_deadlines_never_park() {
    use cyxia_posix::native_process::ipc::Poll;
    let objects = OpenDescriptions::new();
    let mut process = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    let memory = Memory::new();
    let [a, b] = process.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    memory.set(64, (1 << 32) | b as u64);
    let parked = Poll::capture(&process, &memory, &regs(73, &[64, 1, 0, 0, 8]), 1).unwrap();
    assert_eq!(parked.ready(&process, &pipes, u64::MAX), Ok(false));
    process.close(&mut pipes, a).unwrap();
    assert_eq!(parked.ready(&process, &pipes, 3), Ok(true));
    assert_eq!(parked.publish(&process, &pipes, &memory, 3), Ok(Some(1)));
    assert_ne!((memory.get(64) >> 48) & 0x10, 0);
    for (seconds, ns, now) in [(0, 1_000_000_000, 0), (u64::MAX, 0, 0), (0, 1, u64::MAX)] {
        memory.set(88, seconds);
        memory.set(96, ns);
        assert!(matches!(
            Poll::capture(&process, &memory, &regs(73, &[64, 1, 88, 0, 8]), now),
            Err(Errno::Inval)
        ));
    }
    memory.set(96, 10);
    let sleep = Poll::capture(&process, &memory, &regs(73, &[0, 0, 88, 0, 8]), 1).unwrap();
    assert_eq!(sleep.publish(&process, &pipes, &memory, 10), Ok(None));
    assert_eq!(sleep.publish(&process, &pipes, &memory, 11), Ok(Some(0)));
    assert!(matches!(
        Poll::capture(&process, &memory, &regs(73, &[64, 1, 0, 8, 8]), 0),
        Err(Errno::Opnotsupp)
    ));
    process.close_all(&mut pipes).unwrap();
}

#[test]
fn dynamic_file_names_are_skipped_by_socket_pipe_dup_and_rights_commit() {
    let objects = OpenDescriptions::new();
    let mut descriptors = Descriptors::empty(&objects, 1);
    let mut pipes = Pipes::new();
    descriptors.restrict_fds(12).unwrap();
    descriptors.exclude_file_names(0b10111).unwrap(); // stdin/out/err + fd 4
    let [a, b] = descriptors.socketpair(&mut pipes, O_NONBLOCK).unwrap();
    assert_eq!([a, b], [3, 5]);
    assert_eq!(descriptors.exclude_file_names(1 << 3), Err(Errno::Busy));
    let [r, w] = descriptors.pipe2(&mut pipes, O_NONBLOCK).unwrap();
    assert_eq!([r, w], [6, 7]);
    let duplicate = descriptors.dup(r, 0, true).unwrap();
    assert_eq!(duplicate, 8);
    assert_eq!(descriptors.identity(4), Err(Errno::Badf));
    let identity = descriptors.identity(w).unwrap();
    descriptors.sendmsg(&mut pipes, a, b"x", &[w]).unwrap();
    descriptors.close(&mut pipes, w).unwrap();
    descriptors
        .exclude_file_names(0b10111 | (1 << 7) | (1 << 9))
        .unwrap();
    descriptors
        .recvmsg(&mut pipes, b, &mut [0; 1], 1, true, |_, fds, truncated| {
            assert!(!truncated);
            assert_eq!(fds, &[10]);
            Ok(())
        })
        .unwrap();
    assert_eq!(descriptors.identity(10).unwrap(), identity);
    descriptors
        .exclude_file_names(0b10111 | (1 << 7) | (1 << 9) | (1 << 11))
        .unwrap();
    assert_eq!(descriptors.dup(r, 0, false), Err(Errno::Mfile));
    descriptors.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().live, 0);
}

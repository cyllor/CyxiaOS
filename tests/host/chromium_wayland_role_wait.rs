//! Run the production role syscall handlers with a bounded host copy-out
//! buffer. This fixture has no guest memory, VM, or desktop authority.
use super::{CHANNELS, GPU, RENDERER, ROOT, Result, ipc, owner, request};
use cyxia_posix::unix::{Handle, UnixSockets};

#[path = "../../kernel/src/arch/aarch64/smp/browser_start/events.rs"]
mod events;
#[path = "../../kernel/src/arch/aarch64/smp/browser_start/role_syscalls.rs"]
mod role_syscalls;
const FILES: usize = 32;
const URANDOM: usize = FILES;
const EVENT: usize = FILES + 1;
const STREAM: usize = FILES + 3;
fn report(_: &str, _: u64, _: u64, _: u64) {}
mod browser_unix {
    use super::{Result, UnixSockets};
    pub(super) static POOL: std::sync::Mutex<UnixSockets> =
        std::sync::Mutex::new(UnixSockets::new());
    pub(super) fn inspect<T>(f: impl FnOnce(&UnixSockets) -> Result<T>) -> Result<T> {
        f(&POOL.lock().unwrap())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Unused,
    Ready,
    WaitChild(u64, u64),
    Sleep(u64),
    Epoll(u64, u64, u64, u64),
    Dead,
}
struct Thread {
    ticks: u64,
    state: State,
}
#[derive(Clone, Copy)]
struct Fd {
    index: usize,
    pos: u64,
    flags: u64,
}
struct Data {
    owner: owner::Registration,
    threads: [Thread; 2],
    current: usize,
    watches: [Option<events::Watch>; events::LIMIT],
    fd: [Option<Fd>; 16],
    display: [bool; 16],
    descriptions: [u64; 16],
}
impl Data {
    fn new(owner: owner::Registration) -> Self {
        Self {
            owner,
            threads: [
                Thread {
                    ticks: 250,
                    state: State::Ready,
                },
                Thread {
                    ticks: 0,
                    state: State::Unused,
                },
            ],
            current: 0,
            watches: [None; events::LIMIT],
            fd: [None; 16],
            display: [false; 16],
            descriptions: [0; 16],
        }
    }
}
mod timer {
    pub(super) fn ticks() -> u64 {
        100
    }
    pub(super) fn frequency() -> u64 {
        1000
    }
}
mod role_runtime {
    pub(super) fn close(data: &mut super::Data) -> super::Result<()> {
        assert_eq!(data.threads[0].state, super::State::Dead);
        Ok(())
    }
}
#[cfg(feature = "fusion-chromium-internet")]
thread_local! {
    static RETIRED_ROOT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}
struct Vm(u64);
impl Vm {
    #[cfg(feature = "fusion-chromium-internet")]
    fn finish(&self) {
        RETIRED_ROOT.with(|root| assert_eq!(root.replace(Some(self.root())), None));
    }
    fn root(&self) -> u64 {
        self.0
    }
}
struct Slot {
    live: Option<(Data, ())>,
}
struct Staging<'a> {
    vms: &'a mut [Vm],
    slots: &'a mut [Slot],
}
struct Process<'a> {
    p: &'a mut Data,
    vm: &'a Vm,
    child: Option<(&'a Vm, &'a mut Option<Data>, ())>,
    roles: Option<Staging<'a>>,
    ipc: &'a mut ipc::Channels,
    bytes: [u8; 256],
}
impl Process<'_> {
    fn stream_poll(&self, pool: &UnixSockets, fd: u64) -> Result<u16> {
        let h = Handle::from_raw(self.get(fd)?.pos);
        let ready = pool
            .poll(self.p.owner.pid as u32, h)
            .map_err(|e| -(e as i64))?;
        Ok(u16::from(ready.readable) | (u16::from(ready.writable) << 2))
    }
    fn id_at(&self, i: usize) -> u64 {
        self.p.owner.pid + i as u64
    }
    fn get(&self, fd: u64) -> Result<Fd> {
        self.p.fd.get(fd as usize).copied().flatten().ok_or(-9)
    }
    fn free(&self, n: usize) -> Result<usize> {
        (n..self.p.fd.len())
            .find(|&i| self.p.fd[i].is_none() && !self.ipc.exists(i as u64))
            .ok_or(-24)
    }
    fn read(&self, ptr: u64, bytes: &mut [u8]) -> Result<()> {
        let src = self
            .bytes
            .get(ptr as usize..)
            .and_then(|s| s.get(..bytes.len()))
            .ok_or(-14i64)?;
        bytes.copy_from_slice(src);
        Ok(())
    }
    fn write(&mut self, ptr: u64, bytes: &[u8]) -> Result<()> {
        let out = self
            .bytes
            .get_mut(ptr as usize..)
            .and_then(|s| s.get_mut(..bytes.len()))
            .ok_or(-14i64)?;
        out.copy_from_slice(bytes);
        Ok(())
    }
    fn call(&mut self, n: u64, args: &[u64]) -> Result<u64> {
        let mut r = [0; 31];
        r[..args.len()].copy_from_slice(args);
        self.role_syscall(n, &r).unwrap()
    }
}

fn registered(pid: u64, role: u64, args: &[&str]) -> (Data, Data) {
    let (mut parent, message) = request(pid, role, args);
    let plan = parent.exec_plan(ROOT, &message, 0x601).unwrap();
    let mut child = parent.exec_registration(&plan, 8192, 78).unwrap();
    assert!(!parent.direct_child(ROOT, &child, 8192));
    child.mark_installed(&plan).unwrap();
    if role == 2 {
        child.fork_reply(&plan, &mut message.clone()).unwrap();
    }
    parent
        .commit_exec(ROOT, &plan, &mut child, &mut message.clone())
        .unwrap();
    assert!(parent.direct_child(ROOT, &child, 8192));
    assert!(!parent.direct_child(8192, &child, 8192));
    assert!(!parent.direct_child(ROOT, &child, 12288));
    (Data::new(parent), Data::new(child))
}

#[test]
fn wait_observes_only_committed_children_and_never_reaps_on_a_failed_copy() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(0);
    let (mut parent, child) = registered(owner::PID, 4, GPU);
    let mut slots = [Slot {
        live: Some((child, ())),
    }];
    let mut roots = [Vm(8192)];
    let root = Vm(ROOT);
    let id = owner::GRAPHICS;
    let mut proc = Process {
        p: &mut parent,
        vm: &root,
        ipc,
        child: None,
        roles: Some(Staging {
            slots: &mut slots,
            vms: &mut roots,
        }),
        bytes: [0xab; 256],
    };
    assert_eq!(proc.call(129, &[id, 0]), Ok(0));
    assert_eq!(proc.call(129, &[id, 9]), Err(-1));
    assert_eq!(proc.call(129, &[owner::NETWORK, 0]), Err(-3));
    assert_eq!(proc.call(129, &[u64::MAX, 0]), Err(-3));
    assert_eq!(proc.call(260, &[owner::NETWORK, 8, 1]), Err(-10));
    assert_eq!(proc.call(260, &[id, 8, 1]), Ok(0));
    assert_eq!(&proc.bytes[8..12], &[0xab; 4]);
    assert_eq!(proc.call(95, &[1, id, 8, 1]), Err(-22));
    assert_eq!(proc.call(95, &[1, id, 8, 5]), Ok(0));
    assert_eq!(&proc.bytes[8..136], &[0; 128]);
    assert_eq!(proc.call(260, &[u64::MAX, 8, 0]), Ok(0));
    assert_eq!(proc.p.threads[0].state, State::WaitChild(0, u64::MAX));
    assert_eq!(proc.wait_target(0), Ok(None));
    let stage = proc.roles.as_mut().unwrap();
    proc.ipc.select(2);
    proc.ipc.pair(10, 11, false, false).unwrap();
    let mut running = Process {
        p: &mut stage.slots[0].live.as_mut().unwrap().0,
        vm: &stage.vms[0],
        child: None,
        roles: None,
        ipc: proc.ipc,
        bytes: [0; 256],
    };
    assert_eq!(running.call(173, &[]), Ok(owner::PID));
    running.p.fd[4] = Some(Fd {
        index: events::EPOLL,
        pos: 0,
        flags: 2,
    });
    running.write(16, &1u32.to_le_bytes()).unwrap();
    running.control(4, 1, 10, 16).unwrap();
    assert!(running.p.watches[0].is_some());
    running.retire_role(7).unwrap();
    #[cfg(feature = "fusion-chromium-internet")]
    assert_eq!(RETIRED_ROOT.with(|r| r.take()), Some(running.vm.root()));
    assert!(!running.ipc.exists(10));
    assert!(!running.ipc.exists(11));
    assert!(running.p.watches[0].is_none());
    assert_eq!(running.p.owner.mojo_handle(), None);
    assert_eq!(running.retire_role(8), Err(-13));
    proc.ipc.select(0);
    assert_eq!(proc.wait_target(0), Ok(Some(id)));
    assert_eq!(proc.call(260, &[id, 255, 1]), Err(-14));
    assert_eq!(proc.call(95, &[1, id, 8, 0x1000004]), Ok(0));
    for (off, value) in [
        (0, 17u32),
        (8, 1),
        (16, id as u32),
        (20, 1000),
        (24, 7),
        (32, 25),
    ] {
        assert_eq!(&proc.bytes[8 + off..12 + off], &value.to_le_bytes());
    }
    assert_eq!(proc.call(260, &[id, 8, 0]), Ok(id));
    assert_eq!(&proc.bytes[8..12], &0x700u32.to_le_bytes());
    assert_eq!(proc.call(260, &[id, 8, 1]), Err(-10));
    assert_eq!(proc.call(129, &[id, 0]), Err(-3));
    assert_eq!(proc.wait_target(0), Err(-10));
    proc.ipc.finish();
}

#[test]
fn renderer_has_a_zygote_parent_until_the_registered_zygote_exits() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    let (mut zygote, mut renderer) = registered(owner::CHILD, 2, RENDERER);
    let root = Vm(ROOT);
    let child_root = Vm(8192);
    let mut proc = Process {
        p: &mut renderer,
        vm: &child_root,
        ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    proc.ipc.select(4);
    assert_eq!(proc.call(173, &[]), Ok(owner::CHILD));
    assert!(proc.ipc.retire_role(owner::CHILD).is_err());
    let mut parent = Process {
        p: &mut zygote,
        vm: &root,
        ipc: proc.ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    parent.ipc.select(1);
    parent.retire_role(0).unwrap();
    proc.ipc.select(4);
    assert_eq!(proc.call(173, &[]), Ok(1));
    #[cfg(feature = "fusion-chromium-internet")]
    {
        assert_eq!(RETIRED_ROOT.with(|root| root.take()), Some(root.root()));
        proc.retire_role(0).unwrap();
        assert_eq!(proc.retire_role(0), Err(-13));
        assert_eq!(
            RETIRED_ROOT.with(|root| root.take()),
            Some(child_root.root())
        );
    }
    proc.ipc.finish();
}

#[test]
fn gpu_watchdog_stat_observes_the_current_registered_threads_only() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(2);
    let (_, mut gpu) = registered(owner::PID, 4, GPU);
    let root = Vm(8192);
    let mut proc = Process {
        p: &mut gpu,
        vm: &root,
        ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    proc.write(8, b"/proc/\0").unwrap();
    let mut open = [0; 31];
    open[..3].copy_from_slice(&[(-100i64) as u64, 8, 0x84000]);
    assert!(proc.role_syscall(56, &open).is_none());
    let mut query = [0; 4096];
    for (n, v) in [0x4359584f574e5231, 1, 1, 1].into_iter().enumerate() {
        super::put(&mut query, n, v);
    }
    proc.p.owner.handle(8192, &mut query).unwrap();
    super::put(&mut query, 2, 2);
    super::put(&mut query, 3, 2);
    super::put(&mut query, 22, 4);
    proc.p.owner.handle(8192, &mut query).unwrap();
    let fd = proc.call(56, &open).unwrap();
    assert_eq!(proc.call(63, &[fd, 64, 1]), Err(-21));
    proc.write(8, b"self/task/\0").unwrap();
    proc.call(79, &[fd, 8, 64, 0]).unwrap();
    assert_eq!(proc.bytes[84..88], 3u32.to_le_bytes());
    proc.p.threads[1].state = State::Ready;
    proc.call(79, &[fd, 8, 64, 0]).unwrap();
    assert_eq!(proc.bytes[84..88], 4u32.to_le_bytes());
    proc.write(8, b"self/task/385/\0").unwrap();
    proc.call(79, &[fd, 8, 64, 0]).unwrap();
    proc.p.threads[1].state = State::Dead;
    assert_eq!(proc.call(79, &[fd, 8, 64, 0]), Err(-2));
    for path in [
        b"self/task/258/\0".as_slice(),
        b"self/task/../\0",
        b"self/task/0384/\0",
        b"1/task/1/\0",
    ] {
        proc.write(8, path).unwrap();
        assert_eq!(proc.call(79, &[fd, 8, 64, 0]), Err(-2));
    }
    proc.ipc.pair(7, 8, false, false).unwrap();
    proc.call(80, &[7, 64]).unwrap();
    let inode = proc.bytes[72..80].to_vec();
    assert_eq!(proc.bytes[80..84], 0o10600u32.to_le_bytes());
    proc.call(80, &[8, 64]).unwrap();
    assert_eq!(&proc.bytes[72..80], inode);
    proc.ipc.finish();
}

#[test]
fn cpu_clock_and_sleep_observe_the_present_thread_and_rounded_deadline() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(2);
    let (_, mut gpu) = registered(owner::PID, 4, GPU);
    let root = Vm(8192);
    let mut proc = Process {
        p: &mut gpu,
        vm: &root,
        ipc,
        child: None,
        roles: None,
        bytes: [0xab; 256],
    };
    assert_eq!(proc.call(123, &[0, 4096, 16]), Ok(8));
    assert_eq!(&proc.bytes[16..24], &1u64.to_le_bytes());
    assert_eq!(proc.bytes[24], 0xab);
    assert_eq!(proc.call(123, &[0, 7, 16]), Err(-22));
    assert_eq!(proc.call(123, &[0, 9, 16]), Err(-22));
    assert_eq!(proc.call(123, &[owner::PID, 8, 16]), Err(-3));
    assert_eq!(proc.call(123, &[owner::GRAPHICS, 8, 255]), Err(-14));
    let tid = owner::GRAPHICS + 1;
    assert_eq!(proc.call(123, &[tid, 8, 16]), Err(-3));
    proc.p.threads[1].state = State::Ready;
    assert_eq!(proc.call(123, &[tid, 8, 16]), Ok(8));
    proc.p.threads[1].state = State::Dead;
    assert_eq!(proc.call(123, &[tid, 8, 16]), Err(-3));
    for n in [148, 150] {
        assert_eq!(proc.call(n, &[16, 24, 32]), Ok(0));
        for p in [16, 24, 32] {
            assert_eq!(&proc.bytes[p..p + 4], &owner::USER.to_le_bytes());
        }
        assert_eq!(proc.call(n, &[16, 24, 254]), Err(-14));
    }
    assert_eq!(proc.call(114, &[1, 16]), Ok(0));
    assert_eq!(&proc.bytes[16..24], &0u64.to_le_bytes());
    assert_eq!(&proc.bytes[24..32], &1_000_000u64.to_le_bytes());
    assert_eq!(proc.call(114, &[0, 16]), Ok(0));
    assert_eq!(&proc.bytes[16..24], &1u64.to_le_bytes());
    assert_eq!(&proc.bytes[24..32], &0u64.to_le_bytes());
    assert_eq!(proc.call(114, &[6, 16]), Ok(0));
    assert_eq!(&proc.bytes[16..24], &0u64.to_le_bytes());
    assert_eq!(&proc.bytes[24..32], &1_000_000u64.to_le_bytes());
    assert_eq!(proc.call(114, &[17, 16]), Err(-22));
    assert_eq!(proc.call(115, &[0, 0, 0]), Err(-14));
    assert_eq!(proc.call(115, &[3, 0, 16]), Err(-22));
    assert_eq!(proc.call(115, &[1, 2, 16]), Err(-22));
    proc.write(16, &[0; 16]).unwrap();
    assert_eq!(proc.call(101, &[16]), Ok(0));
    assert_eq!(proc.p.threads[0].state, State::Ready);
    proc.write(24, &1_000_000_000u64.to_le_bytes()).unwrap();
    assert_eq!(proc.call(115, &[0, 0, 16]), Err(-22));
    proc.write(24, &1_000_001u64.to_le_bytes()).unwrap();
    assert_eq!(proc.call(115, &[0, 0, 16]), Ok(0));
    assert_eq!(proc.p.threads[0].state, State::Sleep(102));
    proc.p.threads[0].state = State::Ready;
    assert_eq!(proc.call(115, &[1, 1, 16]), Ok(0));
    assert_eq!(proc.p.threads[0].state, State::Ready);
    proc.write(16, &12u64.to_le_bytes()).unwrap();
    assert_eq!(proc.call(115, &[0, 1, 16]), Ok(0));
    assert_eq!(proc.p.threads[0].state, State::Sleep(102));
    proc.ipc.finish();
}

#[test]
fn unix_queries_use_the_live_stream_and_its_original_connection_credentials() {
    use cyxia_posix::credentials::PeerCredentials;
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(2);
    let (_, mut gpu) = registered(owner::PID, 4, GPU);
    let root = Vm(8192);
    let parent = owner::PID as u32;
    let actor = owner::GRAPHICS as u32;
    let cred = PeerCredentials {
        pid: parent,
        uid: owner::USER,
        gid: owner::USER,
    };
    let mut pool = browser_unix::POOL.lock().unwrap();
    let [a, b] = pool.socketpair_with_credentials(parent, cred).unwrap();
    pool.share_pair_for_exec(parent, b, actor).unwrap();
    pool.close(parent, b).unwrap();
    drop(pool);
    let mut proc = Process {
        p: &mut gpu,
        vm: &root,
        ipc,
        child: None,
        roles: None,
        bytes: [0xab; 256],
    };
    proc.p.fd[5] = Some(Fd {
        index: STREAM,
        pos: b.raw(),
        flags: 2,
    });
    proc.p.fd[6] = Some(Fd {
        index: STREAM,
        pos: a.raw(),
        flags: 2,
    });
    for n in [204, 205] {
        proc.write(8, &1u32.to_le_bytes()).unwrap();
        assert_eq!(proc.call(n, &[5, 16, 8]), Ok(0));
        assert_eq!(&proc.bytes[8..12], &2u32.to_le_bytes());
        assert_eq!(&proc.bytes[16..18], &[1, 0xab]);
        assert!(proc.call(n, &[6, 16, 8]).is_err());
    }
    proc.write(8, &12u32.to_le_bytes()).unwrap();
    assert_eq!(proc.call(209, &[5, 1, 17, 16, 8]), Ok(0));
    for (at, value) in [(16, parent), (20, owner::USER), (24, owner::USER)] {
        assert_eq!(&proc.bytes[at..at + 4], &value.to_le_bytes());
    }
    assert!(proc.call(209, &[6, 1, 17, 16, 8]).is_err());
    assert_eq!(proc.call(209, &[5, 1, 2, 16, 8]), Err(-92));
    assert_eq!(proc.call(209, &[5, 1, 17, 16, 255]), Err(-14));
    proc.write(8, &(-1i32).to_le_bytes()).unwrap();
    assert_eq!(proc.call(205, &[5, 16, 8]), Err(-22));
    proc.write(8, &[0; 4]).unwrap();
    assert_eq!(proc.call(79, &[5, 8, 64, 4096]), Ok(0));
    assert_eq!(&proc.bytes[80..84], &0o140600u32.to_le_bytes());
    assert_eq!(&proc.bytes[72..80], &b.raw().to_le_bytes());
    assert!(proc.call(80, &[6, 64]).is_err());
    proc.write(8, b"relative\0").unwrap();
    assert_eq!(proc.call(79, &[5, 8, 64, 0]), Err(-20));
    proc.write(8, b"/app\0").unwrap();
    let mut args = [0; 31];
    args[..4].copy_from_slice(&[5, 8, 64, 0]);
    assert!(proc.role_syscall(79, &args).is_none());
    let mut pool = browser_unix::POOL.lock().unwrap();
    pool.close_owner(parent);
    pool.close_owner(actor);
    drop(pool);
    assert!(proc.call(80, &[5, 64]).is_err());
    proc.ipc.finish();
}

#[test]
fn fork_rebinds_only_the_single_cached_read_only_random_device() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(1);
    let (zygote, _) = request(owner::CHILD, 2, RENDERER);
    let mut data = Data::new(zygote);
    let root = Vm(ROOT);
    let proc = Process {
        p: &mut data,
        vm: &root,
        ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    let cache = Fd {
        index: URANDOM,
        pos: 0,
        flags: 0x80000,
    };
    for (slot, index) in [(5, 11), (6, 12), (7, 13), (8, 13)] {
        proc.p.fd[slot] = Some(Fd { index, ..cache });
    }
    assert!(proc.renderer_urandom().is_err());
    for slot in [9, 12] {
        for flags in [0x80000, 0xa0000] {
            proc.p.fd[slot] = Some(Fd { flags, ..cache });
            let (dest, fd) = proc.renderer_urandom().unwrap();
            assert_eq!(
                (dest, fd.index, fd.flags, fd.pos),
                (slot, URANDOM, flags, 0)
            );
        }
        proc.p.fd[slot] = None;
    }
    proc.p.fd[4] = Some(cache);
    assert!(proc.renderer_urandom().is_err());
    proc.p.fd[4] = None;
    proc.p.fd[9] = Some(cache);
    proc.p.fd[12] = Some(cache);
    assert!(proc.renderer_urandom().is_err());
    proc.p.fd[12] = None;
    for flags in [0, 0x80001, 0x80002, 0x84000] {
        proc.p.fd[9] = Some(Fd { flags, ..cache });
        assert!(proc.renderer_urandom().is_err());
    }
    proc.p.fd[9] = Some(Fd { pos: 1, ..cache });
    assert!(proc.renderer_urandom().is_err());
    proc.p.fd[9] = Some(cache);
    proc.p.display[9] = true;
    assert!(proc.renderer_urandom().is_err());
    proc.p.display[9] = false;
    proc.p.descriptions[9] = 1;
    assert!(proc.renderer_urandom().is_err());
    proc.p.descriptions[9] = 0;
    proc.ipc.pair(9, 10, false, false).unwrap();
    assert!(proc.renderer_urandom().is_err());
    proc.ipc.finish();
    proc.p.owner = request(owner::PID, 4, GPU).0;
    assert!(proc.renderer_urandom().is_err());
}

#[test]
fn local_wakeup_pipe_never_suspends_on_eagain_or_leaks_after_failed_copyout() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(0);
    let (mut browser, _) = registered(owner::PID, 4, GPU);
    let root = Vm(ROOT);
    let mut proc = Process {
        p: &mut browser,
        vm: &root,
        ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    assert_eq!(proc.call(59, &[8, 0x80801]), Err(-22));
    assert_eq!(proc.call(59, &[255, 0x80800]), Err(-14));
    assert!(!proc.ipc.exists(3) && !proc.ipc.exists(4));
    assert_eq!(proc.call(59, &[8, 0x80800]), Ok(0));
    assert_eq!(&proc.bytes[8..16], &(3u64 | (4 << 32)).to_le_bytes());
    for (fd, mask, flags) in [(3, 1, 0x800), (4, 4, 0x801)] {
        assert_eq!(proc.ipc.status_flags(fd), Ok(flags));
        assert_eq!(proc.ipc.cloexec(fd), Ok(1));
        assert_eq!(proc.ipc.wait_endpoint(fd, mask), Err(-11));
    }
    let mut data = [0; 4096];
    assert_eq!(proc.ipc.read(3, &mut data, 4096), Err(-11));
    assert_eq!(proc.ipc.write(4, &[37; 4096]), Ok(4096));
    assert_eq!(proc.ipc.write(4, &[37; 1]), Err(-11));
    assert_eq!(proc.ipc.read(3, &mut data, 4096), Ok(4096));
    assert_eq!(data, [37; 4096]);
    proc.ipc.shut(4, None).unwrap();
    assert_eq!(proc.ipc.read(3, &mut data, 4096), Ok(0));
    proc.ipc.finish();
}

#[test]
fn one_shot_is_disarmed_only_by_delivery_and_rearmed_only_by_mod() {
    use cyxia_posix::epoll::{EDGE, IN, ONESHOT};
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    ipc.select(0);
    let (mut parent, _) = registered(owner::PID, 4, GPU);
    parent.fd[12] = Some(Fd {
        index: events::EPOLL,
        pos: 0,
        flags: 0,
    });
    parent.fd[13] = Some(Fd {
        index: EVENT,
        pos: 1,
        flags: 0,
    });
    let mut proc = Process {
        p: &mut parent,
        vm: &Vm(ROOT),
        ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    proc.bytes[..4].copy_from_slice(&(EDGE | IN).to_le_bytes());
    assert_eq!(proc.control(12, 1, 13, 0), Err(-95));
    proc.bytes[..4].copy_from_slice(&(ONESHOT | IN).to_le_bytes());
    proc.bytes[8..16].copy_from_slice(&13u64.to_le_bytes());
    assert_eq!(proc.control(12, 1, 13, 0), Ok(0));
    // Simulate the sparse last watch left after other sockets close.
    // Its one-shot bit must survive failed copy-out, including index 127.
    proc.p.watches.swap(0, events::LIMIT - 1);
    assert_eq!(proc.collect(12, 252, 1), Err(-14));
    assert_eq!(proc.collect(12, 32, 1), Ok(1));
    assert_eq!(proc.bytes[32..36], IN.to_le_bytes());
    assert_eq!(proc.bytes[40..48], 13u64.to_le_bytes());
    assert_eq!(proc.collect(12, 32, 1), Ok(0));
    assert_eq!(proc.control(12, 1, 13, 0), Err(-17));
    assert_eq!(proc.control(12, 3, 13, 0), Ok(0));
    assert_eq!(proc.collect(12, 32, 1), Ok(1));
    assert_eq!(proc.control(12, 2, 13, 0), Ok(0));
    proc.ipc.finish();
}

#[cfg(feature = "fusion-chromium-internet")]
#[test]
fn renderer_fault_is_local_and_waitable_once() {
    let _guard = CHANNELS.lock().unwrap();
    let ipc = unsafe { ipc::Channels::acquire() };
    let (mut parent, mut child) = registered(owner::CHILD, 2, RENDERER);
    let root = Vm(ROOT);
    let child_root = Vm(8192);
    ipc.select(1);
    ipc.pair(6, 7, false, false).unwrap();
    ipc.select(4);
    ipc.pair(10, 11, false, false).unwrap();
    let mut proc = Process {
        p: &mut child,
        vm: &child_root,
        ipc,
        child: None,
        roles: None,
        bytes: [0; 256],
    };
    assert_eq!(proc.isolate_renderer(11, false), Ok(false));
    assert_eq!(proc.isolate_renderer(0, true), Ok(false));
    assert!(proc.ipc.exists(10));
    assert_eq!(proc.isolate_renderer(11, true), Ok(true));
    assert!(!proc.ipc.exists(10));
    assert!(proc.p.threads.iter().all(|t| t.state == State::Dead));
    assert_eq!(proc.isolate_renderer(11, true), Err(-13));
    assert_eq!(RETIRED_ROOT.with(|r| r.take()), Some(8192));
    ipc.select(1);
    let mut slots = [
        Slot { live: None },
        Slot { live: None },
        Slot {
            live: Some((child, ())),
        },
    ];
    let mut vms = [Vm(4096), Vm(12288), child_root];
    let mut zygote = Process {
        p: &mut parent,
        vm: &root,
        ipc,
        child: None,
        roles: Some(Staging {
            slots: &mut slots,
            vms: &mut vms,
        }),
        bytes: [0; 256],
    };
    assert_eq!(zygote.isolate_renderer(11, true), Ok(false));
    assert!(zygote.ipc.exists(6));
    let pid = owner::RENDERER;
    assert_eq!(zygote.call(95, &[1, pid, 220, 4]), Err(-14));
    assert_eq!(zygote.call(95, &[1, pid, 8, 0x1000004]), Ok(0));
    assert_eq!(&zygote.bytes[16..20], &2u32.to_le_bytes());
    assert_eq!(&zygote.bytes[32..36], &11u32.to_le_bytes());
    assert_eq!(zygote.call(260, &[pid, 8, 0]), Ok(pid));
    assert_eq!(&zygote.bytes[8..12], &11u32.to_le_bytes());
    assert_eq!(zygote.call(260, &[pid, 8, 1]), Err(-10));
    assert!(zygote.ipc.exists(7));
    ipc.finish();
}

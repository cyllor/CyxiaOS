//! CPU0 foreground supervisor: independent user roots, AI scheduling, native local IPC.
use crate::process_arch::{self, Context, Exit};
use core::fmt::Write;
use cyxia_ai_fs::FileSystem;
use cyxia_ai_runtime::accounting::Attempt;
#[cfg(target_arch = "aarch64")]
use cyxia_arch_aarch64::mmu;
use cyxia_contracts::{DecisionSource, Generation, PageCount, RedemptionId, TaskId};
use cyxia_kernel_core::grants::{AuthorizedGrantRequest, GrantLedger, Owner, ReleaseReceipt};
use cyxia_posix::{
    Console, Errno, Process, UserRequest, UserState, UserStatus,
    ipc::{Interest, LocalIpc},
    usermem::*,
};
const IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/posix-demo.elf"));
const SERVICES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-services.elf"));
#[cfg(feature = "ported")]
include!(concat!(env!("OUT_DIR"), "/ported_catalog.rs"));
#[path = "user/ai.rs"]
pub(crate) mod ai;
#[cfg(target_arch = "x86_64")]
#[path = "user/capacity.rs"]
pub(crate) mod capacity;
#[cfg(feature = "ported")]
#[path = "user/event.rs"]
mod event;
#[cfg(feature = "ported")]
#[path = "user/exec_staging.rs"]
mod exec_staging;
#[cfg(feature = "ported")]
#[path = "user/files.rs"]
mod files;
#[cfg(feature = "ported")]
#[path = "user/inet.rs"]
mod inet;
#[cfg(feature = "ported")]
#[path = "user/itimer.rs"]
mod itimer;
#[cfg(feature = "ported")]
#[path = "user/linux.rs"]
mod linux;
#[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
#[path = "user/linux_inet.rs"]
mod linux_inet;
#[cfg(feature = "full-os")]
#[path = "user/netstatus.rs"]
mod netstatus;
#[path = "user/objects.rs"]
mod objects;
#[cfg(feature = "ported")]
#[path = "user/pipes.rs"]
mod pipes;
#[cfg(feature = "ported")]
#[path = "user/process_groups.rs"]
mod process_groups;
#[cfg(feature = "ported")]
#[path = "user/process_lifecycle.rs"]
mod process_lifecycle;
#[cfg(feature = "ported")]
#[path = "user/pty.rs"]
mod pty;
#[cfg(feature = "ported")]
#[path = "user/seccomp.rs"]
mod seccomp;
#[cfg(feature = "ported")]
#[path = "user/shared_memory.rs"]
mod shared_memory;
#[cfg(feature = "ported")]
#[path = "user/signals.rs"]
mod signals;
#[cfg(feature = "ported")]
#[path = "user/spawn.rs"]
mod spawn;
#[path = "user/threads.rs"]
mod threads;
#[cfg(feature = "ported")]
#[path = "user/timerfd.rs"]
mod timerfd;
use ai::Domain as AiDomain;
#[cfg(feature = "ported")]
#[path = "user/unix.rs"]
mod unix;
#[cfg(target_arch = "aarch64")]
use cyxia_contracts::PhysAddr;
use threads::Thread;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
pub(crate) use threads::allocate_tid;
#[cfg(any(
    feature = "v0303-browser-x11-selftest",
    feature = "v0303-browser-wayland-selftest"
))]
pub(crate) use unix::browser_unix;
#[cfg(target_arch = "x86_64")]
#[path = "user/parallel.rs"]
mod parallel;
#[cfg(target_arch = "aarch64")]
const PROCESS_LABEL: &str = "EL0";
#[cfg(target_arch = "x86_64")]
const PROCESS_LABEL: &str = "USER";
#[cfg(target_arch = "aarch64")]
const FAULT_LABEL: &str = "esr";
#[cfg(target_arch = "x86_64")]
const FAULT_LABEL: &str = "fault";
#[cfg(feature = "v0303-desktop-chrome-selftest")]
pub(crate) static BROWSER_REQUEST: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
const SLOTS: usize = MAX_PROCESSES;
const _: () = assert!(SLOTS <= u64::BITS as usize);
const USER_POOL: u32 = POOL_PAGES;
#[cfg(feature = "cosmic-workspace-applets-v1")]
const _: () = assert!(
    cyxia_posix::OPEN_MAX == 128
        && cyxia_posix::open_description::CAPACITY
            == if cfg!(feature = "v0303-desktop-chrome-selftest") { 1024 } else { 512 }
        && cyxia_posix::unix::ENDPOINTS == if cfg!(feature = "fusion-chromium-internet") { 224 } else { 160 }
        && cyxia_posix::unix::CONNECTIONS == cyxia_posix::unix::ENDPOINTS / 2
        && cyxia_posix::shared_memory::OBJECTS
            == if cfg!(feature = "fusion-chromium-internet") {
                512
            } else if cfg!(feature = "v0303-desktop-chrome-selftest") {
                128
            } else if cfg!(feature = "cosmic-notifications-applet-v1") {
                48
            } else {
                32
            }
        && cyxia_posix::shared_memory::MAPPINGS
            == cyxia_ai_runtime::COSMIC_SHARED_MAPPING_CAPACITY as usize
);
const _: () = assert!(core::mem::size_of::<Arena>() == MAPPED_PAGES as usize * 4096);
// The session process layout must match the versioned session admission domain
// (ai-runtime SESSION_PROCESS_SLOTS); a drift would silently mis-size the pools.
#[cfg(feature = "cosmic-session")]
const _: () = assert!(
    cyxia_posix::usermem::MAX_PROCESSES == cyxia_ai_runtime::SESSION_PROCESS_SLOTS as usize
);
#[cfg(feature = "v0303-desktop-chrome-selftest")]
const _: () = {
    assert!(USER_POOL == cyxia_ai_runtime::SESSION_LEDGER_PAGES);
    assert!(MAPPED_PAGES == cyxia_ai_runtime::SESSION_PROCESS_BASE_GRANT);
    assert!(SESSION_RESERVE_PAGES == cyxia_ai_runtime::SESSION_PROCESS_RESERVE as usize);
};
#[cfg(not(feature = "v0303-desktop-chrome-selftest"))]
const _: () = assert!(SESSION_RESERVE_PAGES == 0);
#[cfg(feature = "v0303-desktop-chrome-selftest")]
const PROCESS_ADMISSION_MODEL: u64 = cyxia_ai_runtime::DESKTOP_PROCESS_MODEL_ID;
#[cfg(all(feature = "cosmic-session", not(feature = "v0303-desktop-chrome-selftest")))]
const PROCESS_ADMISSION_MODEL: u64 = cyxia_ai_runtime::SESSION_PROCESS_MODEL_ID;
#[cfg(not(feature = "cosmic-session"))]
const PROCESS_ADMISSION_MODEL: u64 = 8193;
/// Versioned process selector. The session profile widens the candidate domain
/// to SESSION_PROCESS_SLOTS and decays the recent preemption work estimate
/// with runnable age. Both profiles use the same starvation guard.
fn process_dispatch_policy(
    candidates: &[Option<cyxia_ai_runtime::UserCandidate>],
) -> Option<cyxia_ai_runtime::UserDispatch> {
    if cfg!(feature = "cosmic-session") {
        cyxia_ai_runtime::session_process_dispatch_policy(candidates)
    } else {
        cyxia_ai_runtime::user_dispatch_policy(candidates)
    }
    .unwrap()
}
#[cfg(target_arch = "aarch64")]
#[repr(C, align(4096))]
struct Table([u64; 512]);
#[derive(Clone, Copy)]
enum Wait {
    Sleep(u64),
    #[cfg(feature = "ported")]
    Nanosleep {
        until: u64,
        deadline_ns: u64,
        remaining: u64,
    },
    #[cfg(feature = "ported")]
    Spawn,
    #[cfg(feature = "ported")]
    Signal,
    #[cfg(feature = "ported")]
    Child {
        target: cyxia_posix::process_identity::WaitTarget,
        status: u64,
        nonblock: bool,
        options: u32,
    },
    #[cfg(feature = "ported")]
    Futex {
        address: u64,
        until: u64,
    },
    Ipc(u32, Interest),
    #[cfg(feature = "graphics")]
    Display,
    #[cfg(feature = "ported")]
    Unix {
        handle: u64,
        descriptor: i32,
        write: bool,
    },
    #[cfg(feature = "ported")]
    Retry(u64),
    #[cfg(feature = "ported")]
    Checkpoint(u64),
    #[cfg(feature = "ported")]
    TimerRead {
        descriptor: i32,
        identity: u64,
    },
    #[cfg(feature = "ported")]
    Poll {
        address: u64,
        count: usize,
        until: u64,
    },
    #[cfg(feature = "ported")]
    Epoll {
        descriptor: i32,
        identity: u64,
        epoch: u64,
        address: u64,
        count: usize,
        until: u64,
    },
}
struct Runner {
    arena: Arena,
    heap: super::user_heap::Heap,
    #[cfg(feature = "ported")]
    executable: super::exec_memory::ExecMemory,
    #[cfg(feature = "ported")]
    shared: shared_memory::SharedMappings,
    #[cfg(feature = "ported")]
    linux: bool,
    #[cfg(feature = "ported")]
    identity: Option<cyxia_posix::process_identity::Identity>,
    #[cfg(feature = "ported")]
    real_timer: cyxia_posix::itimer::Timer,
    #[cfg(feature = "ported")]
    tee_stderr: bool,
    #[cfg(feature = "v0303-desktop-chrome-selftest")]
    browser_button: bool,
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    network_authority: crate::network::NativeNetAuthority,
    #[cfg(feature = "v0303-cosmic-net-config")]
    net_config_authority: crate::network::config::ConfigAuthority,
    thread: Thread,
    #[cfg(feature = "ported")]
    threads: threads::Group,
    #[cfg(feature = "ported")]
    pending_spawn: Option<spawn::Request>,
    #[cfg(feature = "ported")]
    pending_signal: Option<signals::Request>,
    #[cfg(target_arch = "aarch64")]
    l1: Table,
    #[cfg(target_arch = "aarch64")]
    l2: Table,
    #[cfg(target_arch = "aarch64")]
    l3: Table,
    #[cfg(target_arch = "x86_64")]
    space: crate::address_space::ProcessSpace,
    process: Process<'static>,
    lease: Option<(Owner, RedemptionId)>,
    status: UserStatus,
    started: u64,
    test_lifetime: Option<u64>,
}
impl Runner {
    const fn new() -> Self {
        Self {
            arena: Arena::new(),
            heap: super::user_heap::Heap::new(),
            #[cfg(feature = "ported")]
            executable: super::exec_memory::ExecMemory::new(),
            #[cfg(feature = "ported")]
            shared: shared_memory::SharedMappings::new(),
            #[cfg(feature = "ported")]
            linux: false,
            #[cfg(feature = "ported")]
            identity: None,
            #[cfg(feature = "ported")]
            real_timer: cyxia_posix::itimer::Timer::new(),
            #[cfg(feature = "ported")]
            tee_stderr: false,
            #[cfg(feature = "v0303-desktop-chrome-selftest")]
            browser_button: false,
            #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
            network_authority: crate::network::NativeNetAuthority::None,
            #[cfg(feature = "v0303-cosmic-net-config")]
            net_config_authority: crate::network::config::ConfigAuthority::None,
            thread: Thread::new(),
            #[cfg(feature = "ported")]
            threads: threads::Group::new(),
            #[cfg(feature = "ported")]
            pending_spawn: None,
            #[cfg(feature = "ported")]
            pending_signal: None,
            #[cfg(target_arch = "aarch64")]
            l1: Table([0; 512]),
            #[cfg(target_arch = "aarch64")]
            l2: Table([0; 512]),
            #[cfg(target_arch = "aarch64")]
            l3: Table([0; 512]),
            #[cfg(target_arch = "x86_64")]
            space: crate::address_space::ProcessSpace::new(),
            process: Process::empty(objects::table(), 0),
            lease: None,
            status: UserStatus::EMPTY,
            started: 0,
            test_lifetime: None,
        }
    }
}
// An early service poll may wake interactive work but must not restart a
// compute quantum before the other executor gets its share of CPU0.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub(crate) enum DispatchTurn {
    Standalone,
    Shared { early: bool },
}

struct Supervisor {
    runners: [Runner; SLOTS],
    // Page-aligned, kernel-only backing for the session ledger's reserve.
    #[cfg(feature = "v0303-desktop-chrome-selftest")]
    _reserve: [Table; SESSION_RESERVE_PAGES],
    // CPU0 publishes occupancy after start and clears it on terminal dispatch
    // or explicit kill.
    occupied_runners: u64,
    ledger: GrantLedger,
    ipc: LocalIpc,
    next_pid: u32,
    focus_pid: u32,
    #[cfg(feature = "ported")]
    children: spawn::Children,
    #[cfg(feature = "graphics")]
    display_owner: Option<(u32, u32)>,
}
static mut SUPERVISOR: Supervisor = Supervisor {
    runners: [const { Runner::new() }; SLOTS],
    #[cfg(feature = "v0303-desktop-chrome-selftest")]
    _reserve: [const { Table([0; 512]) }; SESSION_RESERVE_PAGES],
    occupied_runners: 0,
    ledger: GrantLedger::new(PageCount(USER_POOL)),
    ipc: LocalIpc::new(),
    next_pid: 1,
    focus_pid: 0,
    #[cfg(feature = "ported")]
    children: spawn::Children::new(),
    #[cfg(feature = "graphics")]
    display_owner: None,
};
fn now() -> u64 {
    now_ns() / 1_000_000
}
fn now_ns() -> u64 {
    process_arch::now_ns()
}

struct Output;
impl Console for Output {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        let n = bytes.len().min(64);
        super::try_log(&bytes[..n]).map_err(|e| match e {
            cyxia_contracts::PlatformError::Again => Errno::Again,
            _ => Errno::Io,
        })?;
        Ok(n)
    }
}
impl Runner {
    fn start(
        &mut self,
        mode: &str,
        image: &[u8],
        pid: u32,
        lifetime: Option<u64>,
        native_service: bool,
        ledger: &mut GrantLedger,
        attempt: &mut Attempt,
    ) -> Result<(), Errno> {
        if self.status.state.active() {
            return Err(Errno::Busy);
        }
        #[cfg(feature = "ported")]
        let identity = cyxia_posix::process_identity::Identity::session_leader(pid)?;
        #[cfg(target_arch = "x86_64")]
        if !capacity::thread_available() {
            return Err(Errno::Again);
        }
        #[cfg(feature = "ported")]
        {
            self.linux = false;
            self.tee_stderr = false;
            #[cfg(feature = "v0303-desktop-chrome-selftest")]
            {
                self.browser_button = false;
            }
            self.pending_spawn = None;
            self.pending_signal = None;
            self.threads.reset();
            self.real_timer = cyxia_posix::itimer::Timer::new();
        }
        #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
        {
            self.network_authority = crate::network::NativeNetAuthority::None;
        }
        #[cfg(feature = "v0303-cosmic-net-config")]
        {
            self.net_config_authority = crate::network::config::ConfigAuthority::None;
        }
        self.thread.reset();
        objects::table().preflight_stdio()?;
        process_arch::make_writable(self.arena.base_ptr() as u64, CODE_BYTES)?;
        let entry = cyxia_posix::image::load_for(image, &mut self.arena, process_arch::IMAGE_ABI)?;
        attempt.proposed(PROCESS_ADMISSION_MODEL);
        #[cfg(feature = "v0303-desktop-chrome-selftest")]
        let (admitted, model) = {
            let free = ledger.snapshot().free;
            let (allowed, model) = cyxia_ai_runtime::desktop_process_memory_policy(free)
                .map_err(|_| Errno::Io)?;
            (allowed && free >= MAPPED_PAGES + SESSION_RESERVE_PAGES as u32, model)
        };
        #[cfg(all(feature = "cosmic-session", not(feature = "v0303-desktop-chrome-selftest")))]
        let (admitted, model) =
            cyxia_ai_runtime::session_process_memory_policy(ledger.snapshot().free, MAPPED_PAGES)
                .map_err(|_| Errno::Io)?;
        #[cfg(not(feature = "cosmic-session"))]
        let (admitted, model) =
            cyxia_ai_runtime::user_memory_policy(ledger.snapshot().free, MAPPED_PAGES)
                .map_err(|_| Errno::Io)?;
        attempt.decided(admitted, model);
        if !admitted {
            self.arena.clear();
            return Err(Errno::Nomem);
        }
        let owner = Owner {
            task: TaskId::new(pid).map_err(|_| Errno::Overflow)?,
            generation: Generation::new(1).map_err(|_| Errno::Overflow)?,
        };
        // Trusted admission: current local model evaluated this fixed request and
        // private ledger. PID never reused; no user-provided provenance is accepted.
        let request =
            unsafe { AuthorizedGrantRequest::validated_ai(owner, PageCount(MAPPED_PAGES), model) }
                .map_err(|_| Errno::Io)?;
        let grant = ledger.commit(request).map_err(|_| Errno::Nomem)?;
        let redemption = match ledger.redeem(grant, owner, PageCount(MAPPED_PAGES)) {
            Ok(r) => r,
            Err(_) => {
                ledger.cancel_unused(grant, owner).map_err(|_| Errno::Io)?;
                self.arena.clear();
                return Err(Errno::Io);
            }
        };
        self.lease = Some((owner, redemption));
        ai::record(AiDomain::Process, |c| c.grant(u64::from(MAPPED_PAGES)));
        // All following sizes and addresses are fixed and proved by the loader.
        #[cfg(target_arch = "aarch64")]
        {
            self.l1.0.fill(0);
            self.l2.0.fill(0);
            self.l3.0.fill(0);
            self.l1.0[0] = (&self.l2 as *const Table as u64 - super::HIGH) | 3;
            self.l2.0[0] = (&self.l3 as *const Table as u64 - super::HIGH) | 3;
            let base = self.arena.base_ptr() as u64 - super::HIGH;
            for i in 0..MAPPED_PAGES as usize {
                let page = if i < 6 { 256 + i } else { 257 + i };
                self.l3.0[page] =
                    mmu::encode_user_leaf(PhysAddr(base + i as u64 * 4096), i >= 4, i < 4).unwrap();
            }
        }
        let name = STACK_TOP - 128;
        let arg = STACK_TOP - 96;
        let argv = STACK_TOP - 64;
        self.arena.write(name, b"posix-test\0").unwrap();
        self.arena.write(arg, mode.as_bytes()).unwrap(); // Arena zeroing supplies NUL.
        self.arena.write(argv, &name.to_le_bytes()).unwrap();
        self.arena.write(argv + 8, &arg.to_le_bytes()).unwrap();
        self.arena.write(argv + 16, &0u64.to_le_bytes()).unwrap();
        self.thread.context = Context::initialize(entry, STACK_TOP - 256, false)?;
        #[cfg(target_arch = "x86_64")]
        if native_service {
            // A Rust extern-C entry is a SysV function, unlike a raw ELF CRT.
            let sp = STACK_TOP - 264;
            self.arena.write(sp, &0u64.to_le_bytes())?;
            self.thread.context.set_sp(sp)?;
        }
        #[cfg(target_arch = "aarch64")]
        let _ = native_service;
        self.thread.context.set_argument(0, 2);
        self.thread.context.set_argument(1, argv);
        self.process = Process::new(objects::table(), pid).expect("preflighted stdio capacity");
        #[cfg(feature = "ported")]
        {
            self.identity = Some(identity);
        }
        self.started = now();
        self.thread.ready_since = self.started;
        self.test_lifetime = lifetime;
        self.thread.waiting = None;
        self.thread.cpu_bound = false;
        self.thread.active = true;
        self.thread.tid = pid;
        self.status = UserStatus {
            pid,
            state: UserState::Running,
            free_pages: ledger.snapshot().free,
            thread_count: 1,
            thread_peak: 1,
            ..UserStatus::EMPTY
        };
        if let Err(error) = process_arch::publish_code(self.arena.base_ptr() as u64, CODE_BYTES) {
            self.thread.active = false;
            self.status.thread_count = 0;
            self.status.state = UserState::Fault;
            return Err(error); // retain the grant and quarantine uncertain code.
        }
        #[cfg(target_arch = "x86_64")]
        capacity::thread_started();
        Ok(())
    }
    fn finish(
        &mut self,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
        state: UserState,
        code: u32,
    ) {
        #[cfg(target_arch = "x86_64")]
        let threads_released = self.status.thread_count as usize;
        #[cfg(feature = "ported")]
        {
            self.pending_spawn = None;
            self.pending_signal = None;
            self.clear_all_threads();
        }
        self.status.exit_signal = match state {
            UserState::Killed => 9,
            UserState::Fault => 11,
            _ => self.status.exit_signal,
        };
        self.thread.active = false;
        self.status.thread_count = 0;
        // All user CPUs have returned and no DMA owns private process backing.
        // Destroy the retained root before clearing memory or releasing grants.
        #[cfg(target_arch = "x86_64")]
        self.space.retire();
        #[cfg(target_arch = "aarch64")]
        {
            self.l1.0.fill(0);
            self.l2.0.fill(0);
            self.l3.0.fill(0);
        }
        process_arch::make_writable(self.arena.base_ptr() as u64, CODE_BYTES)
            .expect("retired native executable");
        #[cfg(feature = "ported")]
        self.executable.clear();
        #[cfg(feature = "ported")]
        self.shared.clear();
        self.heap.clear();
        #[cfg(feature = "ported")]
        pty::release_actor(self.status.pid);
        for released in self.process.close_all(fs).unwrap() {
            objects::release(fs, released).expect("live OFD backend release");
        }
        ipc.close_owner(self.status.pid);
        if let Some((owner, id)) = self.lease.take() {
            let receipt =
                unsafe { ReleaseReceipt::after_revoke(id, owner, PageCount(MAPPED_PAGES)) };
            ledger.release_completed(receipt).unwrap();
            ai::record(AiDomain::Process, |c| c.release(u64::from(MAPPED_PAGES)));
        }
        self.arena.clear();
        self.thread.waiting = None;
        self.status.state = state;
        self.status.code = code;
        self.status.free_pages = ledger.snapshot().free;
        // Keep scalar PID/group/session metadata until the supervisor freezes
        // the terminal child receipt. This grants no execution or resources:
        // every registry operation distinguishes active runners from receipts,
        // and start() replaces the tombstone only after publication.
        #[cfg(target_arch = "x86_64")]
        capacity::threads_released(threads_released);
    }
    fn validate(&self, address: u64, len: usize, write: bool) -> Result<(), Errno> {
        // No bytes are accessed for an empty I/O request; descriptor/handle
        // validity is still checked by Process/LocalIpc after this check.
        if len == 0 {
            return Ok(());
        }
        #[cfg(feature = "ported")]
        if self.linux {
            return self
                .executable
                .validate(address, len, write)
                .or_else(|_| self.heap.validate_access(address, len, write))
                .or_else(|_| self.shared.validate(address, len, write));
        }
        let fixed = if write {
            self.arena.validate_write(address, len)
        } else {
            self.arena.read(address, len).map(|_| ())
        };
        fixed.or_else(|_| self.heap.validate_access(address, len, write))
    }
    fn copy_from(&self, address: u64, out: &mut [u8]) -> Result<(), Errno> {
        if out.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "ported")]
        if self.linux {
            return self
                .executable
                .read(address, out)
                .or_else(|_| self.heap.read(address, out))
                .or_else(|_| self.shared.read(address, out));
        }
        match self.arena.read(address, out.len()) {
            Ok(bytes) => {
                out.copy_from_slice(bytes);
                Ok(())
            }
            Err(_) => self.heap.read(address, out),
        }
    }
    fn copy_to(&mut self, address: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "ported")]
        if self.linux {
            return self
                .executable
                .write(address, data)
                .or_else(|_| self.heap.write(address, data))
                .or_else(|_| self.shared.write(address, data));
        }
        if self.arena.validate_write(address, data.len()).is_ok() {
            self.arena.write(address, data)
        } else {
            self.heap.write(address, data)
        }
    }
    fn path(&self, addr: u64, out: &mut [u8; 96]) -> Result<usize, Errno> {
        for (i, byte) in out.iter_mut().enumerate() {
            self.copy_from(
                addr.checked_add(i as u64).ok_or(Errno::Fault)?,
                core::slice::from_mut(byte),
            )?;
            if *byte == 0 {
                return Ok(i);
            }
        }
        Err(Errno::Nametoolong)
    }
    fn syscall(
        &mut self,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
    ) -> Result<u64, Errno> {
        #[cfg(feature = "ported")]
        if self.linux {
            // The protected personality selects this branch before any Linux
            // number is interpreted. Seccomp sees raw registers before ABI
            // rewrites, replay/OFD checks, observations or syscall effects.
            if let Some(result) = self.seccomp_entry(fs, ledger, ipc) {
                return result;
            }
            if let Some(result) = self.seccomp_control() {
                return result;
            }
            objects::table().observe_filesystem(fs);
            // Readiness only made the context runnable. Validate the saved
            // OFD generation now, immediately before the actual syscall replay;
            // another thread may have closed/reused the FD in that interval.
            let binding = self.thread.retry_descriptor.take();
            self.thread.retry_syscall = false;
            if let Some((descriptor, identity)) = binding {
                if let Err(error) = self
                    .process
                    .validate_description_identity(descriptor, identity)
                {
                    self.thread.pty_read = None;
                    return Err(error);
                }
            } else {
                self.thread.pty_read = None;
            }
            let result = self.linux_syscall(fs, ledger, ipc);
            if !self.thread.retry_syscall {
                self.thread.pty_read = None;
            }
            objects::table().observe_filesystem(fs);
            #[cfg(feature = "abi-trace")]
            if self.status.pid > 1 {
                super::log(
                    b"ABI_TRACE pid,tid,pc,number,arg0,arg1,arg2,arg3,arg4,result MECHANISM\n",
                );
                for value in [
                    self.status.pid as u64,
                    self.thread.tid as u64,
                    self.thread.context.pc(),
                    self.thread.context.syscall_number(),
                    self.thread.context.argument(0),
                    self.thread.context.argument(1),
                    self.thread.context.argument(2),
                    self.thread.context.argument(3),
                    self.thread.context.argument(4),
                    result.unwrap_or_else(|e| (-(e as i64)) as u64),
                ] {
                    super::hex(value);
                }
            }
            return result;
        }
        let [a, b, c] = [
            self.thread.context.argument(0),
            self.thread.context.argument(1),
            self.thread.context.argument(2),
        ];
        let mut buf = [0u8; 1024];
        let mut path = [0u8; 96];
        match self.thread.context.syscall_number() {
            1 | 8 | 9 | 10 | 11 => {
                let n = self.path(a, &mut path)?;
                let p = core::str::from_utf8(&path[..n]).map_err(|_| Errno::Inval)?;
                match self.thread.context.syscall_number() {
                    1 => self
                        .process
                        .open(fs, p, u32::try_from(b).map_err(|_| Errno::Inval)?, c as u16)
                        .map(|n| n as u64),
                    8 => self.process.unlink(fs, p).map(|_| 0),
                    9 => self.process.mkdir(fs, p, b as u16).map(|_| 0),
                    10 => self.process.rmdir(fs, p).map(|_| 0),
                    11 => self.process.chdir(fs, p).map(|_| 0),
                    _ => unreachable!(),
                }
            }
            2 => {
                let released = self.process.close(fs, fd(a)?)?;
                objects::release(fs, released).map(|_| 0)
            }
            3 => {
                let n = count(c)?;
                self.validate(b, n, true)?;
                let n = self.process.read(fs, fd(a)?, &mut buf[..n.min(1024)])?;
                self.copy_to(b, &buf[..n])?;
                Ok(n as u64)
            }
            4 => {
                let n = count(c)?;
                self.validate(b, n, false)?;
                let n = n.min(buf.len());
                self.copy_from(b, &mut buf[..n])?;
                self.process
                    .write(fs, &mut Output, fd(a)?, &buf[..n])
                    .map(|n| n as u64)
            }
            5 => self.process.lseek(
                fs,
                fd(a)?,
                b as i64,
                u32::try_from(c).map_err(|_| Errno::Inval)?,
            ),
            6 => self.process.dup(fd(a)?).map(|n| n as u64),
            7 => {
                let (descriptor, released) = self.process.dup2(fs, fd(a)?, fd(b)?)?;
                objects::release(fs, released)?;
                Ok(descriptor as u64)
            }
            12 => {
                let n = count(b)?;
                if n == 0 {
                    return Err(Errno::Inval);
                }
                self.validate(a, n, true)?;
                let n = self.process.getcwd(&mut buf[..n.min(1024)])?;
                self.copy_to(a, &buf[..n])?;
                Ok(a)
            }
            13 => Ok(self.status.pid as u64),
            14 => Ok(self.process.umask(a as u16) as u64),
            15 => {
                self.finish(fs, ledger, ipc, UserState::Exited, (a & 255) as u32);
                Ok(0)
            }
            16 => {
                let handle = u32::try_from(a).map_err(|_| Errno::Badf)?;
                let n = count(c)?;
                self.validate(b, n, false)?;
                let n = n.min(buf.len());
                self.copy_from(b, &mut buf[..n])?;
                let sent = ipc.write(self.status.pid, handle, &buf[..n])?;
                self.status.ipc_sent = self.status.ipc_sent.saturating_add(sent as u64);
                Ok(sent as u64)
            }
            17 => {
                let handle = u32::try_from(a).map_err(|_| Errno::Badf)?;
                let n = count(c)?;
                self.validate(b, n, true)?;
                let received = ipc.read(self.status.pid, handle, &mut buf[..n.min(1024)])?;
                self.copy_to(b, &buf[..received])?;
                self.status.ipc_received = self.status.ipc_received.saturating_add(received as u64);
                Ok(received as u64)
            }
            18 => Ok(0),     // Yield; dispatch loop returns after storing the result.
            19 => Ok(now()), // Native monotonic milliseconds; not POSIX clock_gettime.
            20 => {
                let handle = u32::try_from(a).map_err(|_| Errno::Badf)?;
                let interest = match b {
                    1 => Interest::Readable,
                    2 => Interest::Writable,
                    _ => return Err(Errno::Inval),
                };
                if !ipc.ready(self.status.pid, handle, interest)? {
                    self.block(Wait::Ipc(handle, interest));
                }
                Ok(0)
            }
            21 => {
                if a > 60_000 {
                    return Err(Errno::Inval);
                }
                let until = now().checked_add(a).ok_or(Errno::Overflow)?;
                if a != 0 {
                    self.block(Wait::Sleep(until));
                }
                Ok(0)
            }
            22 => {
                if b != 0 || c != 0 {
                    return Err(Errno::Inval);
                }
                self.heap
                    .allocate(usize::try_from(a).map_err(|_| Errno::Inval)?)
            }
            23 => {
                if c != 0 {
                    return Err(Errno::Inval);
                }
                self.unmap_heap(a, usize::try_from(b).map_err(|_| Errno::Inval)?)?;
                Ok(0)
            }
            24 => {
                #[cfg(feature = "graphics")]
                {
                    let (x, y) = (a as u32 as usize, (a >> 32) as usize);
                    let (width, height) = (b as u32 as usize, (b >> 32) as usize);
                    let n = width
                        .checked_mul(height)
                        .filter(|n| *n > 0 && *n <= 1024)
                        .ok_or(Errno::Inval)?;
                    let mut bytes = [0u8; 4096];
                    let mut pixels = [0u32; 1024];
                    self.copy_from(c, &mut bytes[..n * 4])?;
                    for (pixel, raw) in pixels[..n].iter_mut().zip(bytes[..n * 4].chunks_exact(4)) {
                        *pixel = u32::from_le_bytes(raw.try_into().map_err(|_| Errno::Inval)?);
                    }
                    super::graphics::begin_blit(self.status.pid, x, y, width, height, &pixels[..n])
                        .map_err(|error| match error {
                            cyxia_driver_virtio::Error::Address => Errno::Inval,
                            cyxia_driver_virtio::Error::Device => Errno::Nodev,
                            cyxia_driver_virtio::Error::Busy => Errno::Again,
                            _ => Errno::Io,
                        })?;
                    self.block(Wait::Display);
                    Ok(0)
                }
                #[cfg(not(feature = "graphics"))]
                {
                    Err(Errno::Nodev)
                }
            }
            25 => match a {
                0x1002 => {
                    self.thread.context.set_tls(b)?;
                    Ok(0)
                }
                0x1003 => {
                    self.copy_to(b, &self.thread.context.tls().to_le_bytes())?;
                    Ok(0)
                }
                _ => Err(Errno::Inval),
            },
            _ => Err(Errno::Nosys),
        }
    }
    fn block(&mut self, wait: Wait) {
        #[cfg(feature = "ported")]
        {
            self.threads.shared.idle_wait = None;
        }
        self.thread.waiting = Some(wait);
        self.status.state = UserState::Waiting;
        self.status.waits = self.status.waits.saturating_add(1);
        self.refresh_thread_state();
    }
    fn wake(&mut self, slot: usize, time: u64, ipc: &mut LocalIpc) {
        let thread = self.thread_at(slot);
        let Some(wait) = thread.waiting else { return };
        if !thread.active {
            return;
        }
        #[cfg(feature = "ported")]
        if self.linux
            && thread.signals.ready()
            // Registry operations are atomic syscalls, not interruptible I/O.
            // Their one CPU0 service turn completes before a caught signal is
            // delivered, instead of inventing EINTR for getpgid/setpgid.
            && !(matches!(wait, Wait::Spawn)
                && matches!(self.pending_spawn, Some(spawn::Request::Identity(request))
                    if request.tid == thread.tid))
        {
            // The disposition may change before delivery. Save a replayable
            // context here and decide SA_RESTART when building the handler frame.
            if thread.signal_wait_restartable() {
                let thread = self.thread_at_mut(slot);
                if !thread.retry_syscall {
                    thread.context.restart_syscall().expect("saved syscall");
                    thread.retry_syscall = true;
                }
            } else {
                let thread = self.thread_at_mut(slot);
                if thread.retry_syscall {
                    thread
                        .context
                        .cancel_restart()
                        .expect("saved syscall return PC");
                    thread.retry_syscall = false;
                }
                thread.retry_descriptor = None;
                let error = self.sleep_interrupted(wait).err().unwrap_or(Errno::Intr);
                self.thread_at_mut(slot)
                    .context
                    .set_result((-(error as i64)) as u64);
            }
            self.finish_wake(slot, time);
            return;
        }
        let ready = match wait {
            #[cfg(feature = "ported")]
            Wait::Nanosleep { until, .. } => time >= until,
            #[cfg(feature = "ported")]
            Wait::Spawn | Wait::Signal | Wait::Child { .. } => false,
            #[cfg(feature = "ported")]
            Wait::Retry(until) => time >= until,
            #[cfg(feature = "ported")]
            Wait::Checkpoint(generation) => {
                // The caller owns this staged generation, not the current FD
                // number. Only the second completed device FLUSH permits 0.
                match super::storage::checkpoint_complete(generation) {
                    Ok(_) => {
                        self.thread_at_mut(slot).context.set_result(0);
                        true
                    }
                    Err(Errno::Again) => false,
                    Err(error) => {
                        self.thread_at_mut(slot)
                            .context
                            .set_result((-(error as i64)) as u64);
                        true
                    }
                }
            }
            #[cfg(feature = "ported")]
            Wait::TimerRead {
                descriptor,
                identity,
            } => {
                // Keep a disarmed timer parked without repeatedly dispatching
                // user code. Rearming an alias is visible through the shared OFD.
                match self
                    .process
                    .validate_description_identity(descriptor, identity)
                {
                    Ok(()) => self
                        .process
                        .timerfd_ready(descriptor, now_ns())
                        .unwrap_or(true),
                    Err(_) => true, // Replay returns EBADF, never reads a reused FD.
                }
            }
            #[cfg(feature = "ported")]
            Wait::Futex { until, .. } => {
                if time >= until {
                    self.thread_at_mut(slot)
                        .context
                        .set_result((-(Errno::Timedout as i64)) as u64);
                    true
                } else {
                    false
                }
            }
            #[cfg(feature = "ported")]
            Wait::Poll {
                address,
                count,
                until,
            } => match self.poll_result(address, count, (time < until).then_some(slot)) {
                Ok(n) if n > 0 || time >= until => {
                    self.thread_at_mut(slot).context.set_result(n as u64);
                    true
                }
                Ok(_) => false,
                Err(error) => {
                    self.thread_at_mut(slot)
                        .context
                        .set_result((-(error as i64)) as u64);
                    true
                }
            },
            #[cfg(feature = "ported")]
            Wait::Epoll {
                descriptor,
                identity,
                epoch,
                address,
                count,
                until,
            } => {
                let timed_out = time >= until;
                let result = (|| -> Result<usize, Errno> {
                    let resample = self
                        .process
                        .epoll_wait_needs_sample(descriptor, identity, epoch)?;
                    let n = self.epoll_result(descriptor, address, count, resample || timed_out)?;
                    if n == 0 && resample && !timed_out {
                        let epoch = self.process.epoll_invalidation_epoch();
                        let Some(Wait::Epoll {
                            epoch: observed, ..
                        }) = &mut self.thread_at_mut(slot).waiting
                        else {
                            unreachable!("epoll waiter remained parked while sampling");
                        };
                        *observed = epoch;
                    }
                    Ok(n)
                })();
                match result {
                    Ok(n) if n > 0 || timed_out => {
                        self.thread_at_mut(slot).context.set_result(n as u64);
                        true
                    }
                    Ok(_) => false,
                    Err(error) => {
                        self.thread_at_mut(slot)
                            .context
                            .set_result((-(error as i64)) as u64);
                        true
                    }
                }
            }
            #[cfg(feature = "ported")]
            Wait::Unix {
                handle,
                descriptor,
                write,
            } => {
                // Wake a cancelled binding even if an alias keeps the old
                // endpoint alive and unready. The actual retry also rechecks.
                match (|| {
                    let (bound_fd, identity) = thread.retry_descriptor.ok_or(Errno::Badf)?;
                    if bound_fd != descriptor {
                        return Err(Errno::Badf);
                    }
                    self.process
                        .validate_description_identity(descriptor, identity)?;
                    unix::inspect(|s| {
                        s.poll(
                            self.process.backend_owner(descriptor)?,
                            unix::handle(handle),
                        )
                    })
                })() {
                    Ok(ready) => {
                        ready.hangup
                            || if write {
                                ready.writable
                            } else {
                                ready.readable
                            }
                    }
                    Err(_) => true, // Retry the syscall to return its precise error.
                }
            }
            #[cfg(feature = "graphics")]
            Wait::Display => false,
            Wait::Sleep(until) => time >= until,
            Wait::Ipc(handle, interest) => match ipc.ready(self.status.pid, handle, interest) {
                Ok(ready) => ready,
                Err(error) => {
                    self.thread_at_mut(slot)
                        .context
                        .set_result((-(error as i64)) as u64);
                    true
                }
            },
        };
        if ready {
            #[cfg(feature = "ported")]
            self.thread_at_mut(slot).restore_poll_mask();
            self.finish_wake(slot, time);
        }
    }
    fn finish_wake(&mut self, slot: usize, time: u64) {
        let thread = self.thread_at_mut(slot);
        #[cfg(feature = "ported")]
        if matches!(thread.waiting, Some(Wait::Poll { .. })) {
            thread.poll_snapshot.invalidate();
        }
        thread.waiting = None;
        thread.ready_since = time;
        self.status.state = UserState::Running;
        self.status.wakeups = self.status.wakeups.saturating_add(1);
    }
    /// Shared syscall/fault policy, always executed by the CPU0 service owner.
    fn complete_exit(
        &mut self,
        exit: Result<Exit, Errno>,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
    ) -> bool {
        if let Ok(exit) = exit {
            process_arch::trace_fault(exit);
        }
        match exit {
            Ok(Exit::Preempted) => {
                self.status.preemptions += 1;
                self.thread.cpu_bound = true;
            }
            Ok(Exit::Syscall) => {
                self.status.syscalls += 1;
                self.thread.cpu_bound = false;
                let result = self.syscall(fs, ledger, ipc);
                self.thread.context.set_result(match result {
                    Ok(n) => n,
                    Err(e) => (-(e as i64)) as u64,
                });
            }
            Ok(Exit::Fault {
                address,
                instruction,
                signal,
                diagnostic,
                vector,
                code,
            }) => {
                self.status.esr = diagnostic;
                self.status.far = address;
                #[cfg(feature = "ported")]
                if self.linux {
                    #[cfg(target_arch = "x86_64")]
                    let code = if vector == Some(14) {
                        cyxia_posix::signal_x86_64::page_fault_code(
                            diagnostic,
                            self.contains_user_mapping(address),
                        )
                    } else {
                        code
                    };
                    let info = cyxia_posix::signal::Info {
                        code,
                        sender_pid: self.status.pid,
                        address: if code == 128 {
                            0
                        } else if signal == 4 {
                            instruction
                        } else {
                            address
                        },
                    };
                    if self.queue_signal(signal, info, true).is_ok() {
                        return true;
                    }
                }
                #[cfg(not(feature = "ported"))]
                let _ = (instruction, signal, vector, code);
                #[cfg(all(feature = "ported", target_arch = "aarch64"))]
                let _ = vector;
                self.finish(fs, ledger, ipc, UserState::Fault, 139);
            }
            Err(error) => {
                #[cfg(target_arch = "x86_64")]
                self.thread
                    .context
                    .trace_entry_failure(self.status.pid, self.thread.tid, error);
                #[cfg(target_arch = "aarch64")]
                let _ = error;
                self.finish(fs, ledger, ipc, UserState::Fault, 139);
            }
        }
        false
    }
    // One quantum rule for synchronous and parallel dispatch. A runnable
    // sibling shares the selected address space and also needs a turn.
    fn dispatch_quantum(&self, competing: usize) -> (u64, u64) {
        #[cfg(feature = "cosmic-session")]
        let competing = competing + usize::from(self.has_runnable_sibling());
        let (ms, model) = cyxia_ai_runtime::user_cpu_policy(self.thread.cpu_bound, competing.min(8))
            .expect("bounded process quantum policy");
        if cfg!(feature = "cosmic-session") && competing == 0 {
            (ms * 8, model)
        } else {
            (ms, model)
        }
    }

    fn tick(
        &mut self,
        fs: &mut FileSystem,
        ledger: &mut GrantLedger,
        ipc: &mut LocalIpc,
        competing: usize,
    ) -> bool {
        if self.status.state != UserState::Running
            || !self.thread.active
            || self.thread.waiting.is_some()
        {
            return false;
        }
        let start = now();
        if self
            .test_lifetime
            .is_some_and(|limit| start.saturating_sub(self.started) >= limit)
        {
            self.finish(fs, ledger, ipc, UserState::Timeout, 124);
            return false;
        }
        #[cfg(feature = "ported")]
        let thread_decision = self.threads.shared.dispatch.take();
        let (budget, model) = self.dispatch_quantum(competing);
        let deadline = start.saturating_add(budget);
        const SYSCALL_CAP: usize = if cfg!(feature = "cosmic-session") {
            512
        } else {
            32
        };
        ai::record(AiDomain::CpuQuantum, |c| c.proposal(model));
        let mut entered = false;
        // IRQs bound user execution. Check the same dispatch deadline on
        // every re-entry, including signal/fault retries. Keep the independent
        // syscall cap even if the clock has not advanced.
        for _ in 0..SYSCALL_CAP {
            if entered && now() >= deadline {
                break;
            }
            #[cfg(feature = "ported")]
            match self.deliver_signal() {
                Ok(None) => {}
                Ok(Some(code)) => {
                    self.status.exit_signal = code.saturating_sub(128);
                    self.finish(fs, ledger, ipc, UserState::Exited, code);
                    break;
                }
                Err(_) => {
                    self.finish(fs, ledger, ipc, UserState::Fault, 139);
                    break;
                }
            }
            #[cfg(feature = "ported")]
            if self.threads.shared.job.stopped() {
                break;
            }
            #[cfg(target_arch = "aarch64")]
            let root = &self.l1 as *const Table as u64 - super::HIGH;
            #[cfg(target_arch = "x86_64")]
            if self.prepare_space().is_err() {
                self.finish(fs, ledger, ipc, UserState::Fault, 139);
                break;
            }
            #[cfg(target_arch = "x86_64")]
            let root = self.space.root().expect("published private root");
            // Receipt at the actual execution boundary. Pending fatal signals or
            // expired test lifetimes must not inflate successful AI dispatches.
            if !entered {
                entered = true;
                self.status.last_slice_ms = budget;
                self.status.cpu_model = model;
                self.status.ai_slices = self.status.ai_slices.saturating_add(1);
                ai::record(AiDomain::CpuQuantum, |c| {
                    c.dispatch(DecisionSource::AiDirect)
                });
                #[cfg(feature = "ported")]
                if let Some((model, source)) = thread_decision {
                    self.status.thread_rank_model = model;
                    match source {
                        DecisionSource::AiDirect => {
                            self.status.thread_ai_selections =
                                self.status.thread_ai_selections.saturating_add(1)
                        }
                        DecisionSource::SafetyGuard => {
                            self.status.thread_guard_selections =
                                self.status.thread_guard_selections.saturating_add(1)
                        }
                        _ => unreachable!(),
                    }
                    ai::record(AiDomain::CpuThread, |c| c.dispatch(source));
                }
            }
            ai::record(AiDomain::CpuQuantum, |c| c.entered());
            // Arena/context/tables are static, exclusively owned on CPU0; validated RX/RW
            // leaves expose no kernel memory. Handler only captures context, never FS.
            let exit = unsafe {
                process_arch::enter(
                    &mut self.thread.context,
                    root,
                    deadline.saturating_mul(1_000_000),
                )
            };
            ai::record(AiDomain::CpuQuantum, |c| c.returned());
            if self.complete_exit(exit, fs, ledger, ipc) {
                continue;
            }
            let yield_number = 18;
            #[cfg(feature = "ported")]
            let yield_number = if self.linux {
                process_arch::LINUX_YIELD_NUMBER
            } else {
                yield_number
            };
            if self.status.state != UserState::Running
                || !self.thread.active
                || self.thread.waiting.is_some()
                || self.thread.context.syscall_number() == yield_number
            {
                break;
            }
        }
        if entered {
            ai::record(AiDomain::CpuQuantum, |c| {
                c.elapsed(now().saturating_sub(start))
            });
        } else {
            ai::record(AiDomain::CpuQuantum, |c| c.cancelled());
            #[cfg(feature = "ported")]
            if thread_decision.is_some() {
                ai::record(AiDomain::CpuThread, |c| c.cancelled());
            }
        }
        entered
    }
}
fn fd(v: u64) -> Result<i32, Errno> {
    i32::try_from(v).map_err(|_| Errno::Badf)
}
fn count(v: u64) -> Result<usize, Errno> {
    if v > isize::MAX as u64 {
        Err(Errno::Inval)
    } else {
        usize::try_from(v).map_err(|_| Errno::Inval)
    }
}
impl Supervisor {
    #[cfg(feature = "ported")]
    // ELF/argv preparation is occasional; do not retain its large temporaries
    // on the foreground dispatch stack while unrelated user syscalls execute.
    #[inline(never)]
    fn launch_executable(&mut self, name: &str, fs: &mut FileSystem) -> Result<usize, Errno> {
        let openssh_probe_case: Option<&[u8]> = match name {
            "openssh-probe-fork-exec" => Some(b"fork-exec"),
            "openssh-probe-scm-rights" => Some(b"scm-rights"),
            "openssh-probe-random" => Some(b"random"),
            "openssh-probe-tcp-listen" => Some(b"tcp-listen"),
            "openssh-probe-credentials" => Some(b"credentials"),
            "openssh-probe-chroot" => Some(b"chroot"),
            "openssh-probe-rlimit" => Some(b"rlimit"),
            "openssh-probe-seccomp" => Some(b"seccomp"),
            _ => None,
        };
        let bash_probe_case: Option<&[u8]> = match name {
            "bash-probe-fork" => Some(b"fork-wait"),
            "bash-probe-exec" => Some(b"exec"),
            "bash-probe-cloexec" => Some(b"cloexec"),
            "bash-probe-ofd" => Some(b"ofd"),
            "bash-probe-pipe" => Some(b"pipe"),
            "bash-probe-signal" => Some(b"signal"),
            _ => None,
        };
        let image_name = if openssh_probe_case.is_some() {
            "openssh-probe"
        } else if matches!(name, "sshd-version" | "sshd-check" | "sshd-foreground") {
            "sshd"
        } else if name == "ssh-keygen-test" {
            "ssh-keygen"
        } else if bash_probe_case.is_some() {
            "bash-probe"
        } else if name == "bash-smoke" {
            "bash"
        } else if matches!(name, "x11-interactive" | "x11-demo") {
            "x11-probe"
        } else if name == "egl-x11-probe" {
            "egl-probe"
        } else if name == "gtk-smoke" {
            "gtk-probe"
        } else if matches!(name, "pcmanfm-desktop" | "pcmanfm-home") {
            "pcmanfm"
        } else if matches!(name, "fsync-verify" | "fsync-root") {
            "fsync-probe"
        } else if matches!(
            name,
            "fsync-concurrent"
                | "fsync-interrupt"
                | "fsync-reuse"
                | "fsync-admitted-interrupt"
                | "fsync-concurrent-verify"
        ) {
            "fsync-concurrent-probe"
        } else if name == "heap-pool-hold" {
            "heap-pool-probe"
        } else if name == "thread-exit-bad-stack" {
            "thread-exit-probe"
        } else if name == "cosmic-session-version" {
            "cosmic-session"
        } else if name == "notifications-peer-handshake" {
            "notifications-peer-probe"
        } else if matches!(name, "theme-defaults-light" | "theme-defaults-dark") {
            "theme-defaults"
        } else if name == "pipe-capacity-legacy" {
            "pipe-capacity-probe"
        } else if name == "filesystem-probe-verify" {
            "filesystem-probe"
        } else if name == "settings-probe-prepare" {
            "settings-probe"
        } else if name == "cosmic-version" {
            "cosmic-comp"
        } else if matches!(
            name,
            "cosmic-config-defaults"
                | "cosmic-config-init"
                | "cosmic-config-check"
                | "cosmic-config-verify"
                | "cosmic-config-raw"
                | "cosmic-config-values"
        ) {
            "cosmic-config"
        } else if matches!(
            name,
            "smithay-dynamic-a"
                | "smithay-dynamic-b"
                | "smithay-dynamic-c"
                | "smithay-dynamic-reject"
        ) {
            "smithay-dynamic-client"
        } else {
            name
        };
        let (_, path, bytes) = PORTED
            .iter()
            .find(|(n, _, _)| *n == image_name)
            .ok_or(Errno::Noent)?;
        let plan = cyxia_posix::executable::parse_for_profile(
            bytes,
            process_arch::IMAGE_ABI,
            super::exec_memory::PROFILE,
        )
        .map_err(|_| Errno::Inval)?;
        // Read-only boot assets retain their bytes in kernel ROM mappings.
        // Directories use the real RAM filesystem and its ordinary AI admission.
        let mut directories = Process::empty(objects::table(), 0);
        for path in ["/dev", "/dev/pts", "/tmp", "/var", "/var/log"] {
            if !ROOT_FILES.iter().any(|(file, _)| *file == path) {
                match directories.mkdir(
                    fs,
                    path,
                    if path.starts_with("/dev") {
                        0o755
                    } else {
                        0o777
                    },
                ) {
                    Ok(()) | Err(Errno::Exist) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        // `/proc/cyxia/network` is a virtual file, not ROOT_FILES. The lookup
        // walker still needs these two real 0755 directories to reach it; the
        // file itself is intercepted before RAMFS open/stat (user/netstatus.rs).
        #[cfg(feature = "full-os")]
        for path in ["/proc", "/proc/cyxia"] {
            match directories.mkdir(fs, path, 0o755) {
                Ok(()) | Err(Errno::Exist) => {}
                Err(error) => return Err(error),
            }
        }
        if name == "sshd-foreground" {
            // The ordinary constructor's umask made /tmp 0755. This trusted
            // service fixture needs a shared sticky directory, without
            // following a replacement symlink or changing another owner's
            // directory. Keep normal process DAC and umask unchanged.
            let tmp = cyxia_ai_fs::Path::resolve(cyxia_ai_fs::Path::ROOT, "/tmp")?;
            let entry = fs.stat(tmp)?;
            if entry.kind != cyxia_ai_fs::Kind::Directory {
                return Err(Errno::Notdir);
            }
            if entry.uid != 0 || entry.gid != 0 {
                return Err(Errno::Perm);
            }
            directories.chmod_resolved(fs, tmp, 0o1777)?;
            for path in ["/run", "/var/empty"] {
                match directories.mkdir(fs, path, 0o755) {
                    Ok(()) | Err(Errno::Exist) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let mut last_parent = None;
        for &(path, _) in ROOT_FILES {
            let parent = path.rsplit_once('/').ok_or(Errno::Inval)?.0;
            if last_parent == Some(parent) {
                continue;
            }
            for (index, _) in path.match_indices('/').skip(1) {
                match directories.mkdir(fs, &path[..index], 0o755) {
                    Ok(()) | Err(Errno::Exist) => {}
                    Err(error) => return Err(error),
                }
            }
            last_parent = Some(parent);
        }
        last_parent = None;
        for &(path, _) in ROOT_FILES {
            let parent = path.rsplit_once('/').ok_or(Errno::Inval)?.0;
            // register_boot_file marks the parent as containing immutable
            // assets. Siblings in the catalog share this single directory bit.
            if last_parent != Some(parent) {
                fs.register_boot_file(cyxia_ai_fs::Path::resolve(cyxia_ai_fs::Path::ROOT, path)?)?;
                last_parent = Some(parent);
            }
        }
        fs.register_boot_file(cyxia_ai_fs::Path::resolve(
            cyxia_ai_fs::Path::ROOT,
            "/dev/null",
        )?)?;
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let uses_session_runtime = matches!(
            image_name,
            "cosmic-comp"
                | "cosmic-config"
                | "cosmic-session"
                | "session-env-probe"
                | "cosmic-settings-daemon"
                | "cosmic-panel"
                | "cosmic-app-library"
                | "cosmic-applet-workspaces"
                | "cosmic-applet-tiling"
                | "workspace-state-probe"
                | "workspace-window-probe"
                | "cosmic-notifications"
                | "notification-probe"
                | "settings-probe"
                | "theme-defaults"
                | "session-process-probe"
                | "flock-probe"
                | "cyxia-nm-shim"
                | "dbus-daemon"
                | "dbus-send"
                | "dbus-probe"
        );
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        crate::wayland_session::validate(fs)?;
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        if uses_session_runtime {
            cyxia_posix::runtime_directory::validate(fs)?;
        }
        let mut random = [0u8; 16];
        super::entropy::fill(&mut random)?;
        // Keep the existing per-process 8-page admission floor while the image
        // obtains its own separately accounted executable-memory grant. The old
        // fixed user image is immediately unmapped before any entry occurs.
        let slot = self.launch("idle", true)?;
        let runner = &mut self.runners[slot];
        let owner = runner.lease.ok_or(Errno::Io)?.0;
        #[cfg(feature = "v0303-browser-wayland-selftest")]
        {
            runner.process.enable_linux_credentials();
            if let Err(error) = crate::wayland_session::configure(runner.process.credentials_mut())
            {
                self.kill_runner(slot, fs);
                return Err(error);
            }
        }
        let normal_argv: &[&[u8]] = &[path.as_bytes()];
        let openssh_probe_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"--case",
            openssh_probe_case.unwrap_or(b""),
            b"--self",
            b"/bin/openssh-probe",
        ];
        let sshd_version_argv: &[&[u8]] = &[path.as_bytes(), b"-V"];
        // Diagnostic entry points never start a listener. A test key is created
        // only inside a fresh guest, outside the immutable deployment catalog.
        let sshd_check_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"-t",
            b"-f",
            b"/etc/ssh/sshd_config",
            b"-h",
            b"/ssh-test/hostkey",
        ];
        let sshd_foreground_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"-D",
            b"-e",
            b"-f",
            b"/etc/ssh/sshd_config",
            b"-h",
            b"/ssh-test/hostkey",
        ];
        let ssh_keygen_test_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"-q",
            b"-t",
            b"ed25519",
            b"-N",
            b"",
            b"-f",
            b"/ssh-test/hostkey",
        ];
        let bash_probe_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"--case",
            bash_probe_case.unwrap_or(b""),
            b"--self",
            b"/bin/bash-probe",
        ];
        let bash_smoke_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"--noprofile",
            b"--norc",
            b"/tests/bash/run.sh",
        ];
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let bash_smoke_environment: &[&[u8]] = &[
            b"PATH=",
            b"LC_ALL=C",
            b"LANG=C",
            b"TZ=UTC",
            b"TERM=dumb",
            b"HOME=/bwork/home",
            b"TMPDIR=/bwork/tmp",
            b"CYX_BASH=/bin/bash",
        ];
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let legacy_environment: &[&[u8]] = &[
            b"PATH=/bin",
            b"LANG=C",
            b"TZ=UTC",
            b"DISPLAY=:0",
            b"HOME=/",
            b"GSETTINGS_BACKEND=memory",
            b"GIO_USE_VFS=local",
            b"GTK_USE_PORTAL=0",
            b"GTK_IM_MODULE=simple",
        ];
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let session_environment: &[&[u8]] = &[
            b"PATH=/bin",
            b"LANG=en_US.UTF-8",
            b"TZ=UTC",
            b"HOME=/",
            cyxia_posix::runtime_directory::ENVIRONMENT,
            b"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/0/bus",
            b"DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus",
        ];
        let cosmic_argv: &[&[u8]] = &[
            path.as_bytes(),
            if name == "cosmic-version" {
                b"--version"
            } else {
                b"--no-xwayland"
            },
        ];
        let session_argv: &[&[u8]] = if name == "cosmic-session-version" {
            &[path.as_bytes(), b"--version"]
        } else {
            &[path.as_bytes(), b"/bin/cosmic-comp", b"--no-xwayland"]
        };
        let session_probe_argv: &[&[u8]] = &[path.as_bytes(), path.as_bytes()];
        let notifications_handshake_argv: &[&[u8]] = &[path.as_bytes(), b"handshake"];
        let settings_prepare_argv: &[&[u8]] = &[path.as_bytes(), b"prepare"];
        let theme_defaults_argv: &[&[u8]] = &[
            path.as_bytes(),
            if name == "theme-defaults-light" {
                b"light"
            } else {
                b"dark"
            },
        ];
        let pipe_capacity_legacy_argv: &[&[u8]] = &[path.as_bytes(), b"6"];
        let filesystem_verify_argv: &[&[u8]] = &[path.as_bytes(), b"verify"];
        // The direct desktop shell entry targets the existing first compositor.
        // Session-launched children instead inherit its actual SetEnv handoff.
        #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
        let settings_environment: &[&[u8]] = &[
            b"PATH=/bin",
            b"LANG=en_US.UTF-8",
            b"TZ=UTC",
            b"HOME=/",
            cyxia_posix::runtime_directory::ENVIRONMENT,
            b"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/0/bus",
            b"DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus",
            b"XDG_CONFIG_HOME=/run/user/0/.config",
            b"XDG_STATE_HOME=/run/user/0/.local/state",
            b"WAYLAND_DISPLAY=wayland-1",
            if image_name == "cosmic-app-library" && !cfg!(feature = "abi-trace") {
                b"RUST_LOG=warn"
            } else {
                b"RUST_LOG=debug"
            },
        ];
        let config_argv: &[&[u8]] = &[
            path.as_bytes(),
            match name {
                "cosmic-config-defaults" => b"defaults",
                "cosmic-config-init" => b"init",
                "cosmic-config-check" => b"exercise",
                "cosmic-config-verify" => b"verify",
                "cosmic-config-raw" => b"exercise-raw",
                "cosmic-config-values" => b"verify-values",
                _ => b"",
            },
        ];
        // Fixture roles select a workload, never the authenticated Wayland
        // identity: the compositor obtains that from the connected socket.
        let dynamic_role: &[u8] = match name {
            "smithay-dynamic-a" => b"1",
            "smithay-dynamic-b" => b"2",
            "smithay-dynamic-c" => b"3",
            "smithay-dynamic-reject" => b"0",
            _ => b"",
        };
        let dynamic_argv: &[&[u8]] = &[path.as_bytes(), dynamic_role];
        let xorg_argv: &[&[u8]] = &[
            path.as_bytes(),
            b":0",
            b"-fp",
            b"built-ins",
            b"-noreset",
            b"-retro",
            b"-a",
            b"1",
            b"-t",
            b"0",
            b"-nolock",
            b"-dumbSched",
        ];
        let interactive_argv: &[&[u8]] = &[
            path.as_bytes(),
            if name == "x11-demo" {
                b"--demo"
            } else {
                b"--interactive"
            },
        ];
        let twm_argv: &[&[u8]] = &[path.as_bytes(), b"-f", b"/etc/X11/twm/system.twmrc"];
        let gtk_argv: &[&[u8]] = &[path.as_bytes(), b"--smoke"];
        let pcmanfm_argv: &[&[u8]] = &[
            path.as_bytes(),
            if name == "pcmanfm-desktop" {
                b"--desktop"
            } else {
                b"/"
            },
        ];
        let openbox_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"--sm-disable",
            b"--config-file",
            b"/etc/xdg/openbox/rc.xml",
        ];
        let dbus_daemon_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"--nofork",
            b"--nopidfile",
            #[cfg(not(feature = "v0303-desktop-chrome-selftest"))]
            b"--print-address",
            b"--config-file=/etc/dbus-1/session.conf",
        ];
        let dbus_send_argv: &[&[u8]] = &[
            path.as_bytes(),
            b"--session",
            b"--print-reply",
            b"--dest=org.freedesktop.DBus",
            b"/org/freedesktop/DBus",
            b"org.freedesktop.DBus.ListNames",
        ];
        let dbus_uuid_argv: &[&[u8]] = &[path.as_bytes(), b"--ensure=/etc/machine-id"];
        let fsync_argv: &[&[u8]] = &[
            path.as_bytes(),
            match name {
                "fsync-verify" => b"verify",
                "fsync-root" => b"sync-root",
                "fsync-concurrent" => b"concurrent",
                "fsync-interrupt" => b"interrupt",
                "fsync-admitted-interrupt" => b"admitted-interrupt",
                "fsync-reuse" => b"reuse",
                "fsync-concurrent-verify" => b"verify",
                _ => b"",
            },
        ];
        let heap_hold_argv: &[&[u8]] = &[path.as_bytes(), b"hold"];
        let bad_stack_argv: &[&[u8]] = &[path.as_bytes(), b"bad-stack"];
        let egl_x11_argv: &[&[u8]] = &[path.as_bytes(), b"x11"];
        let sp = match runner.executable.load(
            slot,
            owner,
            &plan,
            super::exec_memory::StackInput {
                random,
                credentials: *runner.process.credentials(),
                argv: if openssh_probe_case.is_some() {
                    openssh_probe_argv
                } else if name == "sshd-version" {
                    sshd_version_argv
                } else if name == "sshd-check" {
                    sshd_check_argv
                } else if name == "sshd-foreground" {
                    sshd_foreground_argv
                } else if name == "ssh-keygen-test" {
                    ssh_keygen_test_argv
                } else if bash_probe_case.is_some() {
                    bash_probe_argv
                } else if name == "bash-smoke" {
                    bash_smoke_argv
                } else if matches!(
                    name,
                    "fsync-verify"
                        | "fsync-root"
                        | "fsync-concurrent"
                        | "fsync-interrupt"
                        | "fsync-reuse"
                        | "fsync-admitted-interrupt"
                        | "fsync-concurrent-verify"
                ) {
                    fsync_argv
                } else if name == "heap-pool-hold" {
                    heap_hold_argv
                } else if name == "thread-exit-bad-stack" {
                    bad_stack_argv
                } else if image_name == "dbus-daemon" {
                    dbus_daemon_argv
                } else if image_name == "dbus-send" {
                    dbus_send_argv
                } else if image_name == "dbus-uuidgen" {
                    dbus_uuid_argv
                } else if image_name == "cosmic-comp" {
                    cosmic_argv
                } else if image_name == "session-process-probe" {
                    session_probe_argv
                } else if name == "notifications-peer-handshake" {
                    notifications_handshake_argv
                } else if image_name == "theme-defaults" {
                    theme_defaults_argv
                } else if name == "pipe-capacity-legacy" {
                    pipe_capacity_legacy_argv
                } else if name == "filesystem-probe-verify" {
                    filesystem_verify_argv
                } else if name == "settings-probe-prepare" {
                    settings_prepare_argv
                } else if image_name == "cosmic-session" {
                    session_argv
                } else if image_name == "cosmic-config" {
                    config_argv
                } else if name == "xorg" {
                    xorg_argv
                } else if name == "twm" {
                    twm_argv
                } else if name == "openbox" {
                    openbox_argv
                } else if name == "gtk-smoke" {
                    gtk_argv
                } else if matches!(name, "pcmanfm-desktop" | "pcmanfm-home") {
                    pcmanfm_argv
                } else if matches!(name, "x11-interactive" | "x11-demo") {
                    interactive_argv
                } else if name == "egl-x11-probe" {
                    egl_x11_argv
                } else if !dynamic_role.is_empty() {
                    dynamic_argv
                } else {
                    normal_argv
                },
                #[cfg(feature = "v0303-browser-wayland-selftest")]
                envp: crate::wayland_session::environment(image_name),
                #[cfg(not(feature = "v0303-browser-wayland-selftest"))]
                envp: if name == "bash-smoke" {
                    bash_smoke_environment
                } else if matches!(
                    image_name,
                    "cosmic-settings-daemon"
                        | "cosmic-notifications"
                        | "cosmic-panel"
                        | "cosmic-app-library"
                        | "cosmic-applet-workspaces"
                        | "cosmic-applet-tiling"
                        | "cosmic-applet-network"
                        | "workspace-state-probe"
                        | "workspace-window-probe"
                        | "env-probe"
                        | "rust-env-probe"
                        | "wayland-client-probe"
                        | "zbus-probe"
                ) {
                    settings_environment
                } else if uses_session_runtime {
                    session_environment
                } else {
                    legacy_environment
                },
                execfn: path.as_bytes(),
            },
        ) {
            Ok(sp) => sp,
            Err(error) => {
                self.kill_runner(slot, fs);
                return Err(error);
            }
        };
        #[cfg(target_arch = "aarch64")]
        {
            runner.l2.0[0] = 0;
            for (i, root) in runner.executable.roots() {
                runner.l2.0[i] = root;
            }
        }
        process_arch::make_writable(runner.arena.base_ptr() as u64, CODE_BYTES)?;
        runner.arena.clear();
        runner.thread.context = Context::initialize(plan.entry, sp, true)?;
        runner.process.enable_linux_credentials();
        runner.linux = true;
        #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
        {
            // Only this trusted immutable-image entry grants network authority.
            // Linux UID 0 and subsequent user-selected exec paths cannot grant it.
            runner.network_authority = match name {
                "openssh-probe-tcp-listen" => crate::network::NativeNetAuthority::LoopbackProbe,
                "sshd-foreground" => crate::network::NativeNetAuthority::SshServer,
                "udp-loopback-probe" => crate::network::NativeNetAuthority::LoopbackDatagram,
                "net-web-probe" => crate::network::NativeNetAuthority::InternetClient,
                "resolv-probe" => crate::network::NativeNetAuthority::InternetClient,
                "net-tls-probe" => crate::network::NativeNetAuthority::InternetClient,
                "netcfg-probe" => crate::network::NativeNetAuthority::InternetClient,
                _ => crate::network::NativeNetAuthority::None,
            };
        }
        #[cfg(feature = "v0303-cosmic-net-config")]
        {
            // The writable network-config proposal authority is granted only by
            // this trusted immutable-image entry. UID 0, file modes, argv and
            // user-selected exec paths cannot grant or transfer it; fork/exec
            // reuse a Runner reset by start() and therefore hold None.
            runner.net_config_authority = match name {
                "cyxia-nm-shim" => crate::network::config::ConfigAuthority::NmShim,
                "netcfg-probe" => crate::network::config::ConfigAuthority::NmShim,
                _ => crate::network::config::ConfigAuthority::None,
            };
        }
        // Observability: tee cosmic-comp stderr to serial so session-child blocks
        // are visible (its stderr is otherwise piped to launch_pad). Demo unaffected.
        runner.tee_stderr = cfg!(feature = "cosmic-session") && image_name == "cosmic-comp";
        Ok(slot)
    }
    fn launch(&mut self, mode: &str, native: bool) -> Result<usize, Errno> {
        let mut attempt = Attempt::default();
        let result = self.launch_accounted(mode, native, &mut attempt);
        ai::admission(AiDomain::Process, attempt, &result);
        result
    }
    fn launch_accounted(
        &mut self,
        mode: &str,
        native: bool,
        attempt: &mut Attempt,
    ) -> Result<usize, Errno> {
        // Every launch path reuses Runner storage here. Preserve the old PID's
        // exit receipt before start() can replace its status, including exits
        // from this poll's dispatch, signals and failed launch cleanup.
        #[cfg(feature = "ported")]
        self.publish_child_exits();
        #[cfg(target_arch = "x86_64")]
        let slots = crate::address_space::process_slots();
        #[cfg(target_arch = "aarch64")]
        let slots = SLOTS;
        let slot = self.occupied_runners.trailing_ones() as usize;
        if slot >= slots {
            return Err(Errno::Again);
        }
        // IDs are monotonic for the entire boot, including after slot reuse.
        // Skip the protected task banks without exhausting every later PID.
        let pid = self.next_pid;
        #[cfg(any(
            feature = "v0303-browser-x11-selftest",
            feature = "v0303-browser-wayland-selftest"
        ))]
        let pid = if crate::shell::RESERVED_TASK_IDS.contains(&pid) {
            crate::shell::RESERVED_TASK_IDS.end
        } else {
            pid
        };
        let next = pid
            .checked_add(1)
            .filter(|p| *p < 0x1000_0000)
            .ok_or(Errno::Overflow)?;
        #[cfg(target_arch = "x86_64")]
        self.runners[slot].space.bind(slot, pid);
        let started = self.runners[slot].start(
            mode,
            if native { SERVICES } else { IMAGE },
            pid,
            if native { None } else { Some(500) },
            native,
            &mut self.ledger,
            attempt,
        );
        if let Err(error) = started {
            // A failed publication can retain code aliases, an admitted lease
            // and descriptor owners. Returning an ordinary error would leave
            // the slot/PID reusable and overwrite that custody on the next
            // launch. Until a durable quarantine owner exists, stop here.
            assert!(
                self.runners[slot].lease.is_none(),
                "failed process publication retains custody: {error:?}"
            );
            return Err(error);
        }
        self.occupied_runners |= 1 << slot;
        let owner = self.runners[slot].lease.ok_or(Errno::Io)?.0;
        self.runners[slot].heap.bind(slot, owner);
        #[cfg(target_arch = "aarch64")]
        {
            for (index, root) in self.runners[slot].heap.roots().into_iter().enumerate() {
                self.runners[slot].l2.0[index + (cyxia_posix::vm::BASE / 0x200000) as usize] = root;
            }
            #[cfg(feature = "ported")]
            for (index, root) in self.runners[slot].shared.roots() {
                self.runners[slot].l2.0[index] = root;
            }
        }
        self.next_pid = next;
        self.focus_pid = pid;
        if native {
            self.runners[slot].thread.context.set_argument(
                0,
                match mode {
                    "idle" => 0,
                    "spin" => 1,
                    "fault" => 2,
                    "server" => 3,
                    "client" => 4,
                    "heap" => 5,
                    "heapfault" => 6,
                    "paint" => 7,
                    "fpu" => 8,
                    "heapexec" => 9,
                    _ => unreachable!(),
                },
            );
            self.runners[slot].thread.context.set_argument(1, 0);
        }
        Ok(slot)
    }
    fn kill_runner(&mut self, slot: usize, fs: &mut FileSystem) {
        self.runners[slot].finish(fs, &mut self.ledger, &mut self.ipc, UserState::Killed, 137);
        self.occupied_runners &= !(1 << slot);
    }
    fn pair(&mut self, fs: &mut FileSystem) -> Result<[u32; 2], Errno> {
        let a = self.launch("server", true)?;
        let b = match self.launch("client", true) {
            Ok(slot) => slot,
            Err(error) => {
                self.kill_runner(a, fs);
                return Err(error);
            }
        };
        let pids = [self.runners[a].status.pid, self.runners[b].status.pid];
        match self.ipc.pair(pids[0], pids[1]) {
            Ok(handles) => {
                self.runners[a]
                    .thread
                    .context
                    .set_argument(1, handles[0] as u64);
                self.runners[b]
                    .thread
                    .context
                    .set_argument(1, handles[1] as u64);
                Ok(pids)
            }
            Err(error) => {
                for slot in [a, b] {
                    self.kill_runner(slot, fs);
                }
                Err(error)
            }
        }
    }
    #[cfg(feature = "graphics")]
    fn poll_display(&mut self, time: u64) {
        if let Some((pid, tid)) = self.display_owner
            && let Some(result) = super::graphics::poll_blit()
        {
            self.display_owner = None;
            if let Some(runner) = self.runners.iter_mut().find(|r| r.status.pid == pid) {
                runner.complete_display(tid, result.is_ok(), time);
            }
        }
    }

    fn poll(
        &mut self,
        shell: &mut cyxia_shell::Shell,
        out: &mut impl Write,
        #[cfg(target_arch = "aarch64")] turn: DispatchTurn,
    ) {
        // Shell mutations and final OFD releases feed the same committed journal.
        objects::table().observe_filesystem(shell.fs_mut());
        #[cfg(feature = "ported")]
        {
            self.collect_children();
            // The bounded PTY queue carries the terminal's protected session
            // and foreground group. Deliver to every member of that session;
            // no IRQ accesses a user context or infers group IDs from PIDs.
            for _ in 0..16 {
                let Some((session, group, signal)) = pty::take_group_signal() else {
                    break;
                };
                for runner in self.runners.iter_mut().filter(|r| {
                    r.status.state.active()
                        && r.linux
                        && r.identity.is_some_and(|identity| {
                            identity.session() == session && identity.group() == group
                        })
                }) {
                    let _ = runner.raise_process_signal(
                        u32::from(signal),
                        cyxia_posix::signal::Info {
                            code: 128,
                            ..cyxia_posix::signal::Info::EMPTY
                        },
                    );
                }
            }
        }
        if let Some(request) = shell.take_user_request() {
            match request {
                UserRequest::Execute(name) => {
                    #[cfg(feature = "ported")]
                    match self.launch_executable(name, shell.fs_mut()) {
                        Ok(slot)=> writeln!(out,"\r\nELF pid={} started; ABI=Linux-{}-subset image AI_DIRECT model={} pages={}\r",self.runners[slot].status.pid,if process_arch::IMAGE_ABI==cyxia_posix::ImageAbi::Aarch64 {"AArch64"} else {process_arch::MACHINE},self.runners[slot].executable.model(),self.runners[slot].executable.pages()).unwrap(),
                        Err(error)=>writeln!(out,"\r\nELF start failed: {error:?}\r").unwrap(),
                    }
                    #[cfg(not(feature = "ported"))]
                    writeln!(
                        out,
                        "\r\nELF {name} start failed: ported feature unavailable\r"
                    )
                    .unwrap();
                }
                UserRequest::Run(mode) | UserRequest::Spawn(mode) => {
                    match self.launch(mode, matches!(request, UserRequest::Spawn(_))) {
                        Ok(slot) => writeln!(
                            out,
                            "\r\n{PROCESS_LABEL} pid={} started; memory AI_DIRECT model={} pages=8\r",
                            self.runners[slot].status.pid, PROCESS_ADMISSION_MODEL
                        )
                        .unwrap(),
                        Err(error) => writeln!(out, "\r\n{PROCESS_LABEL} start failed: {error:?}\r").unwrap(),
                    }
                }
                UserRequest::Pair => match self.pair(shell.fs_mut()) {
                    Ok(pids) => writeln!(
                        out,
                        "\r\n{PROCESS_LABEL} IPC pair server={} client={} memory AI_DIRECT model=8193\r",
                        pids[0], pids[1]
                    )
                    .unwrap(),
                    Err(error) => writeln!(out, "\r\n{PROCESS_LABEL} pair failed: {error:?}\r").unwrap(),
                },
                UserRequest::Kill(pid) => {
                    let pid = pid.unwrap_or(self.focus_pid);
                    if let Some(slot) = self
                        .runners
                        .iter()
                        .position(|r| r.status.pid == pid && r.status.state.active())
                    {
                        self.kill_runner(slot, shell.fs_mut());
                        writeln!(out, "\r\n{PROCESS_LABEL} pid={pid} killed; pages reclaimed\r").unwrap();
                    } else {
                        writeln!(out, "\r\n{PROCESS_LABEL} kill failed: Noent\r").unwrap();
                    }
                }
            }
        }
        let time_ns = now_ns();
        let time = time_ns / 1_000_000;
        #[cfg(feature = "ported")]
        self.refresh_job_control(true);
        #[cfg(feature = "ported")]
        objects::table().expire_timers(|| time_ns);
        #[cfg(feature = "graphics")]
        self.poll_display(time);
        for runner in &mut self.runners {
            #[cfg(feature = "ported")]
            runner.poll_itimer(time_ns);
            runner.prepare_threads(time, &mut self.ipc);
        }
        let candidates = core::array::from_fn::<_, SLOTS, _>(|i| {
            let runner = &self.runners[i];
            let waiting_ms = time.saturating_sub(runner.thread.ready_since);
            #[cfg(target_arch = "aarch64")]
            if matches!(turn, DispatchTurn::Shared { early: true })
                && runner.thread.cpu_bound
                && waiting_ms < cyxia_ai_runtime::USER_STARVATION_MS
            {
                // Defer only this early poll. Do not reset ready_since or
                // charge a slice. All peers re-enter at the next full turn.
                return None;
            }
            (runner.status.state == UserState::Running).then_some(cyxia_ai_runtime::UserCandidate {
                waiting_ms,
                cpu_bound: runner.thread.cpu_bound,
            })
        });
        #[cfg(target_arch = "x86_64")]
        self.dispatch_parallel(candidates, shell, out);
        #[cfg(target_arch = "aarch64")]
        if let Some(decision) = process_dispatch_policy(&candidates) {
            ai::record(AiDomain::CpuProcess, |c| c.proposal(decision.model));
            let ready = candidates.iter().flatten().count();
            let competing = shell
                .runtime_mut()
                .tasks()
                .filter(|t| t.state == cyxia_ai_runtime::TaskState::Ready && !t.paused)
                .count()
                + ready
                - 1
                + usize::from(matches!(turn, DispatchTurn::Shared { .. }));
            let runner = &mut self.runners[decision.index];
            if runner.tick(shell.fs_mut(), &mut self.ledger, &mut self.ipc, competing) {
                runner.status.rank_model = decision.model;
                match decision.source {
                    DecisionSource::AiDirect => {
                        runner.status.ai_selections = runner.status.ai_selections.saturating_add(1)
                    }
                    DecisionSource::SafetyGuard => {
                        runner.status.guard_selections =
                            runner.status.guard_selections.saturating_add(1)
                    }
                    _ => unreachable!(),
                }
                ai::record(AiDomain::CpuProcess, |c| c.dispatch(decision.source));
            } else {
                ai::record(AiDomain::CpuProcess, |c| c.cancelled());
            }
            #[cfg(feature = "graphics")]
            if matches!(runner.thread.waiting, Some(Wait::Display)) {
                // A successful submission copied pixels into pinned DMA memory;
                // retain this PID until its fence even if the process is killed.
                assert!(self.display_owner.is_none());
                self.display_owner = Some((runner.status.pid, runner.thread.tid));
            }
            runner.thread.ready_since = now();
            if !runner.status.state.active() {
                self.occupied_runners &= !(1 << decision.index);
                writeln!(
                    out,
                    "\r\n{PROCESS_LABEL} pid={} {:?} code={} free_pages={} {FAULT_LABEL}={:#x} far={:#x}\r",
                    runner.status.pid,
                    runner.status.state,
                    runner.status.code,
                    self.ledger.snapshot().free,
                    runner.status.esr,
                    runner.status.far
                )
                .unwrap();
            }
        }
        #[cfg(feature = "ported")]
        {
            for index in 0..SLOTS {
                self.service_spawn(index, shell.fs_mut());
                self.service_signals(index);
            }
            self.collect_children();
        }
        // Check a freshly submitted transfer, or the flush from the earlier poll,
        // before the foreground goes idle. Each check consumes at most one response.
        #[cfg(feature = "graphics")]
        if self.display_owner.is_some() {
            self.poll_display(now());
        }
        let free = self.ledger.snapshot().free;
        for runner in &mut self.runners {
            // All dispatch contexts are back under CPU0 ownership here. These
            // saved registers help locate slow initialization without sampling
            // an active AP or changing scheduling/resource decisions.
            runner.status.observed_tid = runner.thread.tid;
            runner.status.observed_pc = runner.thread.context.pc();
            runner.status.observed_sp = runner.thread.context.sp();
            runner.status.observed_syscall = runner.thread.context.syscall_number();
            #[cfg(target_arch = "x86_64")]
            {
                runner.status.space_retire_ns = runner.space.retired_ns();
                runner.status.space_revoke_ns = runner.space.revoked_ns();
            }
            runner.status.free_pages = free;
            runner.status.heap_pages = runner.heap.used();
            runner.status.heap_free = runner.heap.free();
            runner.status.heap_model = runner.heap.model;
            let usage = runner.heap.usage();
            runner.status.heap_peak = usage.peak_pages;
            runner.status.heap_allocations = usage.allocations;
            runner.status.heap_peak_allocations = usage.peak_allocations;
            runner.status.heap_largest_free = usage.largest_free;
            #[cfg(feature = "ported")]
            {
                runner.status.image_pages = runner.executable.pages();
                runner.status.image_free = runner.executable.free();
            }
        }
        shell.set_user_processes(core::array::from_fn(|i| self.runners[i].status));
        if let Some(runner) = self.runners.iter().find(|r| r.status.pid == self.focus_pid) {
            shell.set_user_status(runner.status);
        }
    }
}
pub fn poll(
    shell: &mut cyxia_shell::Shell,
    out: &mut impl Write,
    #[cfg(target_arch = "aarch64")] turn: DispatchTurn,
) {
    #[cfg(any(
        feature = "v0303-browser-x11-selftest",
        feature = "v0303-browser-wayland-selftest"
    ))]
    browser_unix::drain(shell.fs_mut()).expect("browser socket rights cleanup");
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    inet::turn();
    // CPU0 owns all process services and backing. Only owned architectural
    // Context+ProcessSpace jobs cross to APs, and the whole phase is drained
    // before this service accesses user memory or process metadata again.
    unsafe {
        (&mut *core::ptr::addr_of_mut!(SUPERVISOR)).poll(
            shell,
            out,
            #[cfg(target_arch = "aarch64")]
            turn,
        );
    }
}
/// CPU0 only, outside the drained AP phase. This hint does not select a thread,
/// wake waiters, or change grants; ordinary policy still decides the next job.
#[cfg(any(target_arch = "x86_64", feature = "cosmic-session"))]
pub fn runnable() -> bool {
    let supervisor = unsafe { &*core::ptr::addr_of!(SUPERVISOR) };
    supervisor
        .runners
        .iter()
        .any(|runner| runner.status.state.active() && runner.has_runnable_thread())
}
/// CPU0 snapshot of cumulative process/worker receipts; never resets on PID reuse.
pub fn ai_status(out: &mut impl Write) {
    ai::status(out);
    #[cfg(feature = "ported")]
    pipes::status(out);
    #[cfg(feature = "ported")]
    unix::status(out);
    #[cfg(target_arch = "x86_64")]
    parallel::status(out);
    object_status(out);
    #[cfg(feature = "full-os")]
    crate::user_heap::pool_status(out);
    #[cfg(feature = "ported")]
    crate::shared_memory::status(out);
}
pub fn object_snapshot() -> cyxia_posix::open_description::Snapshot {
    objects::table().snapshot()
}
pub fn object_status(out: &mut impl Write) {
    let s = object_snapshot();
    writeln!(
        out,
        "OFD_OBJECTS live={} references={} retired={} capacity={} epolls={} watches={} fd_refs={} staged_refs={} inflight_refs={} staged_messages={} inflight_messages={} inotify_instances={} inotify_watches={} inotify_events={}\r",
        s.live, s.references, s.retired, s.capacity, s.epolls, s.watches, s.fd_references, s.staged_references, s.inflight_references, s.staged_messages, s.inflight_messages, s.inotify_instances, s.inotify_watches, s.inotify_events
    )
    .unwrap();
    writeln!(out, "ANCILLARY_OBJECTS messages={} references={} staged_messages={} inflight_messages={} staged_refs={} inflight_refs={} capacity_messages={} capacity_references={} backing=BOOTSTRAP policy=AI_DIRECT model=8193\r", s.staged_messages + s.inflight_messages, s.staged_references + s.inflight_references, s.staged_messages, s.inflight_messages, s.staged_references, s.inflight_references, cyxia_posix::ancillary::MESSAGES, cyxia_posix::ancillary::REFERENCES).unwrap();
    #[cfg(feature = "ported")]
    {
        let p = pty::snapshot();
        writeln!(
            out,
            "PTY_OBJECTS live={} endpoints={} sessions={} pending_signals={} free={} capacity={}\r",
            p.live,
            p.endpoints,
            p.sessions,
            p.pending_signals,
            p.free,
            cyxia_posix::pty::PTYS
        )
        .unwrap();
    }
    #[cfg(any(feature = "openssh-server", feature = "v0303-cosmic-net-internet"))]
    match crate::network::status() {
        Ok(net) => writeln!(out,
            "OPENSSH_NETWORK initialized={} physical={} endpoints={} active={} pending={} draining={} denied={} turns={} frames={} owner=COMPAT_FOREGROUND\r",
            net.initialized, net.physical, net.endpoints, net.active, net.pending,
            net.draining, net.denied, net.turns, net.frames).unwrap(),
        Err(error) => writeln!(out, "OPENSSH_NETWORK unavailable={error:?}\r").unwrap(),
    }
}
/// Compact read-only foreground snapshot, separate from the full system dump.
pub fn object_details(out: &mut impl Write) {
    object_status(out);
    ai::shared_status(out);
    #[cfg(feature = "ported")]
    unix::status(out);
    #[cfg(feature = "full-os")]
    crate::user_heap::pool_status(out);
    #[cfg(feature = "ported")]
    crate::shared_memory::status(out);
    // Bounded by the actual production slot/FD tables.
    let supervisor = unsafe { &*core::ptr::addr_of!(SUPERVISOR) };
    for runner in supervisor
        .runners
        .iter()
        .filter(|r| r.status.state.active())
    {
        let live = (0..cyxia_posix::OPEN_MAX)
            .filter(|&fd| runner.process.flags(fd as i32).is_ok())
            .count();
        writeln!(
            out,
            "PROCESS_FDS pid={} live={} capacity={}\r",
            runner.status.pid,
            live,
            runner.process.fd_limit()
        )
        .unwrap();
    }
}

#[cfg(target_arch = "x86_64")]
impl Runner {
    #[cfg(feature = "ported")]
    fn contains_user_mapping(&self, address: u64) -> bool {
        self.heap.contains_mapping(address)
            || self.executable.validate(address, 1, false).is_ok()
            || self.shared.contains_mapping(address)
    }
    fn prepare_space(&mut self) -> Result<(), Errno> {
        let started = now_ns();
        let result = self.build_space();
        self.status.space_prepare_ns = self
            .status
            .space_prepare_ns
            .saturating_add(now_ns().saturating_sub(started));
        if let Err(error) = result {
            process_arch::trace_entry_error(
                "prepare_space",
                self.status.pid,
                self.thread.tid,
                format_args!("errno={error:?}"),
            );
        }
        result
    }
    fn build_space(&mut self) -> Result<(), Errno> {
        let pid = self.status.pid;
        let tid = self.thread.tid;
        let fail = |stage: &'static str, error: Errno| {
            process_arch::trace_entry_error(stage, pid, tid, format_args!("errno={error:?}"));
            error
        };
        let fresh = self
            .space
            .begin()
            .map_err(|error| fail("build.begin", error))?;
        if fresh {
            self.status.space_rebuilds = self.status.space_rebuilds.saturating_add(1);
        } else {
            self.status.space_reuses = self.status.space_reuses.saturating_add(1);
        }
        #[cfg(feature = "ported")]
        if self.linux {
            self.executable
                .publish_space(&mut self.space, fresh)
                .map_err(|error| fail("build.executable", error))?;
        }
        #[cfg(not(feature = "ported"))]
        let native = true;
        #[cfg(feature = "ported")]
        let native = !self.linux;
        if native && fresh {
            let physical = self.arena.base_ptr() as u64 - super::HIGH;
            for index in 0..MAPPED_PAGES as usize {
                let virtual_page = if index < 6 { 256 + index } else { 257 + index };
                self.space
                    .map(
                        virtual_page as u64 * 4096,
                        physical + index as u64 * 4096,
                        if index < 4 { 5 } else { 3 },
                    )
                    .map_err(|error| fail("build.native", error))?;
            }
        }
        self.heap
            .publish_space(&mut self.space, fresh)
            .map_err(|error| fail("build.heap", error))?;
        #[cfg(feature = "ported")]
        self.shared
            .publish_space(&mut self.space, fresh)
            .map_err(|error| fail("build.shared", error))?;
        Ok(())
    }
}

impl Runner {
    fn unmap_heap(&mut self, address: u64, pages: usize) -> Result<(), Errno> {
        #[cfg(target_arch = "x86_64")]
        return self.heap.unmap_with_revoke(address, pages, |start, count| {
            self.space
                .revoke_range(start, count)
                .expect("heap PTE revoke failed; retain backing");
        });
        #[cfg(target_arch = "aarch64")]
        self.heap.unmap(address, pages)
    }
}

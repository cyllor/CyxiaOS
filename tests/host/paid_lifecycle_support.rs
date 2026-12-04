#![allow(dead_code, unexpected_cfgs)]

extern crate self as cyxia_arch_aarch64;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use cyxia_prototype::domains::maintenance::{BackgroundBudgets, CpuDebit};
use cyxia_prototype::domains::tasks::*;
use cyxia_prototype::domains::{ApplyId, Error, ObjectKey, WINDOW_NS};

const TASKS: usize = 4;
const ZERO: ObjectKey = ObjectKey {
    id: 0,
    generation: 0,
};
const LOCAL_REQUEST_CALLER: ObjectKey = ObjectKey {
    id: u64::MAX - 3,
    generation: 1,
};
const BUILTIN_WINDOW_HEADROOM_NS: u64 = 20_000_000;

static NOW: AtomicU64 = AtomicU64::new(100_000_000);
static WORK: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(true);
static LOCK: owner_gate::Gate = owner_gate::Gate::new();
static DENY_SETTLE: AtomicBool = AtomicBool::new(false);
static FILE_BUSY: [AtomicBool; TASKS] = [const { AtomicBool::new(false) }; TASKS];
static FILE_DONE: [AtomicBool; TASKS] = [const { AtomicBool::new(false) }; TASKS];
static FILE_PENDING: [AtomicBool; TASKS] = [const { AtomicBool::new(false) }; TASKS];
static RETURN_PENDING: [AtomicBool; TASKS] = [const { AtomicBool::new(false) }; TASKS];
static COMPLETE_READY: [AtomicBool; TASKS] = [const { AtomicBool::new(false) }; TASKS];
static COMPLETE_ACTUAL: [AtomicU64; TASKS] = [const { AtomicU64::new(0) }; TASKS];
static COMPLETE_AT: [AtomicU64; TASKS] = [const { AtomicU64::new(0) }; TASKS];
static CREDIT_KIND: [AtomicU64; TASKS] = [const { AtomicU64::new(0) }; TASKS];
static CREDIT_NS: [AtomicU64; TASKS] = [const { AtomicU64::new(0) }; TASKS];
static ZERO_BUSY_FRAME: AtomicUsize = AtomicUsize::new(usize::MAX);
static RETIRED: AtomicU64 = AtomicU64::new(0);
static FILE_EXITS: AtomicU64 = AtomicU64::new(0);
static RELEASES: std::sync::Mutex<Vec<(ObjectKey, u64, usize)>> = std::sync::Mutex::new(Vec::new());

pub mod cpu {
    pub fn slot() -> usize {
        0
    }
}
mod timer {
    use super::*;
    pub fn ticks() -> u64 {
        NOW.load(Ordering::Acquire)
    }
    pub fn frequency() -> u64 {
        1_000_000_000
    }
    pub fn cpu_ticks() -> u64 {
        WORK.load(Ordering::Acquire)
    }
    pub fn cpu_elapsed_ns(start: u64) -> u64 {
        cpu_ticks() - start
    }
    pub fn cpu_ns(ticks: u64) -> u64 {
        ticks
    }
}
fn now_ns() -> u64 {
    timer::ticks()
}
fn work(ns: u64) {
    WORK.fetch_add(ns, Ordering::AcqRel);
    NOW.fetch_add(ns, Ordering::AcqRel);
}
fn group(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}

#[derive(Clone, Copy)]
struct Active {
    dispatch: Dispatch,
    state: RunState,
    optional: Option<CpuDebit>,
    cpu_started: Option<u64>,
}
struct State {
    scheduler: Scheduler,
    active: [Option<Active>; TASKS],
    layout: CpuLayout,
    draining: u64,
    service_admitted: bool,
    background: BackgroundBudgets,
    bills: Vec<(u64, u64, u64)>,
    admission: SpawnAdmission,
    tasks: [Task; TASKS],
    memory: Memory<256, 16>,
    services: ServiceBatch,
    ipc: Ipc<64>,
    remote: (),
    generation: u64,
    facts: Facts,
    lifecycle_cursor: usize,
    exits: [Option<ExitRecord>; 16],
    vectors: [Option<()>; TASKS],
    frame_meta: (),
    wake: u64,
    probe_key: Option<ObjectKey>,
    probe_exit: Option<u64>,
}
impl State {
    const fn new() -> Self {
        Self {
            scheduler: Scheduler::new(),
            active: [None; TASKS],
            layout: CpuLayout {
                business_mask: 13,
                healthy_mask: 15,
                generation: 1,
            },
            draining: 0,
            service_admitted: false,
            background: BackgroundBudgets::new(),
            bills: Vec::new(),
            admission: SpawnAdmission::new(),
            tasks: [Task::EMPTY; TASKS],
            memory: Memory::new(),
            services: ServiceBatch::new(),
            ipc: Ipc::new(),
            remote: (),
            generation: 1,
            facts: Facts {
                cpu: [const { Counter }; 16],
            },
            lifecycle_cursor: 0,
            exits: [None; 16],
            vectors: [None; TASKS],
            frame_meta: (),
            wake: 0,
            probe_key: None,
            probe_exit: None,
        }
    }
}
static mut STATE: State = State::new();
fn effective_layout(s: &State) -> CpuLayout {
    s.layout
}

struct Bank {
    words: [AtomicU64; 32],
}
static DOMAIN_TASK_EVIDENCE: Bank = Bank {
    words: [const { AtomicU64::new(0) }; 32],
};
static TASK_OVERRUN_EVIDENCE: Bank = Bank {
    words: [const { AtomicU64::new(0) }; 32],
};
struct Facts {
    cpu: [Counter; 16],
}
struct Counter;
impl Counter {
    fn add(&self, _: u64, _: u64) {}
}
fn group_index(_: &State, _: ObjectKey) -> Result<usize, Error> {
    Err(Error::NotFound)
}
fn publish_evidence(_: &State) {}
mod storage_fault_capture {
    pub const PROFILE: bool = false;
}
mod baseline_diagnostics {
    pub fn failure(_: usize, _: u64) {}
}
mod replay {
    use super::*;
    pub fn service_admitted() {}
    pub fn work_source(_: ObjectKey, _: u64, _: u16) -> Option<ObjectKey> {
        None
    }
    pub fn member_retired(_: ObjectKey) {
        RETIRED.fetch_add(1, Ordering::Relaxed);
    }
}
mod local_evidence {
    use super::*;
    pub struct Event {
        pub stage: u64,
        pub error: Error,
        pub observed_ns: u64,
        pub spawn_id: u64,
        pub deadline_ns: u64,
        pub task: ObjectKey,
        pub cpu: u16,
        pub group: ObjectKey,
        pub layout: CpuLayout,
        pub entered_ns: u64,
    }
    pub struct Failure;
    impl Failure {
        pub fn capture(_: Event, _: &Scheduler) -> Self {
            Self
        }
    }
    pub fn retain(_: Failure) {}
}
mod capture_credit {
    use super::*;
    pub fn retire(_: usize) -> bool {
        true
    }
    pub fn available(_: usize) -> bool {
        true
    }
    pub fn cancelled(_: usize, _: Dispatch, _: Option<CpuDebit>) {}
}
fn track_credit(_: usize, value: Result<Option<Credit>, Error>) -> Result<Option<Credit>, Error> {
    value
}
fn finish_capture(_: usize, _: u64, _: u64) {}
mod learning_evidence {
    // MEASUREMENT_FACADE
}

// The only fault injected into the settlement boundary is a retained completion.
fn complete_locked(s: &mut State, slot: usize) -> Result<(), Error> {
    if slot == 0 && DENY_SETTLE.load(Ordering::Acquire) {
        return Err(Error::Busy);
    }
    let bill = s.active[slot].map(|active| {
        (
            active.dispatch.sequence,
            COMPLETE_ACTUAL[slot].load(Ordering::Acquire),
            COMPLETE_AT[slot].load(Ordering::Acquire),
        )
    });
    let result = complete_actual_locked(s, slot);
    if slot == 0
        && s.active[slot].is_none()
        && let Some(bill) = bill
    {
        s.bills.push(bill);
    }
    result
}

mod domain_file_abi {
    use super::*;
    pub fn exit(_: ObjectKey) -> Result<(), Error> {
        assert_eq!(
            CREDIT_KIND[0].load(Ordering::Acquire),
            5,
            "cleanup escaped paid credit"
        );
        FILE_EXITS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
mod abi {
    use super::*;
    pub fn release_vector_leases(s: &mut State, i: usize) -> Result<(), Error> {
        assert!(s.vectors[i].is_none());
        Ok(())
    }
    pub struct Mailbox<'a> {
        pub tasks: &'a [Task; TASKS],
        pub wake: &'a mut u64,
        pub received: &'a mut [()],
        pub used: usize,
    }
    impl IpcBackend<64> for Mailbox<'_> {
        fn authorize(&mut self, _: ObjectKey, _: ObjectKey, _: IpcOperation) -> Result<(), Error> {
            Ok(())
        }
        fn notify(&mut self, _: ObjectKey, _: ObjectKey) -> Result<(), Error> {
            Ok(())
        }
        fn deliver(&mut self, _: ObjectKey, _: ObjectKey, _: &Message<64>) -> Result<(), Error> {
            panic!("cleanup fixture received an unexpected message")
        }
    }
}
struct Pages<'a> {
    tasks: &'a [Task; TASKS],
    remote: (),
    load: Option<()>,
    frame_meta: &'a mut (),
}
impl MemoryBackend for Pages<'_> {
    fn zero(&mut self, frame: usize) -> Result<(), Error> {
        if CREDIT_KIND[0].load(Ordering::Acquire) == 5 {
            work(1_000);
            if ZERO_BUSY_FRAME.load(Ordering::Acquire) == frame {
                return Err(Error::Busy);
            }
        }
        Ok(())
    }
    fn map(&mut self, _: ObjectKey, _: u64, _: usize, _: bool) -> Result<(), Error> {
        Ok(())
    }
    fn revoke(&mut self, key: ObjectKey, address: u64, frame: usize) -> Result<(), Error> {
        assert_eq!(CREDIT_KIND[0].load(Ordering::Acquire), 5);
        assert!(!COMPLETE_READY[0].load(Ordering::Acquire));
        RELEASES.lock().unwrap().push((key, address, frame));
        Ok(())
    }
    fn load_cache(&mut self, _: ObjectKey, _: u64, _: usize) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn drop_cache(&mut self, _: CacheHandle) -> Result<(), Error> {
        Ok(())
    }
}
mod user {
    #[derive(Clone, Copy)]
    pub struct Context;
    impl Context {
        pub const fn empty() -> Self {
            Self
        }
    }
}
static mut CONTEXTS: [user::Context; TASKS] = [user::Context::empty(); TASKS];
static mut FRAME_BYTES: [u8; TASKS * 3 * 4096] = [0xaa; TASKS * 3 * 4096];
unsafe fn frame_ptr(frame: usize) -> Result<*mut u8, Error> {
    if frame >= TASKS * 3 {
        return Err(Error::Range);
    }
    assert_eq!(CREDIT_KIND[0].load(Ordering::Acquire), 5);
    work(20_000);
    Ok(unsafe {
        core::ptr::addr_of_mut!(FRAME_BYTES)
            .cast::<u8>()
            .add(frame * 4096)
    })
}
fn synchronize() {
    work(5_000);
}
fn wake_task(_: &mut State, _: usize) {}
unsafe fn process_return(s: &mut State, i: usize, _: &mut user::Context) {
    s.tasks[i].life = Life::Exiting;
    RETURN_PENDING[i].store(false, Ordering::Release);
}

// PRODUCTION_BODIES
fn setup() {
    NOW.store(100_000_000, Ordering::Release);
    WORK.store(0, Ordering::Release);
    READY.store(true, Ordering::Release);
    DENY_SETTLE.store(false, Ordering::Release);
    ZERO_BUSY_FRAME.store(usize::MAX, Ordering::Release);
    RETIRED.store(0, Ordering::Release);
    FILE_EXITS.store(0, Ordering::Release);
    RELEASES.lock().unwrap().clear();
    for slot in 0..TASKS {
        for flag in [
            &FILE_BUSY,
            &FILE_DONE,
            &FILE_PENDING,
            &RETURN_PENDING,
            &COMPLETE_READY,
        ] {
            flag[slot].store(false, Ordering::Release);
        }
        CREDIT_KIND[slot].store(0, Ordering::Release);
    }
    locked(|s| {
        *s = State::new();
        s.admission.register_group(group(11))?;
        s.scheduler.register_group(group(11))?;
        s.scheduler.register_group(group(14))
    })
    .unwrap();
}
struct Existing(ObjectKey);
impl TaskBackend for Existing {
    fn authorize(&mut self, _: &SpawnRequest) -> Result<(), Error> {
        Ok(())
    }
    fn create(&mut self, _: &SpawnRequest) -> CreateOutcome {
        CreateOutcome::Created(self.0)
    }
}
fn child(slot: usize, id: u64, pages: usize) -> ObjectKey {
    let key = group(4096 + slot as u64);
    locked(|s| {
        s.scheduler.admit(
            ThreadSpec {
                key,
                group: group(11),
                cpu: 3,
                allowed_mask: 8,
                minimum_ns: 0,
                budget_ns: 1_000_000,
            },
            s.layout,
            now_ns(),
        )?;
        s.admission.submit(
            SpawnRequest {
                caller: group(23),
                request_id: id,
                package: group(7),
                group: group(11),
                payload_hash: [0; 32],
                recovery: false,
            },
            now_ns(),
            &mut Existing(key),
        )?;
        s.admission.service_one(now_ns(), &mut Existing(key))?;
        s.memory.register_owner(key, pages)?;
        s.memory.reserve(key, 0x10000, pages, true)?;
        let mut backend = Pages {
            tasks: &s.tasks,
            remote: (),
            load: None,
            frame_meta: &mut s.frame_meta,
        };
        for page in 0..pages {
            s.memory
                .fault(key, 0x10000 + page as u64 * 4096, true, &mut backend)?;
        }
        s.tasks[slot] = Task {
            key,
            parent: group(23),
            spawn_id: id,
            group: group(11),
            life: Life::Exiting,
            deadline: u64::MAX,
            cpu: 3,
            terminal_seen: true,
            response: 55,
            regions: [0x10000, 0, 0, 0, 0, 0, 0, 0],
            region_count: 1,
            ..Task::EMPTY
        };
        Ok(())
    })
    .unwrap();
    key
}
fn bills() -> Vec<(u64, u64, u64)> {
    locked(|s| Ok(s.bills.clone())).unwrap()
}

// LIFECYCLE_CASES
fn advance() {
    service_segment(|| {
        locked(|s| {
            lifecycle_turn(s);
            Ok(())
        })
    })
    .unwrap()
    .unwrap();
}
fn exit_for(key: ObjectKey) -> Option<ExitRecord> {
    locked(|s| {
        Ok(s.exits
            .iter()
            .flatten()
            .find(|record| record.key == key)
            .copied())
    })
    .unwrap()
}

#[test]
fn lifecycle_custody_selects_only_one_and_rotates_past_busy() {
    setup();
    let first = child(0, 7, 1);
    let second = child(1, 8, 1);
    FILE_BUSY[0].store(true, Ordering::Release);
    advance();
    assert_eq!(
        FILE_EXITS.load(Ordering::Acquire),
        0,
        "one service segment processed two items"
    );
    assert_eq!(locked(|s| Ok(s.lifecycle_cursor)), Ok(1));
    advance();
    assert_eq!(
        RETIRED.load(Ordering::Acquire),
        1,
        "one service segment processed two items"
    );
    assert!(exit_for(first).is_none());
    let exit = exit_for(second).unwrap();
    assert_eq!(
        (exit.parent, exit.value, exit.finished_ns),
        (group(23), 55, now_ns())
    );
}

#[test]
fn lifecycle_custody_settles_the_original_dispatch_before_cleanup() {
    setup();
    let key = child(0, 7, 1);
    locked(|s| {
        let dispatch = s
            .scheduler
            .dispatch(3, s.layout, now_ns(), 1_000_000)?
            .unwrap();
        s.active[3] = Some(Active {
            dispatch,
            state: RunState::Runnable,
            optional: None,
            cpu_started: None,
        });
        Ok(())
    })
    .unwrap();
    advance();
    assert!(exit_for(key).is_none());
    assert_eq!(FILE_EXITS.load(Ordering::Acquire), 0);
    FILE_BUSY[0].store(true, Ordering::Release);
    COMPLETE_ACTUAL[3].store(35_000, Ordering::Release);
    COMPLETE_AT[3].store(now_ns(), Ordering::Release);
    COMPLETE_READY[3].store(true, Ordering::Release);
    advance();
    assert!(
        !COMPLETE_READY[3].load(Ordering::Acquire),
        "settlement did not clear the original dispatch"
    );
    assert_eq!(locked(|s| s.scheduler.thread_cpu_ns(key)), Ok(35_000));
    assert_eq!(FILE_EXITS.load(Ordering::Acquire), 0);
    FILE_BUSY[0].store(false, Ordering::Release);
    advance();
    assert!(exit_for(key).is_some());
    assert_eq!(RETIRED.load(Ordering::Acquire), 1);
}

#[test]
fn lifecycle_custody_keeps_remaining_pages_until_revoke_confirms() {
    setup();
    let key = child(2, 7, 66);
    advance();
    assert_eq!(locked(|s| s.memory.owner_pages(key)), Ok(2));
    assert!(exit_for(key).is_none());
    assert_eq!(
        locked(|s| s.memory.resident(key, 0x10000 + 64 * 4096)).err(),
        Some(Error::Busy)
    );

    ZERO_BUSY_FRAME.store(64, Ordering::Release);
    advance();
    assert_eq!(locked(|s| s.memory.owner_pages(key)), Ok(2));
    assert!(exit_for(key).is_none());
    ZERO_BUSY_FRAME.store(usize::MAX, Ordering::Release);
    advance();
    assert!(exit_for(key).is_some());
    assert_eq!(locked(|s| s.memory.owner_pages(key)), Err(Error::Stale));
    assert_eq!(RETIRED.load(Ordering::Acquire), 1);
    let released = RELEASES.lock().unwrap();
    for frame in 0..64 {
        assert_eq!(
            released.iter().filter(|release| release.2 == frame).count(),
            1,
            "already freed page was revoked again"
        );
    }
    assert_eq!(
        released.iter().filter(|release| release.2 == 64).count(),
        2,
        "uncertain revoke was not retried idempotently"
    );
}

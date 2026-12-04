//! V0.20 fixed-CPU0 advisory runtime. Historical handoff state is inert.
//!
//! CPU0 owns both scheduling accounting and the restartable EL0 advisory model.
//! Business CPUs consume separately admitted, bounded execution credits.
//! Business programs are explicitly bounded CPU workloads, not desktop services.
use super::*;
#[path = "../../../../user/prototype-runtime/abi.rs"]
mod abi;
#[path = "../../../../user/prototype-runtime/dynamic.rs"]
mod dynamic;
use cyxia_kernel_core::control_plane::image::{BASE, Image, PAGES};
use cyxia_prototype::cores::{CoreSet, Cores, Plane as OwnerPlane, ThreadSpec};
use dynamic::{Handoff, NativeStop};
#[used]
#[unsafe(no_mangle)]
static RUNTIME_SERVICE_ELF: [u8; include_bytes!(concat!(
    env!("OUT_DIR"),
    "/prototype-runtime.elf"
))
.len()] = *include_bytes!(concat!(env!("OUT_DIR"), "/prototype-runtime.elf"));
const FAULT_MODE: u64 = include!(concat!(env!("OUT_DIR"), "/runtime-fault.rs"));
const MAGIC: u64 = 0x43595852554e3133;
const RECORDS: usize = 32;
const RECORD_WORDS: usize = 24;
// Reserve 10 ms before each 1 ms timer slice, including observed TCG/return
// latency. A longer actual dispatch fails shut instead of hiding the overrun.
const SLICE_MILLI: u16 = 100;
#[repr(C, align(4096))]
struct RuntimeEvidence([AtomicU64; 1024]);
#[used]
#[unsafe(no_mangle)]
static RUNTIME_V13_EVIDENCE: RuntimeEvidence = RuntimeEvidence([const { AtomicU64::new(0) }; 1024]);
static mut IMAGE: [Page; PAGES] = [const { Page::ZERO }; PAGES];
static mut INPUT: Page = Page::ZERO;
static mut SECOND_INPUT: Page = Page::ZERO;
static mut SECOND_OUTPUT: Page = Page::ZERO;
static mut SECOND_STACK: [Page; 8] = [const { Page::ZERO }; 8];
static SECOND_REQUEST: AtomicU64 = AtomicU64::new(0);
static SECOND_START: AtomicU64 = AtomicU64::new(0);
static STOP_OPERATION: AtomicU64 = AtomicU64::new(0);
static STOP_ACK: AtomicU64 = AtomicU64::new(0);
static STOP_TASK_ACK: AtomicU64 = AtomicU64::new(0);
static STOP_IRQ_ACK: AtomicU64 = AtomicU64::new(0);
static STOP_TLB_ACK: AtomicU64 = AtomicU64::new(0);
static STOP_REF_ACK: AtomicU64 = AtomicU64::new(0);
static IRQ_INFLIGHT: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static COORDINATOR_CLAIMED: AtomicBool = AtomicBool::new(false);
static mut OUTPUT: Page = Page::ZERO;
static mut STACK_PAGES: [Page; 8] = [const { Page::ZERO }; 8];
static ENTRY: AtomicU64 = AtomicU64::new(0);
// 0 idle; 1 request published; 2 owned by the advisory model worker (CPU0 in
// the standalone fixed-CPU0 profile); 3 reply; 4 failure.
static REQUEST: AtomicU64 = AtomicU64::new(0);
static REQUEST_START: AtomicU64 = AtomicU64::new(0);
static REQUEST_END: AtomicU64 = AtomicU64::new(0);
static RESULT_KIND: AtomicU64 = AtomicU64::new(0);
static RESULT_ESR: AtomicU64 = AtomicU64::new(0);
static RESULT_PREEMPTIONS: AtomicU64 = AtomicU64::new(0);
// Each worker is the sole writer of its slot. Avoid a cross-core exclusive RMW
// at the synchronous probe-return boundary; readers sum the four exact counts.
static PROTECTED: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
// Per-CPU one-credit mailboxes: idle / grant / executing / completion / expired.
static DISPATCH: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static EXPIRES: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static ELAPSED: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static TOTAL_TICKS: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
static OVERRUNS: AtomicU64 = AtomicU64::new(0);
static CLOCK_ORIGIN: AtomicU64 = AtomicU64::new(0);
static CONTROL_MAX_DEBIT: AtomicU64 = AtomicU64::new(0);
static CONTROL_TICKS: AtomicU64 = AtomicU64::new(0);
static CONTROL_TOTAL_DEBIT: AtomicU64 = AtomicU64::new(0);
static CONTROL_OVERRUNS: AtomicU64 = AtomicU64::new(0);
static MAX_SLICE: [AtomicU64; C] = [const { AtomicU64::new(0) }; C];
fn record_protected() {
    let counter = &PROTECTED[cpu::slot()];
    counter.store(
        counter.load(Ordering::Relaxed).saturating_add(1),
        Ordering::Release,
    );
}
fn protected_count() -> u64 {
    PROTECTED.iter().fold(0u64, |total, counter| {
        total.saturating_add(counter.load(Ordering::Acquire))
    })
}

fn image_ptr() -> *mut Page {
    core::ptr::addr_of_mut!(IMAGE).cast::<Page>()
}
fn input_ptr(slot: usize) -> *mut Page {
    if slot == 1 {
        core::ptr::addr_of_mut!(INPUT)
    } else {
        core::ptr::addr_of_mut!(SECOND_INPUT)
    }
}
fn output_ptr(slot: usize) -> *mut Page {
    if slot == 1 {
        core::ptr::addr_of_mut!(OUTPUT)
    } else {
        core::ptr::addr_of_mut!(SECOND_OUTPUT)
    }
}
fn stack_ptr(slot: usize) -> *mut Page {
    if slot == 1 {
        core::ptr::addr_of_mut!(STACK_PAGES).cast::<Page>()
    } else {
        core::ptr::addr_of_mut!(SECOND_STACK).cast::<Page>()
    }
}

pub(super) unsafe fn init() {
    let image = Image::parse(&RUNTIME_SERVICE_ELF).expect("runtime EL0 image");
    unsafe {
        let leaf = &mut *core::ptr::addr_of_mut!(LEAVES).cast::<Page>().add(3);
        leaf.0.fill(0);
        let arena = image_ptr().cast::<u8>();
        for segment in image.segments.iter().take(image.count) {
            let offset = (segment.address - BASE) as usize;
            core::ptr::copy_nonoverlapping(
                image.bytes.as_ptr().add(segment.offset),
                arena.add(offset),
                segment.file_size,
            );
            for page in offset / 4096..(offset + segment.memory_size).div_ceil(4096) {
                leaf.0[BASE as usize / 4096 + page] = mmu::encode_user_leaf(
                    PhysAddr(phys(arena.add(page * 4096) as u64)),
                    false,
                    segment.executable,
                )
                .unwrap();
            }
        }
        for offset in (0..PAGES * 4096).step_by(64) {
            core::arch::asm!("dc cvau, {}", in(reg) arena.add(offset), options(nostack));
        }
        core::arch::asm!("dsb ish", options(nostack));
        leaf.0[abi::INPUT_VA as usize / 4096] =
            mmu::encode_user_leaf(PhysAddr(phys(input_ptr(1) as u64)), false, false).unwrap();
        leaf.0[abi::OUTPUT_VA as usize / 4096] =
            mmu::encode_user_leaf(PhysAddr(phys(output_ptr(1) as u64)), true, false).unwrap();
        for n in 0..8 {
            let address = stack_ptr(1).cast::<Page>().add(n);
            leaf.0[0xb1 + n] =
                mmu::encode_user_leaf(PhysAddr(phys(address as u64)), true, false).unwrap();
        }
    }
    ENTRY.store(image.entry, Ordering::Release);
}
fn fresh(mode: u64) -> user::Context {
    let mut context = user::Context::empty();
    context.pc = ENTRY.load(Ordering::Acquire);
    context.sp = abi::STACK_TOP;
    context.regs[0] = mode;
    context
}
pub(super) struct Worker {
    context: Option<user::Context>,
    preemptions: u64,
    probed: bool,
    window: u64,
    charged: u64,
}
impl Worker {
    pub(super) const fn new() -> Self {
        Self {
            context: None,
            preemptions: 0,
            probed: false,
            window: 0,
            charged: 0,
        }
    }
}
/// One bounded scheduling turn on the control CPU. A stalled model returns on
/// every timer tick; its old context is discarded only after user::enter returns.
fn step(worker: &mut Worker) {
    assert_eq!(cpu::slot(), 0);
    if !worker.probed {
        unsafe {
            core::arch::asm!("ic iallu", "dsb ish", "isb", options(nostack));
        }
        for (n, (address, fsc)) in [
            (abi::INPUT_VA, 0x4f),
            (abi::MODEL_VA, 0x4f),
            (0xb0000, 0x47),
            (0x30000, 0x07),
        ]
        .into_iter()
        .enumerate()
        {
            let mut context = fresh(n as u64 + 1);
            let end = deadline();
            loop {
                execute(&mut context, 3);
                if context.kind != 9 {
                    break;
                }
                if timer::ticks() >= end {
                    fatal(181);
                }
            }
            if context.kind != 8
                || context.esr >> 26 != 0x24
                || context.esr & 0x7f != fsc
                || context.far != address
            {
                fatal(182);
            }
            record_protected();
        }
        worker.probed = true;
    }
    if CONTROL_OVERRUNS.load(Ordering::Acquire) != 0 {
        return;
    }
    if worker.context.is_none() {
        if REQUEST
            .compare_exchange(1, 2, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let sequence = unsafe { (*input_ptr(1)).0[2] };
        unsafe {
            (*output_ptr(1)).0.fill(0);
            for n in 0..8 {
                (*stack_ptr(1).cast::<Page>().add(n)).0.fill(0);
            }
            core::arch::asm!("dsb ish", options(nostack));
        }
        worker.context = Some(fresh(if FAULT_MODE == 1 && sequence == 5 {
            5
        } else {
            0
        }));
        worker.preemptions = 0;
        REQUEST_START.store(timer::ticks(), Ordering::Relaxed);
    }
    if CONTROL_OVERRUNS.load(Ordering::Acquire) != 0 {
        return;
    }
    let frequency = timer::frequency();
    let now = timer::ticks();
    let origin = CLOCK_ORIGIN.load(Ordering::Acquire);
    let window = (now - origin) / (frequency / 10);
    if window > worker.window {
        worker.window = window;
        worker.charged = 0;
    }
    let timed_out = now - REQUEST_START.load(Ordering::Relaxed) >= frequency / 10;
    let context = worker.context.as_mut().unwrap();
    if !timed_out {
        let end_window = origin + (window + 1) * (frequency / 10);
        if worker.charged + u64::from(SLICE_MILLI) > 700 || now + frequency / 100 > end_window {
            return;
        }
        worker.charged += u64::from(SLICE_MILLI);
        CONTROL_MAX_DEBIT.fetch_max(worker.charged, Ordering::Relaxed);
        CONTROL_TOTAL_DEBIT.fetch_add(u64::from(SLICE_MILLI), Ordering::Relaxed);
        let begin = timer::ticks();
        execute(context, 3);
        let end = timer::ticks();
        CONTROL_TICKS.fetch_add(end - begin, Ordering::Relaxed);
        MAX_SLICE[1].fetch_max(end - begin, Ordering::Relaxed);
        if end - begin > frequency / 100 || end > end_window {
            CONTROL_OVERRUNS.fetch_add(1, Ordering::Release);
        }
        if context.kind == 9 {
            worker.preemptions += 1;
            if end - REQUEST_START.load(Ordering::Relaxed) < frequency / 10
                && CONTROL_OVERRUNS.load(Ordering::Acquire) == 0
            {
                return;
            }
        }
    }
    let end = timer::ticks();
    let valid = !timed_out
        && CONTROL_OVERRUNS.load(Ordering::Acquire) == 0
        && context.kind == 8
        && context.esr >> 26 == 0x15
        && context.esr & 0xffff == abi::SUBMIT
        && context.regs[0] == abi::OUTPUT_VA
        && context.regs[1] == (abi::OUTPUT_WORDS * 8) as u64;
    RESULT_KIND.store(context.kind, Ordering::Relaxed);
    RESULT_ESR.store(context.esr, Ordering::Relaxed);
    RESULT_PREEMPTIONS.store(worker.preemptions, Ordering::Relaxed);
    REQUEST_END.store(end, Ordering::Relaxed);
    worker.context = None;
    REQUEST.store(if valid { 3 } else { 4 }, Ordering::Release);
}
pub(super) fn business_enter(slot: usize) -> bool {
    // The two standalone workloads have dedicated mailboxes on CPU2/3.
    // CPU1 completes its platform probes and then waits without a grant.
    if !matches!(slot, 2 | 3) {
        return false;
    }
    if DISPATCH[slot]
        .compare_exchange(1, 2, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return false;
    }
    // Reject a delayed grant instead of carrying it into a fresh budget window.
    if timer::ticks().saturating_add(timer::frequency() / 100)
        > EXPIRES[slot].load(Ordering::Relaxed)
    {
        DISPATCH[slot].store(4, Ordering::Release);
        return false;
    }
    true
}
pub(super) fn business_complete(slot: usize, start: u64) {
    let end = timer::ticks();
    let elapsed = end - start;
    ELAPSED[slot].store(elapsed, Ordering::Relaxed);
    MAX_SLICE[slot].fetch_max(elapsed, Ordering::Relaxed);
    TOTAL_TICKS[slot].fetch_add(elapsed, Ordering::Relaxed);
    if elapsed > timer::frequency() / 100 || end > EXPIRES[slot].load(Ordering::Relaxed) {
        OVERRUNS.fetch_add(1, Ordering::Release);
        // CPU0 observes this terminal fault and stops issuing new grants.
    }
    DISPATCH[slot].store(3, Ordering::Release);
}
fn progress() -> [u64; 2] {
    [
        PROGRESS[4].load(Ordering::Acquire),
        PROGRESS[6].load(Ordering::Acquire),
    ]
}
fn put(index: usize, value: u64) {
    RUNTIME_V13_EVIDENCE.0[index].store(value, Ordering::Relaxed);
}
fn write_record(records: &mut [[u64; RECORD_WORDS]; RECORDS], record: [u64; RECORD_WORDS]) {
    records[(record[0] as usize - 1) % RECORDS] = record;
}
/// Never terminates after a target number of inferences. The verifier samples
/// this running service, resumes it and proves forward progress in another sample.
pub(super) fn run(info: &BootInfo) -> ! {
    let boot = super::super::prototype_storage::boot(info);
    let mut coordinator = Coordinator::new(boot);
    let mut worker = Worker::new();
    super::super::log(b"RUNTIME_V13_STARTED mode=continuous ownership=fixed model=untrained\n");
    loop {
        coordinator.poll();
        step(&mut worker);
    }
}
pub(crate) struct Coordinator {
    boot: cyxia_prototype::boot::BootIdentity,
    frequency: u64,
    origin: u64,
    owner: Cores,
    threads: [Option<cyxia_prototype::cores::ThreadHandle>; 2],
    window: u64,
    spent: [u64; 2],
    max_spent: [u64; 2],
    weights: [u64; 2],
    active_weights: [u64; 2],
    active_policy_sequence: u64,
    window_ticks: [u64; 2],
    completions: [u64; 2],
    expired: [u64; 2],
    windows: [[u64; 16]; 12],
    window_receipts: usize,
    service_generation: u64,
    requests: u64,
    successes: u64,
    faults: u64,
    stale: u64,
    preemptions: u64,
    policy_sequence: u64,
    policy_at: u64,
    request_at: u64,
    sample_at: u64,
    last_progress: [u64; 2],
    input: [u64; abi::INPUT_WORDS],
    records: [[u64; RECORD_WORDS]; RECORDS],
    publication: u64,
    handoff: Option<Handoff>,
    handoff_sequence: u64,
    handoff_target: u64,
    handoff_model_sequence: u64,
    last_handoff_ms: Option<u64>,
    transitions: u64,
    control_work: u64,
    secondary_sequence: u64,
    secondary_jobs: u64,
    secondary_input: [u64; abi::INPUT_WORDS],
}
impl Coordinator {
    pub(crate) fn new(boot: cyxia_prototype::boot::BootIdentity) -> Self {
        assert!(
            COORDINATOR_CLAIMED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        );
        let frequency = timer::frequency();
        assert!(frequency >= 1000);
        let origin = timer::ticks();
        CLOCK_ORIGIN.store(origin, Ordering::Release);
        let mut owner = Cores::new_fixed(CoreSet::from_bits(15)).expect("V0.20 fixed CPU0 role");
        let threads = [2, 3].map(|slot| {
            Some(
                owner
                    .admit(ThreadSpec {
                        thread_id: slot as u64,
                        budget_milli: 900,
                        allowed_mask: CoreSet::from_bits(1 << slot),
                        assigned_cpu: slot,
                    })
                    .unwrap(),
            )
        });
        let window = 0;
        let spent = [0u64; 2];
        let max_spent = [0u64; 2];
        let weights = [1u64; 2];
        let active_weights = weights;
        let active_policy_sequence = 0u64;
        let window_ticks = [0u64; 2];
        let completions = [0u64; 2];
        let expired = [0u64; 2];
        let windows = [[0u64; 16]; 12];
        let window_receipts = 0usize;
        let service_generation = 1u64;
        let requests = 0u64;
        let successes = 0u64;
        let faults = 0u64;
        let stale = 0u64;
        let preemptions = 0u64;
        let policy_sequence = 0u64;
        let policy_at = origin;
        let request_at = origin.saturating_sub(frequency / 10);
        let sample_at = origin;
        let last_progress = [0u64; 2];
        let input = [0u64; abi::INPUT_WORDS];
        let records = [[0u64; RECORD_WORDS]; RECORDS];
        let publication = 0u64;
        Self {
            boot,
            frequency,
            origin,
            owner,
            threads,
            window,
            spent,
            max_spent,
            weights,
            active_weights,
            active_policy_sequence,
            window_ticks,
            completions,
            expired,
            windows,
            window_receipts,
            service_generation,
            requests,
            successes,
            faults,
            stale,
            preemptions,
            policy_sequence,
            policy_at,
            request_at,
            sample_at,
            last_progress,
            input,
            records,
            publication,
            handoff: None,
            handoff_sequence: 0,
            handoff_target: 2,
            handoff_model_sequence: 0,
            last_handoff_ms: None,
            transitions: 0,
            control_work: 0,
            secondary_sequence: 0,
            secondary_jobs: 0,
            secondary_input: [0; abi::INPUT_WORDS],
        }
    }
    /// One bounded CPU0 mechanism turn and its standalone advisory model.
    pub(crate) fn poll(&mut self) {
        check_failures();
        let now = timer::ticks();
        let elapsed = now - self.origin;
        let now_window = elapsed / (self.frequency / 10);
        // Reap credits before advancing the ledger. A slice from the old window
        // cannot be hidden by reset or by controller restart.
        for slot in 2..4 {
            match DISPATCH[slot].load(Ordering::Acquire) {
                state @ (3 | 4) => {
                    if state == 3 {
                        self.window_ticks[slot - 2] += ELAPSED[slot].load(Ordering::Relaxed);
                        self.completions[slot - 2] += 1;
                    } else {
                        self.expired[slot - 2] += 1;
                    }
                    DISPATCH[slot].store(0, Ordering::Release);
                }
                1 if now_window > self.window => {
                    if DISPATCH[slot]
                        .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        self.expired[slot - 2] += 1;
                    }
                }
                _ => (),
            }
        }
        if now_window > self.window
            && (2..4).all(|slot| DISPATCH[slot].load(Ordering::Acquire) == 0)
        {
            self.windows[self.window_receipts % 12] = [
                self.window + 1,
                self.origin + self.window * (self.frequency / 10),
                self.origin + (self.window + 1) * (self.frequency / 10),
                self.active_policy_sequence,
                self.active_weights[0],
                self.active_weights[1],
                self.spent[0],
                self.spent[1],
                self.window_ticks[0],
                self.window_ticks[1],
                self.completions[0],
                self.completions[1],
                self.expired[0],
                self.expired[1],
                0,
                0,
            ];
            self.window_receipts += 1;
            self.owner.advance_window(now_window).unwrap();
            self.window = now_window;
            self.spent = [0; 2];
            self.window_ticks = [0; 2];
            self.completions = [0; 2];
            self.expired = [0; 2];
            if now - self.policy_at > self.frequency * 10 {
                self.active_weights = [1, 1];
                self.active_policy_sequence = 0;
            } else {
                self.active_weights = self.weights;
                self.active_policy_sequence = self.policy_sequence;
            }
        }
        match REQUEST.load(Ordering::Acquire) {
            3 | 4 => {
                let state = REQUEST.load(Ordering::Relaxed);
                let accepted_at = timer::ticks();
                let output: [u64; abi::OUTPUT_WORDS] = core::array::from_fn(|n| unsafe {
                    (*output_ptr(1)).0.as_ptr().add(n).read_volatile()
                });
                let end = REQUEST_END.load(Ordering::Relaxed);
                let start = REQUEST_START.load(Ordering::Relaxed);
                let count = RESULT_PREEMPTIONS.load(Ordering::Relaxed);
                self.preemptions += count;
                let current_progress = progress();
                let mut outcome = 0;
                let selected = output[4];
                let target = output[4] >> 8;
                if state == 3
                    && output[..4] == [abi::OUTPUT_MAGIC, 1, self.requests, self.service_generation]
                    && selected < 2
                    && output[7] == self.boot.epoch
                    && accepted_at - self.request_at <= self.frequency / 10
                    && self.owner.snapshot().core_generation == self.input[6]
                {
                    self.weights = if selected == 0 { [2, 1] } else { [1, 2] };
                    self.policy_sequence = self.requests;
                    self.policy_at = accepted_at;
                    self.successes += 1;
                    outcome = 1;
                } else if state == 4 {
                    self.faults += 1;
                    outcome = 2;
                } else {
                    self.stale += 1;
                }
                write_record(
                    &mut self.records,
                    [
                        self.requests,
                        self.service_generation,
                        start,
                        end,
                        self.input[8],
                        self.input[9],
                        self.input[10],
                        self.input[11],
                        selected,
                        output[5],
                        output[6],
                        self.weights[0],
                        self.weights[1],
                        RESULT_KIND.load(Ordering::Relaxed),
                        RESULT_ESR.load(Ordering::Relaxed),
                        count,
                        outcome,
                        self.input[6],
                        self.input[7],
                        (accepted_at - self.request_at) * 1000 / self.frequency,
                        current_progress[0] - self.input[8],
                        current_progress[1] - self.input[9],
                        target,
                        self.input[15],
                    ],
                );
                if state == 4 {
                    self.service_generation = self.service_generation.checked_add(1).unwrap();
                }
                REQUEST.store(0, Ordering::Release);
            }
            _ => (),
        }
        if now - self.request_at >= self.frequency / 10
            && REQUEST.load(Ordering::Acquire) == 0
            && self.handoff.is_none()
        {
            self.requests = self.requests.checked_add(1).unwrap();
            let current_progress = progress();
            let snapshot = self.owner.snapshot();
            self.input = [
                abi::INPUT_MAGIC,
                1,
                self.requests,
                self.service_generation,
                now,
                self.frequency,
                snapshot.core_generation,
                snapshot.ledger_generation,
                current_progress[0],
                current_progress[1],
                current_progress[0] - self.last_progress[0],
                current_progress[1] - self.last_progress[1],
                self.window,
                2,
                self.boot.epoch,
                0,
            ];
            self.last_progress = current_progress;
            unsafe {
                (&mut (*input_ptr(1)).0)[..abi::INPUT_WORDS].copy_from_slice(&self.input);
                core::arch::asm!("dsb ish", options(nostack));
            }
            self.request_at = now;
            REQUEST.store(1, Ordering::Release);
        }
        let end_window = self.origin + (self.window + 1) * (self.frequency / 10);
        if OVERRUNS.load(Ordering::Acquire) == 0
            && now_window == self.window
            && now.saturating_add(self.frequency / 100) <= end_window
        {
            for slot in 2..4 {
                let n = slot - 2;
                // AI weight chooses at most 4/8 ten-ms credits. Both choices
                // remain below the fixed 90-ms hard admission cap per CPU.
                let limit = self.active_weights[n] * 400;
                if self.spent[n] < limit
                    && DISPATCH[slot].load(Ordering::Acquire) == 0
                    && self.owner.permits(slot, OwnerPlane::Business)
                    && (slot != 2 || self.handoff.is_none())
                    && self.threads[n].is_some()
                {
                    self.owner
                        .charge(self.threads[n].unwrap(), SLICE_MILLI)
                        .unwrap();
                    self.spent[n] += u64::from(SLICE_MILLI);
                    self.max_spent[n] = self.max_spent[n].max(self.spent[n]);
                    EXPIRES[slot].store(end_window, Ordering::Relaxed);
                    DISPATCH[slot].store(1, Ordering::Release);
                }
            }
        }
        if now - self.sample_at >= self.frequency / 100 {
            self.publication = self.publication.checked_add(2).unwrap();
            RUNTIME_V13_EVIDENCE.0[2].store(self.publication - 1, Ordering::SeqCst);
            let snapshot = self.owner.snapshot();
            let p = progress();
            for (index, value) in [
                MAGIC,
                1,
                self.publication - 1,
                now,
                self.frequency,
                self.window,
                snapshot.control.bits(),
                snapshot.business.bits(),
                snapshot.transition.bits(),
                snapshot.quarantined.bits(),
                snapshot.core_generation,
                snapshot.ledger_generation,
                self.service_generation,
                self.requests,
                self.successes,
                self.faults,
                self.preemptions,
                self.stale,
                OVERRUNS.load(Ordering::Acquire),
                p[0],
                p[1],
                TOTAL_TICKS[2].load(Ordering::Acquire),
                TOTAL_TICKS[3].load(Ordering::Acquire),
                self.max_spent[0],
                self.max_spent[1],
                self.active_weights[0],
                self.active_weights[1],
                self.active_policy_sequence,
                protected_count(),
                FAULT_MODE,
                self.origin,
                self.successes + self.faults + self.stale,
            ]
            .into_iter()
            .enumerate()
            {
                put(index, value);
            }
            put(32, self.boot.epoch);
            put(
                33,
                u64::from_le_bytes(self.boot.filesystem[..8].try_into().unwrap()),
            );
            put(
                34,
                u64::from_le_bytes(self.boot.filesystem[8..].try_into().unwrap()),
            );
            put(35, CONTROL_MAX_DEBIT.load(Ordering::Acquire));
            put(36, CONTROL_TICKS.load(Ordering::Acquire));
            put(37, CONTROL_TOTAL_DEBIT.load(Ordering::Acquire));
            put(38, CONTROL_OVERRUNS.load(Ordering::Acquire));
            put(39, MAX_SLICE[1].load(Ordering::Acquire));
            put(40, MAX_SLICE[2].load(Ordering::Acquire));
            put(41, MAX_SLICE[3].load(Ordering::Acquire));
            for (slot, record) in self.records.iter().enumerate() {
                for (index, value) in record.iter().enumerate() {
                    put(64 + slot * RECORD_WORDS + index, *value);
                }
            }
            put(42, self.window_receipts as u64);
            put(43, self.transitions);
            put(44, self.control_work);
            put(45, self.secondary_jobs);
            put(46, STOP_OPERATION.load(Ordering::Acquire));
            put(47, STOP_ACK.load(Ordering::Acquire));
            put(48, STOP_TASK_ACK.load(Ordering::Acquire));
            put(49, STOP_IRQ_ACK.load(Ordering::Acquire));
            put(50, STOP_TLB_ACK.load(Ordering::Acquire));
            put(51, STOP_REF_ACK.load(Ordering::Acquire));
            // The standalone prototype has no broker-managed device routes.
            put(52, 0);
            put(53, 0);
            put(54, PROGRESS[5].load(Ordering::Acquire));
            put(55, self.handoff_model_sequence);
            for (slot, record) in self.windows.iter().enumerate() {
                for (index, value) in record.iter().enumerate() {
                    put(832 + slot * 16 + index, *value);
                }
            }
            // This timestamp follows every acquired receipt included above.
            put(3, timer::ticks());
            RUNTIME_V13_EVIDENCE.0[2].store(self.publication, Ordering::Release);
            self.sample_at = now;
        }
        core::hint::spin_loop();
    }
}

#[used]
#[unsafe(no_mangle)]
static DYNAMIC_V13_EVIDENCE: Evidence = Evidence {
    words: [const { AtomicU64::new(0) }; 512],
};
static STOP_MASKED: AtomicBool = AtomicBool::new(false);

pub(super) fn irq_enter(slot: usize) {
    IRQ_INFLIGHT[slot].fetch_add(1, Ordering::AcqRel);
}
pub(super) fn irq_exit(slot: usize) {
    IRQ_INFLIGHT[slot].fetch_sub(1, Ordering::Release);
}

/// CPU2 alone executes this after leaving EL0 and dropping its dispatch permit.
/// Its dispatcher has already retired the old context before calling here.
pub(super) fn stop_turn(worker: &mut Worker) {
    if cpu::slot() != 2 || FAULT_MODE == 2 {
        return;
    }
    let operation = STOP_OPERATION.load(Ordering::Acquire);
    if operation == 0 || STOP_ACK.load(Ordering::Acquire) == operation || !GATES[2].quiescent() {
        return;
    }
    stop_action_tail(worker, operation);
}
fn stop_action_tail(worker: &mut Worker, operation: u64) {
    worker.context = None;
    if matches!(SECOND_REQUEST.load(Ordering::Acquire), 1 | 2) {
        SECOND_REQUEST.store(4, Ordering::Release);
    }
    let _ = DISPATCH[2].compare_exchange(1, 4, Ordering::AcqRel, Ordering::Relaxed);
    if DISPATCH[2].load(Ordering::Acquire) == 2 {
        return;
    }
    STOP_TASK_ACK.store(operation, Ordering::Release);
    unsafe {
        cpu::disable_timer();
    }
    gic()
        .mask(TIMER_IRQ.load(Ordering::Acquire) as u32)
        .unwrap();
    unsafe {
        core::arch::asm!("dsb sy", "isb", options(nostack));
    }
    if gic().enabled(TIMER_IRQ.load(Ordering::Acquire) as u32)
        || IRQ_INFLIGHT[2].load(Ordering::Acquire) != 0
    {
        return;
    }
    STOP_MASKED.store(true, Ordering::Release);
    STOP_IRQ_ACK.store(operation, Ordering::Release);
    // Real low-walk revocation and architectural completion. No page is reused
    // on a remote CPU's silence; each acknowledged operation is local to CPU2.
    unsafe {
        core::arch::asm!(
        "mrs x9, tcr_el1", "orr x9, x9, #0x80", "msr tcr_el1, x9", "isb",
        "tlbi vmalle1is", "dsb ish", "isb", out("x9") _, options(nostack));
    }
    STOP_TLB_ACK.store(operation, Ordering::Release);
    // Context and user::ACTIVE borrows were retired on the actual return path;
    // CPU2 has no device queue or external service reference admission rights.
    STOP_REF_ACK.store(operation, Ordering::Release);
    STOP_ACK.store(operation, Ordering::Release);
}
pub(super) fn resume_turn(slot: usize) {
    if slot == 2 && STOP_MASKED.swap(false, Ordering::AcqRel) {
        resume_action_tail();
    }
}
fn resume_action_tail() {
    gic()
        .enable(TIMER_IRQ.load(Ordering::Acquire) as u32)
        .unwrap();
}

#[allow(dead_code)] // Historical diagnostic routine: unreachable in the fixed CPU0 runtime.
fn secondary_control_step(worker: &mut Worker) {
    assert_eq!(cpu::slot(), 2);
    if CONTROL_OVERRUNS.load(Ordering::Acquire) != 0 {
        return;
    }
    let frequency = timer::frequency();
    let now = timer::ticks();
    let origin = CLOCK_ORIGIN.load(Ordering::Acquire);
    let window = now.saturating_sub(origin) / (frequency / 10);
    if window > worker.window {
        worker.window = window;
        worker.charged = 0;
    }
    if worker.charged + u64::from(SLICE_MILLI) > 700
        || now + frequency / 100 > origin + (window + 1) * (frequency / 10)
    {
        return;
    }
    if worker.context.is_none() {
        if SECOND_REQUEST
            .compare_exchange(1, 2, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        unsafe {
            (*output_ptr(2)).0.fill(0);
            for n in 0..8 {
                (*stack_ptr(2).cast::<Page>().add(n)).0.fill(0);
            }
        }
        worker.context = Some(fresh(0));
        SECOND_START.store(now, Ordering::Relaxed);
    }
    worker.charged += u64::from(SLICE_MILLI);
    let ctx = worker.context.as_mut().unwrap();
    execute(ctx, 5);
    let end = timer::ticks();
    MAX_SLICE[2].fetch_max(end - now, Ordering::Relaxed);
    if end - now > frequency / 100 {
        CONTROL_OVERRUNS.fetch_add(1, Ordering::Release);
    }
    if ctx.kind == 9 && end - SECOND_START.load(Ordering::Relaxed) < frequency / 10 {
        return;
    }
    let valid = ctx.kind == 8
        && ctx.esr >> 26 == 0x15
        && ctx.esr & 0xffff == abi::SUBMIT
        && ctx.regs[0] == abi::OUTPUT_VA
        && ctx.regs[1] == (abi::OUTPUT_WORDS * 8) as u64;
    worker.context = None;
    PROGRESS[5].fetch_add(1, Ordering::Release);
    SECOND_REQUEST.store(if valid { 3 } else { 4 }, Ordering::Release);
}

impl Coordinator {
    /// Historical entry retained for source/API continuity. Native V0.19
    /// must never begin a CPU2 handoff; this function is deterministic no-op.
    #[allow(dead_code)]
    fn propose(&mut self, _target: u64, _now: u64) {
        // No model-driven core count or ownership mutation.
    }
    /// Legacy async handoff machinery is disabled; no core can be promoted.
    #[allow(dead_code)]
    fn poll_handoff(&mut self, _now: u64) {}
    fn admit_movable(&mut self) {
        if self.threads[0].is_none() && self.owner.permits(2, OwnerPlane::Business) {
            self.threads[0] = self
                .owner
                .admit(ThreadSpec {
                    thread_id: 2,
                    budget_milli: 900,
                    allowed_mask: CoreSet::from_bits(4),
                    assigned_cpu: 2,
                })
                .ok();
        }
    }
    /// CPU2 is permanently business-only. Never submit an AI job to it.
    #[allow(dead_code)]
    fn poll_secondary(&mut self, _now: u64) {}
}

/// Caller owns no Gate permit and no borrowed EL0 context while parked.
/// Standalone selftest profiles retain their existing execution behavior.
pub(super) fn idle_worker() {
    core::hint::spin_loop();
}

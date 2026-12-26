//! Execute the production worker boundary using real scheduler and permit
//! objects. Architecture, competing gate holder and resident are host inputs.
use super::*;
use cyxia_kernel_core::control_plane::{
    Plane,
    dispatch::{Gate, Token},
};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

#[allow(unexpected_cfgs)]
#[path = "../../../../kernel/src/arch/aarch64/production/signed_business/role_worker.rs"]
mod role_worker;

const MAX_SLICE_NS: u64 = 2 * MS;
const HEADROOM_NS: u64 = 5 * MS;
const SIGNED_PROFILE: cyxia_prototype::domains::tasks::SchedulingProfile =
    Scheduler::new().profile();
const BUSINESS_RECORDS: usize = 4;
const BUSINESS_FAULT: u64 = 1;
static GATES: [Gate; 4] = [const { Gate::new() }; 4];
static ACTIVE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static STOPPED_ROOTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static SCHEDULER: Mutex<Scheduler> = Mutex::new(Scheduler::new());
static WALL: AtomicU64 = AtomicU64::new(1);
static PMU: AtomicU64 = AtomicU64::new(100);
static BUSY: AtomicU64 = AtomicU64::new(9);

fn fatal(code: u64) -> ! {
    panic!("worker fault {code}")
}
fn business_record(slot: usize) -> usize {
    (slot + 3) % 4
}
fn is_live_epoch(epoch: u64) -> bool {
    epoch == LAYOUT.generation
}
fn on_signed_cpu(slot: usize) -> bool {
    slot == 1
}
fn context_cpu(slot: usize) -> Option<usize> {
    on_signed_cpu(slot).then_some(slot)
}
fn layout(_: u64) -> CpuLayout {
    LAYOUT
}
fn now_ns() -> u64 {
    WALL.load(Ordering::Relaxed)
}
fn thread(_: usize, _: u64) -> ObjectKey {
    ROOT
}
fn try_scheduler<T>(f: impl FnOnce(&mut Scheduler) -> T) -> Option<T> {
    Some(access_scheduler(f))
}
fn access_scheduler<T>(f: impl FnOnce(&mut Scheduler) -> T) -> T {
    f(&mut SCHEDULER.try_lock().unwrap())
}
fn try_claim_settlement_scheduler() -> bool {
    BUSY.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        .is_err()
}
fn sleep_until(end: u64, boot: bool) {
    assert!(!boot && GATES[1].view().running);
    assert!(access_scheduler(|s| s.control_active(1)).is_some());
    WALL.store(end, Ordering::Relaxed);
}
mod settlement {
    pub fn slot_occupied(_: usize) -> bool {
        false
    }
}
mod unified_slots {
    pub fn remote(slot: usize) -> bool {
        (1..=3).contains(&slot)
    }
}
mod cpu {
    pub fn registered_slot() -> Option<usize> {
        Some(1)
    }
}
mod timer {
    use super::*;
    pub fn cpu_ticks() -> u64 {
        PMU.load(Ordering::Relaxed)
    }
    pub fn cpu_elapsed_ns(start: u64) -> u64 {
        cpu_ticks() - start
    }
}
pub(super) mod machine {
    pub mod table_window {
        pub fn closed() -> bool {
            true
        }
    }
}
pub(super) mod signed_resident {
    use super::*;
    pub fn remote_role_pending(_: usize, _: u64) -> bool {
        true
    }
    pub fn run_remote_role(
        slot: usize,
        epoch: u64,
        deadline: u64,
        pay: &mut dyn FnMut() -> Option<(u64, u64, u64)>,
    ) -> bool {
        assert!(GATES[slot].view().running);
        assert!(!role_worker::role_worker_eligible(slot, epoch));
        let credit = access_scheduler(|s| s.control_active(slot).unwrap());
        assert_eq!(credit.control_total_ns, 2 * MS);
        assert!((MS..=2 * MS).contains(&credit.reserved_ns));
        assert_eq!(deadline, credit.started_ns + 5 * MS);
        WALL.fetch_add(MS, Ordering::Relaxed);
        PMU.fetch_add(MS / 2, Ordering::Relaxed);
        let Some(receipt) = pay() else { return false };
        assert_eq!(receipt, (credit.started_ns, now_ns(), MS / 2));
        assert!(access_scheduler(|s| s.control_active(slot)).is_none());
        true
    }
}

#[test]
fn worker_rechecks_under_permit_and_retries_settlement_without_reentering() {
    use role_worker::*;
    let epoch = ROOT.generation;
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    assert_eq!(ROLE_WORKER_METADATA_BYTES, 64);
    for (slot, general) in [(0, true), (1, false), (4, true)] {
        assert_eq!(split(slot, general, 90 * MS), (90 * MS, false));
    }
    for (slot, budget) in [(1, 90), (2, 70), (3, 78)] {
        assert_eq!(split(slot, true, budget * MS), ((budget - 2) * MS, true));
    }
    assert_eq!(split(1, true, 3 * MS), (3 * MS, false));
    access_scheduler(|s| *s = scheduler(spec()));
    GATES[1].open(token).unwrap();
    assert!(!step(1, epoch));
    stage(1);
    assert!(!step(1, epoch + 1));
    let permit = GATES[1].try_enter(token).unwrap();
    assert!(!step(1, epoch));
    drop(permit);
    STOPPED_ROOTS[0].store(1, Ordering::Release);
    assert!(!step(1, epoch));
    STOPPED_ROOTS[0].store(0, Ordering::Release);
    assert!(step(1, epoch));
    // Nine failed claims take eight bounded polls and one timer wait.
    assert_eq!(now_ns(), 1 + MS + 50_000);
    assert_eq!(BUSY.load(Ordering::Relaxed), 0);
    assert!(!GATES[1].view().running);
    // Three 500 us actuals fit three consecutive prepayments. Do not
    // sell the last 500 us as a complete turn even when a role is pending.
    assert_eq!(role_worker_load(1, epoch), Some(MS / 2));
    assert_eq!(role_worker_load(0, epoch), None);
    assert_eq!(role_worker_load(1, epoch + 1), None);
    BUSY.store(8, Ordering::Relaxed);
    let before = now_ns();
    assert!(step(1, epoch));
    assert_eq!(now_ns(), before + MS);
    assert_eq!(role_worker_load(1, epoch), Some(MS));
    assert!(step(1, epoch));
    assert_eq!(role_worker_load(1, epoch), None);
    assert!(!step(1, epoch));
    assert_eq!(access_scheduler(|s| s.cpu_spent_ns(1)), Ok(3 * MS / 2));
    WALL.store(WINDOW_NS, Ordering::Relaxed);
    assert_eq!(role_worker_load(1, epoch), Some(0));
    assert!(step(1, epoch));
    // Additional independent control work consumes the shared ceiling
    // without being attributed to the role's measured CPU.
    WALL.fetch_add(MS, Ordering::Relaxed);
    access_scheduler(|s| s.record_control_cost(1, MS, now_ns(), epoch)).unwrap();
    assert_eq!(role_worker_load(1, epoch), Some(MS / 2));
    assert!(!step(1, epoch));
    assert_eq!(role_worker_load(1, epoch), None);
    WALL.store(2 * WINDOW_NS - HEADROOM_NS + 1, Ordering::Relaxed);
    assert_eq!(role_worker_load(1, epoch), None);

    // A permanently contended settlement cannot turn a timed-out lease
    // into a free retry, even if a later window now has fresh headroom.
    WALL.store(2 * WINDOW_NS, Ordering::Relaxed);
    BUSY.store(u64::MAX, Ordering::Relaxed);
    assert!(std::panic::catch_unwind(|| step(1, epoch)).is_err());
    assert_eq!(now_ns(), 2 * WINDOW_NS + HEADROOM_NS);
    WALL.store(3 * WINDOW_NS, Ordering::Relaxed);
    assert_eq!(role_worker_load(1, epoch), None);
    assert!(!step(1, epoch));
    assert_eq!(
        access_scheduler(|s| s.worker_role_remaining_ns(1, now_ns())),
        Err(Error::Busy)
    );
    assert_eq!(
        access_scheduler(|s| s.control_active(1))
            .unwrap()
            .reserved_ns,
        2 * MS
    );
}

//! Exercise the AArch64 offer/commit and receipt code with the production
//! Scheduler, Gate, boot inventory and root mapping. Only hardware, clock,
//! stopped-entry mailboxes and EL0 entry are supplied by the host.
#![allow(dead_code, unexpected_cfgs)]
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_contracts::{BootInfo, MemoryRegion, PhysAddr, RegionKind};
use cyxia_kernel_core::control_plane::{
    Plane,
    dispatch::{Gate, Token},
};
use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, Dispatch, RunState, Scheduler, SchedulingProfile, ThreadSpec},
};
use std::sync::Mutex;

#[path = "../../../kernel/src/arch/aarch64/smp/cpu_inventory.rs"]
mod cpu_inventory;
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/pool.rs"]
mod pool;
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/unified_slots.rs"]
mod unified_slots;

const SIGNED_PROFILE: SchedulingProfile = SchedulingProfile::REFERENCE;
const EPOCH: u64 = 7;
const BUSINESS_FAULT: u64 = 1;
const BUSINESS_RECORDS: usize = 4;
const TOKEN: Token = Token {
    generation: EPOCH,
    plane: Plane::Business,
};
static FACTS: cpu_inventory::BootInventory = cpu_inventory::BootInventory::new();
static GATES: [Gate; 4] = [const { Gate::new() }; 4];
static SCHEDULER: Mutex<Scheduler> = Mutex::new(Scheduler::new_with_profile(SIGNED_PROFILE));
static RETIRED: AtomicU64 = AtomicU64::new(0);
static PUBLISHED: AtomicU64 = AtomicU64::new(EPOCH);
static NOW: AtomicU64 = AtomicU64::new(1);
static ACTIVE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static STOPPED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static OCCUPIED: AtomicU64 = AtomicU64::new(0);

fn fatal(reason: u64) -> ! {
    panic!("unexpected terminal fault {reason}")
}
fn on_signed_cpu(slot: usize) -> bool {
    slot == 0
}
fn now_ns() -> u64 {
    NOW.load(Ordering::Acquire)
}
fn context_cpu(slot: usize) -> Option<cpu_inventory::BootCpu> {
    FACTS.context(slot, slot as u64)
}
fn is_live_epoch(epoch: u64) -> bool {
    epoch == EPOCH && PUBLISHED.load(Ordering::Acquire) == epoch
}
fn try_scheduler<R>(work: impl FnOnce(&mut Scheduler) -> R) -> Option<R> {
    let mut scheduler = SCHEDULER.try_lock().ok()?;
    Some(work(&mut scheduler))
}
fn key(logical: usize) -> ObjectKey {
    ObjectKey {
        id: 256 + logical as u64,
        generation: EPOCH,
    }
}
fn prepared_root(logical: usize, epoch: u64) -> Option<((), ObjectKey)> {
    is_live_epoch(epoch).then_some(((), key(logical)))
}
fn entry_mailboxes(slot: usize, _: bool) -> (&'static AtomicU64, &'static AtomicU64) {
    (&ACTIVE[slot], &STOPPED[slot])
}
fn signed_layout(generation: u64, general: bool) -> CpuLayout {
    let mask = (0..4).fold(0, |mask, slot| {
        let view = GATES[slot].view();
        if context_cpu(slot).is_some() && view.enabled && view.token == Some(TOKEN) {
            mask | 1 << slot
        } else {
            mask
        }
    });
    CpuLayout {
        business_mask: mask & if general { 15 } else { 14 },
        healthy_mask: mask,
        generation,
    }
}
fn layout(generation: u64) -> CpuLayout {
    signed_layout(generation, false)
}
mod settlement {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Request {
        pub dispatch: Dispatch,
        pub cost_ns: u64,
        pub state: RunState,
        pub entered: bool,
        pub failed: bool,
    }
    pub struct Receipt {
        pub request: Request,
        pub result: Result<(), cyxia_prototype::domains::Error>,
        pub finished_ns: u64,
        pub observed_epoch: u64,
    }
    pub fn slot_occupied(slot: usize) -> bool {
        OCCUPIED.load(Ordering::Acquire) & (1 << slot) != 0
    }
}

fn run_all(seen: &mut [u64; 4]) {
    for slot in 0..4 {
        let _permit = GATES[slot].try_enter(TOKEN).unwrap();
        let logical = pool::home(slot);
        let mut scheduler = SCHEDULER.lock().unwrap();
        assert_eq!(scheduler.thread_cpu(key(logical)).unwrap(), slot);
        let grant = scheduler
            .dispatch(slot, signed_layout(EPOCH, true), now_ns(), 10_000)
            .unwrap()
            .unwrap();
        assert_eq!(grant.thread, key(logical));
        assert_eq!(usize::from(grant.cpu), slot);
        let cost = 100 + logical as u64;
        NOW.fetch_add(cost, Ordering::AcqRel);
        let result = scheduler.complete(grant, cost, RunState::Runnable, now_ns());
        assert!(result.is_ok());
        assert_eq!(scheduler.cpu_spent_ns(slot).unwrap(), cost);
        drop(scheduler);
        let receipt = settlement::Receipt {
            request: settlement::Request {
                dispatch: grant,
                cost_ns: cost,
                state: RunState::Runnable,
                entered: true,
                failed: false,
            },
            result,
            finished_ns: now_ns(),
            observed_epoch: EPOCH,
        };
        pool::observe(slot, logical, &receipt);
        seen[logical] |= 1 << slot;
    }
}

#[test]
fn every_direction_is_a_single_scheduler_transfer_with_two_paid_grants() {
    let mut info = BootInfo::EMPTY;
    info.cpu_count = 4;
    info.ram_count = 1;
    info.ram[0] = MemoryRegion {
        start: PhysAddr(4096),
        len: 4096,
        kind: RegionKind::Ram,
    };
    for slot in 0..4 {
        info.cpus[slot].affinity = slot as u64;
        assert!(FACTS.register(slot, slot as u64, 62_500_000, 0x2222, 0));
        GATES[slot].open(TOKEN).unwrap();
    }
    assert!(FACTS.seal(&info, 15));
    for slot in 0..4 {
        let mut s = SCHEDULER.lock().unwrap();
        let group = key(256 + slot);
        s.register_group(group).unwrap();
        s.admit(
            ThreadSpec {
                key: key(slot),
                group,
                cpu: slot as u16,
                allowed_mask: 15,
                minimum_ns: 0,
                budget_ns: 20_000_000,
            },
            signed_layout(EPOCH, true),
            now_ns(),
        )
        .unwrap();
    }

    let mut seen = [0; 4];
    let mut moves = [[false; 4]; 4];
    run_all(&mut seen);
    for window in 1..=12 {
        NOW.store(window * SIGNED_PROFILE.window_ns(), Ordering::Release);
        assert!(pool::due(now_ns()));
        let old = std::array::from_fn::<_, 4, _>(pool::home);
        let permit = GATES[0].try_enter(TOKEN).unwrap();
        if window == 1 || window == 3 {
            assert!(pool::offered(1));
            if window == 3 {
                assert!(pool::offered(2));
            }
            let occupied = GATES[1].try_enter(TOKEN).unwrap();
            pool::exchange(EPOCH, &permit);
            drop(occupied);
            assert_eq!(old, std::array::from_fn(pool::home));
            for mailbox in [&ACTIVE[1], &STOPPED[1], &OCCUPIED] {
                mailbox.store(2, Ordering::Release);
                pool::exchange(EPOCH, &permit);
                assert_eq!(old, std::array::from_fn(pool::home));
                mailbox.store(0, Ordering::Release);
            }
            pool::exchange(EPOCH - 1, &permit);
            let busy = SCHEDULER.lock().unwrap();
            pool::exchange(EPOCH, &permit);
            drop(busy);
            assert_eq!(old, std::array::from_fn(pool::home));
        }
        pool::exchange(EPOCH, &permit);
        drop(permit);
        assert!(!pool::due(now_ns()));
        let mut changed = 0;
        for src in 0..4 {
            let target = (0..4).find(|&dest| pool::home(dest) == old[src]).unwrap();
            if target != src {
                moves[src][target] = true;
                changed += 1;
            }
        }
        assert_eq!(changed, 2);
        if window == 1 {
            assert!(
                pool::V040_SIGNED_POOL_TRANSFERS
                    .iter()
                    .all(|r| r[0].load(Ordering::Acquire) == 0)
            );
        }
        run_all(&mut seen);
    }
    assert_eq!(seen, [15; 4]);
    for (index, row) in pool::V040_SIGNED_POOL_TRANSFERS.iter().enumerate() {
        let [
            epoch,
            root,
            src,
            dst,
            from_gen,
            to_gen,
            before,
            after,
            cost,
            reserved,
        ] = std::array::from_fn(|i| row[i].load(Ordering::Acquire));
        assert_eq!(epoch, EPOCH);
        assert!(src != dst && moves[src as usize][dst as usize]);
        assert_eq!(index as u64, 3 * src + dst - u64::from(dst > src));
        assert_eq!((from_gen, to_gen), (src + 1, dst + 1));
        assert!(before > 0 && before < after);
        assert_eq!(cost, 100 + root);
        assert!(reserved >= cost);
    }
}

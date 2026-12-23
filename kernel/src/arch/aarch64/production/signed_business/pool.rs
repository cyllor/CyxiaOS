//! Four independent signed ABI3 roots. Physical permits, timer interrupts,
//! settlement mailboxes and recovery writers stay on the executing CPU.
//! The context, backing, actor and ASID stay with the sealed logical root.
//! Only F02 can move the runnable reservation. A permutation below publishes
//! its result while both physical permits and the scheduler gate are held.
use super::*;
use cyxia_kernel_core::control_plane::dispatch::Permit;

#[path = "pool/affinity.rs"]
pub(super) mod affinity;

#[cfg(any(
    cyxia_business_task_services,
    cyxia_file_owner_package,
    cyxia_business_realtime,
    cyxia_resident_net
))]
compile_error!("an independently pinned owner cannot use the plain root pool");

const _: () = assert!(BUSINESS_RECORDS == 4 && unified_slots::RECORD_MASK == 15);
const INDEX_BITS: usize = 2;
const MAP_BITS: usize = INDEX_BITS * BUSINESS_RECORDS;
const MAP_MASK: u64 = (1 << MAP_BITS) - 1;
const IDENTITY: u64 = 0b11_10_01_00;
static ASSIGNMENT: AtomicU64 = AtomicU64::new(IDENTITY);

// An offer only delays a peer's *new* dispatch for a bounded fraction of
// one window. It confers no ownership and never delays a stopped receipt.
// If the resident is occupied or the CPUs miss the rendezvous, it expires.
static OFFER: AtomicU64 = AtomicU64::new(0);
const WINDOW: u64 = SIGNED_PROFILE.window_ns();
const HOLD_NS: u64 = WINDOW / 4;
const _: () = assert!(WINDOW & 3 == 0 && HOLD_NS > 0);

// One fixed, stopped-guest diagnostic row per logical slot. These counters
// have no role in dispatch or accounting. A post-stop read can see a partial
// row, so the verifier additionally checks sequence/progress on two samples.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".bss.sec_n")]
static V0303_SIGNED_POOL_PROGRESS: [[AtomicU64; 8]; BUSINESS_RECORDS] =
    [const { [const { AtomicU64::new(0) }; 8] }; BUSINESS_RECORDS];

pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&V0303_SIGNED_POOL_PROGRESS)
    + core::mem::size_of_val(&ASSIGNMENT)
    + core::mem::size_of_val(&OFFER);

fn at(map: u64, cpu: usize) -> usize {
    ((map >> (INDEX_BITS * cpu)) & 3) as usize
}

pub(super) fn home(cpu: usize) -> usize {
    if cpu >= BUSINESS_RECORDS {
        fatal(BUSINESS_FAULT);
    }
    at(ASSIGNMENT.load(Ordering::Acquire), cpu)
}

fn peer(word: u64, now: u64) -> Option<usize> {
    let boundary = word & !3;
    let slot = (word & 3) as usize;
    (boundary != 0 && slot != 0 && now >= boundary && now - boundary < HOLD_NS).then_some(slot)
}

pub(super) fn due(now: u64) -> bool {
    peer(OFFER.load(Ordering::Acquire), now).is_some()
}

pub(super) fn offered(slot: usize) -> bool {
    peer(OFFER.load(Ordering::Acquire), now_ns()) == Some(slot)
}

fn propose(now: u64) {
    if !is_live_epoch(PUBLISHED.load(Ordering::Acquire)) || RETIRED.load(Ordering::Acquire) & 1 != 0
    {
        return;
    }
    let Some(boundary) = now.checked_add(WINDOW - now % WINDOW) else {
        return;
    };
    // Keep one offer per window. Advance even past a blocked peer, so
    // one long Sleep cannot prevent the other CPUs from making progress.
    let previous = OFFER.load(Ordering::Acquire);
    if previous & !3 == boundary {
        return;
    }
    let candidates =
        unified_slots::REMOTE_MASK & layout(PUBLISHED.load(Ordering::Acquire)).business_mask;
    let last = (previous & 3) as usize;
    for offset in 1..=BUSINESS_RECORDS {
        let slot = (last + offset) % BUSINESS_RECORDS;
        if candidates & (1 << slot) != 0 {
            OFFER.store(boundary | slot as u64, Ordering::Release);
            return;
        }
    }
}

// A permit is held from before borrowing a Context until the last mutable
// borrow ends, including a stopped turn awaiting its paid mailbox receipt.
// This is the only writer of ASSIGNMENT. No worker waits under either gate.
pub(super) fn exchange(epoch: u64, _local: &Permit<'_>) {
    let now = now_ns();
    let offer = OFFER.load(Ordering::Acquire);
    let Some(other) = peer(offer, now) else {
        return;
    };
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let Ok(_remote) = GATES[other].try_enter(token) else {
        return;
    };
    let map = ASSIGNMENT.load(Ordering::Acquire);
    let local_home = at(map, 0);
    let remote_home = at(map, other);
    let revision = map >> MAP_BITS;
    if revision == u64::MAX >> MAP_BITS || local_home == remote_home {
        return;
    }
    let pair = 1 | (1 << other);
    let mask = 3 | (3 << (INDEX_BITS * other));
    let new_map = ((revision + 1) << MAP_BITS)
        | (map & MAP_MASK & !mask)
        | ((local_home as u64) << (INDEX_BITS * other))
        | remote_home as u64;
    // A busy gate, blocked task, old receipt, or an already charged window
    // simply leaves both owners in place. No retry holds a reference.
    let _ = try_scheduler(|scheduler| {
        let placement = signed_layout(epoch, true);
        let now = now_ns();
        if !is_live_epoch(epoch)
            || !on_signed_cpu(0)
            || placement.business_mask & placement.healthy_mask & pair != pair
            || peer(offer, now) != Some(other)
            || scheduler.profile().window_ns() != WINDOW
            || ![0, other].into_iter().all(|slot| {
                let (active, stopped) = entry_mailboxes(slot, false);
                active.load(Ordering::Acquire) == 0
                    && stopped.load(Ordering::Acquire) == 0
                    && !settlement::slot_occupied(slot)
            })
        {
            return;
        }
        let Some((_, first)) = prepared_root(local_home, epoch) else {
            return;
        };
        let Some((_, second)) = prepared_root(remote_home, epoch) else {
            return;
        };
        if scheduler
            .exchange_runnable(first, 0, second, other, placement, now)
            .is_ok()
        {
            // The original seals and ASIDs remain distinct; the architecture
            // return disabled low walks and consumed the exact captured root.
            // Publication and permit release transfer all context writes.
            ASSIGNMENT.store(new_map, Ordering::Release);
            for logical in [local_home, remote_home] {
                V0303_SIGNED_POOL_PROGRESS[logical][4].fetch_add(1, Ordering::Relaxed);
            }
        }
        OFFER.store(other as u64, Ordering::Release);
    });
}

pub(super) fn observe(slot: usize, logical: usize, receipt: &settlement::Receipt) {
    let request = receipt.request;
    let grant = request.dispatch;
    let row = &V0303_SIGNED_POOL_PROGRESS[logical];
    if receipt.result.is_err() || request.failed {
        row[7].fetch_add(1, Ordering::Relaxed);
        return;
    }
    if !request.entered {
        return;
    }
    row[1].fetch_add(request.cost_ns, Ordering::Relaxed);
    row[2].fetch_or(1 << slot, Ordering::Relaxed);
    row[3].store(slot as u64, Ordering::Relaxed);
    row[5].store(grant.sequence, Ordering::Relaxed);
    row[6].store(grant.core_generation, Ordering::Relaxed);
    row[0].fetch_add(1, Ordering::Release);
    if slot == 0 && request.state == RunState::Runnable {
        propose(receipt.finished_ns);
    }
}

pub(super) fn worker(slot: usize, epoch: u64) -> ! {
    let exec = signed_exec_trap::Execution::configure().unwrap_or_else(|| fatal(BUSINESS_FAULT));
    let mut sleep = None;
    let mut pending = None;
    loop {
        if let Some(turn) = pending.as_mut() {
            if take_root(turn, epoch).is_none() {
                poll_later();
                continue;
            }
            pending = None;
        }
        if RETIRED.load(Ordering::Acquire) & (1 << slot) != 0 {
            park();
        }
        if !is_live_epoch(epoch) {
            // Close excludes new exchanges. Wait out a pre-close permit
            // before resolving the final assignment for retirement.
            if !GATES[slot].quiescent() {
                poll_later();
                continue;
            }
            let logical = home(slot);
            let record = business_record(logical);
            // SAFETY: closure prevents all new permits, prior holders have
            // returned, and this worker alone finalizes the stopped root.
            let context =
                unsafe { &mut *addr_of_mut!(CONTEXTS).cast::<user::Context>().add(record) };
            retire(slot, thread(logical, epoch), backing(record), context);
        }
        if offered(slot) {
            poll_later();
            continue;
        }
        match root_turn(slot, epoch, exec, &mut sleep).unwrap_or_else(|_| fatal(BUSINESS_FAULT)) {
            Cpu0Turn::Idle => poll_later(),
            Cpu0Turn::Pending(turn, _) => pending = Some(turn),
            Cpu0Turn::Settled(_) => {}
        }
    }
}

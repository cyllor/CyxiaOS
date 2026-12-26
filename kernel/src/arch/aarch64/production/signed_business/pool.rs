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

// An offer only delays the peers' *new* dispatch for a bounded fraction of
// one window. It confers no ownership and never delays a stopped receipt.
// If the resident is occupied or the CPUs miss the rendezvous, it expires.
static OFFER: AtomicU64 = AtomicU64::new(0);
const WINDOW: u64 = SIGNED_PROFILE.window_ns();
const HOLD_NS: u64 = WINDOW / 4;
// CPU0 coordinates admission. Both roots move directly between the two
// listed CPUs; a remote pair never acquires a CPU0 home or budget.
const PAIRS: [(usize, usize); 6] = [(0, 1), (0, 2), (1, 2), (0, 3), (1, 3), (2, 3)];
const _: () = assert!(WINDOW & 7 == 0 && HOLD_NS > 0);

// One fixed, stopped-guest diagnostic row per logical slot. These counters
// have no role in dispatch or accounting. A post-stop read can see a partial
// row, so the verifier additionally checks sequence/progress on two samples.
#[unsafe(no_mangle)]
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.sec_n"))]
static V0303_SIGNED_POOL_PROGRESS: [[AtomicU64; 8]; BUSINESS_RECORDS] =
    [const { [const { AtomicU64::new(0) }; 8] }; BUSINESS_RECORDS];

// Diagnostic only. Zero means no open move, source+1 is an unpublished
// transfer and MAX means no single paid source can be established. An
// intervening second move without a paid target cannot prove either hop.
static SOURCE: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
#[unsafe(no_mangle)]
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.sec_n"))]
pub(super) static V040_SIGNED_POOL_TRANSFERS: [[AtomicU64; 10]; 12] =
    [const { [const { AtomicU64::new(0) }; 10] }; 12];

pub(super) const METADATA_BYTES: usize = core::mem::size_of_val(&V0303_SIGNED_POOL_PROGRESS)
    + core::mem::size_of_val(&SOURCE)
    + core::mem::size_of_val(&V040_SIGNED_POOL_TRANSFERS)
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

fn pair(word: u64, now: u64) -> Option<(usize, usize)> {
    let boundary = word & !7;
    if boundary == 0 || now < boundary || now - boundary >= HOLD_NS {
        return None;
    }
    PAIRS.get(((word & 7) as usize).checked_sub(1)?).copied()
}

pub(super) fn due(now: u64) -> bool {
    pair(OFFER.load(Ordering::Acquire), now).is_some()
}

pub(super) fn offered(slot: usize) -> bool {
    slot != 0
        && pair(OFFER.load(Ordering::Acquire), now_ns())
            .is_some_and(|(a, b)| slot == a || slot == b)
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
    if previous & !7 == boundary {
        return;
    }
    let candidates = signed_layout(PUBLISHED.load(Ordering::Acquire), true).business_mask;
    let start = (previous & 7) as usize;
    for offset in 0..PAIRS.len() {
        let index = (start + offset) % PAIRS.len();
        let (a, b) = PAIRS[index];
        let mask = (1 << a) | (1 << b);
        if candidates & mask == mask {
            OFFER.store(boundary | (index as u64 + 1), Ordering::Release);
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
    let Some((a, b)) = pair(offer, now) else {
        return;
    };
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let _first = if a == 0 {
        None // The resident holds CPU0's permit through root_turn.
    } else {
        let Ok(permit) = GATES[a].try_enter(token) else {
            return;
        };
        Some(permit)
    };
    let Ok(_second) = GATES[b].try_enter(token) else {
        return;
    };
    let (Some(left), Some(right)) = (context_cpu(a), context_cpu(b)) else {
        return;
    };
    let map = ASSIGNMENT.load(Ordering::Acquire);
    let first_home = at(map, a);
    let second_home = at(map, b);
    let revision = map >> MAP_BITS;
    if revision == u64::MAX >> MAP_BITS
        || first_home == second_home
        || left.topology != right.topology
    {
        return;
    }
    let participants = (1 << a) | (1 << b);
    let mask = (3 << (INDEX_BITS * a)) | (3 << (INDEX_BITS * b));
    let new_map = ((revision + 1) << MAP_BITS)
        | (map & MAP_MASK & !mask)
        | ((first_home as u64) << (INDEX_BITS * b))
        | ((second_home as u64) << (INDEX_BITS * a));
    // A busy gate, blocked task, old receipt, or an already charged window
    // simply leaves both owners in place. No retry holds a reference.
    let _ = try_scheduler(|scheduler| {
        let placement = signed_layout(epoch, true);
        let now = now_ns();
        if !is_live_epoch(epoch)
            || !on_signed_cpu(0)
            || placement.business_mask & placement.healthy_mask & participants != participants
            || context_cpu(a) != Some(left)
            || context_cpu(b) != Some(right)
            || pair(offer, now) != Some((a, b))
            || scheduler.profile().window_ns() != WINDOW
            || ![a, b].into_iter().all(|slot| {
                let (active, stopped) = entry_mailboxes(slot, false);
                active.load(Ordering::Acquire) == 0
                    && stopped.load(Ordering::Acquire) == 0
                    && !settlement::slot_occupied(slot)
            })
        {
            return;
        }
        let Some((_, first)) = prepared_root(first_home, epoch) else {
            return;
        };
        let Some((_, second)) = prepared_root(second_home, epoch) else {
            return;
        };
        if scheduler
            .exchange_runnable(first, a, second, b, placement, now)
            .is_ok()
        {
            // The original seals and ASIDs remain distinct; the architecture
            // return disabled low walks and consumed the exact captured root.
            // Publication and permit release transfer all context writes.
            for (logical, source) in [(first_home, a), (second_home, b)] {
                let prior = SOURCE[logical].load(Ordering::Relaxed);
                let pending = if prior == 0 {
                    source as u64 + 1
                } else {
                    u64::MAX
                };
                SOURCE[logical].store(pending, Ordering::Relaxed);
                V0303_SIGNED_POOL_PROGRESS[logical][4].fetch_add(1, Ordering::Relaxed);
            }
            ASSIGNMENT.store(new_map, Ordering::Release);
        }
        OFFER.store(offer & 7, Ordering::Release);
    });
}

pub(super) fn observe(slot: usize, logical: usize, receipt: &settlement::Receipt) {
    let request = receipt.request;
    let grant = request.dispatch;
    let row = &V0303_SIGNED_POOL_PROGRESS[logical];
    if receipt.result.is_err() || request.failed {
        SOURCE[logical].store(u64::MAX, Ordering::Relaxed);
        row[7].fetch_add(1, Ordering::Relaxed);
        return;
    }
    if !request.entered {
        return;
    }
    let paid = request.cost_ns > 0
        && request.cost_ns <= grant.reserved_ns
        && receipt.observed_epoch == grant.core_generation
        && usize::from(grant.cpu) == slot;
    let pending = SOURCE[logical].swap(if paid { 0 } else { u64::MAX }, Ordering::Relaxed);
    let source = row[3].load(Ordering::Relaxed) as usize;
    let old_seq = row[5].load(Ordering::Relaxed);
    let old_epoch = row[6].load(Ordering::Relaxed);
    row[1].fetch_add(request.cost_ns, Ordering::Relaxed);
    row[2].fetch_or(1 << slot, Ordering::Relaxed);
    row[3].store(slot as u64, Ordering::Relaxed);
    row[5].store(grant.sequence, Ordering::Relaxed);
    row[6].store(grant.core_generation, Ordering::Relaxed);
    row[0].fetch_add(1, Ordering::Release);
    // Only the target permit holder writes this directed row. Publish its
    // first complete observation after the successful scheduler settlement.
    if paid
        && source < BUSINESS_RECORDS
        && source != slot
        && pending == source as u64 + 1
        && old_epoch == grant.core_generation
        && old_seq != 0
        && old_seq < grant.sequence
        && let (Some(from), Some(to)) = (context_cpu(source), context_cpu(slot))
        && from.topology == to.topology
    {
        let index = 3 * source + slot - usize::from(slot > source);
        let witness = &V040_SIGNED_POOL_TRANSFERS[index];
        if witness[0].load(Ordering::Relaxed) == 0 {
            let words = [
                logical as u64,
                source as u64,
                slot as u64,
                from.generation,
                to.generation,
                old_seq,
                grant.sequence,
                request.cost_ns,
                grant.reserved_ns,
            ];
            for (cell, word) in witness[1..].iter().zip(words) {
                cell.store(word, Ordering::Relaxed);
            }
            witness[0].store(old_epoch, Ordering::Release);
        }
    }
    if slot == 0 && request.state == RunState::Runnable {
        propose(receipt.finished_ns);
    }
}

#[cfg(target_os = "none")]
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
        #[cfg(feature = "v0303-domain-budget-trial")]
        settlement::recover_peer(slot, epoch);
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

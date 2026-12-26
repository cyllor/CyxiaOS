//! Bounded physical dispatches on a fixed GENERAL worker. Only the
//! scheduler issues spendable credit. LOAD is a routing hint, published
//! after staging and then written only by the local permit holder.
use super::*;
use cyxia_prototype::domains::tasks::ControlCredit;

const CPU_NS: u64 = Scheduler::WORKER_ROLE_LIMIT_NS;
// Never dispatch a fractional tail smaller than the full supervisor turn.
// EL0 remains capped by its own quantum and logical role prepayment.
const MIN_TURN_NS: u64 = 1_000_000;
const WALL_NS: u64 = HEADROOM_NS;
const WINDOW: u64 = SIGNED_PROFILE.window_ns();
const _: () = assert!(MIN_TURN_NS <= CPU_NS && CPU_NS <= WALL_NS && WALL_NS < WINDOW);
// A single Release publishes window start + actual PMU charge + 1.
// Zero is unstaged. An exact nonzero boundary defers routing until then.
// A pending or failed settlement cannot be aged out.
const IN_FLIGHT: u64 = u64::MAX;
static LOAD: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
// Failure-only evidence. A missing receipt cannot be turned into credit.
#[used]
#[unsafe(export_name = "V040_ROLE_FAILURE")]
static FAILURE: [AtomicU64; BUSINESS_RECORDS] = [const { AtomicU64::new(0) }; BUSINESS_RECORDS];
// Optional failure evidence from the exact physical credit, only after
// complete_control accepted its settlement. No success-path clock sample,
// deadline extension, admission, or credit is derived from this record.
const DEADLINE_DETAIL_MAGIC: u64 = 0x4359_5852_444c_3031;
const DEADLINE_DETAIL_WORDS: usize = 14;
#[used]
#[unsafe(export_name = "V040_ROLE_DEADLINE_DETAIL")]
static DEADLINE_DETAIL: [AtomicU64; DEADLINE_DETAIL_WORDS] =
    [const { AtomicU64::new(0) }; DEADLINE_DETAIL_WORDS];

// Supplement to the same first-latched tuple; valid only when V1 state is 2.
// No independent publication, credit, terminal or causal proof.
const DEADLINE_GATE_MAGIC: u64 = 0x4359_5852_4447_3031;
const DEADLINE_GATE_WORDS: usize = 5;
#[used]
#[unsafe(export_name = "V040_ROLE_DEADLINE_GATE")]
static DEADLINE_GATE: [AtomicU64; DEADLINE_GATE_WORDS] =
    [const { AtomicU64::new(0) }; DEADLINE_GATE_WORDS];

pub(in super::super) const ROLE_WORKER_METADATA_BYTES: usize = core::mem::size_of_val(&LOAD)
    + core::mem::size_of_val(&FAILURE)
    + core::mem::size_of_val(&DEADLINE_DETAIL)
    + core::mem::size_of_val(&DEADLINE_GATE);

#[repr(u64)]
enum Failure {
    Instance = 1,
    Clock,
    Scheduler,
    Deadline,
    Gate,
    Execution,
}

#[cold]
fn record_deadline_failure(
    credit: ControlCredit,
    instance: crate::smp::cpu_inventory::BootCpu,
    deadline_ns: u64,
    end: u64,
    actual: u64,
    gate_claims: (u64, u64, u64),
) {
    // A stopped host may observe state 1, which is explicitly incomplete.
    // Only the first failure may publish; other workers cannot overwrite it.
    if DEADLINE_DETAIL[0]
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let words = [
        DEADLINE_DETAIL_MAGIC,
        1,
        u64::from(credit.cpu),
        instance.topology,
        instance.generation,
        credit.sequence,
        credit.core_generation,
        credit.window,
        credit.started_ns,
        deadline_ns,
        end,
        credit.reserved_ns,
        actual,
    ];
    for (field, value) in DEADLINE_DETAIL[1..].iter().zip(words) {
        field.store(value, Ordering::Relaxed);
    }
    let (attempt, first_failed_ns, last_failed_ns) = gate_claims;
    for (field, value) in DEADLINE_GATE.iter().zip([
        DEADLINE_GATE_MAGIC,
        1,
        attempt,
        first_failed_ns,
        last_failed_ns,
    ]) {
        field.store(value, Ordering::Relaxed);
    }
    DEADLINE_DETAIL[0].store(2, Ordering::Release);
}

#[cold]
fn failed(slot: usize, reason: Failure) -> Option<(u64, u64, u64)> {
    FAILURE[slot].store(reason as u64, Ordering::Release);
    None
}

pub(super) fn split(slot: usize, general: bool, available: u64) -> (u64, bool) {
    if general
        && unified_slots::remote(slot)
        && !cfg!(any(
            cyxia_mobile_roots,
            feature = "v0303-domain-budget-trial"
        ))
        // Always leave at least a full native execution and stop turn.
        && available >= CPU_NS + 2 * MAX_SLICE_NS
    {
        (available - CPU_NS, true)
    } else {
        (available, false)
    }
}

pub(super) fn stage(slot: usize) {
    LOAD[slot].store(1, Ordering::Release);
}

/// Also read by the exception vector. Never acquire scheduler state here.
pub(in super::super) fn role_entry_quiescent(slot: usize) -> bool {
    if !unified_slots::remote(slot) || settlement::slot_occupied(slot) {
        return false;
    }
    #[cfg(cyxia_business_task_services)]
    if TRACKED_ACTIVE[slot].load(Ordering::Acquire) != 0
        || TRACKED_STOPPED[slot].load(Ordering::Acquire) != 0
    {
        return false;
    }
    let record = business_record(slot);
    ACTIVE[record].load(Ordering::Acquire) == 0
        && STOPPED_ROOTS[record].load(Ordering::Acquire) == 0
}

fn load_at(slot: usize, now: u64) -> Option<u64> {
    let word = LOAD[slot].load(Ordering::Acquire);
    if word == IN_FLIGHT || WINDOW - now % WINDOW < WALL_NS {
        return None;
    }
    let stamp = word.checked_sub(1)?;
    let window = now / WINDOW;
    if stamp / WINDOW > window {
        return None;
    }
    let used = if stamp / WINDOW == window {
        stamp % WINDOW
    } else {
        0
    };
    (used <= CPU_NS - MIN_TURN_NS).then_some(used)
}

/// CPU0 may propose a worker still finishing a short ordinary turn. Rank
/// eligible candidates by actual paid role CPU, never by wall or offers.
/// The local permit holder must recheck layout, mailboxes and supply.
pub(in super::super) fn role_worker_load(slot: usize, epoch: u64) -> Option<u64> {
    if !unified_slots::remote(slot) || !is_live_epoch(epoch) || settlement::slot_occupied(slot) {
        return None;
    }
    let used = load_at(slot, now_ns())?;
    let placement = layout(epoch);
    (placement.business_mask & placement.healthy_mask & (1 << slot) != 0).then_some(used)
}

pub(in super::super) fn role_worker_eligible(slot: usize, epoch: u64) -> bool {
    role_worker_load(slot, epoch).is_some()
}

/// Called only after the role has stopped (or the owner declined entry).
/// No scheduler lock spans EL0. An IRQ-enabled short timer wait on contention
/// keeps the full credit and worker permit. A missing measurement never
/// refunds the reservation. Known overruns reach the scheduler in full.
fn settle(
    credit: ControlCredit,
    started: u64,
    deadline_ns: u64,
    instance: crate::smp::cpu_inventory::BootCpu,
    same_instance: impl Fn() -> bool,
) -> Option<(u64, u64, u64)> {
    let slot = usize::from(credit.cpu);
    const RETRY_NS: u64 = 50_000;
    // The eight short polls used previously could end after only 400 us.
    // Bound both attempts and elapsed time by the original physical grant.
    // Short ownership conflicts need no timer delivery. Charge every
    // probe and retain the original wall and physical limits. A second
    // burst cannot restart the spin allowance.
    const QUICK: u64 = 8;
    const POLLS: u64 = QUICK + WALL_NS.div_ceil(RETRY_NS);
    let mut first_failed_ns = 0;
    let mut last_failed_ns = 0;
    for attempt in 0..=POLLS {
        if try_claim_settlement_scheduler() {
            return access_scheduler(|scheduler| {
                if cpu::registered_slot() != Some(slot) || !same_instance() {
                    return failed(slot, Failure::Instance);
                }
                let actual = timer::cpu_elapsed_ns(started);
                let end = now_ns();
                if actual == 0 || actual > end.saturating_sub(credit.started_ns) {
                    return failed(slot, Failure::Clock);
                }
                if scheduler.complete_control(credit, actual, end).is_err() {
                    return failed(slot, Failure::Scheduler);
                }
                if end > deadline_ns {
                    record_deadline_failure(
                        credit,
                        instance,
                        deadline_ns,
                        end,
                        actual,
                        (attempt, first_failed_ns, last_failed_ns),
                    );
                    return failed(slot, Failure::Deadline);
                }
                Some((credit.started_ns, end, actual))
            });
        }
        let now = now_ns();
        if attempt == 0 {
            first_failed_ns = now;
        }
        last_failed_ns = now;
        if attempt == POLLS
            || now >= deadline_ns
            || timer::cpu_elapsed_ns(started) >= credit.reserved_ns
        {
            break;
        }
        if attempt < QUICK {
            core::hint::spin_loop();
        } else {
            sleep_until(now.saturating_add(RETRY_NS).min(deadline_ns), false);
        }
    }
    failed(slot, Failure::Gate)
}

pub(super) fn step(slot: usize, epoch: u64) -> bool {
    use super::super::signed_resident::{remote_role_pending, run_remote_role};
    if !remote_role_pending(slot, epoch) || !role_worker_eligible(slot, epoch) {
        return false;
    }
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    let Ok(_permit) = GATES[slot].try_enter(token) else {
        return false;
    };
    let Some(instance) = context_cpu(slot) else {
        return false;
    };
    let same_instance = || context_cpu(slot) == Some(instance);
    let qualified = || {
        on_signed_cpu(slot)
            && same_instance()
            && is_live_epoch(epoch)
            && role_entry_quiescent(slot)
            && crate::machine::table_window::closed()
    };
    let grant = try_scheduler(|scheduler| {
        let placement = layout(epoch);
        if !qualified()
            || scheduler.quarantine_mask() & (1 << slot) != 0
            || scheduler.active(slot).is_some()
            || scheduler.control_active(slot).is_some()
            || !remote_role_pending(slot, epoch)
        {
            return None;
        }
        let now = now_ns();
        let used = load_at(slot, now)?;
        let remaining = scheduler.worker_role_remaining_ns(slot, now).ok()?;
        if remaining < MIN_TURN_NS {
            // Other control debits (e.g. paired completions) are not
            // role CPU. Stop offering until rollover without reporting
            // them as role load. The last ns cannot fit a full turn.
            let boundary = now.checked_add(WINDOW - now % WINDOW)?;
            LOAD[slot].store(boundary, Ordering::Release);
            return None;
        }
        let deadline = now.checked_add(WALL_NS)?;
        let started = timer::cpu_ticks();
        let credit = scheduler
            .reserve_worker_role(
                slot,
                thread(slot, epoch),
                placement,
                now,
                remaining,
                WALL_NS,
            )
            .ok()??;
        LOAD[slot].store(IN_FLIGHT, Ordering::Release);
        Some((credit, started, deadline, used))
    });
    let Some(Some((credit, started, deadline, used))) = grant else {
        return false;
    };
    // Only the holder can reach this callback. An invalidated offer still
    // pays for its measured attempt. Never accept a second settlement.
    let mut pending = Some(credit);
    let mut paid = None;
    let mut pay = || {
        let Some(credit) = pending.take() else {
            fatal(BUSINESS_FAULT);
        };
        let result = settle(credit, started, deadline, instance, same_instance);
        paid = result.map(|(_, _, actual)| actual);
        result
    };
    let current = layout(epoch);
    let ok = if qualified()
        && current.business_mask & current.healthy_mask & (1 << slot) != 0
        && (credit.started_ns..deadline).contains(&now_ns())
    {
        run_remote_role(slot, epoch, deadline, &mut pay)
    } else {
        pay().is_some()
    };
    let Some(actual) = paid else {
        fatal(BUSINESS_FAULT);
    };
    if !ok || actual > CPU_NS - used {
        FAILURE[slot].store(Failure::Execution as u64, Ordering::Release);
        fatal(BUSINESS_FAULT);
    }
    // Admission proved that the aligned window end is representable.
    LOAD[slot].store(
        credit.window * WINDOW + used + actual + 1,
        Ordering::Release,
    );
    true
}

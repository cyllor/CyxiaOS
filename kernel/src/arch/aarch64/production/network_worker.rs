//! Scheduler and ownership handoff for the authorized network service.
use super::net_resident::Resident;
use super::{ONLINE, cpu, now_ns, service_placement, timer};
use crate::smp::{AFFINITIES, GATES, STOPPED};
use core::{
    mem::MaybeUninit,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use cyxia_kernel_core::control_plane::{
    Error, Plane,
    cpu0_v0199::{CONTROL_WINDOW_NS as WINDOW_NS, NETWORK_WORKER_THREAD_ID},
    dispatch::Token,
};
use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, Dispatch, RunState, Scheduler, ThreadSpec},
};

pub(super) const BUDGET_NS: u64 = 20_000_000;
pub(super) const MAX_SLICE_NS: u64 = 6_000_000;
const EXIT_MARGIN_NS: u64 = 350_000;
const POLL_NS: u64 = 2_000_000;
const CLOSED: u64 = u64::MAX;

// Claimed once during boot. Closing the service cannot transfer its engine
// or a pending guest continuation to another CPU.
static OWNER_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);
static PREPARED: AtomicU64 = AtomicU64::new(0);
static PUBLISHED: AtomicU64 = AtomicU64::new(0);
static IDLE_ARMED: AtomicBool = AtomicBool::new(false);
#[unsafe(link_section = ".bss.sec_n")]
static mut ENGINE: MaybeUninit<Resident> = MaybeUninit::uninit();
#[cfg(not(cyxia_business_package))]
static mut SCHEDULER: Scheduler =
    Scheduler::new_with_profile(cyxia_prototype::domains::tasks::SchedulingProfile::REFERENCE);

fn owner_slot() -> Option<usize> {
    let slot = OWNER_SLOT.load(Ordering::Acquire);
    (slot != 0 && slot < GATES.len()).then_some(slot)
}

pub(crate) fn owns_slot(slot: usize) -> bool {
    owner_slot() == Some(slot)
}

fn select_worker(epoch: u64) -> Option<usize> {
    if epoch == 0 || epoch == CLOSED || cpu::exception_admission_closed() {
        return None;
    }
    let eligible = ONLINE.load(Ordering::Acquire) & !STOPPED.load(Ordering::Acquire);
    #[cfg(cyxia_business_package)]
    let eligible = {
        let placement = super::signed_business::layout(epoch);
        eligible & placement.business_mask & placement.healthy_mask
    };
    let mut registered = 0;
    for (index, affinity) in AFFINITIES.iter().enumerate() {
        if affinity.load(Ordering::Acquire) != u64::MAX {
            registered |= 1u64 << index;
        }
    }
    let reserved = 0u64;
    #[cfg(cyxia_business_task_services)]
    let reserved = {
        let root = super::signed_business::GROUP_CPU;
        let last = root + usize::from(cfg!(feature = "v0303-group-parallel-trial"));
        reserved | (1u64 << root) | (1u64 << last)
    };
    #[cfg(cyxia_file_owner_package)]
    let reserved =
        reserved | (1u64 << cyxia_kernel_core::security::startup_catalog_v0199::file_owner::CPU);
    service_placement::network_slot(eligible, registered, reserved)
}

pub(super) fn stage(epoch: u64, mut engine: Resident) -> Result<(), Error> {
    let Some(slot) = select_worker(epoch) else {
        engine.stop();
        return Err(Error::Denied);
    };
    if cpu::registered_slot() != Some(0)
        || PUBLISHED.load(Ordering::Acquire) != 0
        || PREPARED.load(Ordering::Acquire) != 0
        || OWNER_SLOT
            .compare_exchange(usize::MAX, slot, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        engine.stop();
        return Err(Error::Denied);
    }
    // SAFETY: CPU0 is the only initializer. The worker may borrow the engine only
    // after this stage is published as a business dispatch generation.
    unsafe { (*addr_of_mut!(ENGINE)).write(engine) };
    PREPARED.store(epoch, Ordering::Release);
    Ok(())
}

pub(super) fn staged(epoch: u64) -> bool {
    epoch != 0 && PREPARED.load(Ordering::Acquire) == epoch
}

#[cfg(cyxia_business_package)]
pub(super) fn running_on(slot: usize, epoch: u64) -> bool {
    owns_slot(slot) && staged(epoch) && PUBLISHED.load(Ordering::Acquire) == epoch
}

pub(super) fn thread(epoch: u64) -> ObjectKey {
    ObjectKey {
        id: NETWORK_WORKER_THREAD_ID,
        generation: epoch,
    }
}

pub(super) fn admit(scheduler: &mut Scheduler, placement: CpuLayout) -> Result<(), Error> {
    let epoch = placement.generation;
    let slot = owner_slot().ok_or(Error::Denied)?;
    if cpu::registered_slot() != Some(0) || !staged(epoch) {
        return Err(Error::Denied);
    }
    let bit = 1u64 << slot;
    if PUBLISHED.load(Ordering::Acquire) != 0
        || placement.business_mask & placement.healthy_mask & bit == 0
        || scheduler.stats().quarantine_mask & bit != 0
        || cpu::exception_admission_closed()
    {
        return Err(Error::Denied);
    }
    // The combined profile uses a separate fairness group for ordinary
    // business work and the network service.
    let group = ObjectKey {
        id: if cfg!(cyxia_business_package) {
            0x101
        } else {
            0x100
        },
        generation: epoch,
    };
    scheduler.register_group(group).map_err(|_| Error::Denied)?;
    scheduler
        .admit(
            ThreadSpec {
                key: thread(epoch),
                group,
                cpu: slot as u16,
                allowed_mask: bit,
                minimum_ns: 0,
                budget_ns: BUDGET_NS,
            },
            placement,
            now_ns(),
        )
        .map_err(|_| Error::Denied)
}

#[cfg(not(cyxia_business_package))]
fn wake_candidates() {
    // SAFETY: finish the publication store before signaling secondary CPUs.
    unsafe { core::arch::asm!("dsb ishst", "sev", options(nostack)) };
}

pub(super) fn publish(epoch: u64) {
    if !staged(epoch) {
        close();
        return;
    }
    // Closing is terminal even if it races publication.
    let _ = PUBLISHED.compare_exchange(0, epoch, Ordering::Release, Ordering::Relaxed);
    #[cfg(not(cyxia_business_package))]
    wake_candidates();
}

pub(super) fn close() {
    PUBLISHED.store(CLOSED, Ordering::Release);
    #[cfg(not(cyxia_business_package))]
    wake_candidates();
}

fn placement(epoch: u64) -> CpuLayout {
    // The service may outlive the business root on the same CPU. Its own
    // publication, gate and engine determine admission after that handoff.
    let Some(slot) = owner_slot() else {
        return CpuLayout {
            business_mask: 0,
            healthy_mask: 0,
            generation: epoch,
        };
    };
    let bit = 1u64 << slot;
    let online = ONLINE.load(Ordering::Acquire);
    let affinity = AFFINITIES[slot].load(Ordering::Acquire);
    let published = PUBLISHED.load(Ordering::Acquire);
    let view = GATES[slot].view();
    let healthy = online & bit != 0
        && STOPPED.load(Ordering::Acquire) & bit == 0
        && affinity != u64::MAX
        && !cpu::exception_admission_closed();
    let authorized = if published == 0 {
        cpu::registered_slot() == Some(0)
    } else {
        published == epoch
            && view.enabled
            && view.token == Some(Token { generation: epoch, plane: Plane::Business })
            && cpu::registered_slot() == Some(slot)
            && affinity == cpu::affinity()
    };
    CpuLayout {
        business_mask: if healthy && staged(epoch) && authorized { bit } else { 0 },
        healthy_mask: if healthy { bit } else { 0 },
        generation: epoch,
    }
}

#[cfg(not(cyxia_business_package))]
pub(super) fn open(epoch: u64) -> Result<(), Error> {
    if !staged(epoch) {
        close();
        return Ok(());
    }
    let slot = owner_slot().ok_or(Error::Denied)?;
    // SAFETY: CPU0 exclusively owns the scheduler until publication, then
    // hands it to the selected worker. No borrow crosses the handoff.
    admit(unsafe { &mut *addr_of_mut!(SCHEDULER) }, placement(epoch))?;
    GATES[slot].open(Token {
        generation: epoch,
        plane: Plane::Business,
    })?;
    publish(epoch);
    Ok(())
}

pub(super) fn advance(dispatch: Dispatch, started: u64) -> RunState {
    let Some(slot) = owner_slot() else {
        return RunState::Exited;
    };
    if cpu::registered_slot() != Some(slot)
        || dispatch.cpu != slot as u16
        || !staged(dispatch.core_generation)
        || dispatch.thread != thread(dispatch.core_generation)
        || PUBLISHED.load(Ordering::Acquire) != dispatch.core_generation
    {
        return RunState::Exited;
    }
    let now = now_ns();
    let Some(end) = dispatch
        .window
        .checked_add(1)
        .and_then(|w| w.checked_mul(WINDOW_NS))
    else {
        close();
        return RunState::Exited;
    };
    let remaining = dispatch
        .reserved_ns
        .saturating_sub(timer::cpu_elapsed_ns(started))
        .min(end.min(dispatch.stop_at_ns).saturating_sub(now))
        .saturating_sub(EXIT_MARGIN_NS);
    if remaining == 0 {
        return RunState::Runnable;
    }
    // SAFETY: only the selected worker enters under its single live dispatch.
    // A concurrent close clears admission and never borrows the engine.
    let engine = unsafe { (*addr_of_mut!(ENGINE)).assume_init_mut() };
    if engine.step(now + remaining).is_err() {
        close();
        return RunState::Exited;
    }
    RunState::Runnable
}

pub(super) fn retire_owned() {
    assert!(cpu::registered_slot().is_some_and(owns_slot));
    if PREPARED.swap(0, Ordering::AcqRel) != 0 {
        // SAFETY: the stopped worker is the only owner after staging.
        // No later dispatch may use this engine, and DMA backing stays pinned.
        unsafe { (*addr_of_mut!(ENGINE)).assume_init_mut() }.stop();
    }
}

fn idle(period: u64) {
    let deadline = now_ns().saturating_add(period);
    let deadline =
        ((u128::from(deadline) * u128::from(timer::frequency())).div_ceil(1_000_000_000)) as u64;
    IDLE_ARMED.store(true, Ordering::Relaxed);
    // SAFETY: only the registered worker owns its private timer.
    unsafe {
        timer::arm(deadline);
        timer::enable_irqs();
    }
    timer::idle();
    unsafe {
        core::arch::asm!(
            "msr daifset, #2",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
        cpu::disable_timer();
    }
    IDLE_ARMED.store(false, Ordering::Relaxed);
}

pub(crate) fn idle_timer_period(slot: usize) -> Option<u64> {
    // Rearm even if the first IRQ arrived just before WFI.
    (owns_slot(slot) && IDLE_ARMED.load(Ordering::Relaxed))
        .then(|| timer::frequency().div_ceil(500).max(1))
}

fn with_scheduler<T>(access: impl FnOnce(&mut Scheduler) -> T) -> Option<T> {
    #[cfg(cyxia_business_package)]
    return super::signed_business::try_scheduler(access);
    #[cfg(not(cyxia_business_package))]
    {
        // SAFETY: the selected worker alone borrows the published local scheduler.
        Some(access(unsafe { &mut *addr_of_mut!(SCHEDULER) }))
    }
}

#[cfg(not(cyxia_business_package))]
pub(crate) fn worker(slot: usize) {
    assert!(slot != 0 && cpu::registered_slot() == Some(slot));
    // Workers register before CPU0 verifies the catalog and selects an owner.
    // An event already signaled before WFE is consumed without sleeping.
    // SAFETY: vectors and the banked GIC interface are installed. Keep the
    // terminal stop SGI deliverable while awaiting the boot decision.
    unsafe { timer::enable_irqs() };
    let epoch = loop {
        let epoch = PUBLISHED.load(Ordering::Acquire);
        if epoch != 0 {
            break epoch;
        }
        // SAFETY: no lock, live dispatch or borrowed engine while parked.
        unsafe { core::arch::asm!("wfe", options(nostack)) };
    };
    if !owns_slot(slot) {
        // The caller parks this secondary with IRQs enabled.
        return;
    }
    // SAFETY: the selected worker must mask IRQs before touching the PMU
    // or engine, including retirement after a pre-publication close. The
    // caller re-enables IRQs on return to its permanent park loop.
    unsafe { core::arch::asm!("msr daifset, #2", "isb", options(nostack, preserves_flags)) };
    if epoch != CLOSED {
        // SAFETY: this secondary is the only owner of its local PMU.
        unsafe { timer::init_cpu_accounting() };
        run(epoch);
    }
    retire_owned();
}

#[cfg(cyxia_business_package)]
pub(super) fn after_business_exit() {
    let epoch = PUBLISHED.load(Ordering::Acquire);
    if epoch != 0 && epoch != CLOSED {
        run(epoch);
    }
    retire_owned();
}

fn run(epoch: u64) {
    let Some(slot) = owner_slot() else { return };
    assert_eq!(cpu::registered_slot(), Some(slot));
    let token = Token {
        generation: epoch,
        plane: Plane::Business,
    };
    while PUBLISHED.load(Ordering::Acquire) == epoch {
        let Ok(permit) = GATES[slot].try_enter(token) else {
            idle(POLL_NS);
            continue;
        };
        let start = timer::cpu_ticks();
        let selection = with_scheduler(|scheduler| {
            scheduler.dispatch_with_window_headroom(
                slot,
                placement(epoch),
                now_ns(),
                MAX_SLICE_NS,
                MAX_SLICE_NS,
            )
        });
        if let Some(Ok(Some(grant))) = selection {
            let state = advance(grant, start);
            let settled = loop {
                if let Some(result) = with_scheduler(|scheduler| {
                    scheduler.complete(grant, timer::cpu_elapsed_ns(start), state, now_ns())
                }) {
                    break result;
                }
                core::hint::spin_loop();
            };
            if settled.is_err() || state == RunState::Exited {
                close();
            }
        } else if matches!(selection, Some(Err(_))) {
            close();
        }
        drop(permit);
        if PUBLISHED.load(Ordering::Acquire) == epoch {
            idle(POLL_NS);
        }
    }
}

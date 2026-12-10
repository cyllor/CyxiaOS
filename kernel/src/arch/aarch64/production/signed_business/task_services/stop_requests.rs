//! Target-owned preemption receipts for registered address spaces.
//!
//! SGI13 requests a return to the native worker. The IRQ handler cannot ACK a
//! running lane: user.S still has to save FP/SIMD/TLS after the Rust vector.
//! Only the completed native return clears that CPU's lane. The ordinary
//! entry path rechecks the closed gate before installing TTBR0. This module
//! neither owns a Group nor grants dispatch authority to another CPU.
use super::*;
use cyxia_driver_gicv2::{CpuTargets, Gic};
use cyxia_kernel_core::security::memory::process_owner::OwnerBinding;
use cyxia_kernel_core::security::memory::transitions::CPU_COUNT as CPUS;

pub(in super::super) const IRQ: u32 = 13;

struct Lane {
    entered_generation: AtomicU64,
    running: AtomicU64,
    target_generation: AtomicU64,
    ack: AtomicU64,
}
impl Lane {
    const EMPTY: Self = Self {
        entered_generation: AtomicU64::new(0),
        running: AtomicU64::new(0),
        target_generation: AtomicU64::new(0),
        ack: AtomicU64::new(0),
    };
}
struct Request {
    #[cfg(feature = "v0303-group-arena-trial")]
    incarnation: AtomicU64,
    active: AtomicU64,
    last_completed: AtomicU64,
    targets: AtomicU64,
    lanes: [Lane; CPUS],
}
impl Request {
    const EMPTY: Self = Self {
        #[cfg(feature = "v0303-group-arena-trial")]
        incarnation: AtomicU64::new(0),
        active: AtomicU64::new(0),
        last_completed: AtomicU64::new(0),
        targets: AtomicU64::new(0),
        lanes: [const { Lane::EMPTY }; CPUS],
    };
}

static REQUESTS: [Request; owner_context::OWNER_SLOTS] =
    [const { Request::EMPTY }; owner_context::OWNER_SLOTS];
static TARGETS: CpuTargets = CpuTargets::new();
static READY: AtomicU64 = AtomicU64::new(0);
static SERVICING: [AtomicBool; CPUS] = [const { AtomicBool::new(false) }; CPUS];
pub(in super::super) const METADATA_BYTES: usize = core::mem::size_of::<
    [Request; owner_context::OWNER_SLOTS],
>() + core::mem::size_of::<CpuTargets>()
    + core::mem::size_of::<AtomicU64>()
    + core::mem::size_of::<[AtomicBool; CPUS]>();

pub(in super::super) fn register_cpu(gic: &Gic, slot: usize) -> Result<(), SvcError> {
    if slot >= CPUS || cpu::registered_slot() != Some(slot) {
        return Err(SvcError::Unauthorized);
    }
    let target = gic
        .discover_local_target()
        .map_err(|_| SvcError::Invalid)?
        .ok_or(SvcError::Invalid)?;
    TARGETS
        .register(slot, target)
        .map_err(|_| SvcError::Conflict)?;
    gic.enable(IRQ).map_err(|_| SvcError::Invalid)?;
    READY.fetch_or(1u64 << slot, Ordering::Release);
    Ok(())
}

fn owned(binding: OwnerBinding) -> Result<&'static Request, SvcError> {
    if owner_context::authorize(binding.subject())?.0 != binding {
        return Err(SvcError::Stale);
    }
    let request = &REQUESTS[owner_context::registered_index(binding)?];
    #[cfg(feature = "v0303-group-arena-trial")]
    if request.incarnation.compare_exchange(0, binding.asid_generation(),
        Ordering::AcqRel, Ordering::Acquire).is_err()
        && request.incarnation.load(Ordering::Acquire) != binding.asid_generation()
    { return Err(SvcError::Stale); }
    Ok(request)
}

/// The existing owner calls this immediately before its actual tracked entry.
/// SeqCst on gate and lane is intentional: a release/acquire store-buffering
/// cycle could let both the starter and entrant miss each other's publication.
pub(super) fn enter(binding: OwnerBinding, generation: u64) -> Result<(), SvcError> {
    let request = owned(binding)?;
    let (_, current, actual_generation) = owner_context::authorize(binding.subject())?;
    if current >= CPUS
        || actual_generation != generation
        || generation == 0
        || READY.load(Ordering::Acquire) & (1u64 << current) == 0
    {
        return Err(SvcError::Unauthorized);
    }
    let lane = &request.lanes[current];
    let previous = lane.entered_generation.load(Ordering::Acquire);
    if previous != 0 && previous != generation {
        return Err(SvcError::Stale);
    }
    if request.active.load(Ordering::SeqCst) != 0 {
        return Err(SvcError::Busy);
    }
    lane.entered_generation.store(generation, Ordering::Release);
    lane.running
        .compare_exchange(0, generation, Ordering::SeqCst, Ordering::SeqCst)
        .map_err(|_| SvcError::Busy)?;
    if request.active.load(Ordering::SeqCst) != 0 {
        // No EL0 instruction was executed. The gate still blocks another try;
        // the target may now publish its own stopped receipt in service_current.
        lane.running.store(0, Ordering::SeqCst);
        service_current();
        return Err(SvcError::Busy);
    }
    Ok(())
}

/// Called only after user::enter_owned_until_retired returned and the native
/// wrapper verified the saved context and the vector's captured root/ASID.
/// IRQ arrival alone cannot call this, before user.S has saved FP/SIMD/TLS.
pub(super) fn returned(
    binding: OwnerBinding,
    generation: u64,
    captured_root: u64,
) -> Result<(), SvcError> {
    let request = owned(binding)?;
    let (_, current, actual_generation) = owner_context::authorize(binding.subject())?;
    if current >= CPUS
        || actual_generation != generation
        || captured_root != binding.root_pa() | (u64::from(binding.asid()) << 48)
    {
        return Err(SvcError::Stale);
    }
    let lane = &request.lanes[current];
    if lane.entered_generation.load(Ordering::Acquire) != generation {
        return Err(SvcError::Stale);
    }
    lane.running
        .compare_exchange(generation, 0, Ordering::SeqCst, Ordering::SeqCst)
        .map_err(|_| SvcError::Conflict)?;
    if request.active.load(Ordering::Acquire) != 0 {
        service_current();
    }
    Ok(())
}

fn matches(request: &Request, key: u64, generations: [u64; CPUS]) -> Result<u64, SvcError> {
    if key == 0 || request.active.load(Ordering::Acquire) != key {
        return Err(SvcError::Stale);
    }
    let mut targets = 0;
    for (cpu, generation) in generations.into_iter().enumerate() {
        if request.lanes[cpu].target_generation.load(Ordering::Acquire) != generation {
            return Err(SvcError::Conflict);
        }
        if generation != 0 {
            targets |= 1u64 << cpu;
        }
    }
    if request.targets.load(Ordering::Acquire) != targets {
        return Err(SvcError::Conflict);
    }
    Ok(targets)
}

fn acknowledged(request: &Request, key: u64, targets: u64) -> u64 {
    request
        .lanes
        .iter()
        .enumerate()
        .fold(0, |mask, (cpu, lane)| {
            if targets & (1u64 << cpu) != 0 && lane.ack.load(Ordering::Acquire) == key {
                mask | (1u64 << cpu)
            } else {
                mask
            }
        })
}

/// Publish all exact execution-history targets and close every entry lane
/// before sending SGI13. A failed notification retains this key and target set.
pub(super) fn start(
    binding: OwnerBinding,
    key: u64,
    generations: [u64; CPUS],
) -> Result<(), SvcError> {
    if key == 0 {
        return Err(SvcError::Invalid);
    }
    let request = owned(binding)?;
    let active = request.active.load(Ordering::SeqCst);
    if active == 0 {
        if key <= request.last_completed.load(Ordering::Acquire) {
            return Err(SvcError::Stale);
        }
        // No caller may create execution history by supplying an online mask.
        for (cpu, generation) in generations.into_iter().enumerate() {
            if request.lanes[cpu]
                .entered_generation
                .load(Ordering::Acquire)
                != generation
            {
                return Err(SvcError::Stale);
            }
        }
        let mut targets = 0;
        for (cpu, generation) in generations.into_iter().enumerate() {
            request.lanes[cpu]
                .target_generation
                .store(generation, Ordering::Relaxed);
            request.lanes[cpu].ack.store(0, Ordering::Relaxed);
            if generation != 0 {
                targets |= 1u64 << cpu;
            }
        }
        request.targets.store(targets, Ordering::Relaxed);
        request.active.store(key, Ordering::SeqCst);
    } else if active != key {
        return Err(SvcError::Busy);
    }
    let targets = matches(request, key, generations)?;
    let current = cpu::registered_slot().ok_or(SvcError::Unauthorized)?;
    let remote = targets & !acknowledged(request, key, targets) & !(1u64 << current);
    if remote != 0 {
        if READY.load(Ordering::Acquire) & remote != remote {
            return Err(SvcError::Busy);
        }
        let hardware = TARGETS.target_mask(remote as u8).ok_or(SvcError::Busy)?;
        vm_tlb_gic()
            .send_sgi(IRQ as u8, hardware)
            .map_err(|_| SvcError::Busy)?;
    }
    Ok(())
}

pub(super) fn completed(
    binding: OwnerBinding,
    key: u64,
    generations: [u64; CPUS],
) -> Result<u64, SvcError> {
    let request = owned(binding)?;
    let targets = matches(request, key, generations)?;
    Ok(acknowledged(request, key, targets))
}

fn synchronize_stopped() {
    // All context stores and prior EL0 memory effects precede this target's
    // receipt. This is a stop barrier, not TLBI or code-publication completion.
    unsafe {
        core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
}

#[cfg(feature = "v0303-group-arena-trial")]
pub(super) fn check_slot_drained(slot: usize, binding: OwnerBinding) -> Result<(), SvcError> {
    let request = REQUESTS.get(slot).ok_or(SvcError::Stale)?;
    let incarnation = request.incarnation.load(Ordering::Acquire);
    if incarnation != 0 && incarnation != binding.asid_generation() { return Err(SvcError::Stale); }
    if request.active.load(Ordering::Acquire) != 0
        || request.lanes.iter().any(|lane| lane.running.load(Ordering::Acquire) != 0) {
        return Err(SvcError::Busy);
    }
    Ok(())
}

/// SAFETY: hold the runtime registry's exclusive slot gate, after checking
/// all mailboxes and the actual root retirement receipt. No reader may exist.
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) unsafe fn reset_drained_slot(slot: usize) {
    let request = &REQUESTS[slot];
    request.incarnation.store(0, Ordering::Relaxed);
    request.active.store(0, Ordering::Relaxed);
    request.last_completed.store(0, Ordering::Relaxed);
    request.targets.store(0, Ordering::Relaxed);
    for lane in &request.lanes {
        lane.entered_generation.store(0, Ordering::Relaxed);
        lane.running.store(0, Ordering::Relaxed);
        lane.target_generation.store(0, Ordering::Relaxed);
        lane.ack.store(0, Ordering::Relaxed);
    }
}

struct Servicing<'a>(&'a AtomicBool);
impl Drop for Servicing<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// An IRQ may visit this function with a running lane and gets no ACK. After
/// the complete return, or on an already idle target, the target writes its own
/// receipt. No VM/Group/frame lock is acquired and no other CPU lane is changed.
pub(in super::super) fn service_current() {
    let Some(current) = cpu::registered_slot().filter(|&slot| slot < CPUS) else {
        return;
    };
    if READY.load(Ordering::Acquire) & (1u64 << current) == 0
        || SERVICING[current]
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let _servicing = Servicing(&SERVICING[current]);
    let generation = PUBLISHED.load(Ordering::Acquire);
    if generation == 0 || generation == CLOSED {
        return;
    }
    for (slot, request) in REQUESTS.iter().enumerate() {
        // Keep the complete record pinned before loading any mailbox key,
        // through the architecture barrier and the target's ACK store.
        let Ok(registration) = owner_context::registered_at(slot) else { continue; };
        let (binding, epoch) = registration.parts();
        #[cfg(feature = "v0303-group-arena-trial")]
        if request.incarnation.load(Ordering::Acquire) != binding.asid_generation() { continue; }
        let key = request.active.load(Ordering::SeqCst);
        if key == 0 {
            continue;
        }
        let lane = &request.lanes[current];
        if lane.target_generation.load(Ordering::Acquire) != generation
            || lane.entered_generation.load(Ordering::Acquire) != generation
            || lane.ack.load(Ordering::Acquire) == key
            || lane.running.load(Ordering::SeqCst) != 0
        {
            continue;
        }
        let _ = binding;
        if epoch != generation {
            continue;
        }
        synchronize_stopped();
        // The unique request owner cannot finish before our ACK, so this is
        // stable; retaining the check also rejects an unsolicited stale lane.
        if request.active.load(Ordering::SeqCst) == key {
            lane.ack.store(key, Ordering::Release);
        }
    }
}

/// Caller must keep the separate ExecutionSet fence closed while releasing
/// this mailbox. This cannot release a request with a missing target receipt.
pub(super) fn finish(binding: OwnerBinding, key: u64) -> Result<(), SvcError> {
    let request = owned(binding)?;
    if key == 0 || request.active.load(Ordering::Acquire) != key {
        return Err(SvcError::Stale);
    }
    let targets = request.targets.load(Ordering::Acquire);
    if acknowledged(request, key, targets) != targets {
        return Err(SvcError::Busy);
    }
    request.last_completed.store(key, Ordering::Release);
    request.active.store(0, Ordering::SeqCst);
    Ok(())
}

impl Group {
    pub(in super::super) fn acknowledge_stop_capture(
        &self,
        context: &user::Context,
        captured_root: u64,
    ) -> Result<(), SvcError> {
        if self.owner_context != core::ptr::from_ref(context).cast_mut()
            && !self.runtime_thread_context(context)
        {
            return Err(SvcError::Stale);
        }
        let (binding, _, generation) = owner_context::authorize(self.owner.actor)?;
        returned(binding, generation, captured_root)
    }
}

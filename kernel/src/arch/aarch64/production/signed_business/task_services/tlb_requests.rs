//! Bounded production TLB requests, completed by each actual target CPU.
//!
//! SGI14 is a notification only (SGI0 belongs to domain wake and SGI15 to
//! terminal panic-stop). Sixteen immutable owner registrations each have one
//! request and four CPU lanes. Lanes retain their original fence and CPU
//! incarnation until every targeted CPU has completed its own TLBI/DSB/ISB.
//! Interrupt code never borrows the VM, frame ledger or foreground custody.
use super::*;
use cyxia_driver_gicv2::{CpuTargets, Gic};
use cyxia_kernel_core::security::memory::process_owner::OwnerBinding;
use cyxia_kernel_core::security::memory::transitions::CPU_COUNT as CPUS;

pub(in super::super) const IRQ: u32 = 14;
const _: () = assert!(CPUS <= cpu::MAX_CPUS);

struct Lane {
    request: AtomicU64,
    cpu_generation: AtomicU64,
    ack: AtomicU64,
}
impl Lane {
    const EMPTY: Self = Self {
        request: AtomicU64::new(0),
        cpu_generation: AtomicU64::new(0),
        ack: AtomicU64::new(0),
    };
}
struct Request {
    #[cfg(feature = "v0303-group-arena-trial")]
    incarnation: AtomicU64,
    active: AtomicU64,
    last_completed: AtomicU64,
    targets: AtomicU64,
    // 0: descriptor invalidation; 1: subsequent code publication. The key
    // binds this phase so a prior TLB receipt cannot count as an I-cache ACK.
    publication: AtomicU64,
    lanes: [Lane; CPUS],
}
impl Request {
    const EMPTY: Self = Self {
        #[cfg(feature = "v0303-group-arena-trial")]
        incarnation: AtomicU64::new(0),
        active: AtomicU64::new(0),
        last_completed: AtomicU64::new(0),
        targets: AtomicU64::new(0),
        publication: AtomicU64::new(0),
        lanes: [const { Lane::EMPTY }; CPUS],
    };
}

// The immutable registry slot supplies the complete OwnerBinding. No process
// ID is truncated and neither a role CPU nor an affinity mask creates a lane.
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

/// Each CPU registers the target bit reported by its own banked GIC interface.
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

fn owned_request(binding: OwnerBinding) -> Result<&'static Request, SvcError> {
    if !owner_context::staging() && owner_context::authorize(binding.subject())?.0 != binding {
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

fn matches(request: &Request, fence: u64, generations: [u64; CPUS]) -> Result<u64, SvcError> {
    if fence == 0 || request.active.load(Ordering::Acquire) != fence {
        return Err(SvcError::Stale);
    }
    let mut mask = 0;
    for (cpu, generation) in generations.into_iter().enumerate() {
        let lane = &request.lanes[cpu];
        if lane.cpu_generation.load(Ordering::Relaxed) != generation
            || lane.request.load(Ordering::Relaxed) != if generation == 0 { 0 } else { fence }
        {
            return Err(SvcError::Conflict);
        }
        if generation != 0 {
            mask |= 1u64 << cpu;
        }
    }
    if request.targets.load(Ordering::Relaxed) != mask {
        return Err(SvcError::Conflict);
    }
    Ok(mask)
}

fn acknowledged(request: &Request, fence: u64, targets: u64) -> u64 {
    request
        .lanes
        .iter()
        .enumerate()
        .fold(0, |mask, (cpu, lane)| {
            if targets & (1u64 << cpu) != 0
                && lane.request.load(Ordering::Acquire) == fence
                && lane.ack.load(Ordering::Acquire) == fence
            {
                mask | (1u64 << cpu)
            } else {
                mask
            }
        })
}

/// Call only after the invalid descriptor stores and their publication DSB.
/// The caller passes ExecutionSet::freeze's exact observed incarnations. An
/// accepted request survives a failed notification; repeat only the same key.
pub(super) fn start(
    binding: OwnerBinding,
    fence: u64,
    generations: [u64; CPUS],
) -> Result<(), SvcError> {
    start_phase(binding, fence, generations, false)
}

pub(super) fn start_code(
    binding: OwnerBinding,
    fence: u64,
    generations: [u64; CPUS],
) -> Result<(), SvcError> {
    start_phase(binding, fence, generations, true)
}

fn start_phase(
    binding: OwnerBinding,
    fence: u64,
    generations: [u64; CPUS],
    publication: bool,
) -> Result<(), SvcError> {
    if fence == 0 {
        return Err(SvcError::Invalid);
    }
    if owner_context::staging() && generations.iter().any(|&generation| generation != 0) {
        return Err(SvcError::Unauthorized);
    }
    let request = owned_request(binding)?;
    let active = request.active.load(Ordering::Acquire);
    if active == 0 {
        if fence <= request.last_completed.load(Ordering::Acquire) {
            return Err(SvcError::Stale);
        }
        // Preflight every lane before changing any. The registered owner has
        // one foreground writer; IRQ consumers only publish their own ACKs.
        if request
            .lanes
            .iter()
            .any(|lane| lane.request.load(Ordering::Acquire) != 0)
        {
            return Err(SvcError::Busy);
        }
        let mut targets = 0;
        for (cpu, generation) in generations.into_iter().enumerate() {
            let lane = &request.lanes[cpu];
            lane.cpu_generation.store(generation, Ordering::Relaxed);
            lane.ack.store(0, Ordering::Relaxed);
            lane.request
                .store(if generation == 0 { 0 } else { fence }, Ordering::Relaxed);
            if generation != 0 {
                targets |= 1u64 << cpu;
            }
        }
        request.targets.store(targets, Ordering::Relaxed);
        request.publication.store(u64::from(publication), Ordering::Relaxed);
        // Publish the whole set before notifying any CPU. Until this release
        // interrupt readers ignore every lane, including a partly built set.
        request.active.store(fence, Ordering::Release);
    } else if active != fence {
        return Err(SvcError::Busy);
    }
    let targets = matches(request, fence, generations)?;
    if request.publication.load(Ordering::Acquire) != u64::from(publication) {
        return Err(SvcError::Conflict);
    }
    let local = cpu::registered_slot().ok_or(SvcError::Unauthorized)?;
    let remote = targets & !acknowledged(request, fence, targets) & !(1u64 << local);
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

/// A completed mask is read from target-written receipts, never inferred from
/// SGI delivery, online/allowed CPUs or the broadcasting CPU's own ISB.
pub(super) fn completed(
    binding: OwnerBinding,
    fence: u64,
    generations: [u64; CPUS],
) -> Result<u64, SvcError> {
    let request = owned_request(binding)?;
    let targets = matches(request, fence, generations)?;
    Ok(acknowledged(request, fence, targets))
}

fn synchronize_instructions() {
    // The native JIT owner completed DC CVAU through its read-only window,
    // removed every RW alias and installed RX before publishing this phase.
    // Each target performs its own instruction barrier before its own ACK.
    unsafe {
        core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb",
            options(nostack, preserves_flags));
    }
}

#[cfg(feature = "v0303-group-arena-trial")]
pub(super) fn check_slot_drained(slot: usize, binding: OwnerBinding) -> Result<(), SvcError> {
    let request = REQUESTS.get(slot).ok_or(SvcError::Stale)?;
    let incarnation = request.incarnation.load(Ordering::Acquire);
    if incarnation != 0 && incarnation != binding.asid_generation() { return Err(SvcError::Stale); }
    if request.active.load(Ordering::Acquire) != 0
        || request.lanes.iter().any(|lane| lane.request.load(Ordering::Acquire) != 0) {
        return Err(SvcError::Busy);
    }
    Ok(())
}

/// SAFETY: the registry's exclusive gate excludes every IRQ/foreground reader;
/// the caller has checked both mailboxes and actual physical root retirement.
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) unsafe fn reset_drained_slot(slot: usize) {
    let request = &REQUESTS[slot];
    request.incarnation.store(0, Ordering::Relaxed);
    request.active.store(0, Ordering::Relaxed);
    request.last_completed.store(0, Ordering::Relaxed);
    request.targets.store(0, Ordering::Relaxed);
    request.publication.store(0, Ordering::Relaxed);
    for lane in &request.lanes {
        lane.request.store(0, Ordering::Relaxed);
        lane.cpu_generation.store(0, Ordering::Relaxed);
        lane.ack.store(0, Ordering::Relaxed);
    }
}

struct Servicing<'a>(&'a AtomicBool);
impl Drop for Servicing<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Bounded SGI handler and local poll hook. It acknowledges only this physical
/// execution context; another CPU may invoke this function only for itself.
pub(in super::super) fn service_current() {
    let Some(cpu) = cpu::registered_slot().filter(|&slot| slot < CPUS) else {
        return;
    };
    if READY.load(Ordering::Acquire) & (1u64 << cpu) == 0
        || SERVICING[cpu]
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let _servicing = Servicing(&SERVICING[cpu]);
    // CPU incarnations in this boot match signed_d01/owner_context. No hotplug
    // or incarnation reset is hidden here; a different generation gets no ACK.
    let observed_generation = PUBLISHED.load(Ordering::Acquire);
    if observed_generation == 0 || observed_generation == CLOSED {
        return;
    }
    for (slot, request) in REQUESTS.iter().enumerate() {
        // Keep the complete record pinned before loading any mailbox key,
        // through the architecture barrier and the target's ACK store.
        let Ok(registration) = owner_context::registered_at(slot) else { continue; };
        let (binding, epoch) = registration.parts();
        #[cfg(feature = "v0303-group-arena-trial")]
        if request.incarnation.load(Ordering::Acquire) != binding.asid_generation() { continue; }
        let fence = request.active.load(Ordering::Acquire);
        if fence == 0 {
            continue;
        }
        let lane = &request.lanes[cpu];
        if lane.request.load(Ordering::Acquire) != fence
            || lane.cpu_generation.load(Ordering::Relaxed) != observed_generation
            || lane.ack.load(Ordering::Acquire) == fence
        {
            continue;
        }
        if epoch != observed_generation {
            continue;
        }
        // There are no owner/ledger/transition locks in this path. The sender
        // has frozen entry and published invalid descriptors before the key.
        invalidate_local_user_asid(binding.asid());
        if request.publication.load(Ordering::Acquire) == 1 {
            synchronize_instructions();
        }
        // This CPU's ISB is inside the preceding primitive, before the release.
        lane.ack.store(fence, Ordering::Release);
    }
}

/// Only the exact owner and fully acknowledged fence can release the set.
pub(super) fn finish(binding: OwnerBinding, fence: u64) -> Result<(), SvcError> {
    let request = owned_request(binding)?;
    if fence == 0 || request.active.load(Ordering::Acquire) != fence {
        return Err(SvcError::Stale);
    }
    let targets = request.targets.load(Ordering::Relaxed);
    if acknowledged(request, fence, targets) != targets {
        return Err(SvcError::Busy);
    }
    request.last_completed.store(fence, Ordering::Release);
    request.active.store(0, Ordering::Release);
    for lane in &request.lanes {
        lane.request.store(0, Ordering::Release);
    }
    Ok(())
}

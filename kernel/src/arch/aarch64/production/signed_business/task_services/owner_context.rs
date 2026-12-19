//! Trusted VM foreground registration, independent of CPU and role identity.
//!
//! Bootstrap registers a complete owner/root/ASID incarnation. A native
//! foreground activates one registered owner on its actual CPU; activation
//! is neither EL0 execution evidence nor permission to dispatch. The existing
//! fixture activates one owner on CPU2, while these gates impose no CPU2 rule.
use super::*;
use core::marker::PhantomData;
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::LOCK_TICKET_PAGE_BYTES;
#[cfg(not(feature = "v0301-sharded-tickets"))]
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::LockTicketPage as MetadataTickets;
#[cfg(feature = "v0301-sharded-tickets")]
use cyxia_kernel_core::control_plane::policy_lock_v0199::tickets::sharded::{
    QueueKey, ShardedTicketPage as MetadataTickets,
};
use cyxia_kernel_core::frame_meta_v0199::Owner as FrameOwner;
use cyxia_kernel_core::security::memory::process_owner::OwnerBinding;
use cyxia_kernel_core::security::memory::transitions::CPU_COUNT as VM_CPUS;
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) use super::runtime_registry::{
    RuntimeReservation, PreparedRegistration, FinalizerToken, reserve_runtime,
    cancel_unused, complete_runtime, publish_runtime, begin_close,
    cancel_prepared, with_prepared, with_finalizer, finish_retirement,
};

pub(super) const OWNER_SLOTS: usize = 16;
#[cfg(feature = "v0303-group-arena-trial")]
const BOOT_OWNER_SLOTS: usize = super::runtime_registry::FIRST;
#[cfg(not(feature = "v0303-group-arena-trial"))]
const BOOT_OWNER_SLOTS: usize = OWNER_SLOTS;
// One VM owner can retain one frozen operation. Sharing identical vectors
// must never reduce the deployed owner's independently pending capacity.
const _: () =
    assert!(OWNER_SLOTS <= cyxia_kernel_core::security::memory::transitions::BBM_TARGET_SET_SLOTS);
pub(in super::super) const METADATA_BYTES: usize =
    core::mem::size_of::<[Option<Registered>; OWNER_SLOTS]>()
        + core::mem::size_of::<[AtomicU64; cpu::MAX_CPUS]>()
        + core::mem::size_of::<[AtomicU64; OWNER_SLOTS]>()
        + core::mem::size_of::<[AtomicBool; cpu::MAX_CPUS]>()
        + core::mem::size_of::<AtomicU64>()
        + 2 * core::mem::size_of::<AtomicBool>()
        + core::mem::size_of_val(&V0303_PAGE_GATE_PROBE)
        + RUNTIME_METADATA_BYTES;
#[cfg(feature = "v0303-group-arena-trial")]
const RUNTIME_METADATA_BYTES: usize = super::runtime_registry::METADATA_BYTES;
#[cfg(not(feature = "v0303-group-arena-trial"))]
const RUNTIME_METADATA_BYTES: usize = 0;

#[derive(Clone, Copy)]
pub(super) struct Registered {
    pub(super) binding: OwnerBinding,
    pub(super) epoch: u64,
}

#[derive(Clone, Copy)]
pub(in super::super) struct Registration {
    pub(super) slot: usize,
    pub(super) binding: OwnerBinding,
    pub(super) epoch: u64,
}

pub(super) struct RegisteredRead {
    pub(super) record: Registered,
    #[cfg(feature = "v0303-group-arena-trial")]
    pub(super) pin: Option<super::runtime_registry::ReadPin>,
}
impl core::ops::Deref for RegisteredRead {
    type Target = Registered;
    fn deref(&self) -> &Registered { &self.record }
}
impl RegisteredRead {
    pub(super) fn parts(&self) -> (OwnerBinding, u64) { (self.binding, self.epoch) }
}
fn registered_mask() -> u64 {
    let mask = REGISTERED.load(Ordering::Acquire);
    #[cfg(feature = "v0303-group-arena-trial")]
    let mask = mask | super::runtime_registry::mask();
    mask
}
#[cfg(feature = "v0303-group-arena-trial")]
pub(super) fn active_mask(slot: usize) -> u64 {
    OWNER_CONTEXT_CPUS.get(slot).map_or(u64::MAX, |value| value.load(Ordering::Acquire))
}

// Written only by bootstrap before PUBLISHED. Acquire readers see immutable
// registrations for this boot; no slot replacement or CPU-generation reuse.
static mut OWNERS: [Option<Registered>; OWNER_SLOTS] = [None; OWNER_SLOTS];
static REGISTERED: AtomicU64 = AtomicU64::new(0);
static ACTIVE_OWNERS: [AtomicU64; cpu::MAX_CPUS] = [const { AtomicU64::new(0) }; cpu::MAX_CPUS];
static OWNER_CONTEXT_CPUS: [AtomicU64; OWNER_SLOTS] = [const { AtomicU64::new(0) }; OWNER_SLOTS];
static SCOPED_OWNER: [AtomicBool; cpu::MAX_CPUS] = [const { AtomicBool::new(false) }; cpu::MAX_CPUS];
static METADATA_HELD: AtomicBool = AtomicBool::new(false);
static TRANSITIONS_HELD: AtomicBool = AtomicBool::new(false);

// Diagnostic-only page metadata/transition gate observations. These are
// boot-lifetime counters, not admission inputs, authority or completion
// proof. They never participate in a gate decision. Each gate keeps its
// existing try-CAS and release path; only single-word relaxed updates are
// added. Hold time is the generic wall clock already used by the metadata
// deadline (it includes descheduling), sampled after acquisition and just
// before release. The probe's own sampling cost is inside that interval.
//
// Layout (u64 words, little endian):
//   [0] magic "CYXGATE1"  [1] version 1
//   [2] transitions attempts  [3] transitions unauthorized
//   [4] transitions gate Busy  [5] transitions acquired
//   [6] transitions returned Ok  [7] transitions returned Err
//   [8] transitions hold total ns  [9] transitions hold max ns
//   [10] metadata attempts  [11] metadata Auth rejects
//   [12] metadata gate Busy  [13] metadata acquired
//   [14] metadata Again after gate: epoch/deadline recheck
//   [15] metadata Again: ticket reserve rejected
//   [16] metadata Again: ticket not head or deadline
//   [17] metadata returned Ok  [18] metadata returned Err
//   [19] metadata hold total ns  [20] metadata hold max ns
pub(super) const PAGE_GATE_PROBE_WORDS: usize = 21;
const PAGE_GATE_PROBE_MAGIC: u64 = 0x4359_5847_4154_4531;
const PAGE_GATE_PROBE_VERSION: u64 = 1;

pub(super) const PAGE_GATE_PROBE_TRANSITIONS_ATTEMPTS: usize = 2;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_UNAUTHORIZED: usize = 3;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_GATE_BUSY: usize = 4;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_ACQUIRED: usize = 5;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_RETURNED_OK: usize = 6;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_RETURNED_ERR: usize = 7;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_HOLD_TOTAL_NS: usize = 8;
pub(super) const PAGE_GATE_PROBE_TRANSITIONS_HOLD_MAX_NS: usize = 9;

pub(super) const PAGE_GATE_PROBE_METADATA_ATTEMPTS: usize = 10;
pub(super) const PAGE_GATE_PROBE_METADATA_AUTH_REJECTED: usize = 11;
pub(super) const PAGE_GATE_PROBE_METADATA_GATE_BUSY: usize = 12;
pub(super) const PAGE_GATE_PROBE_METADATA_ACQUIRED: usize = 13;
pub(super) const PAGE_GATE_PROBE_METADATA_AGAIN_RECHECK: usize = 14;
pub(super) const PAGE_GATE_PROBE_METADATA_AGAIN_RESERVE: usize = 15;
pub(super) const PAGE_GATE_PROBE_METADATA_AGAIN_NOT_HEAD: usize = 16;
pub(super) const PAGE_GATE_PROBE_METADATA_RETURNED_OK: usize = 17;
pub(super) const PAGE_GATE_PROBE_METADATA_RETURNED_ERR: usize = 18;
pub(super) const PAGE_GATE_PROBE_METADATA_HOLD_TOTAL_NS: usize = 19;
pub(super) const PAGE_GATE_PROBE_METADATA_HOLD_MAX_NS: usize = 20;

const fn page_gate_probe_words() -> [AtomicU64; PAGE_GATE_PROBE_WORDS] {
    let mut words = [const { AtomicU64::new(0) }; PAGE_GATE_PROBE_WORDS];
    words[0] = AtomicU64::new(PAGE_GATE_PROBE_MAGIC);
    words[1] = AtomicU64::new(PAGE_GATE_PROBE_VERSION);
    words
}

#[unsafe(no_mangle)]
pub(super) static V0303_PAGE_GATE_PROBE: [AtomicU64; PAGE_GATE_PROBE_WORDS] =
    page_gate_probe_words();
const _: () = assert!(
    core::mem::size_of_val(&V0303_PAGE_GATE_PROBE)
        == PAGE_GATE_PROBE_WORDS * core::mem::size_of::<AtomicU64>()
);
const _: () = assert!(
    PAGE_GATE_PROBE_METADATA_HOLD_MAX_NS + 1 == PAGE_GATE_PROBE_WORDS
);

#[unsafe(no_mangle)]
#[cfg_attr(target_os = "none", unsafe(link_section = ".bss.sec_n"))]
static mut V020_TASK_VM_LOCK_TICKETS: MetadataTickets = MetadataTickets::EMPTY;
const _: () = assert!(core::mem::size_of::<MetadataTickets>() == LOCK_TICKET_PAGE_BYTES);

pub(in super::super) fn staging() -> bool {
    cpu::registered_slot() == Some(0)
        && PUBLISHED.load(Ordering::Acquire) == 0
        && matches!(EPOCH.load(Ordering::Acquire), 0 | CLOSED)
}

fn registered(slot: usize) -> Result<RegisteredRead, SvcError> {
    #[cfg(feature = "v0303-group-arena-trial")]
    if slot >= super::runtime_registry::FIRST { return super::runtime_registry::read(slot); }
    if slot >= OWNER_SLOTS || REGISTERED.load(Ordering::Acquire) & (1u64 << slot) == 0 {
        return Err(SvcError::Stale);
    }
    // SAFETY: release publication follows the unique bootstrap write; slots
    // are immutable thereafter, including throughout cleanup after close.
    let record = unsafe {
        addr_of!(OWNERS)
            .cast::<Option<Registered>>()
            .add(slot)
            .read()
    }
    .ok_or(SvcError::Stale)?;
    Ok(RegisteredRead {
        record,
        #[cfg(feature = "v0303-group-arena-trial")]
        pin: None,
    })
}

fn registered_for_scan(slot: usize) -> Result<RegisteredRead, SvcError> {
    #[cfg(feature = "v0303-group-arena-trial")]
    if slot >= super::runtime_registry::FIRST {
        return super::runtime_registry::read_masked(slot);
    }
    registered(slot)
}

/// Immutable identity lookup for the bounded IRQ mailbox. It grants no
/// foreground/VM authority and performs no activation in interrupt context.
pub(super) fn registered_at(slot: usize) -> Result<RegisteredRead, SvcError> {
    registered(slot)
}

/// Bind an already registered bootstrap owner without fabricating a running
/// foreground. Runtime and closing registrations must use their scoped gates.
pub(in super::super) fn staged_binding(
    token: Registration,
    space: Space,
) -> Result<OwnerBinding, SvcError> {
    if !staging() || token.slot >= BOOT_OWNER_SLOTS {
        return Err(SvcError::Unauthorized);
    }
    let record = registered(token.slot)?;
    if record.binding != token.binding
        || record.epoch != token.epoch
        || !record.binding.matches(space.actor, space.root(), u16::from(space.asid))
    {
        return Err(SvcError::Stale);
    }
    Ok(record.binding)
}

pub(super) fn registered_index(binding: OwnerBinding) -> Result<usize, SvcError> {
    let mask = registered_mask();
    for slot in 0..OWNER_SLOTS {
        if mask & (1u64 << slot) != 0 && registered_for_scan(slot)?.binding == binding {
            return Ok(slot);
        }
    }
    Err(SvcError::Stale)
}

pub(super) fn register(
    space: Space,
    frames: FrameOwner,
    epoch: u64,
) -> Result<Registration, SvcError> {
    if !staging() || epoch == 0 || epoch == CLOSED {
        return Err(SvcError::Unauthorized);
    }
    let binding = OwnerBinding::new(
        space.actor,
        frames,
        space.root(),
        u16::from(space.asid),
        epoch,
    )?;
    let mask = REGISTERED.load(Ordering::Acquire);
    for slot in 0..OWNER_SLOTS {
        if mask & (1u64 << slot) == 0 {
            continue;
        }
        let prior = registered(slot)?;
        if prior.binding.subject().id == space.actor.id
            || prior.binding.root_pa() == binding.root_pa()
            || prior.binding.asid() == binding.asid()
            || prior.binding.frames().slot == frames.slot
        {
            return Err(SvcError::Conflict);
        }
    }
    let slot = (0..BOOT_OWNER_SLOTS)
        .find(|slot| mask & (1u64 << slot) == 0)
        .ok_or(SvcError::Capacity)?;
    // SAFETY: unpublished bootstrap is the sole registry writer.
    unsafe {
        addr_of_mut!(OWNERS)
            .cast::<Option<Registered>>()
            .add(slot)
            .write(Some(Registered { binding, epoch }))
    };
    REGISTERED.fetch_or(1u64 << slot, Ordering::Release);
    Ok(Registration {
        slot,
        binding,
        epoch,
    })
}

/// Bootstrap one independent descendant address space. The frame namespace
/// below is a bounded native registry allocation, not a truncated PID or CPU
/// identifier. It supplies provenance only: its parent's single data/table
/// budgets still authorize every canonical allocation.
pub(in super::super) fn register_child(
    parent: Registration,
    space: Space,
) -> Result<Registration, SvcError> {
    if !staging() { return Err(SvcError::Unauthorized); }
    let prior = registered(parent.slot)?;
    if prior.binding != parent.binding || prior.epoch != parent.epoch
        || space.actor.generation != prior.binding.subject().generation
    { return Err(SvcError::Stale); }
    let mask = REGISTERED.load(Ordering::Acquire);
    let slot = (0..BOOT_OWNER_SLOTS).find(|slot| mask & (1u64 << slot) == 0)
        .ok_or(SvcError::Capacity)?;
    register(space, FrameOwner {
        slot: 0x8000_0000 + slot as u32,
        generation: parent.epoch,
    }, parent.epoch)
}

/// None means no generic VM registration. A stale generation of an enrolled
/// subject is an error, never permission to use the legacy CPU-bound path.
pub(in super::super) fn registered_binding(
    holder: Identity,
) -> Result<Option<OwnerBinding>, SvcError> {
    if !holder.valid() {
        return Err(SvcError::Unauthorized);
    }
    let mask = registered_mask();
    for slot in 0..OWNER_SLOTS {
        if mask & (1u64 << slot) == 0 {
            continue;
        }
        let record = registered_for_scan(slot)?;
        if record.binding.subject().id == holder.id {
            if record.binding.subject() != holder {
                return Err(SvcError::Stale);
            }
            return Ok(Some(record.binding));
        }
    }
    Ok(None)
}

/// Root lookup is provenance only. A registered root must use the tracked
/// entry path; it cannot fall back to a legacy worker because a seal happens
/// to name that worker's CPU. Partial root/ASID matches are stale identities.
pub(in super::super) fn registered_root(
    root_pa: u64,
    asid: u16,
) -> Result<Option<OwnerBinding>, SvcError> {
    let mask = registered_mask();
    for slot in 0..OWNER_SLOTS {
        if mask & (1u64 << slot) == 0 {
            continue;
        }
        let record = registered_for_scan(slot)?;
        if record.binding.root_pa() == root_pa || record.binding.asid() == asid {
            if record.binding.root_pa() != root_pa || record.binding.asid() != asid {
                return Err(SvcError::Stale);
            }
            return Ok(Some(record.binding));
        }
    }
    Ok(None)
}

/// CPU-local foreground custody. !Send/!Sync prevents moving a guard to a
/// different CPU context. It does not represent user execution or a TLB ACK.
pub(super) struct Activation {
    cpu: usize,
    slot: usize,
    _record: RegisteredRead,
    _local: PhantomData<*mut ()>,
}

impl Drop for Activation {
    fn drop(&mut self) {
        if cpu::registered_slot() != Some(self.cpu)
            || ACTIVE_OWNERS[self.cpu]
                .compare_exchange(self.slot as u64 + 1, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            fatal(BUSINESS_FAULT);
        }
        let bit = 1u64 << self.cpu;
        if OWNER_CONTEXT_CPUS[self.slot].fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
            fatal(BUSINESS_FAULT);
        }
    }
}

pub(super) fn activate(token: Registration) -> Result<Activation, SvcError> {
    let record = registered(token.slot)?;
    #[cfg(feature = "v0303-group-arena-trial")]
    if token.slot >= super::runtime_registry::FIRST { super::runtime_registry::live(token)?; }
    let cpu = cpu::registered_slot().ok_or(SvcError::Unauthorized)?;
    if cpu >= VM_CPUS {
        return Err(SvcError::Unauthorized);
    }
    if record.binding != token.binding
        || record.epoch != token.epoch
        || PUBLISHED.load(Ordering::Acquire) != token.epoch
        || !matches!(EPOCH.load(Ordering::Acquire), epoch if epoch == token.epoch || epoch == CLOSED)
    {
        return Err(SvcError::Stale);
    }
    if ACTIVE_OWNERS[cpu]
        .compare_exchange(
            0,
            token.slot as u64 + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return Err(SvcError::Busy);
    }
    // A registration is address-space provenance, not an exclusive mutable
    // borrow of the Group. Each CPU owns only its own foreground bit. Native
    // metadata is separately borrowed through the short Group custody gate;
    // no Group reference survives an EL0 entry.
    let bit = 1u64 << cpu;
    if OWNER_CONTEXT_CPUS[token.slot].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        ACTIVE_OWNERS[cpu].store(0, Ordering::Release);
        return Err(SvcError::Conflict);
    }
    let activation = Activation {
        cpu,
        slot: token.slot,
        _record: record,
        _local: PhantomData,
    };
    #[cfg(feature = "v0303-group-arena-trial")]
    if token.slot >= super::runtime_registry::FIRST { super::runtime_registry::live(token)?; }
    Ok(activation)
}

pub(in super::super) fn current() -> Result<(OwnerBinding, usize, u64), SvcError> {
    let cpu = cpu::registered_slot().ok_or(SvcError::Unauthorized)?;
    let slot = ACTIVE_OWNERS[cpu]
        .load(Ordering::Acquire)
        .checked_sub(1)
        .ok_or(SvcError::Unauthorized)? as usize;
    let record = registered(slot)?;
    if OWNER_CONTEXT_CPUS[slot].load(Ordering::Acquire) & (1u64 << cpu) == 0 {
        return Err(SvcError::Unauthorized);
    }
    if PUBLISHED.load(Ordering::Acquire) != record.epoch
        || !matches!(EPOCH.load(Ordering::Acquire), epoch if epoch == record.epoch || epoch == CLOSED)
    {
        return Err(SvcError::Stale);
    }
    // This platform admits each CPU incarnation once per boot, as in
    // signed_d01::observe.core_generation. No owner generation is substituted.
    Ok((record.binding, cpu, record.epoch))
}

/// Recover an immutable kernel registration for a short native dispatch.
/// This lookup grants no scheduler credit and cannot manufacture an owner.
pub(super) fn registration(holder: Identity) -> Result<Registration, SvcError> {
    let binding = registered_binding(holder)?.ok_or(SvcError::Unauthorized)?;
    let slot = registered_index(binding)?;
    let record = registered(slot)?;
    Ok(Registration { slot, binding, epoch: record.epoch })
}

/// Temporarily select another immutable, native-issued owner registration
/// while the caller retains the Group's short metadata custody. This is used
/// to prepare and retire a child's independent root; it grants no scheduler
/// credit and may never enclose an EL0 entry. The original Activation remains
/// alive and is restored even when the operation returns an error.
///
/// There is deliberately no public guard to move or retain: the borrow is one
/// synchronous closure, at most one level deep, on the actual current CPU.
pub(in super::super) fn with_registration<T>(
    token: Registration,
    operation: impl FnOnce() -> T,
) -> Result<T, SvcError> {
    #[cfg(feature = "v0303-group-arena-trial")]
    if token.slot >= super::runtime_registry::FIRST { super::runtime_registry::live(token)?; }
    with_selection(token, operation)
}

pub(super) fn with_selection<T>(
    token: Registration,
    operation: impl FnOnce() -> T,
) -> Result<T, SvcError> {
    let (_, cpu, epoch) = current()?;
    let record = registered(token.slot)?;
    if record.binding != token.binding || record.epoch != token.epoch || epoch != token.epoch {
        return Err(SvcError::Stale);
    }
    let previous = ACTIVE_OWNERS[cpu].load(Ordering::Acquire);
    let selected = token.slot as u64 + 1;
    if previous == selected {
        return Ok(operation());
    }
    if SCOPED_OWNER[cpu].load(Ordering::Acquire) {
        return Err(SvcError::Busy);
    }
    SCOPED_OWNER[cpu].compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| SvcError::Busy)?;
    let bit = 1u64 << cpu;
    if OWNER_CONTEXT_CPUS[token.slot].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        SCOPED_OWNER[cpu].store(false, Ordering::Release);
        return Err(SvcError::Conflict);
    }
    if ACTIVE_OWNERS[cpu].compare_exchange(previous, selected, Ordering::AcqRel, Ordering::Acquire).is_err() {
        OWNER_CONTEXT_CPUS[token.slot].fetch_and(!bit, Ordering::AcqRel);
        SCOPED_OWNER[cpu].store(false, Ordering::Release);
        return Err(SvcError::Conflict);
    }
    struct Restore {
        cpu: usize,
        slot: usize,
        previous: u64,
        _record: RegisteredRead,
        _local: PhantomData<*mut ()>,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            if cpu::registered_slot() != Some(self.cpu)
                || ACTIVE_OWNERS[self.cpu].compare_exchange(self.slot as u64 + 1, self.previous,
                    Ordering::AcqRel, Ordering::Acquire).is_err()
                || OWNER_CONTEXT_CPUS[self.slot].fetch_and(!(1u64 << self.cpu), Ordering::AcqRel)
                    & (1u64 << self.cpu) == 0
            { fatal(BUSINESS_FAULT); }
            SCOPED_OWNER[self.cpu].store(false, Ordering::Release);
        }
    }
    let _restore = Restore { cpu, slot: token.slot, previous, _record: record, _local: PhantomData };
    Ok(operation())
}

pub(in super::super) fn authorize(
    holder: Identity,
) -> Result<(OwnerBinding, usize, u64), SvcError> {
    let context = current()?;
    if context.0.subject() != holder {
        return Err(SvcError::Unauthorized);
    }
    Ok(context)
}

pub(in super::super) fn binding(space: Space) -> Result<OwnerBinding, SvcError> {
    let binding = registered_binding(space.actor)?.ok_or(SvcError::Unauthorized)?;
    if !binding.matches(space.actor, space.root(), u16::from(space.asid)) {
        return Err(SvcError::Stale);
    }
    if !staging() && authorize(space.actor)?.0 != binding {
        return Err(SvcError::Unauthorized);
    }
    Ok(binding)
}

pub(in super::super) fn ledger_context() -> bool {
    staging() || current().is_ok()
}

#[derive(Clone, Copy)]
struct GateProbe {
    acquired: usize,
    busy: usize,
    hold_total: usize,
    hold_max: usize,
}

const TRANSITIONS_GATE_PROBE: GateProbe = GateProbe {
    acquired: PAGE_GATE_PROBE_TRANSITIONS_ACQUIRED,
    busy: PAGE_GATE_PROBE_TRANSITIONS_GATE_BUSY,
    hold_total: PAGE_GATE_PROBE_TRANSITIONS_HOLD_TOTAL_NS,
    hold_max: PAGE_GATE_PROBE_TRANSITIONS_HOLD_MAX_NS,
};
const METADATA_GATE_PROBE: GateProbe = GateProbe {
    acquired: PAGE_GATE_PROBE_METADATA_ACQUIRED,
    busy: PAGE_GATE_PROBE_METADATA_GATE_BUSY,
    hold_total: PAGE_GATE_PROBE_METADATA_HOLD_TOTAL_NS,
    hold_max: PAGE_GATE_PROBE_METADATA_HOLD_MAX_NS,
};

#[inline]
fn page_gate_probe_add(index: usize) {
    V0303_PAGE_GATE_PROBE[index].fetch_add(1, Ordering::Relaxed);
}

#[inline]
fn page_gate_probe_hold(probe: GateProbe, elapsed_ns: u64) {
    V0303_PAGE_GATE_PROBE[probe.hold_total].fetch_add(elapsed_ns, Ordering::Relaxed);
    V0303_PAGE_GATE_PROBE[probe.hold_max].fetch_max(elapsed_ns, Ordering::Relaxed);
}

#[cfg(test)]
pub(super) fn page_gate_probe_word(index: usize) -> u64 {
    V0303_PAGE_GATE_PROBE[index].load(Ordering::Relaxed)
}

struct Held<'a> {
    gate: &'a AtomicBool,
    started_ns: u64,
    probe: GateProbe,
}
impl Drop for Held<'_> {
    fn drop(&mut self) {
        let elapsed_ns = now_ns().saturating_sub(self.started_ns);
        self.gate.store(false, Ordering::Release);
        page_gate_probe_hold(self.probe, elapsed_ns);
    }
}
fn acquire(gate: &AtomicBool, probe: GateProbe) -> Result<Held<'_>, SvcError> {
    gate.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| {
            page_gate_probe_add(probe.busy);
            SvcError::Busy
        })?;
    page_gate_probe_add(probe.acquired);
    Ok(Held { gate, started_ns: now_ns(), probe })
}

pub(in super::super) fn with_transitions<T>(
    access: impl FnOnce() -> Result<T, SvcError>,
) -> Result<T, SvcError> {
    page_gate_probe_add(PAGE_GATE_PROBE_TRANSITIONS_ATTEMPTS);
    if !ledger_context() {
        page_gate_probe_add(PAGE_GATE_PROBE_TRANSITIONS_UNAUTHORIZED);
        return Err(SvcError::Unauthorized);
    }
    let _held = acquire(&TRANSITIONS_HELD, TRANSITIONS_GATE_PROBE)?;
    let result = access();
    if result.is_ok() {
        page_gate_probe_add(PAGE_GATE_PROBE_TRANSITIONS_RETURNED_OK);
    } else {
        page_gate_probe_add(PAGE_GATE_PROBE_TRANSITIONS_RETURNED_ERR);
    }
    result
}

/// A nonblocking global physical gate protects the actual shared ticket page.
/// Logical queue/context selection derives from the registered owner slot,
/// not the execution CPU. The ticket ends before returning any continuation.
pub(in super::super) fn with_metadata<T>(
    holder: Identity,
    deadline_ns: u64,
    access: impl FnOnce() -> Result<T, Errno>,
) -> Result<T, Errno> {
    page_gate_probe_add(PAGE_GATE_PROBE_METADATA_ATTEMPTS);
    let (_, cpu, epoch) = authorize(holder).map_err(|_| {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_AUTH_REJECTED);
        Errno::Auth
    })?;
    if !is_live_epoch(epoch) {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_AUTH_REJECTED);
        return Err(Errno::Auth);
    }
    let _held = acquire(&METADATA_HELD, METADATA_GATE_PROBE).map_err(|_| Errno::Again)?;
    if !is_live_epoch(epoch) || now_ns() >= deadline_ns {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_AGAIN_RECHECK);
        return Err(Errno::Again);
    }
    let now = now_ns();
    let context = ACTIVE_OWNERS[cpu]
        .load(Ordering::Acquire)
        .checked_sub(1)
        .ok_or_else(|| {
            page_gate_probe_add(PAGE_GATE_PROBE_METADATA_AUTH_REJECTED);
            Errno::Auth
        })? as usize;
    // SAFETY: the physical try-lock, not CPU affinity, owns the shared page.
    let queue = unsafe { &mut *addr_of_mut!(V020_TASK_VM_LOCK_TICKETS) };
    #[cfg(not(feature = "v0301-sharded-tickets"))]
    let ticket = {
        let _ = context;
        queue.reserve(holder, deadline_ns, now)
    };
    #[cfg(feature = "v0301-sharded-tickets")]
    let ticket = queue.reserve(context, holder, QueueKey::Root, deadline_ns, now);
    let ticket = ticket.map_err(|_| {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_AGAIN_RESERVE);
        Errno::Again
    })?;
    if queue.is_head(ticket, now) != Ok(true) || now_ns() >= deadline_ns {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_AGAIN_NOT_HEAD);
        queue
            .retire(ticket)
            .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
        return Err(Errno::Again);
    }
    let result = access();
    queue
        .retire(ticket)
        .unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    if result.is_ok() {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_RETURNED_OK);
    } else {
        page_gate_probe_add(PAGE_GATE_PROBE_METADATA_RETURNED_ERR);
    }
    result
}

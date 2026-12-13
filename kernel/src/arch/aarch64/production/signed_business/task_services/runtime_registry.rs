//! Reusable registrations, separate from the immutable boot registry.
//! A reader pins one immutable incarnation through native return or IRQ ACK.
//! Closing stops new entry. Only a drained exclusive writer can reuse a slot.
use super::owner_context::{self, Registered, RegisteredRead, Registration};
use super::*;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use cyxia_kernel_core::frame_meta_v0199::Owner as FrameOwner;
use cyxia_kernel_core::security::memory::process_owner::OwnerBinding;

pub(super) const SLOTS: usize = 3;
pub(super) const FIRST: usize = owner_context::OWNER_SLOTS - SLOTS;
const EMPTY: u64 = 0;
const RESERVED: u64 = 1;
const PREPARED: u64 = 2;
const LIVE: u64 = 3;
const CLOSING: u64 = 4;
const WRITER: u64 = 1 << 63;

struct Slot {
    gate: AtomicU64,
    phase: AtomicU64,
    serial: AtomicU64,
    root_gone: AtomicBool,
    root_started: AtomicBool,
    root_readers: AtomicU64,
    reserved_actor: UnsafeCell<Option<Identity>>,
    record: UnsafeCell<Option<Registered>>,
}
// SAFETY: a reader count excludes every record writer. A writer holds the
// exclusive WRITER bit; IRQ paths never wait for it.
unsafe impl Sync for Slot {}
impl Slot {
    const EMPTY: Self = Self {
        gate: AtomicU64::new(0),
        phase: AtomicU64::new(EMPTY),
        serial: AtomicU64::new(0),
        root_gone: AtomicBool::new(false),
        root_started: AtomicBool::new(false),
        root_readers: AtomicU64::new(0),
        reserved_actor: UnsafeCell::new(None),
        record: UnsafeCell::new(None),
    };
}
static REGISTRY: [Slot; SLOTS] = [const { Slot::EMPTY }; SLOTS];
static ADMISSION_HELD: AtomicBool = AtomicBool::new(false);
pub(super) const METADATA_BYTES: usize =
    core::mem::size_of_val(&REGISTRY) + core::mem::size_of::<AtomicBool>();

struct AdmissionPin;
impl Drop for AdmissionPin {
    fn drop(&mut self) {
        ADMISSION_HELD.store(false, Ordering::Release);
    }
}

pub(super) struct ReadPin {
    slot: usize,
    _local: PhantomData<*mut ()>,
}
impl Drop for ReadPin {
    fn drop(&mut self) {
        let previous = REGISTRY[self.slot].gate.fetch_sub(1, Ordering::Release);
        if previous == 0 || previous & WRITER != 0 {
            fatal(BUSINESS_FAULT);
        }
    }
}
struct WritePin(usize);
impl Drop for WritePin {
    fn drop(&mut self) {
        if REGISTRY[self.0].gate.swap(0, Ordering::Release) != WRITER {
            fatal(BUSINESS_FAULT);
        }
    }
}
fn writer(index: usize) -> Result<WritePin, SvcError> {
    REGISTRY
        .get(index)
        .ok_or(SvcError::Stale)?
        .gate
        .compare_exchange(0, WRITER, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| SvcError::Busy)?;
    Ok(WritePin(index))
}
fn reader(index: usize) -> Result<ReadPin, SvcError> {
    let slot = REGISTRY.get(index).ok_or(SvcError::Stale)?;
    for _ in 0..8 {
        let value = slot.gate.load(Ordering::Relaxed);
        if value & WRITER != 0 || value == WRITER - 1 {
            return Err(SvcError::Busy);
        }
        if slot
            .gate
            .compare_exchange(value, value + 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(ReadPin {
                slot: index,
                _local: PhantomData,
            });
        }
    }
    Err(SvcError::Busy)
}
pub(super) fn mask() -> u64 {
    REGISTRY.iter().enumerate().fold(0, |mask, (index, slot)| {
        if matches!(
            slot.phase.load(Ordering::Acquire),
            PREPARED | LIVE | CLOSING
        ) {
            mask | (1 << (FIRST + index))
        } else {
            mask
        }
    })
}
pub(super) fn read(slot: usize) -> Result<RegisteredRead, SvcError> {
    read_slot(slot, SvcError::Stale)
}

/// A mask is a hint, not a pin. Between the scan and acquiring this reader,
/// retirement can empty the slot or a new reservation can reuse it. Defer
/// the entire lookup in either case. Direct token reads still reject stale
/// registrations and a missing record in a visible phase is always invalid.
pub(super) fn read_masked(slot: usize) -> Result<RegisteredRead, SvcError> {
    read_slot(slot, SvcError::Busy)
}

fn read_slot(slot: usize, absent: SvcError) -> Result<RegisteredRead, SvcError> {
    let index = slot.checked_sub(FIRST).ok_or(SvcError::Stale)?;
    let pin = reader(index)?;
    match REGISTRY[index].phase.load(Ordering::Acquire) {
        EMPTY | RESERVED => return Err(absent),
        PREPARED | LIVE | CLOSING => {}
        _ => return Err(SvcError::Stale),
    }
    // SAFETY: pin excludes writes through the caller's entire operation.
    let record = unsafe { *REGISTRY[index].record.get() }.ok_or(SvcError::Stale)?;
    Ok(RegisteredRead {
        record,
        pin: Some(pin),
    })
}
fn same(token: Registration, record: &Registered) -> bool {
    token.binding == record.binding && token.epoch == record.epoch
}
pub(super) fn live(token: Registration) -> Result<(), SvcError> {
    let record = read(token.slot)?;
    if !same(token, &record) || REGISTRY[token.slot - FIRST].phase.load(Ordering::Acquire) != LIVE {
        return Err(SvcError::Stale);
    }
    Ok(())
}

#[must_use = "cancel an unused reservation or retain it with its actual root"]
pub(super) struct RuntimeReservation {
    slot: usize,
    actor: Identity,
    epoch: u64,
    serial: u64,
}
impl RuntimeReservation {
    pub(super) fn frames(&self) -> FrameOwner {
        FrameOwner {
            slot: 0x8000_1000 + (self.slot - FIRST) as u32,
            generation: self.serial,
        }
    }
    pub(super) fn asid(&self) -> u8 {
        0xC0 + (self.slot - FIRST) as u8
    }
    pub(super) fn incarnation(&self) -> u64 {
        self.serial
    }
    pub(super) fn slot(&self) -> usize {
        self.slot
    }
    pub(super) fn actor(&self) -> Identity {
        self.actor
    }
    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }
}
pub(super) fn reserve_runtime(actor: Identity, epoch: u64) -> Result<RuntimeReservation, SvcError> {
    if !actor.valid()
        || actor.generation != epoch
        || !is_live_epoch(epoch)
        || owner_context::current()?.2 != epoch
    {
        return Err(SvcError::Unauthorized);
    }
    // Unpublished reservations have no root binding yet. Serialize only this
    // finite scan/publication so two concurrent admissions cannot reserve the
    // same actor in different slots before either becomes PREPARED.
    ADMISSION_HELD
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| SvcError::Busy)?;
    let _admission = AdmissionPin;
    if owner_context::registered_binding(actor)?.is_some() {
        return Err(SvcError::Conflict);
    }
    for (index, slot) in REGISTRY.iter().enumerate() {
        let _read = reader(index)?;
        if slot.phase.load(Ordering::Acquire) != EMPTY
            && unsafe { *slot.reserved_actor.get() }.is_some_and(|prior| prior.id == actor.id)
        {
            return Err(SvcError::Conflict);
        }
    }
    for (index, slot) in REGISTRY.iter().enumerate() {
        if slot.phase.load(Ordering::Acquire) != EMPTY {
            continue;
        }
        let Ok(_write) = writer(index) else {
            continue;
        };
        if slot.phase.load(Ordering::Acquire) != EMPTY {
            continue;
        }
        let serial = slot
            .serial
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or(SvcError::Capacity)?;
        slot.serial.store(serial, Ordering::Relaxed);
        slot.root_gone.store(false, Ordering::Relaxed);
        slot.root_started.store(false, Ordering::Relaxed);
        // SAFETY: this slot's writer excludes all incarnation readers.
        unsafe {
            *slot.reserved_actor.get() = Some(actor);
        }
        slot.phase.store(RESERVED, Ordering::Release);
        return Ok(RuntimeReservation {
            slot: FIRST + index,
            actor,
            epoch,
            serial,
        });
    }
    Err(SvcError::Capacity)
}
pub(super) fn cancel_unused(
    reservation: RuntimeReservation,
) -> Result<(), (RuntimeReservation, SvcError)> {
    let index = reservation.slot - FIRST;
    let _write = match writer(index) {
        Ok(pin) => pin,
        Err(error) => return Err((reservation, error)),
    };
    let slot = &REGISTRY[index];
    if slot.phase.load(Ordering::Acquire) != RESERVED
        || slot.serial.load(Ordering::Relaxed) != reservation.serial
    {
        return Err((reservation, SvcError::Stale));
    }
    if slot.root_started.load(Ordering::Acquire) {
        return Err((reservation, SvcError::Busy));
    }
    unsafe {
        *slot.reserved_actor.get() = None;
    }
    slot.phase.store(EMPTY, Ordering::Release);
    Ok(())
}

pub(super) fn reserved(reservation: &RuntimeReservation) -> Result<(), SvcError> {
    let index = reservation.slot.checked_sub(FIRST).ok_or(SvcError::Stale)?;
    let _read = reader(index)?;
    let slot = &REGISTRY[index];
    if slot.phase.load(Ordering::Acquire) != RESERVED
        || slot.serial.load(Ordering::Relaxed) != reservation.serial
        || unsafe { *slot.reserved_actor.get() } != Some(reservation.actor)
    {
        return Err(SvcError::Stale);
    }
    Ok(())
}

pub(super) fn claim_root(reservation: &RuntimeReservation) -> Result<(), SvcError> {
    reserved(reservation)?;
    REGISTRY[reservation.slot - FIRST]
        .root_started
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| SvcError::Conflict)?;
    Ok(())
}

// Called only by the canonical RootLease after every unpublished frame and
// reference has actually been reclaimed; this is not a timeout cancellation.
pub(super) fn root_rolled_back(reservation: &RuntimeReservation) -> Result<(), SvcError> {
    reserved(reservation)?;
    REGISTRY[reservation.slot - FIRST]
        .root_started
        .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| SvcError::Stale)?;
    Ok(())
}

#[must_use = "publish after endpoint/FD/D02 admission, or close and drain"]
pub(super) struct PreparedRegistration {
    registration: Registration,
}
impl PreparedRegistration {
    pub(super) fn binding(&self) -> OwnerBinding {
        self.registration.binding
    }
}
pub(super) fn complete_runtime(
    reservation: RuntimeReservation,
    root: managed_roots::RootToken,
) -> Result<PreparedRegistration, (RuntimeReservation, SvcError)> {
    let binding = root.binding();
    if root.registry_slot() != reservation.slot
        || binding.subject() != reservation.actor
        || binding.frames() != reservation.frames()
        || binding.asid() != u16::from(reservation.asid())
        || binding.asid_generation() != reservation.serial
        || root.epoch() != reservation.epoch
    {
        return Err((reservation, SvcError::Stale));
    }
    let index = reservation.slot - FIRST;
    let _write = match writer(index) {
        Ok(pin) => pin,
        Err(error) => return Err((reservation, error)),
    };
    let slot = &REGISTRY[index];
    if slot.phase.load(Ordering::Acquire) != RESERVED
        || slot.serial.load(Ordering::Relaxed) != reservation.serial
        || !slot.root_started.load(Ordering::Acquire)
    {
        return Err((reservation, SvcError::Stale));
    }
    // SAFETY: exclusive writer. Only a sealed RootLease issues this token.
    unsafe {
        *slot.record.get() = Some(Registered {
            binding,
            epoch: reservation.epoch,
        });
    }
    let registration = Registration {
        slot: reservation.slot,
        binding,
        epoch: reservation.epoch,
    };
    slot.phase.store(PREPARED, Ordering::Release);
    Ok(PreparedRegistration { registration })
}
pub(super) fn publish_runtime(
    prepared: PreparedRegistration,
) -> Result<Registration, (PreparedRegistration, SvcError)> {
    let token = prepared.registration;
    let check = (|| {
        let record = read(token.slot)?;
        if !same(token, &record) || !is_live_epoch(token.epoch) {
            return Err(SvcError::Stale);
        }
        REGISTRY[token.slot - FIRST]
            .phase
            .compare_exchange(PREPARED, LIVE, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| SvcError::Stale)?;
        Ok(token)
    })();
    check.map_err(|error| (prepared, error))
}

#[must_use = "closing retains retirement debt until actual drain"]
pub(super) struct FinalizerToken {
    registration: Registration,
    finished: bool,
}
impl FinalizerToken {
    pub(super) fn finished_for(&self, binding: OwnerBinding) -> bool {
        self.finished && self.registration.binding == binding
    }
}
pub(super) fn begin_close(token: Registration) -> Result<FinalizerToken, SvcError> {
    let record = read(token.slot)?;
    if !same(token, &record) {
        return Err(SvcError::Stale);
    }
    REGISTRY[token.slot - FIRST]
        .phase
        .compare_exchange(LIVE, CLOSING, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| SvcError::Stale)?;
    Ok(FinalizerToken {
        registration: token,
        finished: false,
    })
}
pub(super) fn cancel_prepared(
    prepared: PreparedRegistration,
) -> Result<FinalizerToken, (PreparedRegistration, SvcError)> {
    let token = prepared.registration;
    let check = (|| {
        let record = read(token.slot)?;
        if !same(token, &record) {
            return Err(SvcError::Stale);
        }
        REGISTRY[token.slot - FIRST]
            .phase
            .compare_exchange(PREPARED, CLOSING, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| SvcError::Stale)?;
        Ok(FinalizerToken {
            registration: token,
            finished: false,
        })
    })();
    check.map_err(|error| (prepared, error))
}
pub(super) fn with_prepared<T>(
    prepared: &PreparedRegistration,
    operation: impl FnOnce() -> T,
) -> Result<T, SvcError> {
    let token = prepared.registration;
    if REGISTRY[token.slot - FIRST].phase.load(Ordering::Acquire) != PREPARED {
        return Err(SvcError::Stale);
    }
    owner_context::with_selection(token, operation)
}
pub(super) fn with_finalizer<T>(
    finalizer: &FinalizerToken,
    operation: impl FnOnce() -> T,
) -> Result<T, SvcError> {
    let token = finalizer.registration;
    if finalizer.finished || REGISTRY[token.slot - FIRST].phase.load(Ordering::Acquire) != CLOSING {
        return Err(SvcError::Stale);
    }
    owner_context::with_selection(token, operation)
}
pub(super) fn finish_retirement(
    finalizer: &mut FinalizerToken,
    root: &managed_roots::RootRetired,
) -> Result<(), SvcError> {
    let token = finalizer.registration;
    if finalizer.finished || !root.matches(token.binding, token.slot, token.epoch) {
        return Err(SvcError::Stale);
    }
    let index = token.slot.checked_sub(FIRST).ok_or(SvcError::Stale)?;
    let _write = writer(index)?;
    let slot = &REGISTRY[index];
    if slot.phase.load(Ordering::Acquire) != CLOSING || !slot.root_gone.load(Ordering::Acquire) {
        return Err(SvcError::Stale);
    }
    // SAFETY: no IRQ/activation reader can write an old ACK during this reset.
    let record = unsafe { *slot.record.get() }.ok_or(SvcError::Stale)?;
    if !same(token, &record) || owner_context::active_mask(token.slot) != 0 {
        return Err(SvcError::Busy);
    }
    tlb_requests::check_slot_drained(token.slot, token.binding)?;
    #[cfg(feature = "v0303-native-owner-trial")]
    stop_requests::check_slot_drained(token.slot, token.binding)?;
    // No fallible work follows the first reset. Physical root retirement and
    // this exclusive gate justify resetting sequence numbers for a new ASID.
    unsafe {
        tlb_requests::reset_drained_slot(token.slot);
    }
    #[cfg(feature = "v0303-native-owner-trial")]
    unsafe {
        stop_requests::reset_drained_slot(token.slot);
    }
    unsafe {
        *slot.record.get() = None;
    }
    unsafe {
        *slot.reserved_actor.get() = None;
    }
    slot.root_started.store(false, Ordering::Relaxed);
    slot.phase.store(EMPTY, Ordering::Release);
    finalizer.finished = true;
    Ok(())
}

pub(super) fn root_available(slot: usize, binding: OwnerBinding) -> Result<(), SvcError> {
    let _access = root_access(slot, binding)?;
    Ok(())
}

pub(super) struct RootReadPin {
    index: usize,
    _record: RegisteredRead,
}
impl Drop for RootReadPin {
    fn drop(&mut self) {
        if REGISTRY[self.index]
            .root_readers
            .fetch_sub(1, Ordering::SeqCst)
            == 0
        {
            fatal(BUSINESS_FAULT);
        }
    }
}

/// A token check alone cannot protect its following RO table load. This pin
/// spans that load/window; reclaim closes the gate and waits for real readers
/// while ordinary IRQ/registration pins remain usable for finalizer ACKs.
pub(super) fn root_access(slot: usize, binding: OwnerBinding) -> Result<RootReadPin, SvcError> {
    let record = read(slot)?;
    let index = slot - FIRST;
    let state = &REGISTRY[index];
    if record.binding != binding || state.root_gone.load(Ordering::SeqCst) {
        return Err(SvcError::Stale);
    }
    state
        .root_readers
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
            value.checked_add(1)
        })
        .map_err(|_| SvcError::Capacity)?;
    let pin = RootReadPin {
        index,
        _record: record,
    };
    if state.root_gone.load(Ordering::SeqCst) {
        return Err(SvcError::Stale);
    }
    Ok(pin)
}
pub(super) fn closing(slot: usize, binding: OwnerBinding) -> Result<(), SvcError> {
    let record = read(slot)?;
    if record.binding != binding || REGISTRY[slot - FIRST].phase.load(Ordering::Acquire) != CLOSING
    {
        return Err(SvcError::Stale);
    }
    Ok(())
}
pub(super) fn begin_root_reclaim(slot: usize, binding: OwnerBinding) -> Result<(), SvcError> {
    let record = read(slot)?;
    if record.binding != binding
        || owner_context::authorize(binding.subject())?.0 != binding
        || REGISTRY[slot - FIRST].phase.load(Ordering::Acquire) != CLOSING
    {
        return Err(SvcError::Stale);
    }
    // Revoke copyable root tokens before the first canonical frame is freed.
    // The record itself remains pinned/readable for IRQ and finalizer drain.
    let state = &REGISTRY[slot - FIRST];
    state.root_gone.store(true, Ordering::SeqCst);
    if state.root_readers.load(Ordering::SeqCst) != 0 {
        return Err(SvcError::Busy);
    }
    Ok(())
}

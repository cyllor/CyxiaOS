//! Default-off A09/WP-04 candidate: CPU-instance identity and dispatch-owner
//! custody.
//!
//! This module is compiled only with the explicitly chosen
//! `unified-cpu-pool` Cargo feature. It is a pure, host-verifiable candidate:
//! no hardware access, topology validation, admission, scheduling or budget
//! integration. It neither changes nor replaces the existing safety types
//! (`v0302::topology::CpuRef`, `v0302::scheduling::Owner`, the prototype
//! `Dispatch`, or the settlement mailbox). Its names follow the G1-IF-01
//! semantic-field candidate (`CpuRefV1` / `owner_epoch`). The design package
//! and formal gates are unchanged: G1-IF-01 is still NOT_READY.
//!
//! # Stop proof is a linear token
//!
//! `StopProof` has private fields, is neither `Clone` nor `Copy`, and only
//! `DispatchHandle::stop` can mint it. A `DispatchHandle` is itself issued
//! only by `OwnerState::start_dispatch`, consumes itself once, and binds the
//! exact dispatch identity: thread identity, owner epoch, monotonic dispatch
//! sequence, CPU id and CPU generation. Each `OwnerState` and each
//! independently constructed `DispatchIdentity` receives a fresh,
//! process-unique instance tag, so equal descriptive fields cannot recreate a
//! live identity or make a proof for another owner. `OwnerState::commit_stop`
//! and `OwnerState::commit_migration` take the proof by value and accept it
//! only while that exact dispatch is the current in-flight one.
//!
//! `StopOutcome` has exactly two variants, both captured at the real
//! exception/return path: `Returned` (the execution had entered and returned,
//! including failure after entry) and `NotEntered` (the adapter proved entry
//! never happened). There is no timeout, IRQ-delivery, or ACK variant, and
//! there is no public constructor for `StopProof`; those events cannot mint
//! one.

#![forbid(unsafe_code)]

use crate::control_plane::Identity;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

/// Process-unique owner/dispatch instance allocator. Zero is reserved as the
/// exhausted sentinel; the first allocated instance is one. Allocation never
/// wraps: after `u64::MAX` is issued every later call returns `Exhausted`.
static NEXT_OWNER_INSTANCE: AtomicU64 = AtomicU64::new(1);

fn next_owner_instance() -> Result<NonZeroU64, Error> {
    let mut current = NEXT_OWNER_INSTANCE.load(Ordering::Relaxed);
    loop {
        if current == 0 {
            return Err(Error::Exhausted);
        }
        let updated = current.checked_add(1).unwrap_or(0);
        match NEXT_OWNER_INSTANCE.compare_exchange_weak(
            current,
            updated,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return NonZeroU64::new(current).ok_or(Error::Exhausted),
            Err(actual) => current = actual,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `cpu_generation` is non-zero by definition.
    ZeroCpuGeneration,
    /// `owner_epoch` is non-zero by definition.
    ZeroOwnerEpoch,
    /// The thread identity is not kernel-valid (zero id or generation).
    InvalidThread,
    /// A generation/epoch/sequence counter cannot advance.
    Exhausted,
    /// The supplied reference is not the exact current CPU instance,
    /// including a stale generation for the same opaque CPU id.
    StaleCpu,
    /// The proof is bound to another thread or another owner epoch.
    StaleOwner,
    /// The proof is bound to another dispatch (sequence, CPU generation, or
    /// owner identity does not describe the exact in-flight dispatch).
    StaleDispatch,
    /// No dispatch is in flight; a stopped owner cannot consume a stop proof.
    NoInFlight,
    /// A dispatch is already in flight; a second one must not be issued.
    Busy,
    /// Migration needs a distinct target CPU instance.
    SameCpu,
}

/// Opaque CPU instance reference. CPU id 0 is an ordinary id; ids may be
/// sparse and have no relation to dense slot indices. Only exact id **and**
/// generation match the same instance. This type grants no role or authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CpuRef {
    cpu_id: u64,
    cpu_generation: NonZeroU64,
}

impl CpuRef {
    pub const fn new(cpu_id: u64, cpu_generation: NonZeroU64) -> Self {
        Self {
            cpu_id,
            cpu_generation,
        }
    }

    /// Decode-style constructor: raw zero generation is rejected.
    pub const fn from_u64(cpu_id: u64, cpu_generation: u64) -> Result<Self, Error> {
        match NonZeroU64::new(cpu_generation) {
            Some(cpu_generation) => Ok(Self::new(cpu_id, cpu_generation)),
            None => Err(Error::ZeroCpuGeneration),
        }
    }

    pub const fn cpu_id(self) -> u64 {
        self.cpu_id
    }

    pub const fn cpu_generation(self) -> NonZeroU64 {
        self.cpu_generation
    }

    /// Candidate helper for a replacement instance of the same opaque CPU id.
    /// It publishes nothing and proves no hardware transition; exhaustion is
    /// an error rather than a wrap.
    pub const fn next_generation(self) -> Result<Self, Error> {
        match self.cpu_generation.get().checked_add(1) {
            Some(next) => match NonZeroU64::new(next) {
                Some(next) => Ok(Self::new(self.cpu_id, next)),
                None => Err(Error::Exhausted),
            },
            None => Err(Error::Exhausted),
        }
    }
}

/// Execution-owner epoch. Distinct from CPU generation, topology/config epoch
/// and any authority epoch; it fences an owner identity, not hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnerEpoch(NonZeroU64);

impl OwnerEpoch {
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    pub const fn new(value: u64) -> Result<Self, Error> {
        match NonZeroU64::new(value) {
            Some(value) => Ok(Self(value)),
            None => Err(Error::ZeroOwnerEpoch),
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Strict successor, used when a migration actually commits a new owner.
    pub const fn checked_next(self) -> Result<Self, Error> {
        match self.0.get().checked_add(1) {
            Some(next) => match NonZeroU64::new(next) {
                Some(next) => Ok(Self(next)),
                None => Err(Error::Exhausted),
            },
            None => Err(Error::Exhausted),
        }
    }
}

/// Reject anything that is not the exact current CPU instance. In particular
/// the same CPU id with an old generation is stale, and CPU id 0 has no
/// special rule.
pub const fn validate_current_cpu(bound: CpuRef, current: CpuRef) -> Result<(), Error> {
    if matches_cpu(bound, current) {
        Ok(())
    } else {
        Err(Error::StaleCpu)
    }
}

const fn same_cpu_id(left: CpuRef, right: CpuRef) -> bool {
    left.cpu_id == right.cpu_id
}

const fn matches_cpu(left: CpuRef, right: CpuRef) -> bool {
    same_cpu_id(left, right) && left.cpu_generation.get() == right.cpu_generation.get()
}

/// The exact identity of one dispatch issued by an `OwnerState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchIdentity {
    thread: Identity,
    owner_epoch: OwnerEpoch,
    sequence: NonZeroU64,
    cpu: CpuRef,
    instance: NonZeroU64,
}

impl DispatchIdentity {
    /// Build an identity with fresh unique instance tag. Two calls with the
    /// same descriptive fields are deliberately distinct identities: only
    /// `OwnerState::start_dispatch` may issue an identity that matches a live
    /// owner. It remains useful for constructing deliberately foreign test
    /// identities; such an identity can never validate a proof.
    pub fn new(
        thread: Identity,
        owner_epoch: OwnerEpoch,
        sequence: NonZeroU64,
        cpu: CpuRef,
    ) -> Result<Self, Error> {
        if thread.valid() {
            Ok(Self {
                thread,
                owner_epoch,
                sequence,
                cpu,
                instance: next_owner_instance()?,
            })
        } else {
            Err(Error::InvalidThread)
        }
    }

    const fn with_instance(
        thread: Identity,
        owner_epoch: OwnerEpoch,
        sequence: NonZeroU64,
        cpu: CpuRef,
        instance: NonZeroU64,
    ) -> Self {
        Self {
            thread,
            owner_epoch,
            sequence,
            cpu,
            instance,
        }
    }

    pub const fn thread(self) -> Identity {
        self.thread
    }

    pub const fn owner_epoch(self) -> OwnerEpoch {
        self.owner_epoch
    }

    pub const fn sequence(self) -> NonZeroU64 {
        self.sequence
    }

    pub const fn cpu(self) -> CpuRef {
        self.cpu
    }

    /// The non-forgeable owner instance tag. Equal description fields alone
    /// never make two identities equal.
    pub const fn instance(self) -> NonZeroU64 {
        self.instance
    }
}

/// The only two physical stop observations a trusted adapter may report.
/// Timer expiry, IRQ delivery and ACK receipts are not stop observations and
/// intentionally have no representation here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// The exact dispatch entered and returned through the exception/return
    /// path (a failure after entry is still `Returned`).
    Returned,
    /// The adapter proved the exact dispatch never entered the task.
    NotEntered,
}

/// Proof that one exact in-flight dispatch has physically stopped. Private
/// fields and no constructor: only `DispatchHandle::stop` can create it.
#[derive(Debug, PartialEq, Eq)]
pub struct StopProof {
    identity: DispatchIdentity,
    outcome: StopOutcome,
}

impl StopProof {
    pub const fn dispatch(&self) -> DispatchIdentity {
        self.identity
    }

    pub const fn outcome(&self) -> StopOutcome {
        self.outcome
    }
}

/// The single-use handle issued by `OwnerState::start_dispatch`. It is not
/// `Clone`/`Copy` and it is not a CPU time grant; consuming it in `stop`
/// linearizes the one possible stop proof for this exact dispatch.
#[derive(Debug)]
pub struct DispatchHandle {
    identity: DispatchIdentity,
}

impl DispatchHandle {
    pub const fn identity(&self) -> DispatchIdentity {
        self.identity
    }

    pub fn stop(self, outcome: StopOutcome) -> StopProof {
        StopProof {
            identity: self.identity,
            outcome,
        }
    }
}

/// The current execution owner: a thread identity, its CPU instance and its
/// owner epoch. It is evidence of placement only and authorizes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerIdentity {
    thread: Identity,
    cpu: CpuRef,
    owner_epoch: OwnerEpoch,
    instance: NonZeroU64,
}

impl OwnerIdentity {
    pub const fn thread(self) -> Identity {
        self.thread
    }

    pub const fn cpu(self) -> CpuRef {
        self.cpu
    }

    pub const fn owner_epoch(self) -> OwnerEpoch {
        self.owner_epoch
    }

    pub const fn instance(self) -> NonZeroU64 {
        self.instance
    }

    /// Validate a stop proof against this exact owner and one exact dispatch.
    /// The proof must carry this owner's thread and epoch and the dispatch's
    /// exact thread, epoch, sequence and CPU generation.
    pub fn validate_stop(
        self,
        dispatch: DispatchIdentity,
        proof: &StopProof,
    ) -> Result<StopOutcome, Error> {
        if proof.identity.thread != self.thread
            || proof.identity.owner_epoch != self.owner_epoch
            || proof.identity.instance != self.instance
        {
            return Err(Error::StaleOwner);
        }
        if dispatch.thread != self.thread
            || dispatch.owner_epoch != self.owner_epoch
            || dispatch.cpu != self.cpu
            || dispatch.instance != self.instance
        {
            return Err(Error::StaleDispatch);
        }
        if proof.identity != dispatch {
            return Err(Error::StaleDispatch);
        }
        Ok(proof.outcome)
    }
}

/// Serialized owner custody for one thread identity. The adapter owns exactly
/// one instance per thread; this pure type neither discovers CPUs nor decides
/// eligibility, budget, or admission.
#[derive(Debug)]
pub struct OwnerState {
    thread: Identity,
    cpu: CpuRef,
    owner_epoch: OwnerEpoch,
    instance: NonZeroU64,
    last_sequence: u64,
    in_flight: Option<DispatchIdentity>,
}

impl OwnerState {
    pub fn new(thread: Identity, cpu: CpuRef, owner_epoch: OwnerEpoch) -> Result<Self, Error> {
        if !thread.valid() {
            return Err(Error::InvalidThread);
        }
        Ok(Self {
            thread,
            cpu,
            owner_epoch,
            instance: next_owner_instance()?,
            last_sequence: 0,
            in_flight: None,
        })
    }

    pub const fn identity(&self) -> OwnerIdentity {
        OwnerIdentity {
            thread: self.thread,
            cpu: self.cpu,
            owner_epoch: self.owner_epoch,
            instance: self.instance,
        }
    }

    pub const fn thread(&self) -> Identity {
        self.thread
    }

    pub const fn cpu(&self) -> CpuRef {
        self.cpu
    }

    pub const fn owner_epoch(&self) -> OwnerEpoch {
        self.owner_epoch
    }

    pub const fn instance(&self) -> NonZeroU64 {
        self.instance
    }

    pub const fn is_stopped(&self) -> bool {
        self.in_flight.is_none()
    }

    pub const fn in_flight(&self) -> Option<DispatchIdentity> {
        self.in_flight
    }

    /// Final revalidation before dispatch or migration. The adapter supplies
    /// the current authoritative CPU reference; stale generations are refused.
    pub const fn revalidate(&self, current: CpuRef) -> Result<(), Error> {
        validate_current_cpu(self.cpu, current)
    }

    /// Issue the one dispatch handle for the current stopped owner. A busy
    /// owner and a stale/non-current CPU reference both refuse.
    pub fn start_dispatch(&mut self, current_cpu: CpuRef) -> Result<DispatchHandle, Error> {
        if self.in_flight.is_some() {
            return Err(Error::Busy);
        }
        validate_current_cpu(self.cpu, current_cpu)?;
        let sequence = match self.last_sequence.checked_add(1) {
            Some(sequence) => match NonZeroU64::new(sequence) {
                Some(sequence) => sequence,
                None => return Err(Error::Exhausted),
            },
            None => return Err(Error::Exhausted),
        };
        let identity = DispatchIdentity::with_instance(
            self.thread,
            self.owner_epoch,
            sequence,
            self.cpu,
            self.instance,
        );
        self.last_sequence = sequence.get();
        self.in_flight = Some(identity);
        Ok(DispatchHandle { identity })
    }

    /// Consume the stop proof for the exact in-flight dispatch and return to
    /// stopped custody without changing the owner epoch or CPU. A proof from
    /// another thread/epoch/dispatch or with a stale CPU generation is refused.
    pub fn commit_stop(&mut self, proof: StopProof) -> Result<StopOutcome, Error> {
        let dispatch = self.in_flight.ok_or(Error::NoInFlight)?;
        let outcome = self.identity().validate_stop(dispatch, &proof)?;
        self.in_flight = None;
        Ok(outcome)
    }

    /// Commit a migration only after consuming the stop proof for the exact
    /// in-flight dispatch. `target_now` is the current authoritative reference
    /// for the target and must equal `target`; the caller must also have
    /// revalidated the source with `revalidate(current_source)` immediately
    /// before this call. The CPU and `owner_epoch` change atomically only
    /// after all checks pass; the sequence and thread identity are preserved.
    pub fn commit_migration(
        &mut self,
        proof: StopProof,
        target: CpuRef,
        target_now: CpuRef,
    ) -> Result<OwnerIdentity, Error> {
        let dispatch = self.in_flight.ok_or(Error::NoInFlight)?;
        validate_current_cpu(target, target_now)?;
        if target == self.cpu {
            return Err(Error::SameCpu);
        }
        let next_owner_epoch = self.owner_epoch.checked_next()?;
        self.identity().validate_stop(dispatch, &proof)?;
        self.in_flight = None;
        self.cpu = target;
        self.owner_epoch = next_owner_epoch;
        Ok(self.identity())
    }
}

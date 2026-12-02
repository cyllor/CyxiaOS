//! F12 §3.2 / §7.5.3.1 — opt-in real ordered short-lock REGISTRY for the
//! group-publication full lock chain (aarch64 production, CI-004 a1-prod).
//!
//! STRICTLY OPT-IN: compiled only with `v0301-sharded-tickets` AND
//! `cyxia_startup_catalog`. The default D01 single-action path is neither
//! modified, called nor shadowed here. The coordinator owns the cfg-gated
//! `mod chain_locks;` declaration and the protected-pool charge; nothing here
//! is reachable from a default build.
//!
//! # What this module provides
//! The a1-core sorter (`v0301_candidate::multi_lock::acquire_ordered`) and the
//! coordinator's single IRQ-off interval wrapper (`multi_lock_interval`) need
//! one REAL lock object per distinct [`Key`]. This module is the bounded static
//! registry that maps each registered `Key` to its own `AtomicBool` lock and
//! exposes the fixed non-blocking acquisition API:
//! - [`try_lock`]: acquire the key's real lock without waiting; occupied →
//!   `Err(Busy)`; unregistered/malformed key → `Err(Invalid)`.
//! - [`release`]: release the key's real lock (holder-only, never forced).
//! - [`CHAIN_PROTECTED_BYTES`]: storage charged to the protected control pool.
//!
//! # Registration model (登记制)
//! The registry is a fixed array of slots, each `{ key, lock }`. A key is
//! lockable ONLY once it is registered; an unregistered key is `Invalid`, never
//! silently assigned a lock. The five structural gates — `Root(0)`, `Policy(0)`
//! and `Shard(1..=3)` — are pre-registered in the static initializer. Id-bearing
//! gates (`Family(family_id)` and the object classes, whose ids are protected
//! registration facts, not wire bytes) are registered through [`register`],
//! which the coordinator calls from the protected EL1 registration path
//! (`group_dispatch::register_group`) or per accepted `LockSet` before
//! acquisition. `register` is idempotent and append-only (no eviction); a full
//! registry fail-closes with `Exhausted`. No EL0 byte can register or select a
//! lock.
//!
//! # Policy class — independent lock, POLICY_LOCK occupancy interlock
//! `Policy(0)` maps to a DEDICATED `AtomicBool` here, NOT the private
//! `policy_lock::POLICY_LOCK` (exporting that object would require editing
//! `policy_lock.rs`, outside this task's write scope). It follows the identical
//! acquire/release protocol. To reuse the existing POLICY_LOCK *semantics*,
//! `try_lock(Policy)` additionally fail-closes with `Busy` while
//! `policy_lock::held()` reports the real metered lock occupied. The two objects
//! are distinct on purpose: the metered root swap inside the chain work
//! (`policy_lock::copy`/`replace`) acquires and releases the real POLICY_LOCK on
//! its own, so holding the chain's Policy gate never deadlocks that transfer.
//! Mutual exclusion with the default D01 path is provided by the CPU0 foreground
//! serializer plus `group_publish`'s retained-plan / `held()` pre-checks.
//!
//! # Lock order and capacity
//! This registry does NOT order locks: `LockSet::preflight` deduplicates and
//! stably orders (class then id) and `acquire_ordered` walks that order,
//! releasing in reverse on failure. `try_lock` never waits, so it is safe under
//! IRQ-off and while holding other locks (§3.2). Capacity is
//! `STRUCTURAL_SLOTS + 2 * MAX_ACTIONS`: the five structural gates plus up to
//! one family and one object gate per action of a ≤16-action registration.
//! Accepted groups hold ≤ `MAX_LOCKS_PER_IRQ_OFF` (8) locks after preflight; the
//! registry covers the whole registered demand with headroom and fail-closes on
//! overflow. Pure bounded storage: no allocation, no heap, no I/O.
//!
//! # Custody and safety
//! Every access runs on CPU0 foreground (`with_chain` asserts `cpu::slot() == 0`,
//! mirroring `with_control`). No IRQ handler, secondary CPU or EL0 path
//! references this registry. The wrapper masks DAIF around the whole interval;
//! the atomic acquire/release themselves use acquire/release ordering and are
//! correct even without the mask. No lock is ever force-released.
//!
//! # G1 status
//! Candidate implementation evidence only. G1 is NOT frozen and no runtime PASS
//! is claimed: the reachable lock-set freeze and the measured single IRQ-off
//! full-chain proof (≤5μs acquisition / ≤45μs work / ≤50μs total) remain G1
//! deliverables supplied by the production meter on a real signed fixture.

// Belt-and-braces opt-in: even if the coordinator mounts this module without
// both gates, the whole file stays inert in a default build.
#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

use super::policy_lock;
use core::{
    mem::size_of,
    ptr::addr_of_mut,
    sync::atomic::{AtomicBool, Ordering},
};
use cyxia_arch_aarch64::cpu;
use cyxia_kernel_core::{
    control_plane::{Error, plan_wire_v2::MAX_ACTIONS, policy_lock_v0199::MAX_LOCKS_PER_IRQ_OFF},
    v0301_candidate::locks::{Class, Key},
};

/// Pre-registered structural gates: Root(0), Policy(0), Shard(1..=3).
const STRUCTURAL_SLOTS: usize = 5;

/// Bounded registry capacity: structural gates plus up to one family and one
/// object gate per action of a ≤16-action registration. Accepted groups hold
/// ≤8 locks after preflight; this covers the full registered demand and
/// fail-closes (`Exhausted`) on overflow rather than allocating.
const CHAIN_CAPACITY: usize = STRUCTURAL_SLOTS + 2 * MAX_ACTIONS;

// The registry must always be able to hold a full ≤8-lock interval, and the
// structural pre-registration must fit. A drift here would silently truncate.
const _: () = assert!(CHAIN_CAPACITY >= MAX_LOCKS_PER_IRQ_OFF);
const _: () = assert!(STRUCTURAL_SLOTS <= CHAIN_CAPACITY);

/// One registered key and its own real lock. `key == None` marks a free slot.
/// A free slot's lock is always `false`: slots are append-only and a slot is
/// only ever acquired after its key is registered.
struct Slot {
    key: Option<Key>,
    lock: AtomicBool,
}

impl Slot {
    const EMPTY: Self = Self {
        key: None,
        lock: AtomicBool::new(false),
    };
}

/// Fixed-array registry. No allocation; every slot is static storage charged to
/// the protected control pool through [`CHAIN_PROTECTED_BYTES`].
struct ChainRegistry {
    slots: [Slot; CHAIN_CAPACITY],
}

impl ChainRegistry {
    const fn new() -> Self {
        let mut slots = [const { Slot::EMPTY }; CHAIN_CAPACITY];
        // Structural gates are registered at compile time, in §3.2 class order.
        // Only the `Copy` key field is set; each fresh lock stays `false`.
        slots[0].key = Some(Key {
            class: Class::Root,
            id: 0,
        });
        slots[1].key = Some(Key {
            class: Class::Policy,
            id: 0,
        });
        slots[2].key = Some(Key {
            class: Class::Shard(1),
            id: 0,
        });
        slots[3].key = Some(Key {
            class: Class::Shard(2),
            id: 0,
        });
        slots[4].key = Some(Key {
            class: Class::Shard(3),
            id: 0,
        });
        Self { slots }
    }

    /// Exact-match lookup of a registered key. `None` means unregistered.
    fn find(&mut self, key: Key) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|slot| slot.key == Some(key))
    }
}

/// CPU0-owned registry storage. Like `NATIVE` and the `group_publish` cells,
/// this initialized kernel data segment has no EL0 alias and is charged to the
/// protected control pool.
static mut CHAIN: ChainRegistry = ChainRegistry::new();

/// Storage this opt-in registry adds to the protected control pool. The
/// coordinator charges it alongside `policy_lock::PROTECTED_BYTES` and
/// `group_publish::GROUP_PROTECTED_BYTES`.
pub(super) const CHAIN_PROTECTED_BYTES: usize = size_of::<ChainRegistry>();

/// CPU0-exclusive access to the registry.
///
/// # Safety contract (upheld by every caller)
/// Must run on CPU0 foreground (`with_control` already asserts this; the assert
/// below is defense-in-depth). No IRQ handler, secondary CPU or EL0 path
/// references `CHAIN`, and the closure performs no I/O, no allocation and no
/// re-entry into this module.
fn with_chain<T>(f: impl FnOnce(&mut ChainRegistry) -> T) -> T {
    assert_eq!(cpu::slot(), 0);
    // SAFETY: CPU0 foreground is the sole participant, serialized by the
    // registered control serializer. The mutable reference is confined to the
    // bounded registry operations below; no aliasing participant exists.
    f(unsafe { &mut *addr_of_mut!(CHAIN) })
}

/// Whether a key has a legal shape for the candidate lock vocabulary. This is
/// the closed-vocabulary gate: a malformed key is `Invalid` and can never be
/// registered or locked. Object ids may be 0 (a legal registered id for some
/// object kinds); family ids must be non-zero; shards are CPU1–3 with id 0.
fn valid_shape(key: Key) -> bool {
    match key.class {
        Class::Root | Class::Policy => key.id == 0,
        Class::Shard(shard) => (1..=3).contains(&shard) && key.id == 0,
        Class::Family => key.id != 0,
        Class::Task
        | Class::RunQueue
        | Class::AddressSpace
        | Class::PageMeta
        | Class::EndpointDeviceQueue => true,
    }
}

/// Register a key's real lock (登记). Idempotent: an already-registered key
/// returns `Ok`. Id-bearing keys are registered here by the protected EL1
/// registration path; structural keys are pre-registered. A malformed key is
/// `Invalid`; a full registry is `Exhausted` (fail-closed, never allocates).
///
/// Coordinator integration: call this for each derived id-bearing key when the
/// protected group registration is accepted (or for each key of the accepted
/// `LockSet` before acquisition). The interval wrapper itself only needs
/// [`try_lock`]/[`release`].
pub(super) fn register(key: Key) -> Result<(), Error> {
    if !valid_shape(key) {
        return Err(Error::Invalid);
    }
    with_chain(|registry| {
        if registry.find(key).is_some() {
            return Ok(());
        }
        let slot = registry
            .slots
            .iter_mut()
            .find(|slot| slot.key.is_none())
            .ok_or(Error::Exhausted)?;
        // A free slot was never registered, hence never acquired: its lock is
        // already false. Claim it for this key; no eviction ever occurs.
        slot.key = Some(key);
        Ok(())
    })
}

/// Non-blocking acquisition of the key's real lock (try_lock, never waits).
///
/// - unregistered or malformed key → `Err(Invalid)`;
/// - lock already occupied → `Err(Busy)`;
/// - `Policy(0)` while the real metered `POLICY_LOCK` is held → `Err(Busy)`
///   (occupancy interlock, see module doc);
/// - otherwise acquires with `Acquire` ordering and returns `Ok`.
///
/// The caller (the single IRQ-off interval wrapper) holds CPU0 foreground
/// custody and has masked DAIF; on any failure it releases the already-held
/// locks in reverse order via [`release`] and restores IRQ. No lock is forced.
pub fn try_lock(key: Key) -> Result<(), Error> {
    with_chain(|registry| {
        let slot = registry.find(key).ok_or(Error::Invalid)?;
        // Reuse the existing POLICY_LOCK occupancy semantics: refuse the chain's
        // Policy gate while the real metered lock is occupied. The chain's Policy
        // lock is a distinct object, so this never deadlocks the in-work transfer.
        if matches!(key.class, Class::Policy) && policy_lock::held() {
            return Err(Error::Busy);
        }
        slot.lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| ())
            .map_err(|_| Error::Busy)
    })
}

/// Release the key's real lock with `Release` ordering. Holder-only on CPU0:
/// the wrapper calls this exactly for the keys it acquired (in reverse order on
/// failure, all on success). An unregistered key is a no-op. This never forces
/// another owner's lock — CPU0 foreground is the sole possible holder.
pub fn release(key: Key) {
    with_chain(|registry| {
        if let Some(slot) = registry.find(key) {
            slot.lock.store(false, Ordering::Release);
        }
    })
}

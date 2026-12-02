//! CPU0 integration for signed group publication under F12 §7.3 and §7.5.3.1.
//!
//! EL0 supplies plan and decision bytes. The native scheduler, frozen
//! candidates, startup grant and occupied plan slot supply the authority.
//! The current native owner supports one ordinary D01 action. A new request
//! must reconstruct its registration before it can read the private table.
//! Exact replays return the original group version from bounded EL1 history.
//! An unused publication attempt returns to the same live plan owner.

#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

use super::super::super::signed_business;
use super::super::{RpcError, SignedCaller, VerifiedSpan, now_ns};
use super::group_publish::{self, GroupActionFacts, GroupPublication};
use super::{NativeControl, group_authority, rpc_error, sha, with_control};
use core::{
    mem::size_of,
    ptr::{addr_of, addr_of_mut},
};
use cyxia_arch_aarch64::cpu;
use cyxia_kernel_core::{
    control_plane::snapshot_store_v3::Target,
    security::startup_catalog_v0199::group_grants::VerifiedGroupGrant,
};
use cyxia_kernel_core::{
    control_plane::{
        Error, Identity,
        action_schema_v2::ActionV2,
        apply_report_v1::PlanKey,
        decision_record_v3::{DECISION_BYTES, DecisionRecordV3},
        plan_wire_v2::{MAX_ACTIONS, MAX_PAYLOAD_BYTES, MAX_PLAN_BYTES, PLAN_HEADER_BYTES, PlanV2},
        registered_gate_v3::{FrozenAction, TrustedRegistrationScope},
    },
    security::syscall_v3::{DECISION_RECORD_BYTES, MAX_DECISIONS},
    v0301_candidate::{
        publish::{self, Reservation},
        reservation::Released,
    },
};

/// Bounded candidate-set width frozen per registered group action. This is
/// an opt-in engineering bound (G1 NOT frozen), NOT the general §6.1 maximum
/// of 32: a registration needing more candidates is refused fail-closed.
const GROUP_CANDIDATES: usize = 4;

/// One in-flight group registration at a time (≤16 actions, §7.5.3.1).
const GROUP_REG_CAPACITY: usize = MAX_ACTIONS;

/// Bounded group terminal history (§7.3 / §7.2 RELEASED dedup evidence).
/// Fixed ring; eviction fail-closes a later replay to `Conflict` rather than
/// fabricating a version.
const GROUP_TERMINAL_HISTORY: usize = 16;

// Wire, ABI and orchestrator group bounds must agree; a drift would silently
// truncate or overflow the fixed per-action arrays below.
const _: () = assert!(MAX_ACTIONS == publish::MAX_ACTIONS);
const _: () = assert!(MAX_ACTIONS == MAX_DECISIONS);
const _: () = assert!(DECISION_BYTES == DECISION_RECORD_BYTES);

const EMPTY_FACTS: GroupActionFacts = GroupActionFacts {
    shard: 0,
    root_change: false,
    family_id: 0,
    reservation: Reservation {
        id: 0,
        kind: 0,
        amount: 0,
    },
    ordinary_d01: None,
};

/// One protected EL1 registration entry. `facts` are REGISTRATION facts
/// (capability family / owning shard / root change / authoritative PREPARE
/// pre-debit); the frozen candidate evidence is what the gate re-verifies
/// against the wire. Nothing here is ever filled from EL0 plan bytes.
#[derive(Clone, Copy)]
struct RegisteredGroupAction {
    domain_id: u16,
    target: Identity,
    facts: GroupActionFacts,
    candidate_set_hash: [u8; 32],
    raw_fields: [Option<u64>; 7],
    candidate_len: usize,
    ordinals: [u16; GROUP_CANDIDATES],
    payload_lens: [usize; GROUP_CANDIDATES],
    payloads: [[u8; MAX_PAYLOAD_BYTES]; GROUP_CANDIDATES],
}

const EMPTY_REGISTERED: RegisteredGroupAction = RegisteredGroupAction {
    domain_id: 0,
    target: Identity {
        id: 0,
        generation: 0,
    },
    facts: EMPTY_FACTS,
    candidate_set_hash: [0; 32],
    raw_fields: [None; 7],
    candidate_len: 0,
    ordinals: [0; GROUP_CANDIDATES],
    payload_lens: [0; GROUP_CANDIDATES],
    payloads: [[0; MAX_PAYLOAD_BYTES]; GROUP_CANDIDATES],
};

/// CPU0-owned protected group registration table. Replaced wholesale by each
/// all-or-nothing [`register_group`] call after protected owner checks.
struct GroupRegistry {
    len: usize,
    entries: [RegisteredGroupAction; GROUP_REG_CAPACITY],
}

impl GroupRegistry {
    const fn empty() -> Self {
        Self {
            len: 0,
            entries: [EMPTY_REGISTERED; GROUP_REG_CAPACITY],
        }
    }
}

/// One accepted group's terminal identity and original plan_version.
#[derive(Clone, Copy)]
struct GroupTerminal {
    key: PlanKey,
    plan_digest: [u8; 32],
    decisions_digest: [u8; 32],
    plan_version: u64,
}

// Initialized kernel data segment storage: no EL0 alias, charged to the
// protected control pool via GROUP_DISPATCH_PROTECTED_BYTES below.
static mut GROUP_REGISTRY: GroupRegistry = GroupRegistry::empty();
static mut GROUP_TERMINAL: [Option<GroupTerminal>; GROUP_TERMINAL_HISTORY] =
    [const { None }; GROUP_TERMINAL_HISTORY];
static mut GROUP_TERMINAL_NEXT: usize = 0;

/// Unused reservation batch retained for the authoritative refund gate.
/// Never refunded by this module itself (see [`drain_group_refund`]).
static mut GROUP_PENDING_REFUND: Option<Released> = None;

pub(super) fn refund_pending() -> bool {
    assert_eq!(cpu::slot(), 0);
    // SAFETY: only the CPU0 foreground serializer accesses the refund cell.
    unsafe { (&*addr_of!(GROUP_PENDING_REFUND)).is_some() }
}

/// Storage this opt-in integration adds to the protected control pool. The
/// coordinator must charge it alongside `group_publish::GROUP_PROTECTED_BYTES`
/// in `native::PROTECTED_BYTES`; zero in a default build.
pub(super) const GROUP_DISPATCH_PROTECTED_BYTES: usize = size_of::<GroupRegistry>()
    + size_of::<[Option<GroupTerminal>; GROUP_TERMINAL_HISTORY]>()
    + size_of::<usize>()
    + size_of::<Option<Released>>();

/// Owner-supplied registration input for one group action. The deterministic
/// controller's protected registration path supplies these from EL1 evidence;
/// this struct is never decoded from EL0 bytes.
pub(super) struct GroupRegistration<'a> {
    pub domain_id: u16,
    pub target: Identity,
    pub facts: GroupActionFacts,
    pub candidate_set_hash: [u8; 32],
    pub raw_fields: [Option<u64>; 7],
    pub ordinals: &'a [u16],
    pub payloads: &'a [&'a [u8]],
}

/// Protected EL1 registration of a whole group's facts and frozen candidate
/// evidence. All-or-nothing: a validation pass reads only, so any failure
/// leaves the previous registration exactly as it was; the write pass is
/// reached only after every entry validated. NOT an SVC entry — the caller
/// must already hold CPU0 foreground custody.
pub(super) fn register_group(entries: &[GroupRegistration<'_>]) -> Result<(), Error> {
    assert_eq!(cpu::slot(), 0);
    if entries.is_empty() {
        return Err(Error::Invalid);
    }
    if entries.len() > GROUP_REG_CAPACITY {
        return Err(Error::Exhausted);
    }
    // Validation pass: reads only.
    for (i, entry) in entries.iter().enumerate() {
        if entry.target.id == 0
            || !entry.target.valid()
            || entry.facts.family_id == 0
            || entry.facts.shard > 3
            || entry.candidate_set_hash == [0; 32]
            || entry.facts.reservation.id == 0
            || entry.facts.reservation.amount == 0
        {
            return Err(Error::Invalid);
        }
        if entries[..i]
            .iter()
            .any(|prev| prev.domain_id == entry.domain_id && prev.target == entry.target)
        {
            return Err(Error::Invalid);
        }
        if entry.ordinals.is_empty()
            || entry.ordinals.len() != entry.payloads.len()
            || entry.ordinals.len() > GROUP_CANDIDATES
        {
            return Err(Error::Exhausted);
        }
        for payload in entry.payloads {
            if payload.is_empty() || payload.len() > MAX_PAYLOAD_BYTES {
                return Err(Error::Invalid);
            }
            ActionV2::decode(entry.domain_id, 1, payload)?;
        }
    }
    // Write pass: reached only after the whole batch validated.
    // SAFETY: the assert above proves CPU0 foreground custody. Registration
    // is serialized on the CPU0 foreground; no IRQ handler, secondary CPU or
    // EL0 path references this table, and the bounded copies below perform no
    // I/O, no allocation and no re-entry.
    let registry = unsafe { &mut *addr_of_mut!(GROUP_REGISTRY) };
    registry.len = 0;
    for (i, entry) in entries.iter().enumerate() {
        let slot = &mut registry.entries[i];
        slot.domain_id = entry.domain_id;
        slot.target = entry.target;
        slot.facts = entry.facts;
        slot.candidate_set_hash = entry.candidate_set_hash;
        slot.raw_fields = entry.raw_fields;
        slot.candidate_len = entry.ordinals.len();
        slot.ordinals[..entry.ordinals.len()].copy_from_slice(entry.ordinals);
        for (j, payload) in entry.payloads.iter().enumerate() {
            slot.payload_lens[j] = payload.len();
            slot.payloads[j][..payload.len()].copy_from_slice(payload);
        }
        registry.len += 1;
    }
    Ok(())
}

/// Opt-in group publication dispatch entry (CI-004 a2).
///
/// ABI (same `Syscall::SubmitPlan` 0x41 shape the default path uses, already
/// bounded by `syscall_v3::decode_v3`): `args[0]` plan address, `args[1]` plan
/// length (64..=6464), `args[2]` decision sidecar array address, `args[3]`
/// action count (1..=16). Returns the group's global plan_version on success
/// (the default single-action path returns `()`); the coordinator maps the
/// error exactly as `dispatch` does for the default path.
///
/// Order: identity/epoch/format fences and the verified EL0 copies run under
/// `with_control`; the replay terminal lookup then answers an idempotent
/// retry BEFORE any PREPARE or gate work; only a genuinely new group enters
/// `publish_group_opt_in`. Every failure path drains the released batch
/// toward the authoritative refund gate.
pub(super) fn publish_group_dispatch(
    caller: &SignedCaller,
    selector: u64,
    args: [u64; 6],
) -> Result<u64, RpcError> {
    let wire_len = args[1] as usize;
    let count = args[3] as usize;
    let mut wire = [0u8; MAX_PLAN_BYTES];
    let mut sidecars = [[0u8; DECISION_BYTES]; MAX_ACTIONS];

    // Phase 1: identity / epoch / format fences and the verified copies,
    // under the CPU0 foreground serializer, exactly as the default publish.
    // The trusted context is derived ONLY from protected local state (setup,
    // checked sample, monotonic clock) — never from wire bytes.
    let (boot_epoch, controller_epoch) = with_control(|state| {
        let setup = state.setup.ok_or(RpcError::Again)?;
        let owners = state.owners.ok_or(RpcError::Again)?;
        if caller.member.actor != owners.publisher.holder || selector != owners.publisher.cap {
            return Err(RpcError::Auth);
        }
        if !signed_business::is_live_epoch(setup.boot_epoch) {
            return Err(RpcError::Again);
        }
        if wire_len < PLAN_HEADER_BYTES
            || wire_len > MAX_PLAN_BYTES
            || count == 0
            || count > MAX_ACTIONS
        {
            return Err(RpcError::Format);
        }
        for (address, dest) in [
            (args[0], &mut wire[..wire_len]),
            (args[2], sidecars[..count].as_flattened_mut()),
        ] {
            VerifiedSpan::verify_signed(caller, address, dest.len(), false)
                .and_then(|span| span.copy_in(dest))
                .map_err(|_| RpcError::Fault)?;
        }
        Ok((setup.boot_epoch, setup.controller_epoch))
    })?;

    // Phase 2: canonical decode and epoch/identity cross-checks. The gate
    // re-verifies every sidecar against the wire again inside publish_once.
    let decoded = PlanV2::decode(&wire[..wire_len]).map_err(rpc_error)?;
    if usize::from(decoded.header.action_count) != count || decoded.header.flags != 0 {
        return Err(RpcError::Format);
    }
    if decoded.header.controller_epoch != controller_epoch {
        return Err(RpcError::Stale);
    }
    let plan_digest = sha(&wire[..wire_len]);
    let decisions_digest = sha(sidecars[..count].as_flattened());
    let key = PlanKey {
        boot_epoch,
        controller_epoch,
        plan_seq: decoded.header.plan_seq,
    };

    // Group replay terminal history (§7.3): same key + same digests returns
    // the ORIGINAL plan_version with no side effect; a different digest under
    // the same key is Conflict. An evicted entry misses here and fail-closes
    // later inside publish_group_opt_in (ReplayNoEffect -> Conflict).
    // SAFETY: CPU0 foreground exclusive custody of this private ring (the
    // with_control assert above proved cpu::slot() == 0 for this dispatch).
    // No IRQ handler, secondary CPU or EL0 path references it; the shared
    // borrow is confined to this bounded read and ends before any write.
    let replay = {
        let history = unsafe { &*addr_of!(GROUP_TERMINAL) };
        history
            .iter()
            .flatten()
            .find(|t| t.key == key)
            .map(|t| (t.plan_digest, t.decisions_digest, t.plan_version))
    };
    if let Some((stored_plan, stored_decisions, version)) = replay {
        return if stored_plan == plan_digest && stored_decisions == decisions_digest {
            Ok(version)
        } else {
            Err(RpcError::Conflict)
        };
    }

    // Replay is resolved before requiring a new sample or borrowing a slot.
    let context = with_control(|state| {
        let setup = state.setup.ok_or(Error::NotReady)?;
        let sample = state.sample.ok_or(Error::NotReady)?;
        let context = sample.context(setup, now_ns());
        supply_group_registration(
            state,
            &decoded,
            &wire[..wire_len],
            &sidecars[..count],
            context,
        )?;
        Ok(context)
    })
    .map_err(rpc_error)?;
    // Facts supply: match each wire action to its PROTECTED registration by
    // domain + target identity + generation. The wire only selects; every
    // lock-selection fact is copied out of the protected table. An
    // unregistered target has no publication authority (fail-closed Auth).
    // SAFETY: CPU0 foreground exclusive custody, as above. This is a shared
    // borrow of a separate private static: `publish_group_opt_in` mutates
    // only NATIVE, the group root, the PREPARE ledger and the released cell,
    // never this registry, and registration is serialized on the same CPU0
    // foreground, so no mutable alias can exist for the whole dispatch.
    let registry = unsafe { &*addr_of!(GROUP_REGISTRY) };
    let mut slots = [0usize; MAX_ACTIONS];
    let mut facts = [EMPTY_FACTS; MAX_ACTIONS];
    let mut selected = [0u16; MAX_ACTIONS];
    for i in 0..count {
        let action = decoded.action(i).map_err(rpc_error)?;
        let record = DecisionRecordV3::decode(&sidecars[i]).map_err(rpc_error)?;
        if record.boot_epoch != boot_epoch
            || record.controller_epoch != controller_epoch
            || record.plan_seq != decoded.header.plan_seq
            || record.domain_id != action.domain_id
            || record.target_id != action.target_id
            || record.target_generation != action.target_generation
        {
            return Err(RpcError::Stale);
        }
        let slot = registry.entries[..registry.len]
            .iter()
            .position(|e| {
                e.domain_id == action.domain_id
                    && e.target.id == action.target_id
                    && e.target.generation == action.target_generation
            })
            .ok_or(RpcError::Auth)?;
        let entry = &registry.entries[slot];
        if usize::from(record.selected_index) >= entry.candidate_len {
            return Err(RpcError::Auth);
        }
        slots[i] = slot;
        facts[i] = entry.facts;
        selected[i] = record.selected_index;
    }

    // Build the frozen per-action evidence from the protected registration.
    // `action_payload` is the REGISTERED selection; the gate proves the wire
    // bytes and sidecars match it exactly (never the other way around).
    let mut refs = [[&[][..]; GROUP_CANDIDATES]; MAX_ACTIONS];
    let mut actions = [const {
        FrozenAction {
            domain_id: 0,
            target: Identity {
                id: 0,
                generation: 0,
            },
            candidate_set_hash: [0; 32],
            static_ordinals: &[],
            candidate_payloads: &[],
            raw_fields: [None; 7],
            action_payload: &[],
        }
    }; MAX_ACTIONS];
    for (i, payloads) in refs[..count].iter_mut().enumerate() {
        let entry = &registry.entries[slots[i]];
        for (j, payload) in payloads[..entry.candidate_len].iter_mut().enumerate() {
            *payload = &entry.payloads[j][..entry.payload_lens[j]];
        }
        actions[i] = FrozenAction {
            domain_id: entry.domain_id,
            target: entry.target,
            candidate_set_hash: entry.candidate_set_hash,
            static_ordinals: &entry.ordinals[..entry.candidate_len],
            candidate_payloads: &payloads[..entry.candidate_len],
            raw_fields: entry.raw_fields,
            action_payload: payloads[usize::from(selected[i])],
        };
    }

    let publication = GroupPublication {
        wire: &wire[..wire_len],
        sidecars: &sidecars[..count],
        actions: &actions[..count],
        facts: &facts[..count],
        context,
    };
    let result = group_publish::publish_group_opt_in(caller, selector, args, &publication);
    // Every outcome (success, refusal, UNKNOWN) drains the unused batch
    // toward the authoritative refund gate; committed / in-flight entries
    // were never released by the ledger and are not in this batch.
    drain_group_refund();
    // Return an unused attempt to the still-registered plan owner.
    consume_group_refund_authoritative();
    if let Ok(version) = result {
        record_group_terminal(key, plan_digest, decisions_digest, version);
    }
    result
}

/// Record an accepted group's terminal identity in the bounded ring.
fn record_group_terminal(
    key: PlanKey,
    plan_digest: [u8; 32],
    decisions_digest: [u8; 32],
    plan_version: u64,
) {
    // SAFETY: CPU0 foreground exclusive custody of this private ring (the
    // dispatch's with_control assert proved cpu::slot() == 0). No IRQ
    // handler, secondary CPU or EL0 path references it; this is a bounded
    // value store with no aliasing participant and no re-entry.
    unsafe {
        let next = &mut *addr_of_mut!(GROUP_TERMINAL_NEXT);
        let history = &mut *addr_of_mut!(GROUP_TERMINAL);
        history[*next] = Some(GroupTerminal {
            key,
            plan_digest,
            decisions_digest,
            plan_version,
        });
        *next = (*next + 1) % GROUP_TERMINAL_HISTORY;
    }
}

/// Transfer an unused PREPARE batch to its owner for acknowledgment.
/// An older unmatched batch keeps both handoff slots occupied until settled.
pub(super) fn drain_group_refund() {
    // SAFETY: CPU0 foreground exclusive custody of these private cells (the
    // dispatch's with_control assert proved cpu::slot() == 0; the coordinator
    // may also call this from the CPU0 reconciliation tick). No IRQ handler,
    // secondary CPU or EL0 path references them; each borrow is bounded and
    // the shared read ends before the mutable store.
    let pending = unsafe { &*addr_of!(GROUP_PENDING_REFUND) };
    if pending.is_some() {
        return;
    }
    let Some(released) = group_publish::take_released() else {
        return;
    };
    // SAFETY: CPU0 foreground custody, as above; a plain bounded value store
    // into a private cell with no EL0 alias and no aliasing participant.
    unsafe { *addr_of_mut!(GROUP_PENDING_REFUND) = Some(released) };
}

/// Authoritative-gate accessor for the retained unused batch. Taking it
/// transfers the refund obligation to the caller; only the real authoritative
/// ledger may convert it into returned capacity.
pub(super) fn take_pending_group_refund() -> Option<Released> {
    // SAFETY: CPU0 foreground exclusive custody of this private cell; a
    // bounded value move with no aliasing participant (see drain_group_refund).
    unsafe { addr_of_mut!(GROUP_PENDING_REFUND).replace(None) }
}

/// Resolve the authenticated policy against live EL1 owners and a physical slot.
pub(super) fn lookup_grant(
    state: &NativeControl,
    target: Target,
    action_kind: u16,
    shard: u16,
    units: u64,
    count: usize,
) -> Result<VerifiedGroupGrant, Error> {
    #[cfg(cyxia_group_grants)]
    {
        use cyxia_kernel_core::security::startup_catalog_v0199::group_grants::GroupGrantScope;
        let setup = state.setup.ok_or(Error::NotReady)?;
        let owners = state.owners.ok_or(Error::NotReady)?;
        let scope = GroupGrantScope {
            boot_epoch: setup.boot_epoch,
            controller_epoch: setup.controller_epoch,
            config_digest: setup.catalog_digest,
            controller: owners.controller.holder,
            publisher: owners.publisher.holder,
        };
        state
            .group_grants
            .as_ref()
            .ok_or(Error::Denied)?
            .lookup(scope, target, action_kind, shard, units, count)
            .map_err(super::capability_error)
    }
    #[cfg(not(cyxia_group_grants))]
    {
        let _ = (state, target, action_kind, shard, units, count);
        Err(Error::Denied)
    }
}

/// Refresh the table exclusively from the current publisher grant, exact held
/// plan row and owner-frozen candidates. A rejected refresh never authorizes
/// reading a table left by a previous request.
fn supply_group_registration(
    state: &NativeControl,
    plan: &PlanV2<'_>,
    wire: &[u8],
    sidecars: &[[u8; DECISION_BYTES]],
    context: TrustedRegistrationScope,
) -> Result<(), Error> {
    let (target, candidates, ordinary) =
        group_authority::preflight_group_registration(state, plan, sidecars, context)?;
    let retained = state.plan.as_ref().ok_or(Error::NotReady)?;
    let lease = retained.group_lease.as_ref().ok_or(Error::Denied)?;
    let [sidecar] = sidecars else {
        return Err(Error::NotReady);
    };
    if retained.wire.as_slice() != wire || retained.decision != *sidecar {
        return Err(Error::Denied);
    }
    let action = plan.action(0)?;
    let reservation = lease.reservation();
    let grant = lookup_grant(
        state,
        target,
        action.action_kind,
        lease.shard(),
        reservation.amount,
        sidecars.len(),
    )?;
    let binding = lease.binding();
    let owners = state.owners.ok_or(Error::NotReady)?;
    if binding.key != retained.key
        || binding.owner != target.owner
        || binding.target != target.object
        || binding.controller != owners.controller.holder
        || binding.holder != owners.publisher.holder
    {
        return Err(Error::Stale);
    }
    state
        .group_slot
        .validate_prepared(lease, binding, reservation)?;
    let view = candidates.view();
    let frozen = view.selected(action.candidate_index)?;
    register_group(&[GroupRegistration {
        domain_id: target.domain,
        target: target.object,
        facts: GroupActionFacts {
            shard: lease.shard(),
            root_change: true,
            family_id: grant.family_id(),
            reservation,
            ordinary_d01: Some(ordinary),
        },
        candidate_set_hash: frozen.candidate_set_hash,
        raw_fields: frozen.raw_fields,
        ordinals: frozen.static_ordinals,
        payloads: frozen.candidate_payloads,
    }])
}

/// A refused publication hands the unused attempt back to the same
/// controller registration. Its plan still owns the physical slot until
/// expiration or verified terminal settlement. An unmatched return stays
/// charged and fences a subsequent PREPARE.
pub(super) fn consume_group_refund_authoritative() {
    let Some(batch) = take_pending_group_refund() else {
        return;
    };
    let acknowledged = match batch.as_slice() {
        [] => true,
        [item] => with_control(|state| {
            let Some(plan) = &state.plan else {
                return false;
            };
            let Some(lease) = &plan.group_lease else {
                return false;
            };
            matches!(plan.stage, super::Stage::Prepared)
                && state
                    .group_slot
                    .validate_prepared(lease, lease.binding(), *item)
                    .is_ok()
        }),
        _ => false,
    };
    if !acknowledged {
        // SAFETY: same CPU0 serializer that took this exact batch above.
        unsafe { *addr_of_mut!(GROUP_PENDING_REFUND) = Some(batch) };
    }
}

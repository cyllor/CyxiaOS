//! F12 §7.5.3.1 / §7.3 — opt-in GROUP publication integration (aarch64).
//!
//! STRICTLY OPT-IN: compiled only with `v0301-sharded-tickets` AND
//! `cyxia_startup_catalog`. The default D01 single-action path
//! (`super::publish`) is neither modified, called nor shadowed here. The
//! coordinator owns the cfg-gated `mod` declaration, the opt-in dispatch
//! branch and the protected-pool charge; nothing here is reachable from a
//! default build.
//!
//! # What this file wires (CI-004 remaining task a2)
//! 1. Dispatch entry [`publish_group_dispatch`]: copies the ≤16-action plan
//!    and its decision sidecars from the SVC arguments through the same
//!    `copy_window::VerifiedSpan::verify_signed` + `copy_in` pattern the
//!    default `publish` uses, builds a [`GroupPublication`] and calls
//!    `group_publish::publish_group_opt_in`. Identity / selector / epoch
//!    checks match the default path exactly.
//! 2. [`GroupActionFacts`] supply: every lock-selection fact (capability
//!    family, owning shard, root-ledger change, authoritative PREPARE
//!    pre-debit) comes ONLY from the protected EL1 registration table
//!    [`register_group`]. The EL0 plan bytes merely SELECT which registered
//!    entry applies (domain + target identity + generation match); no wire
//!    byte can ever choose a lock, a shard or a reservation.
//! 3. [`drain_group_refund`]: consumes `group_publish::take_released()` and
//!    hands the unused batch toward the authoritative F→P / Ui→Pi return.
//!    PENDING WIRING: the real authoritative resource-ledger refund callback
//!    is not reachable in production today (the candidate `LocalQuota` /
//!    `GroupDelegation` ledgers are not instantiated in the kernel), so the
//!    batch is RETAINED, never dropped and never falsely refunded; see the
//!    explicit marker on [`drain_group_refund`].
//! 4. Group replay terminal history: a bounded fixed ring records every
//!    accepted group's (PlanKey, plan digest, decisions digest, plan_version).
//!    A replay with the same key AND the same digests idempotently returns
//!    the ORIGINAL plan_version (§7.3 replay discipline); a different digest
//!    under the same key is `Conflict`. This lets the gate's
//!    `ReplayNoEffect` outcome be answered honestly at the dispatch layer
//!    instead of the unconditional `Conflict` the scaffold must use when no
//!    history exists. If the bounded ring has evicted the entry, the
//!    dispatch lookup misses and `publish_group_opt_in` still fail-closes
//!    with `Conflict` — never a fabricated or borrowed version.
//!
//! # Custody and §7.5.5
//! All storage below is CPU0-foreground exclusive (the registered control
//! serializer), has no EL0 alias and is charged to the protected control
//! pool through [`GROUP_DISPATCH_PROTECTED_BYTES`], which the coordinator
//! must add alongside `group_publish::GROUP_PROTECTED_BYTES`. The group
//! visibility root stays the PRIVATE `group_publish` cell; the default
//! `policy_root` is never read or written here, so old and new paths never
//! dual-write one resource.
//!
//! # G1 status
//! Candidate implementation evidence only. G1 is NOT frozen and no runtime
//! PASS is claimed. [`GROUP_CANDIDATES`] is a documented engineering bound
//! of this opt-in registration (the general gate allows up to 32 candidates
//! per action); a combination needing more is refused at registration,
//! fail-closed. The single IRQ-off full ordered lock chain (a1), live
//! authority/occupation revalidation (a4) and measured IRQ-off proof (c3/G4)
//! remain separate pending work.

// Belt-and-braces opt-in: even if the coordinator mounts this module without
// both gates, the whole file stays inert in a default build.
#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

use super::super::super::signed_business;
use super::super::{RpcError, SignedCaller, VerifiedSpan, now_ns};
use super::group_publish::{self, GroupActionFacts, GroupPublication};
use super::{rpc_error, sha, with_control};
use core::{
    mem::size_of,
    ptr::{addr_of, addr_of_mut},
};
use cyxia_arch_aarch64::cpu;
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
/// all-or-nothing [`register_group`] call; never written from an SVC path.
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
    let mut decision_flat = [0u8; MAX_ACTIONS * DECISION_BYTES];
    let mut sidecars = [[0u8; DECISION_BYTES]; MAX_ACTIONS];

    // Phase 1: identity / epoch / format fences and the verified copies,
    // under the CPU0 foreground serializer, exactly as the default publish.
    // The trusted context is derived ONLY from protected local state (setup,
    // checked sample, monotonic clock) — never from wire bytes.
    let (boot_epoch, controller_epoch, context) = with_control(|state| {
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
            (args[2], &mut decision_flat[..count * DECISION_BYTES]),
        ] {
            VerifiedSpan::verify_signed(caller, address, dest.len(), false)
                .and_then(|span| span.copy_in(dest))
                .map_err(|_| RpcError::Fault)?;
        }
        // Incremental-merge base must be the bank's current version; the
        // checked protected sample supplies the global generations and the
        // snapshot sequence the gate will re-verify.
        let sample = state.sample.ok_or(RpcError::Again)?;
        if sample.base_version != state.desired.version() {
            return Err(RpcError::Stale);
        }
        let now = now_ns();
        let context = TrustedRegistrationScope {
            boot_epoch: setup.boot_epoch,
            controller_epoch: setup.controller_epoch,
            rules_generation: setup.rules.generation,
            rules_hash: setup.rules.digest(),
            base_plan_version: sample.base_version,
            ledger_generation: sample.observation.ledger_generation,
            core_generation: sample.observation.core_generation,
            snapshot_seq: sample.seq,
            sampled_ns: sample.at,
            now_ns: now,
        };
        Ok((setup.boot_epoch, setup.controller_epoch, context))
    })?;

    for (i, chunk) in decision_flat[..count * DECISION_BYTES]
        .chunks_exact(DECISION_BYTES)
        .enumerate()
    {
        sidecars[i].copy_from_slice(chunk);
    }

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
    let decisions_digest = sha(&decision_flat[..count * DECISION_BYTES]);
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

    // CI-004 a2: protected registration supply (opt-in 登记入口). Every
    // lock-selection fact comes ONLY from protected EL1 registration evidence,
    // never from EL0 plan bytes (the wire only SELECTS a registered entry).
    // The authoritative shard/family/reservation + frozen-candidate supply
    // awaits G1; until then this fail-closes and the registry stays empty, so
    // publication below remains fail-closed Auth (see supply_group_registration).
    let _ = supply_group_registration();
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
    let refs: [[&[u8]; GROUP_CANDIDATES]; MAX_ACTIONS] = core::array::from_fn(|i| {
        let entry = &registry.entries[slots[i]];
        core::array::from_fn(|j| &entry.payloads[j][..entry.payload_lens[j]])
    });
    let actions: [FrozenAction<'_>; MAX_ACTIONS] = core::array::from_fn(|i| {
        let entry = &registry.entries[slots[i]];
        FrozenAction {
            domain_id: entry.domain_id,
            target: entry.target,
            candidate_set_hash: entry.candidate_set_hash,
            static_ordinals: &entry.ordinals[..entry.candidate_len],
            candidate_payloads: &refs[i][..entry.candidate_len],
            raw_fields: entry.raw_fields,
            action_payload: refs[i][usize::from(selected[i])],
        }
    });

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
    // CI-004 a2: authoritative F→P / Ui→Pi refund read point. Consumes the
    // retained batch via `take_pending_group_refund`; the real credit return
    // awaits the G1 resource-ledger gate (see the PENDING marker on
    // `consume_group_refund_authoritative`). No refund is fabricated.
    consume_group_refund_authoritative();
    if let Ok(version) = result {
        record_group_terminal(key, plan_digest, decisions_digest, version);
        // CI-004 a2: opt-in apply/reconciliation metered read of the committed
        // group root. No opt-in apply turn exists yet (G1), so this protected
        // read entry is the reconciliation hook the apply path will consume.
        // The group already committed; the read-back never alters that outcome.
        let _ = reconcile_group_root(version);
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

/// Consume the retained unused reservations and hand them toward the
/// authoritative F→P / Ui→Pi return (§7.5.1.1 / §7.5.2).
///
/// PENDING WIRING (CI-004 a2, honest stub — DO NOT fake a refund):
/// the real authoritative resource-ledger refund callback is NOT reachable
/// in production today: the candidate `v0301_candidate::quota::{LocalQuota,
/// GroupDelegation}` ledgers that own `rollback` / F→P / Ui→Pi are not
/// instantiated anywhere in the kernel, and no production gate exposes a
/// credit-return entry. Until that gate is wired, this function takes the
/// released batch out of `group_publish` and RETAINS it in
/// `GROUP_PENDING_REFUND` for [`take_pending_group_refund`]; it performs NO
/// credit return and drops nothing (§7.2: unknown occupation keeps counting;
/// a lost refund batch would silently free capacity that was never proven
/// unused at the authoritative gate).
///
/// Single-slot retention mirrors the upstream `GROUP_RELEASED` scaffold: if
/// a previous batch is still pending, a new batch is NOT taken (it stays in
/// `GROUP_RELEASED`), so nothing is overwritten here. The authoritative gate
/// must drain promptly; the dispatch calls this after every publish outcome.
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
    // PENDING WIRING: replace this retain with the real authoritative
    // F→P / Ui→Pi return once the production resource-ledger gate exists.
    // Never synthesize a credit return here.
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

/// CI-004 a2 — protected registration supply entry (opt-in 登记入口).
///
/// Builds the protected EL1 registration entry and hands it to
/// [`register_group`]. Every lock-selection fact MUST come from protected
/// registration evidence, never from EL0 plan bytes (the wire only SELECTS a
/// registered entry). Invoked by the opt-in group dispatch as a protected
/// pre-step under CPU0 foreground custody; `register_group` re-asserts
/// `cpu::slot() == 0` and is all-or-nothing, so a refused supply leaves any
/// previous registration exactly as it was.
///
/// G1 PENDING (honest, NOT faked): the authoritative per-action fact source —
/// the shard ledger (`shard`), capability-family registry (`family_id`), the
/// root-ledger change flag and the authoritative PREPARE pre-debit
/// (`reservation`), plus the frozen candidate evidence (`candidate_set_hash`,
/// `ordinals`, `payloads`) — is NOT instantiated in the kernel today (the
/// `v0301_candidate::quota::{LocalQuota, GroupDelegation}` and shard ledgers
/// are G1 deliverables). This entry therefore supplies only the protected
/// target identity and fail-closes through `register_group`'s validation rather
/// than inventing a shard, family, reservation or candidate. No registration is
/// fabricated; publication stays fail-closed (Auth) until the authoritative
/// supply is wired at G1.
pub(super) fn supply_group_registration() -> Result<(), Error> {
    with_control(|state| {
        let Some(setup) = state.setup else {
            return Err(Error::NotReady);
        };
        // Protected identity only; the authoritative facts are G1-pending
        // (empty), so `register_group` refuses the incomplete entry fail-closed
        // instead of this module synthesizing registration authority.
        let entry = GroupRegistration {
            domain_id: setup.target.domain,
            target: setup.target.object,
            facts: EMPTY_FACTS,
            candidate_set_hash: [0; 32],
            raw_fields: [None; 7],
            ordinals: &[],
            payloads: &[],
        };
        register_group(&[entry])
    })
}

/// CI-004 a2 — authoritative F→P / Ui→Pi refund read point (§7.5.1.1 / §7.5.2).
///
/// Consumes the retained unused batch via [`take_pending_group_refund`],
/// transferring the refund obligation to the authoritative gate. Called by the
/// opt-in group dispatch after every publish outcome (after `drain_group_refund`
/// has moved `take_released` → `GROUP_PENDING_REFUND`).
///
/// G1 PENDING (honest stub — DO NOT fake a refund): the real authoritative
/// resource-ledger return (`v0301_candidate::quota::{LocalQuota, GroupDelegation}`
/// `rollback` / F→P / Ui→Pi) is NOT instantiated in the kernel, and no
/// production gate exposes a credit-return entry. Until that gate is wired,
/// this read point takes the batch and, because it cannot discharge the
/// obligation, RETAINS it (puts it back) — it performs NO credit return and
/// drops nothing non-empty (§7.2: unknown occupation keeps counting; a lost
/// batch would silently free capacity never proven unused at the authoritative
/// gate). An empty batch carries no obligation and is simply consumed.
pub(super) fn consume_group_refund_authoritative() {
    let Some(batch) = take_pending_group_refund() else {
        return;
    };
    if batch.is_empty() {
        return;
    }
    // G1 PENDING: replace this retain with the real authoritative F→P / Ui→Pi
    // return once the production resource-ledger gate exists. Never synthesize
    // a credit return here.
    // SAFETY: CPU0 foreground exclusive custody of this private cell (the
    // dispatch's with_control assert proved cpu::slot() == 0). No IRQ handler,
    // secondary CPU or EL0 path references it; a plain bounded value store with
    // no EL0 alias and no aliasing participant (see drain_group_refund).
    unsafe { *addr_of_mut!(GROUP_PENDING_REFUND) = Some(batch) };
}

/// CI-004 a2 — opt-in apply/reconciliation metered read of the group root.
///
/// There is no opt-in apply turn yet (the default D01 apply turn reads only
/// `policy_root`); this protected read entry is the reconciliation hook the
/// opt-in apply path will consume at G1. It calls [`group_publish::group_root`]
/// (a metered `policy_lock::copy` read) and NEVER reads the default D01 root, so
/// §7.5.5 dual write/read of one resource is impossible. The group has already
/// committed when this runs, so the read-back is reconciliation evidence and
/// does not alter the committed outcome.
fn reconcile_group_root(version: u64) -> Result<(), Error> {
    let root = group_publish::group_root()?;
    match root {
        Some(anchor) if anchor.version == version => Ok(()),
        _ => Err(Error::Stale),
    }
}

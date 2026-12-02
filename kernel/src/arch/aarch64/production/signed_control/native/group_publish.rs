//! F12 §7.5.3.1 — opt-in bounded atomic GROUP publication (aarch64 production).
//!
//! STRICTLY OPT-IN: compiled only with `v0301-sharded-tickets`. The default
//! D01 single-action path (`super::publish`) is neither modified, called nor
//! shadowed here. Mounting is one cfg-gated `mod` line plus an opt-in dispatch
//! branch owned by the coordinator; nothing here is reachable from a default
//! build.
//!
//! # Authority and §7.5.5 (no new/old dual write of one resource)
//! The authoritative desired state of a group is the EXISTING `DesiredBank`:
//! `publish_registered` stages all ≤16 actions and commits every slot only
//! after the last fallible preflight (`verify_all`) succeeds, with no fallible
//! work afterwards. This module is not a second resource authority — it runs
//! the candidate orchestrator *inside* that preflight and performs the metered
//! root swap there, exactly where the default path performs its own.
//!
//! The opt-in visibility root is a PRIVATE cell (`GROUP_POLICY_ROOT`), never
//! `NativeControl::policy_root`. The default D01 apply turn reads only
//! `policy_root`, so the two paths never write the same resource. They are
//! additionally mutually exclusive: a group publication is refused with
//! `E_BUSY` while any default D01 plan is retained (`state.plan`).
//!
//! # Real ordered short lock chain and IRQ-off metering (a1, single interval)
//! The chain head is the CPU0 foreground serializer (`with_control` asserts
//! `cpu::slot() == 0`), which already owns the registered gate and the desired
//! bank. The acceptance preflight derives the deduplicated ordered `LockSet`
//! (≤8 real locks) and registers each key's real lock in `chain_locks`. The
//! orchestrator's revalidate/commit then run inside ONE continuous IRQ-off
//! interval via `multi_lock_interval::run_interval`: DAIF is masked once, the
//! whole ordered chain is acquired in order, the work runs, the chain is
//! released in reverse, DAIF is restored once, and the physical counter meters
//! the shared 5μs acquisition / 45μs work / 50μs total budget, fail-closing new
//! admission on an overrun. No lock is ever force-released.
//!
//! The root read (revalidate) and root swap (commit) are DIRECT accesses under
//! that held chain — NOT nested `policy_lock::copy`/`replace` transfers, which
//! would each add a 9th lock (8 chain locks + POLICY_LOCK) and violate §3.2 ≤8.
//! Atomicity and metering of the root access are carried by the single interval.
//!
//! HONEST SCOPE: the whole revalidate+commit critical section is one IRQ-off
//! interval charged to the shared 45μs work budget by the real meter. The
//! orchestrator's ≤8-lock / budget preflight bounds the group's *derived lock
//! demand* before acceptance; the measured single-interval 45/5/50μs guarantee
//! is enforced by `run_interval`'s physical-counter metering, not by this file.
//!
//! # G1 status
//! Candidate implementation evidence only. G1 is NOT frozen and no runtime
//! PASS is claimed: `GROUP_OVERHEAD_NS`/`GROUP_WORK_NS` are the spec budget
//! ceilings used as the declared worst-path estimate, not a measured
//! guarantee (see `locks::preflight`). The measured IRQ-off proof must come
//! from the production meter on a real signed fixture.
//!
//! # Helper wiring (Lane 3/4/5, landed)
//! - `action_keys::derive_for_plan_action(action, shard, root_change, family_id)`
//!   derives one action's real lock keys. `shard`/`root_change`/`family_id` are
//!   REGISTRATION facts, deliberately not wire fields, so the owner supplies
//!   them through [`GroupActionFacts`]; no EL0 byte can select a lock.
//! - `dependency::{REGISTERED_EDGES, validate_edges}` is the fixed domain-edge
//!   registry. Edges are derived only for registered pairs whose BOTH domains
//!   appear in this group, then validated (this is what refuses a split D05
//!   atomic set). Each consumer's `Action::dependency` names the prerequisite
//!   action's target, as the orchestrator's fixed API requires.
//! - `reservation::Reservations` is the bounded PREPARE ledger. `prepare` is
//!   all-or-nothing; `release_unused` hands back ONLY prepared (never
//!   committed, never UNKNOWN in-flight) entries; `commit_all` marks success.
//!   The real F→P / Ui→Pi credit return stays with the authoritative gate:
//!   the released batch is retained in `GROUP_RELEASED` for it to consume.

// Belt-and-braces opt-in: even if the coordinator mounts this module without
// the feature gate, the whole file stays inert in a default build.
#![cfg(feature = "v0301-sharded-tickets")]

use super::super::super::signed_business;
use super::super::{RpcError, SignedCaller, recovery};
use super::{
    chain_locks, multi_lock_interval, native_caller, policy_lock, rpc_error, with_control,
};
use core::{
    mem::size_of,
    ptr::{addr_of, addr_of_mut},
};
use cyxia_arch_aarch64::cpu;
use cyxia_kernel_core::{
    control_plane::{
        Error,
        decision_record_v3::DECISION_BYTES,
        desired_plan_v0199::PublishedAction,
        plan_wire_v2::{MAX_ACTIONS, PlanV2},
        policy_lock_v0199::{ACQUISITION_BUDGET_NS, MAX_LOCKS_PER_IRQ_OFF, WORK_BUDGET_NS},
        registered_gate_v3::{FrozenAction, Publication, TrustedRegistrationScope},
        rule_profile_v2::Profile,
        svc_bridge_v3::{FrozenNativePlan, SvcV3Bridge},
    },
    v0301_candidate::{
        action_keys::{self, KeyList},
        dependency::{self, Edge},
        locks::LockSet,
        publish::{self, Action, Reject, Reservation},
        reservation::{self, Released, Reservations},
    },
};

/// Declared worst-path estimate for ONE continuous IRQ-off interval of this
/// path. These are the spec ceilings (5μs acquisition / 45μs work), NOT a
/// measured guarantee and NOT a G1 freeze: the real metered `run_interval`
/// single interval is the authority that fail-closes on an actual overrun. The
/// estimate only lets the orchestrator refuse an unsupported combination
/// before acceptance.
const GROUP_OVERHEAD_NS: u64 = ACQUISITION_BUDGET_NS;
const GROUP_WORK_NS: u64 = WORK_BUDGET_NS;

// The wire group bound and the orchestrator group bound must agree; a drift
// would silently truncate or overflow the fixed per-action arrays below.
const _: () = assert!(MAX_ACTIONS == publish::MAX_ACTIONS);

const EMPTY_RESERVATION: Reservation = Reservation {
    id: 0,
    kind: 0,
    amount: 0,
};

/// The opt-in group visibility root. Private to this module: the default D01
/// `policy_root` is a different cell, so §7.5.5 dual write is impossible.
/// It carries the group's anchor action, whose `version`/`plan_digest` are
/// shared by every action of the atomically committed group; the full group
/// remains authoritative in the `DesiredBank` slots.
///
/// Like `NATIVE`, this initialized kernel data segment storage has no EL0
/// alias and must be charged to the protected control pool.
static mut GROUP_POLICY_ROOT: Option<PublishedAction> = None;

/// CPU0-owned opt-in PREPARE ledger. Committed entries persist so an
/// old-generation request id keeps blocking reuse and stays occupied.
static mut GROUP_RESERVATIONS: Reservations = Reservations::new();

/// Unused reservations handed back by the ledger, retained for the
/// authoritative refund gate. Never refunded by this module itself.
static mut GROUP_RELEASED: Option<Released> = None;

/// Storage this opt-in path adds to the protected control pool. The
/// coordinator must charge it alongside `policy_lock::PROTECTED_BYTES`.
pub(super) const GROUP_PROTECTED_BYTES: usize = size_of::<Option<PublishedAction>>()
    + size_of::<Reservations>()
    + size_of::<Option<Released>>();

/// Owner-supplied registration facts for one action. These come from the
/// protected registration (capability family, owning shard, root-ledger
/// change and the authoritative PREPARE pre-debit), NEVER from plan bytes.
#[derive(Clone, Copy)]
pub(super) struct GroupActionFacts {
    pub shard: u16,
    pub root_change: bool,
    pub family_id: u64,
    pub reservation: Reservation,
}

/// One already-copied, already-frozen ≤16-action group plan. Every byte here
/// was verified and copied by the caller's `VerifiedSpan` path; this module
/// never trusts an EL0 pointer and performs no user-memory access.
pub(super) struct GroupPublication<'a> {
    pub wire: &'a [u8],
    pub sidecars: &'a [[u8; DECISION_BYTES]],
    pub actions: &'a [FrozenAction<'a>],
    pub facts: &'a [GroupActionFacts],
    pub context: TrustedRegistrationScope,
}

/// Opt-in atomic whole-group publication. Returns the new global plan_version.
///
/// Refusal ordering (no partial publication anywhere):
/// 1. identity / epoch / mutual exclusion / admission fences;
/// 2. all-or-nothing PREPARE, then the derived lock-set preflight (>8 real
///    locks or over budget → E_CAPACITY / E_BUDGET) BEFORE the registered gate
///    is entered, so an illegal combination never burns a registration and
///    never touches a root;
/// 3. inside the bank's last fallible preflight: in-lock revalidation, then
///    the metered atomic root swap. Any failure leaves the old root and the
///    old bank slots intact and refunds the unused prepared reservations.
pub(super) fn publish_group_opt_in(
    caller: &SignedCaller,
    selector: u64,
    args: [u64; 6],
    plan: &GroupPublication<'_>,
) -> Result<u64, RpcError> {
    with_control(|state| {
        let setup = state.setup.ok_or(RpcError::Again)?;
        let owners = state.owners.ok_or(RpcError::Again)?;
        if caller.member.actor != owners.publisher.holder || selector != owners.publisher.cap {
            return Err(RpcError::Auth);
        }
        if !signed_business::is_live_epoch(setup.boot_epoch) {
            return Err(RpcError::Again);
        }
        // Mutual exclusion with the default D01 path: one retained plan at a
        // time on this serializer, so old and new never publish concurrently.
        if state.plan.is_some() {
            return Err(RpcError::Busy);
        }
        let count = plan.sidecars.len();
        if count == 0
            || count > MAX_ACTIONS
            || plan.actions.len() != count
            || plan.facts.len() != count
        {
            return Err(RpcError::Format);
        }
        if args[1] != plan.wire.len() as u64 || args[3] != count as u64 {
            return Err(RpcError::Format);
        }
        // Audit backpressure and a latched metering fault fence publication.
        if recovery::audit_degraded() || policy_lock::admission_closed() {
            return Err(RpcError::Again);
        }
        if policy_lock::held() {
            return Err(RpcError::Busy);
        }
        let decoded = PlanV2::decode(plan.wire).map_err(rpc_error)?;
        if usize::from(decoded.header.action_count) != count {
            return Err(RpcError::Format);
        }
        if decoded.header.base_plan_version != state.desired.version()
            || plan.context.base_plan_version != state.desired.version()
        {
            return Err(RpcError::Stale);
        }

        // Derive keys, registered dependency edges and reservation items
        // outside every lock. Nothing here mutates a root or a bank slot.
        let inputs = build_inputs(&decoded, plan.facts, count)?;

        // PREPARE: all-or-nothing. A failing item registers nothing.
        with_ledger(|ledger| ledger.prepare(&inputs.items[..count])).map_err(rpc_error)?;

        let actions: [Action<'_>; MAX_ACTIONS] = core::array::from_fn(|i| Action {
            keys: inputs.lists[i]
                .as_ref()
                .map(|list| list.keys())
                .unwrap_or_default(),
            reservation: inputs.items[i],
            target: inputs.targets[i],
            target_generation: inputs.generations[i],
            dependency: inputs.deps[i],
        });
        let actions = &actions[..count];

        // Acceptance preflight BEFORE the gate: an unsupported combination is
        // refused with the old root preserved and zero orchestrator callbacks.
        // Capture the deduplicated ordered LockSet so the SAME set is acquired
        // by the single IRQ-off interval below (a1).
        let locks = match publish::group_lock_set(actions, GROUP_OVERHEAD_NS, GROUP_WORK_NS) {
            Ok(locks) => locks,
            Err(reject) => {
                release_unused();
                return Err(reject_rpc(reject));
            }
        };

        // Register every derived key's real lock before acquisition (登记制).
        // Structural gates (Root/Policy/Shard) are pre-registered and `register`
        // is idempotent; id-bearing family/object keys are appended here from
        // the protected registration facts, never from wire bytes. A malformed
        // key or a full registry fail-closes and refunds the still-unused batch.
        for action in actions {
            for &key in action.keys {
                if let Err(error) = chain_locks::register(key) {
                    release_unused();
                    return Err(rpc_error(error));
                }
            }
        }

        let rules = setup.rules;
        let frozen = FrozenNativePlan {
            bytes: plan.wire,
            sidecars: plan.sidecars,
            rules: &rules,
            actions: plan.actions,
            context: plan.context,
        };
        let mut bridge = SvcV3Bridge {
            gate: &mut state.gate,
            decision_endpoint_cap: owners.controller.cap,
            publisher_cap: owners.publisher.cap,
        };
        let base_version = state.desired.version();
        let mut rejected: Option<Reject> = None;
        let mut published: Option<u64> = None;
        let result = bridge.publish_plan(
            native_caller(caller, selector),
            args,
            plan.wire,
            plan.sidecars,
            &frozen,
            || {
                state
                    .desired
                    .publish_registered(
                        owners.publisher.holder,
                        cpu::slot(),
                        plan.wire,
                        plan.context,
                        |staged| {
                            // The immutable new group root was built by the
                            // bank outside every lock; `staged` is that root.
                            // a1: the orchestrator's revalidate/commit run inside
                            // ONE continuous IRQ-off interval holding the whole
                            // deduplicated ordered chain of ≤8 real locks
                            // (`run_interval` masks DAIF once, acquires in order,
                            // runs the work, releases in reverse, restores DAIF
                            // once, and meters the shared 5/45/50μs budget).
                            match multi_lock_interval::run_interval(&locks, || {
                                publish::publish_group(
                                    actions,
                                    base_version,
                                    GROUP_OVERHEAD_NS,
                                    GROUP_WORK_NS,
                                    |chain| {
                                        revalidate(
                                            chain,
                                            staged,
                                            &decoded,
                                            &inputs.items[..count],
                                            &rules,
                                            plan.context,
                                        )
                                    },
                                    |root| commit(root, staged),
                                    // The orchestrator hands back the group's
                                    // prepared items, but only the ledger knows
                                    // which are still unused: committed and
                                    // UNKNOWN in-flight entries must stay occupied.
                                    |_| release_unused(),
                                )
                                .map_err(|reject| {
                                    // Preserve the precise Capacity/Budget/etc.
                                    // verdict on the `rejected` side-channel; the
                                    // interval work itself only carries `Error`.
                                    rejected = Some(reject);
                                    reject_error(reject)
                                })
                            }) {
                                Ok(version) => {
                                    published = Some(version);
                                    Ok(())
                                }
                                // Either the orchestrator failed (its release
                                // callback already refunded; `rejected` is set)
                                // or the interval itself failed before/around the
                                // work (acquisition/metering; `rejected` is None).
                                // The outer match distinguishes the two via the
                                // `published`/`rejected` side-channels.
                                Err(error) => Err(error),
                            }
                        },
                    )
                    .map(|_| ())
            },
        );
        // The gate's custody rule applies unchanged: `publish_once` marks the
        // registration AdapterUnknown before the side-effecting callback, so a
        // failed adapter call is never reported as success and never retried
        // without independent reconciliation.
        match result {
            Ok(Publication::AdapterAccepted) => {
                let version = published.ok_or(RpcError::Io)?;
                // Success: prepared entries become committed and are never
                // refunded by `release_unused` again.
                with_ledger(|ledger| ledger.commit_all());
                Ok(version)
            }
            // Group replay reconciliation is not wired yet: this opt-in path
            // retains no group terminal history, so it cannot honestly produce
            // the replayed plan_version. Refuse rather than report a fresh
            // success or borrow a later group's version.
            Ok(Publication::ReplayNoEffect) => Err(RpcError::Conflict),
            Err(error) => {
                if published.is_some() {
                    // The orchestrator committed the root swap and the bank
                    // staged its slots, but the gate failed AFTER the callback
                    // (`publish_once` does a fallible `lookup_mut` once
                    // `native_accept` returns Ok). UNKNOWN terminal custody:
                    // the group may have committed, so its reservations are
                    // real occupation and must NEVER be refunded (F12 §7.2 /
                    // §7.5.3.1). Keep them committed and report UNKNOWN for
                    // independent reconciliation — not a fresh success, not a
                    // refund, and never a later group's version.
                    with_ledger(|ledger| ledger.commit_all());
                    Err(RpcError::Io)
                } else if let Some(reject) = rejected {
                    // The orchestrator ran and failed; its release callback
                    // already refunded the unused entries.
                    Err(reject_rpc(reject))
                } else {
                    // The gate refused before the orchestrator ran, so the
                    // prepared batch is still wholly unused.
                    release_unused();
                    Err(rpc_error(error))
                }
            }
        }
    })
}

/// Bounded per-action derivation results. Fixed arrays only: no allocation,
/// no heap, no lock acquisition. Slots at or beyond `count` stay empty and are
/// never handed to the orchestrator.
struct GroupInputs {
    lists: [Option<KeyList>; MAX_ACTIONS],
    targets: [u64; MAX_ACTIONS],
    generations: [u64; MAX_ACTIONS],
    domains: [u16; MAX_ACTIONS],
    deps: [Option<u64>; MAX_ACTIONS],
    items: [Reservation; MAX_ACTIONS],
}

/// Derive the ≤16 `Action` inputs from the decoded Plan v2 plus the owner's
/// registration facts, using the Lane 3/4/5 helpers.
fn build_inputs(
    decoded: &PlanV2<'_>,
    facts: &[GroupActionFacts],
    count: usize,
) -> Result<GroupInputs, RpcError> {
    let mut inputs = GroupInputs {
        lists: [None; MAX_ACTIONS],
        targets: [0; MAX_ACTIONS],
        generations: [0; MAX_ACTIONS],
        domains: [0; MAX_ACTIONS],
        deps: [None; MAX_ACTIONS],
        items: [EMPTY_RESERVATION; MAX_ACTIONS],
    };
    for i in 0..count {
        let action = decoded.action(i).map_err(rpc_error)?;
        let fact = facts[i];
        inputs.targets[i] = action.target_id;
        inputs.generations[i] = action.target_generation;
        inputs.domains[i] = action.domain_id;
        inputs.items[i] = fact.reservation;
        let list = action_keys::derive_for_plan_action(
            &action,
            fact.shard,
            fact.root_change,
            fact.family_id,
        )
        .map_err(rpc_error)?;
        if list.is_empty() {
            return Err(RpcError::Format);
        }
        inputs.lists[i] = Some(list);
    }

    // Registered fixed edges only, and only for pairs whose BOTH domains are
    // published in this same atomic group. `validate_edges` is what refuses a
    // split D05 linkage set, an unregistered edge, a duplicate or any D14 pair.
    let mut edges = [Edge {
        from_domain: 0,
        to_domain: 0,
    }; dependency::MAX_EDGES];
    let mut edge_len = 0;
    for &(from, to) in dependency::REGISTERED_EDGES.iter() {
        if target_of_domain(&inputs.domains[..count], &inputs.targets[..count], from).is_some()
            && target_of_domain(&inputs.domains[..count], &inputs.targets[..count], to).is_some()
        {
            edges[edge_len] = Edge {
                from_domain: from,
                to_domain: to,
            };
            edge_len += 1;
        }
    }
    dependency::validate_edges(&edges[..edge_len]).map_err(rpc_error)?;

    // The orchestrator's fixed `Action::dependency` can name only ONE
    // prerequisite target, so where a consumer has several registered
    // prerequisites (D04 from D03 AND D09) the first is named here for the
    // orchestrator's structural `check_dependencies` pass. That single name is
    // NOT the whole authorization: `revalidate` independently walks the full
    // `dependency::REGISTERED_EDGES` registry and requires EVERY registered
    // prerequisite of an in-group consumer to be co-published in this same
    // atomic group, so a multi-prerequisite set (D04's D03+D09) is never split.
    let mut deps = [None; MAX_ACTIONS];
    for (i, dep) in deps.iter_mut().enumerate().take(count) {
        *dep = edges[..edge_len]
            .iter()
            .find(|edge| edge.to_domain == inputs.domains[i])
            .and_then(|edge| {
                target_of_domain(
                    &inputs.domains[..count],
                    &inputs.targets[..count],
                    edge.from_domain,
                )
            });
    }
    inputs.deps = deps;
    Ok(inputs)
}

/// Target id of the first action of `domain` in this group, if present.
fn target_of_domain(domains: &[u16], targets: &[u64], domain: u16) -> Option<u64> {
    domains
        .iter()
        .zip(targets.iter())
        .find(|&(&d, _)| d == domain)
        .map(|(_, &t)| t)
}

/// In-lock revalidation under the real ordered short lock chain (§7.5.3.1).
/// Returns the opaque identifier of the immutable new root built outside the
/// locks (the group's shared global plan_version). Any failure keeps the old
/// root and refunds the unused prepared reservations via the orchestrator.
///
/// Live checks performed here on statically reachable protected state:
/// rules/mode, freshness/deadline, base_plan_version, object health AND
/// authoritative owner shape (holder/role/endpoint cap + epoch/plan binding),
/// the FULL registered fixed-dependency authorization (every prerequisite of
/// an in-group consumer co-published, with desired-version consistency and a
/// real non-zero pre-debit), and prepared-reservation liveness/amount equality.
///
/// G1 / signed-fixture pending (NOT faked here): the prerequisite's true
/// APPLIED terminal evidence, the semantic-value↔reservation-amount
/// ResourceSchema binding, and each relevant shard's RAW capacity conservation
/// (§7.5.1) all require authoritative ledger callbacks that the fixed
/// orchestrator signature does not carry. They are marked at their sites below
/// and must be wired before a G1 freeze; no capacity number is invented.
fn revalidate(
    locks: &LockSet,
    staged: &[Option<PublishedAction>],
    decoded: &PlanV2<'_>,
    items: &[Reservation],
    rules: &Profile<'static>,
    context: TrustedRegistrationScope,
) -> Result<u64, Reject> {
    if staged.is_empty() || staged.len() > MAX_ACTIONS || locks.keys().is_empty() {
        return Err(Reject::Invalid);
    }
    if locks.keys().len() > MAX_LOCKS_PER_IRQ_OFF {
        return Err(Reject::Capacity);
    }
    // Chain head: the whole ordered chain (including the Policy gate) is already
    // held by `run_interval` with IRQ masked for this entire revalidation, and
    // admission was checked before the interval. Read the old root directly
    // under that held chain — a nested `policy_lock::copy` would acquire a 9th
    // lock (8 chain locks + POLICY_LOCK), violating §3.2 ≤8, and is unnecessary:
    // the single interval already provides the mutual exclusion and metering.
    // SAFETY: CPU0 foreground is the sole owner of this private opt-in cell
    // (`with_control` asserted cpu::slot() == 0). `run_interval` holds the
    // ordered chain's Policy lock and masks IRQ for the whole read, so no IRQ
    // handler, secondary CPU or EL0 path can observe or race it. The default
    // D01 path reads a DIFFERENT cell (`state.policy_root`) and is mutually
    // exclusive (retained-plan / `held()` pre-checks), so §7.5.5 dual write is
    // impossible. The bounded `Option<PublishedAction>` copy is atomic under
    // the single IRQ-off interval.
    let _old_root = unsafe { *addr_of!(GROUP_POLICY_ROOT) };

    // rules / mode: the frozen local profile must still be the registered one,
    // and this candidate path is rule-only (no flags, no assisted/trial mode).
    if rules.generation != context.rules_generation || rules.digest() != context.rules_hash {
        return Err(Reject::Stale);
    }
    if decoded.header.flags != 0 {
        return Err(Reject::Invalid);
    }
    // base_plan_version: incremental merge base must be the version the bank
    // will check again itself; uninvolved objects keep config/desired/lease.
    if decoded.header.base_plan_version != context.base_plan_version {
        return Err(Reject::Stale);
    }
    // deadline: the sample must be fresh and every action still unexpired.
    if context.now_ns < context.sampled_ns || context.now_ns - context.sampled_ns >= 100_000_000 {
        return Err(Reject::Expired);
    }
    // The immutable new root: every action of the group carries the same
    // global version and the same complete plan digest.
    let first = staged[0].ok_or(Reject::Invalid)?;
    for (index, slot) in staged.iter().enumerate() {
        let action = slot.ok_or(Reject::Invalid)?;
        let wire = decoded.action(index).map_err(|_| Reject::Invalid)?;
        if wire.expires_local_ns <= context.now_ns {
            return Err(Reject::Expired);
        }
        // Object health: the bank's registered binding must still be active and
        // name exactly the registered target identity and generation. The
        // executor generation is the owner's, not the object's, and is already
        // bound by the bank's own slot registration.
        if !action.binding.active
            || action.binding.target.id != wire.target_id
            || action.binding.target.generation != wire.target_generation
        {
            return Err(Reject::Stale);
        }
        // Authoritative ownership (a4): beyond target identity/generation, the
        // staged binding must still be the registered owner of exactly this
        // wire domain, bound to the current protected boot/controller epoch and
        // plan sequence, and carry the owner shape its executor class requires
        // (mirrors the private `ExecutorBindingV1::valid`). D04 is the only
        // user-executor domain (role 12, valid holder + endpoint cap); every
        // other domain is a kernel executor (role 1, zero holder/cap). This
        // re-asserts registered ownership under the lock; the live
        // holder-vs-work-registry comparison stays the registration gate's
        // `verify_live`, not a second authority read here.
        if action.binding.domain != wire.domain_id
            || action.binding.executor_generation == 0
            || action.key.boot_epoch != context.boot_epoch
            || action.key.controller_epoch != context.controller_epoch
            || action.key.plan_seq != decoded.header.plan_seq
        {
            return Err(Reject::Stale);
        }
        let owner_shape_ok = if action.binding.domain == 4 {
            action.binding.role == 12
                && action.binding.holder.valid()
                && action.binding.endpoint_cap_id != 0
        } else {
            action.binding.role == 1
                && action.binding.holder.id == 0
                && action.binding.holder.generation == 0
                && action.binding.endpoint_cap_id == 0
        };
        if !owner_shape_ok {
            return Err(Reject::Stale);
        }
        // Atomic set: one version and one digest for the whole group, and no
        // duplicated target slot. (Per-shard RAW capacity is a separate G1
        // ledger check, marked below — it is NOT proven by this digest check.)
        if action.version != first.version || action.plan_digest != first.plan_digest {
            return Err(Reject::Conflict);
        }
        if staged[..index]
            .iter()
            .flatten()
            .any(|other| other.binding.target == action.binding.target)
        {
            return Err(Reject::Conflict);
        }
    }
    // Dependency authorization (c2 + a4): walk the FULL registered fixed-edge
    // registry, NOT the single `Action::dependency` name. For every consumer
    // action published in this group, EACH registered prerequisite domain must
    // itself be co-published in this same atomic group: D04 needs BOTH D03 and
    // D09, D08/D10 need D05, D01 needs D13. A multi-prerequisite set is never
    // split. The prerequisite's staged binding must be active, carry the group's
    // shared desired version, strictly supersede the executor-accepted version,
    // and hold a real non-zero pre-debit in this batch.
    for (index, slot) in staged.iter().enumerate() {
        let action = slot.ok_or(Reject::Invalid)?;
        let wire = decoded.action(index).map_err(|_| Reject::Invalid)?;
        for &(from_domain, to_domain) in dependency::REGISTERED_EDGES.iter() {
            if to_domain != wire.domain_id {
                continue;
            }
            // First staged action of the prerequisite domain (matches
            // `target_of_domain` / the orchestrator's single-name convention).
            let Some((prereq_index, prereq)) = staged.iter().enumerate().find_map(|(j, s)| {
                let a = (*s)?;
                (a.binding.domain == from_domain).then_some((j, a))
            }) else {
                // A registered prerequisite is absent from the group: split set.
                return Err(Reject::Conflict);
            };
            if prereq.binding.target.id == action.binding.target.id {
                return Err(Reject::Conflict);
            }
            // Desired-version consistency: the prerequisite moves atomically at
            // the group's shared version and must be active. `prior_target_version`
            // is the executor-ACCEPTED version (not proof of APPLIED effect); the
            // new desired must strictly supersede it, because a declared edge
            // means the prerequisite itself changes in this plan (§7.3).
            // G1 pending: the prerequisite's true APPLIED terminal evidence
            // (executor receipt / authoritative ledger) is not reachable from this
            // signature and is NOT faked by the accepted-version proxy below.
            if !prereq.binding.active
                || prereq.version != action.version
                || prereq.prior_target_version >= prereq.version
            {
                return Err(Reject::Conflict);
            }
            // Real occupancy (§7.3 依赖动作核验…真实占用): the prerequisite's own
            // PREPARE pre-debit in this batch must be a real non-zero demand. Its
            // Prepared liveness and exact amount equality are proven for every
            // group item (prerequisites included) in the ledger pass below.
            let prereq_item = items.get(prereq_index).ok_or(Reject::Invalid)?;
            if prereq_item.id == 0 || prereq_item.amount == 0 {
                return Err(Reject::Conflict);
            }
        }
    }
    // Prepared reservations / real occupancy (a4): every item of THIS group
    // (prerequisites included) must still be live, unused, and EXACTLY equal to
    // the owner's frozen per-action demand — `found == *item` proves the ledger
    // pre-debit matches the registered id, kind AND amount, so the reserved
    // amount is consistent with the action's declared demand. A committed or
    // UNKNOWN in-flight state of one of our own ids means this group is not the
    // one the PREPARE batch pre-debited for. Committed entries of earlier groups
    // persist and are deliberately not inspected here.
    //
    // G1 / fixture pending (NOT faked): binding the reservation amount/kind to
    // the action's SEMANTIC value (`staged.value: ActionV2`) requires the frozen
    // ResourceSchema, which does not exist yet; no value↔amount mapping is
    // invented here. The authoritative demand at this layer is the owner's
    // frozen registration fact, checked by exact equality above.
    with_ledger(|ledger| {
        for item in items {
            if item.id == 0 || item.amount == 0 {
                return Err(Reject::Conflict);
            }
            match ledger.find(item.id) {
                Some((found, state)) if found == *item && state == reservation::State::Prepared => {
                }
                _ => return Err(Reject::Conflict),
            }
        }
        Ok(())
    })?;
    // G1 / fixture pending (NOT faked): §7.5.3.1 requires revalidating each
    // relevant shard's RAW capacity (the §7.5.1 C_r / Q(g,q) conservation over
    // F/P/A/Q/X) under the ordered chain. That lives in the authoritative shard
    // ledgers, which the fixed orchestrator callback signature cannot reach from
    // here. It must be wired through a real shard-ledger callback before a G1
    // freeze; this module deliberately invents no capacity number and adds no
    // new unsafe access to fake one.
    Ok(first.version)
}

/// Atomic root swap under the single IRQ-off interval's held ordered chain
/// (`run_interval`). Runs only after revalidation succeeded; the bank commits
/// its slots immediately after this returns Ok, with no fallible work in
/// between. Atomicity and metering are carried by the interval, not a nested
/// `policy_lock` transfer (which would exceed the §3.2 ≤8-lock budget).
fn commit(root: u64, staged: &[Option<PublishedAction>]) -> Result<u64, Reject> {
    let anchor = staged
        .first()
        .and_then(|slot| *slot)
        .ok_or(Reject::Invalid)?;
    if anchor.version != root {
        return Err(Reject::Stale);
    }
    // Atomic root swap under the held chain. A nested `policy_lock::replace`
    // would acquire a 9th lock (8 chain locks + POLICY_LOCK), violating §3.2
    // ≤8; the single `run_interval` interval already carries the atomicity and
    // metering, so write the bounded root directly.
    // SAFETY: CPU0 foreground exclusive custody, as in `revalidate`.
    // `run_interval` holds the ordered chain's Policy lock and masks IRQ for
    // this entire write; no IRQ handler, secondary CPU or EL0 path references
    // this private cell. The default D01 path writes a DIFFERENT cell and is
    // mutually exclusive, so §7.5.5 dual write is impossible. The bounded
    // `Option<PublishedAction>` (≤256B) store is atomic under the single
    // IRQ-off interval; on any earlier failure nothing was stored and the old
    // root is kept.
    unsafe { *addr_of_mut!(GROUP_POLICY_ROOT) = Some(anchor) };
    // A completed swap keeps its status even when the interval meter latched a
    // fault; `multi_lock_interval::admission_closed` fences the NEXT publication,
    // exactly as the default path does. The group is atomic either way: the bank
    // commits all slots.
    Ok(anchor.version)
}

/// CPU0-exclusive access to the private opt-in PREPARE ledger.
///
/// # Safety contract (upheld by every caller)
/// Must run under `with_control`, which asserts `cpu::slot() == 0`. No IRQ
/// handler, secondary CPU or EL0 path references this ledger, and the closure
/// performs no I/O, no allocation and no re-entry into this module.
fn with_ledger<T>(f: impl FnOnce(&mut Reservations) -> T) -> T {
    // SAFETY: the caller holds CPU0 foreground custody as documented above.
    f(unsafe { &mut *addr_of_mut!(GROUP_RESERVATIONS) })
}

/// Failure path: hand back ONLY the unused prepared reservations and retain
/// them for the authoritative refund gate. Committed and UNKNOWN in-flight
/// entries stay occupied and are never included (§7.5.2).
fn release_unused() {
    let released = with_ledger(|ledger| ledger.release_unused());
    // SAFETY: CPU0 foreground custody, as in `with_ledger`. This is a plain
    // bounded value store into a private cell with no EL0 alias.
    unsafe { *addr_of_mut!(GROUP_RELEASED) = Some(released) };
}

/// Consume the retained unused reservations for the authoritative refund.
/// The real F→P / Ui→Pi credit return belongs to that gate, not here.
pub(super) fn take_released() -> Option<Released> {
    // SAFETY: CPU0 foreground custody of this private cell; `replace` is a
    // bounded value move with no aliasing participant.
    unsafe { addr_of_mut!(GROUP_RELEASED).replace(None) }
}

/// Precise ABI rejection. `Reject::Capacity` and `Reject::Budget` must stay
/// distinguishable (E_CAPACITY / E_BUDGET), which `rpc_error` cannot express
/// because `control_plane::Error` collapses both into `Exhausted`.
fn reject_rpc(reject: Reject) -> RpcError {
    match reject {
        Reject::Capacity => RpcError::Capacity,
        Reject::Budget => RpcError::Budget,
        Reject::Stale => RpcError::Stale,
        Reject::Conflict => RpcError::Conflict,
        Reject::Busy => RpcError::Busy,
        Reject::Expired => RpcError::Expired,
        Reject::Invalid => RpcError::Format,
    }
}

/// Bank-facing collapse. The precise verdict is carried separately by
/// `rejected` so the caller still sees E_CAPACITY vs E_BUDGET.
fn reject_error(reject: Reject) -> Error {
    match reject {
        Reject::Capacity | Reject::Budget => Error::Exhausted,
        Reject::Stale => Error::Stale,
        Reject::Busy => Error::Busy,
        Reject::Expired => Error::Expired,
        Reject::Invalid => Error::Invalid,
        Reject::Conflict => Error::Denied,
    }
}

/// Metered read of the opt-in group visibility root, for the opt-in apply /
/// reconciliation path. Never reads the default D01 `policy_root`.
pub(super) fn group_root() -> Result<Option<PublishedAction>, Error> {
    // SAFETY: CPU0 foreground exclusive custody of this private cell; the
    // reference is confined to the bounded IRQ-masked transfer.
    policy_lock::copy(unsafe { &*addr_of!(GROUP_POLICY_ROOT) })
}

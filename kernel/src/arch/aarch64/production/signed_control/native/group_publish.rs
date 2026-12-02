//! F12 §7.5.3.1 bounded atomic group publication on CPU0.
//!
//! A signed D01 publication reference occupies the controller's real plan
//! slot. After checking the retained bytes and the gate's frozen evidence,
//! PREPARE records the exact debit and the native owner stages its desired bank.
//! Under one ordered lock chain the owner verifies the lease, registered
//! dependencies, root version and exclusive deadline, then swaps the group
//! root. The native executor reads that root and settles the lease on receipt.
//! The physical counter meter enforces the IRQ-off budget for this interval.

#![cfg(feature = "v0301-sharded-tickets")]

use super::super::super::signed_business;
use super::super::{RpcError, SignedCaller, recovery};
use super::{
    MAX_AGE_NS, chain_locks, multi_lock_interval, native_caller, policy_lock, rpc_error,
    with_control,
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
    pub ordinary_d01: Option<super::super::super::signed_d01::OrdinaryD01>,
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
        // Only the plan registered and charged to this exact CPU0 grant may
        // publish through the group root. The ordinary policy root stays separate.
        let retained = state.plan.as_mut().ok_or(RpcError::Again)?;
        let lease = retained.group_lease.as_mut().ok_or(RpcError::Auth)?;
        if !matches!(retained.stage, super::Stage::Prepared) {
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
        let [registered_fact] = plan.facts else {
            return Err(RpcError::Again);
        };
        let lease_binding = lease.binding();
        if retained.wire.as_slice() != plan.wire
            || plan.sidecars != [retained.decision]
            || lease_binding.key != retained.key
            || lease_binding.holder != caller.member.actor
        {
            return Err(RpcError::Conflict);
        }
        let debit = registered_fact.reservation;
        state
            .group_slot
            .validate_prepared(lease, lease_binding, debit)
            .map_err(rpc_error)?;
        // Audit backpressure and a latched metering fault fence publication.
        if recovery::audit_degraded() || super::irq_budget_closed() {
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
        if !state
            .gate
            .check_rule_only_publication(
                caller.member.actor,
                &decoded,
                plan.sidecars,
                &setup.rules,
                plan.actions,
                plan.context,
            )
            .map_err(rpc_error)?
        {
            // The dispatch ring already handles byte-identical terminal replays.
            return Err(RpcError::Conflict);
        }

        // Derive keys, registered dependency edges and reservation items
        // outside every lock. Nothing here mutates a root or a bank slot.
        let inputs = build_inputs(&decoded, plan.facts, count)?;
        let sample_deadline = plan
            .context
            .sampled_ns
            .checked_add(MAX_AGE_NS)
            .ok_or(RpcError::Stale)?;
        let window = publish::CommitWindow::from_ns(
            plan.context.now_ns,
            inputs.deadline.min(sample_deadline),
            cyxia_arch_aarch64::timer::frequency(),
        )
        .map_err(reject_rpc)?;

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
        let locks = publish::preflight_group(actions, GROUP_OVERHEAD_NS, GROUP_WORK_NS)
            .map_err(reject_rpc)?;
        // CPU0 alone owns the refund handoff. Preserve any outstanding batch
        // until its owner acknowledges it, before taking on another obligation.
        if super::group_dispatch::refund_pending() {
            return Err(RpcError::Busy);
        }

        let bound_locks = chain_locks::resolve(&locks).map_err(rpc_error)?;
        with_ledger(|ledger| ledger.prepare(&inputs.items[..count])).map_err(rpc_error)?;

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
        let mut rejected: Option<Reject> = None;
        let mut published: Option<u64> = None;
        let mut entered_owner = false;
        let result = bridge.publish_plan(
            native_caller(caller, selector),
            args,
            plan.wire,
            plan.sidecars,
            &frozen,
            || {
                entered_owner = true;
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
                            match multi_lock_interval::run_interval(&bound_locks, || {
                                state
                                    .group_slot
                                    .validate_prepared(lease, lease_binding, debit)?;
                                revalidate(&locks, staged, &decoded, &inputs, &rules, plan.context)
                                    .and_then(|root| {
                                        // Re-read the clock at the visibility boundary, after
                                        // all lock acquisition and owner checks have finished.
                                        window.check(multi_lock_interval::ordered_ticks())?;
                                        commit(root, staged)
                                    })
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
                // Both the gate and the bank confirmed the same swap. Keep
                // custody until the native executor's verified terminal receipt.
                retained.stage = super::Stage::Unknown;
                state
                    .group_slot
                    .mark_unknown(lease, lease_binding, debit)
                    .map_err(rpc_error)?;
                // From this point the publication may have taken effect. A
                // failed proof keeps the debit occupied for reconciliation.
                with_ledger(|ledger| ledger.commit_all());
                state
                    .group_slot
                    .commit_after_proof(lease, lease_binding, debit, version, || {
                        if state.desired.version() == version {
                            Ok(())
                        } else {
                            Err(Error::Stale)
                        }
                    })
                    .map_err(rpc_error)?;
                retained.stage = super::Stage::Published;
                Ok(version)
            }
            // An exact replay still in dispatch history returned before PREPARE.
            // After eviction the gate alone cannot recover the original version.
            Ok(Publication::ReplayNoEffect) => {
                release_unused();
                Err(RpcError::Conflict)
            }
            Err(error) => {
                if entered_owner {
                    // publish_once has moved the gate to AdapterUnknown.
                    // Its slot and reference remain occupied until reconciliation.
                    retained.stage = super::Stage::Unknown;
                    state
                        .group_slot
                        .mark_unknown(lease, lease_binding, debit)
                        .map_err(rpc_error)?;
                    with_ledger(|ledger| ledger.mark_inflight(debit.id)).map_err(rpc_error)?;
                } else {
                    release_unused();
                }
                if published.is_some() {
                    Err(RpcError::Io)
                } else {
                    Err(rejected.map(reject_rpc).unwrap_or_else(|| rpc_error(error)))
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
    deadline: u64,
    ordinary: [Option<super::super::super::signed_d01::OrdinaryD01>; MAX_ACTIONS],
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
        deadline: decoded.header.active_until_local_ns,
        ordinary: [None; MAX_ACTIONS],
    };
    for i in 0..count {
        let action = decoded.action(i).map_err(rpc_error)?;
        let fact = facts[i];
        inputs.targets[i] = action.target_id;
        inputs.generations[i] = action.target_generation;
        inputs.domains[i] = action.domain_id;
        inputs.items[i] = fact.reservation;
        inputs.ordinary[i] = fact.ordinary_d01;
        inputs.deadline = inputs.deadline.min(action.expires_local_ns);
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
            .find(|edge| {
                edge.to_domain == inputs.domains[i]
                    && !(edge.from_domain == 13
                        && edge.to_domain == 1
                        && inputs.ordinary[i].is_some())
            })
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
/// The caller checks the live plan slot under this same chain, then takes the
/// final time sample immediately before the visibility root changes.
fn revalidate(
    locks: &LockSet,
    staged: &[Option<PublishedAction>],
    decoded: &PlanV2<'_>,
    inputs: &GroupInputs,
    rules: &Profile<'static>,
    context: TrustedRegistrationScope,
) -> Result<u64, Reject> {
    if staged.is_empty() || staged.len() > MAX_ACTIONS || locks.keys().is_empty() {
        return Err(Reject::Invalid);
    }
    if locks.keys().len() > MAX_LOCKS_PER_IRQ_OFF {
        return Err(Reject::Capacity);
    }
    // SAFETY: CPU0 holds the Policy lock of the ordered chain; it is the
    // sole writer. The first publication has an empty root and base zero.
    let old_version = unsafe {
        (&*addr_of!(GROUP_POLICY_ROOT))
            .as_ref()
            .map_or(0, |root| root.version)
    };
    if old_version != context.base_plan_version {
        return Err(Reject::Stale);
    }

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
    let items = &inputs.items[..staged.len()];
    if context.now_ns < context.sampled_ns {
        return Err(Reject::Expired);
    }
    // The immutable new root: every action of the group carries the same
    // global version and the same complete plan digest.
    let first = staged[0].ok_or(Reject::Invalid)?;
    for (index, slot) in staged.iter().enumerate() {
        let action = slot.ok_or(Reject::Invalid)?;
        // Object health: the bank's registered binding must still be active and
        // name exactly the registered target identity and generation. The
        // executor generation is the owner's, not the object's, and is already
        // bound by the bank's own slot registration.
        if !action.binding.active
            || action.binding.target.id != inputs.targets[index]
            || action.binding.target.generation != inputs.generations[index]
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
        if action.binding.domain != inputs.domains[index]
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
    // D09, D08/D10 need D05, and optional D01 work needs D13. A multi-prerequisite set is never
    // split. The prerequisite's staged binding must be active, carry the group's
    // shared desired version, strictly supersede the executor-accepted version,
    // and hold a real non-zero pre-debit in this batch.
    for (index, slot) in staged.iter().enumerate() {
        let action = slot.ok_or(Reject::Invalid)?;
        for &(from_domain, to_domain) in dependency::REGISTERED_EDGES.iter() {
            if to_domain != action.binding.domain {
                continue;
            }
            // D13 is the cap for explicitly OPTIONAL work. The signed scheduler
            // owner marked this exact boot-admitted ordinary group at creation.
            if (from_domain, to_domain) == (13, 1)
                && inputs.ordinary[index]
                    .is_some_and(|ordinary| ordinary.matches(action.binding.target))
            {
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
    // A signed native D01 debit is one publication reference in the CPU0
    // plan slot. Each additional resource kind needs its own live owner.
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

/// Called only after the registered gate and DesiredBank confirm the terminal receipt.
pub(super) fn retire_committed(item: Reservation) -> Result<(), Error> {
    with_ledger(|ledger| ledger.retire_committed(item))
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

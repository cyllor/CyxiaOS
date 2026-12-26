//! CPU0 serializes the registered transaction and its signed D01 or D02 view.
//! The native business scheduler owns observations and policy effects.

#[path = "native/apply.rs"]
mod apply;
#[path = "native/observation.rs"]
mod observation;
use observation::Observation;
#[path = "native/policy_lock.rs"]
mod policy_lock;

#[cfg(cyxia_business_task_services)]
use super::super::signed_d02;
use super::super::{
    signed_business,
    signed_d01::{self, D01Observation},
};
use super::{
    Caller, CopiedRequest, HEADER_BYTES, MAX_WAIT_NS, NativeRole, Op, PublisherReply, Role,
    RpcError, SNAPSHOT, SignedCaller, State, Syscall, VerifiedSpan, authorized, now_ns, recovery,
    requires_deterministic_control, with_rpc,
};
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, Ordering};
use cyxia_arch_aarch64::cpu;
use cyxia_control_model::native_v0199::{MAX_AGE_NS, SnapshotWire};
#[cfg(feature = "v040-cap-validate-native-gate-trial")]
use cyxia_kernel_core::security::{
    cap_record_v3::Label,
    cap_validate_bridge_v040::{BridgeDenial, NativeViewCandidateGate},
};
use cyxia_kernel_core::{
    control_plane::{
        Error, Identity,
        action_schema_v2::ActionV2,
        apply_report_v1::{
            APPLY_HEADER_BYTES, ApplyReportV1, ExecutorBindingV1, PlanKey, PlanQueryReplyV3,
        },
        apply_work_v1::WorkFrame,
        candidate_registry_v0199::{CatalogEntry, FrozenCandidates, PreparedCandidates},
        decision_record_v3::{DECISION_BYTES, DecisionRecordV3, DecisionSource},
        desired_plan_v0199::{DesiredBank, PublishedAction},
        plan_wire_v2::{
            PLAN_HEADER_BYTES, POLICY_ENVELOPE_BYTES, PlanHeaderV2, PolicyActionV2,
            encode_single_action_validated,
        },
        policy_lock_v0199::root::LOCK_COPY_BYTES,
        registered_gate_v3::{
            Publication, RegisteredDecisionGate, TERMINAL_HISTORY, TrustedRegistrationScope,
        },
        role_budget_v0199::WINDOW_NS,
        role_manifest_v0199::{AUDIT_READ, ROLE_COUNT, SnapshotView},
        rule_profile_v2::Profile,
        snapshot_store_v3::{PreparedSnapshot, SnapshotStore, Target, ViewGrant},
        svc_bridge_v3::{
            FrozenNativePlan, SvcV3Bridge, VerifiedNativeCaller, copy_frozen_decision_reply,
            freeze_copied_decision_rpc, read_copied_decision_rpc,
        },
    },
    security::{
        Error as SecurityError,
        cap_record_v3::{CapRecordV3, SNAPSHOT_READ},
        startup_catalog_v0199::role_services::RoleServices,
        syscall_v3::ABI_VERSION,
    },
};
use sha2::{Digest, Sha256};

const PLAN_BYTES: usize = PLAN_HEADER_BYTES + POLICY_ENVELOPE_BYTES + 4;
const REPORT_BYTES: usize = APPLY_HEADER_BYTES + 2;
const APPLY_DEADLINE_NS: u64 = 50_000_000;
const LEASE_NS: u64 = 10_000_000_000;
const _: () = assert!(core::mem::size_of::<Option<PublishedAction>>() <= LOCK_COPY_BYTES);
const NO_HOLDER: Identity = Identity {
    id: 0,
    generation: 0,
};

#[derive(Clone, Copy)]
struct Setup {
    boot_epoch: u64,
    controller_epoch: u64,
    target: Target,
    rules: Profile<'static>,
    catalog_digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct Owners {
    controller: Caller,
    publisher: Caller,
    supervisor: Caller,
}

#[derive(Clone, Copy)]
struct Sample {
    seq: u64,
    at: u64,
    base_version: u64,
    observation: Observation,
}

struct PreparedSample {
    stage: PreparedSampleStage,
    observation: Observation,
    controller_epoch: u64,
    base_version: u64,
    weight_hold: bool,
}

enum PreparedSampleStage {
    Captured(PreparedSnapshot),
    Derived(PreparedCandidates),
}

enum Stage {
    Prepared,
    Unknown,
    Published,
    Applying(WorkFrame),
    Cancelled([u8; REPORT_BYTES]),
}

struct Plan {
    wire: [u8; PLAN_BYTES],
    decision: [u8; DECISION_BYTES],
    key: PlanKey,
    decision_seq: u64,
    sampled_ns: u64,
    expires_ns: u64,
    prior_action: ActionV2,
    stage: Stage,
}

#[derive(Clone, Copy)]
struct Terminal {
    key: PlanKey,
    decision_seq: u64,
    plan_digest: [u8; 32],
    decision_digest: [u8; 32],
    report: [u8; REPORT_BYTES],
}

struct NativeControl {
    setup: Option<Setup>,
    owners: Option<Owners>,
    startup_publisher: bool,
    startup_decision: Option<u64>,
    supervisor_closed: bool,
    views: [Option<CapRecordV3>; ROLE_COUNT],
    /// Default-enabled F13 candidate (catalog signed builds only): per-view
    /// root watermark owned beside the native snapshot-view row. Single-owner
    /// CPU0 candidate state, not durable or cross-CPU linearized.
    #[cfg(feature = "v040-cap-validate-native-gate-trial")]
    view_gates: [Option<NativeViewCandidateGate>; ROLE_COUNT],
    snapshots: SnapshotStore,
    desired: DesiredBank,
    policy_root: Option<PublishedAction>,
    gate: RegisteredDecisionGate<'static>,
    sample: Option<Sample>,
    sample_candidates: Option<FrozenCandidates>,
    prepared_sample: Option<PreparedSample>,
    plan: Option<Plan>,
    terminal: [Option<Terminal>; TERMINAL_HISTORY],
    next_terminal: usize,
    last_weight_change_ns: Option<u64>,
}

impl NativeControl {
    // The sole writer in apply.rs appends from slot zero and overwrites
    // in place on wrap. There is never a gap before a retained terminal.
    fn terminal_history(&self) -> impl Iterator<Item = &Terminal> {
        self.terminal.iter().map_while(Option::as_ref)
    }

    const fn empty() -> Self {
        Self {
            setup: None,
            owners: None,
            startup_publisher: false,
            startup_decision: None,
            supervisor_closed: false,
            views: [None; ROLE_COUNT],
            #[cfg(feature = "v040-cap-validate-native-gate-trial")]
            view_gates: [None; ROLE_COUNT],
            snapshots: SnapshotStore::empty(),
            desired: DesiredBank::empty(),
            policy_root: None,
            gate: RegisteredDecisionGate::unbound(),
            sample: None,
            sample_candidates: None,
            prepared_sample: None,
            plan: None,
            terminal: [None; TERMINAL_HISTORY],
            next_terminal: 0,
            last_weight_change_ns: None,
        }
    }
}

pub(super) const PROTECTED_BYTES: usize =
    core::mem::size_of::<NativeControl>() + policy_lock::PROTECTED_BYTES;

// The initialized kernel data segment contains the table enum sentinels.
// This storage has no EL0 alias and is charged to the control pool above.
static mut NATIVE: NativeControl = NativeControl::empty();
static PUBLICATIONS_FENCED: AtomicBool = AtomicBool::new(false);

pub(crate) fn publications_fenced() -> bool {
    PUBLICATIONS_FENCED.load(Ordering::Acquire)
}

fn with_control<T>(f: impl FnOnce(&mut NativeControl) -> T) -> T {
    assert_eq!(cpu::slot(), 0);
    // SAFETY: startup, foreground coordination and stopped-role SVC handling
    // are serialized on CPU0. None of these calls enters EL0 or calls back into
    // this module, and the IRQ and business CPU paths never access NATIVE.
    f(unsafe { &mut *addr_of_mut!(NATIVE) })
}

fn binding(target: Target) -> ExecutorBindingV1 {
    ExecutorBindingV1 {
        domain: target.domain,
        role: 1,
        active: true,
        target: target.object,
        executor_generation: target.owner.generation,
        holder: NO_HOLDER,
        endpoint_cap_id: 0,
    }
}

fn snapshot_view(role: Role) -> Option<(SnapshotView, u16)> {
    Some(match role {
        Role::Operations => (SnapshotView::Operations, 0x0f7f),
        Role::Security => (SnapshotView::RedactedSecurity, 0x0040),
        Role::DeterministicController => (SnapshotView::ControllerRawEvidence, 0x0f7f),
        _ => return None,
    })
}

fn snapshot_grant(member: NativeRole, selector: u64, target: Target) -> Result<ViewGrant, Error> {
    let (view, allowed_fields) = snapshot_view(member.role).ok_or(Error::Denied)?;
    Ok(ViewGrant {
        cap: selector,
        holder: member.actor,
        endpoint: selector,
        view,
        selector: target.object.id,
        domain: target.domain,
        target: target.object,
        allowed_fields,
    })
}

#[cfg(feature = "v040-cap-validate-native-gate-trial")]
fn snapshot_label(role: Role) -> Option<Label> {
    Some(match role {
        Role::Operations => Label::OperationsView,
        Role::Security => Label::SecurityView,
        Role::DeterministicController => Label::ControllerView,
        _ => return None,
    })
}

impl NativeControl {
    fn bind_view(
        &mut self,
        index: usize,
        member: NativeRole,
        caps: u64,
        selector: u64,
        boot_epoch: u64,
        target: Target,
    ) -> Result<(), Error> {
        if caps & SNAPSHOT == 0 {
            return Ok(());
        }
        // Existing optional-source grants were provisioned for the original
        // group. A scoped rule cannot silently redirect those snapshots.
        if target != signed_d01::default_target(boot_epoch)
            && member.role != Role::DeterministicController
        {
            return Err(Error::Denied);
        }
        let grant = snapshot_grant(member, selector, target)?;
        let cap = CapRecordV3 {
            cap_id: selector,
            holder: member.actor,
            target: target.object,
            parent_cap_id: 0,
            parent_generation: 0,
            deny_generation: 0,
            rights: SNAPSHOT_READ,
            object_kind: 12,
            state: 1,
            depth: 0,
            source_role: u32::from(member.role.id()),
            owner_group: u32::MAX,
            record_generation: boot_epoch,
        };
        if let Some(bound) = self.views[index] {
            // A retried restore can reuse only the exact live grant. Never
            // turn a stale or missing gate into a fresh initial binding.
            if bound != cap || !authorized(&member, caps, selector, Syscall::ReadSnapshot, selector)
            {
                return Err(Error::Denied);
            }
            #[cfg(feature = "v040-cap-validate-native-gate-trial")]
            self.view_gates[index]
                .as_ref()
                .ok_or(Error::Denied)?
                .validate(
                    &cap,
                    snapshot_label(member.role).ok_or(Error::Denied)?,
                    member.actor,
                    target.object,
                    SNAPSHOT_READ,
                )
                .map_err(|denial| capability_error(denial.as_error()))?;
            return self
                .snapshots
                .confirm_protected_view(boot_epoch, target, grant);
        }
        // Default-enabled F13 candidate (catalog signed builds only): bind
        // this view's own watermark to the record before the snapshot store
        // accepts the grant. A re-bound view keeps the previous watermark so
        // it never moves backwards.
        #[cfg(feature = "v040-cap-validate-native-gate-trial")]
        let view_gate = {
            let label = snapshot_label(member.role).ok_or(Error::Denied)?;
            match self.view_gates[index].as_ref() {
                Some(gate) if gate.is_closed() => return Err(Error::Exhausted),
                Some(gate) => gate.rebind(&cap, label),
                None if self.setup.is_none() => NativeViewCandidateGate::new(&cap, label, 1),
                None => return Err(Error::Denied),
            }
            .map_err(|denial| capability_error(denial.as_error()))?
        };
        self.snapshots.register_protected_view(grant, |_| {
            if !authorized(&member, caps, selector, Syscall::ReadSnapshot, selector) {
                return Err(Error::Denied);
            }
            cap.check_snapshot_view(member.actor, target.object, boot_epoch, member.role)
                .map_err(capability_error)
        })?;
        self.views[index] = Some(cap);
        #[cfg(feature = "v040-cap-validate-native-gate-trial")]
        {
            self.view_gates[index] = Some(view_gate);
        }
        Ok(())
    }

    // Called only for the exact issued holder/selector. Even on mismatch
    // withdraw the real grant and let the caller continue the owner fences.
    fn withdraw_view(
        &mut self,
        index: usize,
        old: NativeRole,
        cap: CapRecordV3,
    ) -> Result<(), SecurityError> {
        let exact = self.setup.is_some_and(|setup| {
            cap.check_snapshot_view(old.actor, setup.target.object, setup.boot_epoch, old.role)
                .is_ok()
                && snapshot_grant(old, cap.cap_id, setup.target).is_ok_and(|grant| {
                    self.snapshots
                        .confirm_protected_view(setup.boot_epoch, setup.target, grant)
                        .is_ok()
                })
        });
        let withdrawn = self.snapshots.revoke_view(old.actor, cap.cap_id).is_ok();
        let consistent = exact && withdrawn;
        #[cfg(feature = "v040-cap-validate-native-gate-trial")]
        let consistent = {
            let retired = self.view_gates[index]
                .filter(|_| consistent)
                .and_then(|mut gate| {
                    let label = snapshot_label(old.role)?;
                    if gate.needs_revocation(&cap, label).ok()?
                        && gate.revoke().is_err()
                        && !gate.is_closed()
                    {
                        return None;
                    }
                    Some(gate)
                });
            self.view_gates[index] = retired;
            retired.is_some()
        };
        // A fenced record blocks reads and future rebinds even in the
        // legacy build without the optional candidate watermark.
        self.views[index] = (!consistent).then_some(CapRecordV3 { state: 2, ..cap });
        consistent.then_some(()).ok_or(SecurityError::Unauthorized)
    }
}

pub(crate) fn install_native(
    boot_epoch: u64,
    controller_epoch: u64,
    members: &[NativeRole; ROLE_COUNT],
    grants: RoleServices,
    selectors: [u64; ROLE_COUNT],
    catalog_digest: [u8; 32],
    rules: Profile<'static>,
) -> Result<bool, SecurityError> {
    let deterministic = requires_deterministic_control(grants);
    if !deterministic && !(0..ROLE_COUNT).any(|index| grants.control_caps(index) & SNAPSHOT != 0) {
        return Ok(false);
    }
    with_control(|state| {
        if state.setup.is_some() || catalog_digest == [0; 32] || controller_epoch == 0 {
            return Err(Error::Denied);
        }
        #[cfg(cyxia_business_task_services)]
        let service = Some(signed_business::d02_target(boot_epoch)?);
        #[cfg(not(cyxia_business_task_services))]
        let service = None;
        let rule = if deterministic {
            rules.single_rule_target()?
        } else {
            None
        };
        let target = observation::select(boot_epoch, rule, service)?;
        let owner = |role| {
            let rights = cyxia_kernel_core::control_plane::attachment::local_rights(role)?;
            let (i, member) = members.iter().enumerate().find(|(_, m)| m.role == role)?;
            let selector = selectors[i];
            (selector != 0 && grants.control_caps(i) & rights == rights).then_some(Caller {
                boot_epoch,
                holder: member.actor,
                role: member.role.id(),
                endpoint: selector,
                cap: selector,
            })
        };
        let owners = if deterministic {
            Some(Owners {
                controller: owner(Role::DeterministicController).ok_or(Error::Denied)?,
                publisher: owner(Role::Publisher).ok_or(Error::Denied)?,
                supervisor: owner(Role::Supervisor).ok_or(Error::Denied)?,
            })
        } else {
            None
        };
        // The confirmed boot owner supplies members, profile and actual
        // detached grants. The scheduler proves live target state again at
        // each sample, publication and application boundary.
        state.snapshots.bind_boot(boot_epoch, || Ok(()))?;
        state.snapshots.register_target(target, |t| {
            if t == observation::select(boot_epoch, rule, service)? {
                Ok(())
            } else {
                Err(Error::Denied)
            }
        })?;
        for (index, &member) in members.iter().enumerate() {
            if !crate::CONTROL_PLANE_ENABLED && super::optional_source(member.role) {
                continue;
            }
            state.bind_view(
                index,
                member,
                grants.control_caps(index),
                selectors[index],
                boot_epoch,
                target,
            )?;
        }
        if let Some(owners) = owners {
            policy_lock::prepare()?;
            state.gate.bind_terminal_owner(
                owners.controller.holder,
                owners.publisher.holder,
                owners.supervisor.holder,
                boot_epoch,
                controller_epoch,
            )?;
            state.desired.bind_boot(
                boot_epoch,
                controller_epoch,
                owners.publisher.holder,
                || Ok(()),
            )?;
            if target.domain == signed_d01::DOMAIN {
                state.desired.register_target(binding(target), |_| Ok(()))?;
            }
            // The task-services owner registers the exact token binding once.
            // A matching rule is still required for sampling and publication.
            #[cfg(cyxia_business_task_services)]
            {
                let d02_group = signed_business::d02_target(boot_epoch)?;
                signed_business::with_d02(boot_epoch, d02_group, |owner, _| {
                    signed_d02::register_origin(
                        owner,
                        &mut state.desired,
                        boot_epoch,
                        d02_group,
                        now_ns(),
                    )
                })?;
            }
            with_rpc(|table| table.bind(owners.publisher, false)).map_err(|_| Error::Denied)?;
            state.owners = Some(owners);
        }
        state.setup = Some(Setup {
            boot_epoch,
            controller_epoch,
            target,
            rules,
            catalog_digest,
        });
        Ok(deterministic)
    })
    .map_err(|e| match e {
        Error::Exhausted => SecurityError::Capacity,
        Error::Busy => SecurityError::Busy,
        _ => SecurityError::Unauthorized,
    })
}

pub(super) fn retire_role(
    index: usize,
    old: NativeRole,
    selector: u64,
) -> Result<(), SecurityError> {
    with_control(|state| {
        let view_retirement = if let Some(cap) = state.views[index] {
            if cap.holder != old.actor || cap.cap_id != selector {
                return Err(SecurityError::Unauthorized);
            }
            state.withdraw_view(index, old, cap)
        } else {
            Ok(())
        };
        if old.role == Role::Supervisor
            && let Some(owners) = state.owners
        {
            if owners.supervisor.holder != old.actor || owners.supervisor.cap != selector {
                return Err(SecurityError::Unauthorized);
            }
            state.supervisor_closed = true;
        }
        if let Some(owners) = state.owners {
            let owner = match old.role {
                Role::DeterministicController => Some(owners.controller),
                Role::Publisher => Some(owners.publisher),
                _ => None,
            };
            if let Some(owner) = owner {
                if owner.holder != old.actor || owner.cap != selector {
                    return Err(SecurityError::Unauthorized);
                }
                if publications_fenced() {
                    return view_retirement;
                }
                #[cfg(cyxia_business_task_services)]
                signed_business::fence_vm_admission();
                let setup = state.setup.as_mut().ok_or(SecurityError::Unauthorized)?;
                let next_epoch = setup
                    .controller_epoch
                    .checked_add(1)
                    .ok_or(SecurityError::Exhausted)?;
                state
                    .gate
                    .fence(owners.supervisor.holder)
                    .map_err(|_| SecurityError::Unauthorized)?;
                state.desired.fence_publications();
                // Guest registration and query use the advanced epoch. The
                // old bank and gate retain their original keys for EL1
                // reconciliation until a trusted restart can bind both.
                setup.controller_epoch = next_epoch;
                // Secondaries preserve established work while this latch
                // disables new admissions until a trusted handoff.
                PUBLICATIONS_FENCED.store(true, Ordering::Release);
            }
        }
        view_retirement
    })
}

pub(super) fn restore_role(
    index: usize,
    old: NativeRole,
    next: NativeRole,
    capabilities: u64,
    selector: u64,
) -> Result<(), SecurityError> {
    with_control(|state| {
        let Some(setup) = state.setup else {
            return Ok(());
        };
        state
            .bind_view(
                index,
                next,
                capabilities,
                selector,
                setup.boot_epoch(),
                setup.target,
            )
            .map_err(|_| SecurityError::Unauthorized)?;
        if next.role == Role::Supervisor
            && let Some(owners) = state.owners.as_mut()
        {
            if !state.supervisor_closed
                && owners.supervisor.holder == next.actor
                && owners.supervisor.cap == selector
            {
                return Ok(());
            }
            if !state.supervisor_closed
                || selector == owners.supervisor.cap
                || capabilities & AUDIT_READ == 0
                || !authorized(&next, capabilities, selector, Syscall::QueryPlan, 0)
            {
                return Err(SecurityError::Unauthorized);
            }
            // The parent adapter checked the durable generation and old
            // root retirement. Preserve the EL1 gate's accepted work.
            state
                .gate
                .replace_terminal_owner(old.actor, next.actor, || Ok(()))
                .map_err(|_| SecurityError::Unauthorized)?;
            owners.supervisor = Caller {
                boot_epoch: setup.boot_epoch(),
                holder: next.actor,
                role: next.role.id(),
                endpoint: selector,
                cap: selector,
            };
            state.supervisor_closed = false;
        }
        Ok(())
    })
}

pub(crate) fn native_active() -> bool {
    with_control(|state| state.owners.is_some())
}

pub(crate) fn startup_actor_ready(role: Role) -> bool {
    with_control(|state| match role {
        Role::Publisher => state.startup_publisher,
        Role::DeterministicController => state.startup_decision.is_some(),
        _ => false,
    })
}

/// Called only by CPU0 before handing the staged scheduler to CPU1–3.
pub(crate) fn startup_ready(boot_epoch: u64, now: u64) -> Result<Option<(u64, u64)>, Error> {
    with_control(|state| {
        let setup = state.setup.as_ref().ok_or(Error::NotReady)?;
        if setup.boot_epoch != boot_epoch
            || state.owners.is_none()
            || state.supervisor_closed
            || publications_fenced()
            || policy_lock::admission_closed()
            || !signed_business::is_staged_epoch(boot_epoch)
        {
            return Err(Error::Denied);
        }
        if !state.startup_publisher || recovery::audit_degraded() {
            return Ok(None);
        }
        Ok(state.plan.as_ref().and_then(|plan| {
            (matches!(plan.stage, Stage::Prepared)
                && plan.key.boot_epoch == boot_epoch
                && plan.key.controller_epoch == setup.controller_epoch
                && plan.expires_ns > now
                && state.startup_decision == Some(plan.decision_seq))
            .then_some((setup.controller_epoch, plan.decision_seq))
        }))
    })
}

pub(crate) fn native_pending() -> bool {
    with_control(|state| {
        state.plan.as_ref().is_some_and(|plan| {
            matches!(
                plan.stage,
                Stage::Published | Stage::Applying(_) | Stage::Cancelled(_)
            )
        })
    })
}

pub(crate) fn snapshot_due(now: u64) -> bool {
    snapshot_phase(now).is_some()
}

enum SnapshotPhase {
    Capture = 1,
    Derive = 2,
    Publish = 3,
}

pub(crate) fn snapshot_phase(now: u64) -> Option<u64> {
    with_control(|state| state.next_snapshot_phase(now).map(|phase| phase as u64))
}

pub(crate) fn refresh_snapshot(now: u64) -> Result<(), Error> {
    with_control(|state| {
        let Some(phase) = state.next_snapshot_phase(now) else {
            return Ok(());
        };
        let setup = state.setup.as_ref().ok_or(Error::NotReady)?;
        if state.sample.as_ref().is_some_and(|s| now < s.at)
            || state
                .prepared_sample
                .as_ref()
                .is_some_and(|p| now < p.observation.sampled_ns())
        {
            return Err(Error::Clock);
        }
        if !matches!(phase, SnapshotPhase::Capture) {
            let prepared = state.prepared_sample.take().ok_or(Error::NotReady)?;
            return match state.advance_snapshot(prepared, now) {
                Err(Error::Busy | Error::NotReady | Error::Stale) => Ok(()),
                result => result,
            };
        }
        // Discarding unpublished state needs no separate grant. Do only
        // the new capture here, leaving derivation and publish prepaid
        // independently even after an interrupted refresh.
        state.prepared_sample = None;
        let previous = state.sample.as_ref().map(|sample| &sample.observation);
        match setup.observe(now, previous) {
            Ok(o) => state.prepare_snapshot(o),
            Err(Error::Busy | Error::NotReady | Error::Stale) => Ok(()),
            Err(error) => Err(error),
        }
    })
}

impl NativeControl {
    fn next_snapshot_phase(&self, now: u64) -> Option<SnapshotPhase> {
        let setup = self.setup.as_ref()?;
        if self
            .plan
            .as_ref()
            .is_some_and(|plan| !matches!(plan.stage, Stage::Prepared) || now < plan.expires_ns)
        {
            return None;
        }
        // Staged refresh is requested only for a stopped ReadSnapshot.
        // A new read needs this window's row so its Resolve can use the
        // next full Decision grant. Already-read rows keep their original
        // sampled_ns + MAX_AGE_NS deadline across that boundary.
        let current = |at, base| {
            base == self.desired.version()
                && now / WINDOW_NS == at / WINDOW_NS
                && now.checked_sub(at).is_some_and(|age| age < MAX_AGE_NS)
        };
        if self
            .sample
            .as_ref()
            .is_some_and(|s| current(s.at, s.base_version))
        {
            return None;
        }
        Some(match self.prepared_sample.as_ref() {
            Some(p)
                if p.controller_epoch == setup.controller_epoch
                    && current(p.observation.sampled_ns(), p.base_version) =>
            {
                match p.stage {
                    PreparedSampleStage::Captured(_) => SnapshotPhase::Derive,
                    PreparedSampleStage::Derived(_) => SnapshotPhase::Publish,
                }
            }
            _ => SnapshotPhase::Capture,
        })
    }

    fn prepare_snapshot(&mut self, o: Observation) -> Result<(), Error> {
        let setup = self.setup.as_ref().ok_or(Error::NotReady)?;
        let (ledger, cores) = o.generations();
        let snapshot = self.snapshots.prepare_single_capture(
            ledger,
            cores,
            o.sampled_ns(),
            [None; 8],
            o.domain(),
            |row| {
                if row.target != setup.target {
                    return Err(Error::Stale);
                }
                Ok(())
            },
        )?;
        let base_version = self.desired.version();
        if self.owners.is_none() {
            return self.commit_snapshot(snapshot, o, base_version, None);
        }
        // Keep the last published row and candidate set visible while this
        // protected capture passes through derivation and digest grants.
        self.prepared_sample = Some(PreparedSample {
            stage: PreparedSampleStage::Captured(snapshot),
            observation: o,
            controller_epoch: setup.controller_epoch,
            base_version,
            weight_hold: self
                .last_weight_change_ns
                .is_some_and(|at| o.sampled_ns().saturating_sub(at) < MAX_AGE_NS),
        });
        Ok(())
    }

    fn advance_snapshot(&mut self, prepared: PreparedSample, now: u64) -> Result<(), Error> {
        let setup = self.setup.as_ref().ok_or(Error::NotReady)?;
        let sampled_ns = prepared.observation.sampled_ns();
        match prepared.stage {
            PreparedSampleStage::Captured(snapshot) => {
                let candidates = derive_candidates(
                    setup,
                    snapshot,
                    &prepared.observation,
                    prepared.weight_hold,
                )?;
                self.prepared_sample = Some(PreparedSample {
                    stage: PreparedSampleStage::Derived(candidates),
                    ..prepared
                });
                Ok(())
            }
            PreparedSampleStage::Derived(candidates) => {
                let (snapshot, frozen) = candidates.finish();
                prepared
                    .observation
                    .check_scope(setup.boot_epoch, setup.target)?;
                let finished = now_ns();
                if finished < now {
                    return Err(Error::Clock);
                }
                if finished.checked_sub(sampled_ns).ok_or(Error::Clock)? >= MAX_AGE_NS
                    || finished / WINDOW_NS != sampled_ns / WINDOW_NS
                {
                    return Err(Error::Stale);
                }
                self.commit_snapshot(
                    snapshot,
                    prepared.observation,
                    prepared.base_version,
                    Some(frozen),
                )
            }
        }
    }

    fn commit_snapshot(
        &mut self,
        snapshot: PreparedSnapshot,
        observation: Observation,
        base_version: u64,
        frozen: Option<FrozenCandidates>,
    ) -> Result<(), Error> {
        let seq = self.snapshots.publish_single_capture(snapshot)?;
        self.sample = Some(Sample {
            seq,
            at: observation.sampled_ns(),
            base_version,
            observation,
        });
        self.sample_candidates = frozen;
        Ok(())
    }
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn rpc_error(e: Error) -> RpcError {
    match e {
        Error::Invalid => RpcError::Format,
        Error::Busy => RpcError::Busy,
        Error::Stale => RpcError::Stale,
        Error::Expired => RpcError::Expired,
        Error::Denied => RpcError::Auth,
        Error::Exhausted => RpcError::Capacity,
        Error::NotReady => RpcError::Again,
        Error::Clock => RpcError::Io,
    }
}

fn capability_error(error: SecurityError) -> Error {
    match error {
        SecurityError::Stale => Error::Stale,
        _ => Error::Denied,
    }
}

fn native_caller(caller: &SignedCaller, selector: u64) -> VerifiedNativeCaller {
    VerifiedNativeCaller {
        identity: caller.member.actor,
        package_abi: ABI_VERSION,
        endpoint_cap: selector,
        cpu: cpu::slot(),
    }
}

fn copy_out(output: &VerifiedSpan<'_>, bytes: &[u8]) -> Result<(), RpcError> {
    if output
        .copy_out_and_check(bytes)
        .map_err(|_| RpcError::Fault)?
    {
        Ok(())
    } else {
        Err(RpcError::Fault)
    }
}

impl Setup {
    fn boot_epoch(&self) -> u64 {
        self.boot_epoch
    }

    fn observe(&self, _now: u64, previous: Option<&Observation>) -> Result<Observation, Error> {
        Observation::capture(self.boot_epoch(), self.target, previous)
    }

    fn key(&self, record: &DecisionRecordV3) -> Result<PlanKey, Error> {
        if record.boot_epoch != self.boot_epoch()
            || record.controller_epoch != self.controller_epoch
        {
            return Err(Error::Stale);
        }
        Ok(PlanKey {
            boot_epoch: record.boot_epoch,
            controller_epoch: record.controller_epoch,
            plan_seq: record.plan_seq,
        })
    }
}

impl Sample {
    fn context(&self, setup: &Setup, now: u64) -> TrustedRegistrationScope {
        TrustedRegistrationScope {
            boot_epoch: setup.boot_epoch(),
            controller_epoch: setup.controller_epoch,
            rules_generation: setup.rules.generation,
            rules_hash: setup.rules.digest(),
            base_plan_version: self.base_version,
            ledger_generation: self.observation.generations().0,
            core_generation: self.observation.generations().1,
            snapshot_seq: self.seq,
            sampled_ns: self.at,
            now_ns: now,
        }
    }
}

pub(super) fn read_snapshot(
    caller: &SignedCaller,
    selector: u64,
    args: [u64; 6],
) -> Result<(), RpcError> {
    let mut wire = SnapshotWire::empty();
    let output = with_control(|state| {
        let setup = state.setup.as_ref().ok_or(RpcError::Again)?;
        if args[1] != u64::from(setup.target.domain) || args[2] != setup.target.object.id {
            return Err(RpcError::Auth);
        }
        let role = caller.member.role;
        let (view, mask) = snapshot_view(role).ok_or(RpcError::Auth)?;
        let cap = *state.views[caller.index]
            .as_ref()
            .filter(|cap| cap.cap_id == selector)
            .ok_or(RpcError::Auth)?;
        cap.check_snapshot_view(
            caller.member.actor,
            setup.target.object,
            setup.boot_epoch,
            role,
        )
        .map_err(super::security_error)?;
        // Default-enabled F13 candidate (catalog signed builds only): after
        // every legacy snapshot-view check, validate this use against the
        // view's own candidate watermark.
        #[cfg(feature = "v040-cap-validate-native-gate-trial")]
        let (view_label, view_permit) = {
            let label = snapshot_label(role).ok_or(RpcError::Auth)?;
            let gate = state.view_gates[caller.index]
                .as_ref()
                .ok_or(RpcError::Auth)?;
            let permit = gate
                .validate(
                    &cap,
                    label,
                    caller.member.actor,
                    setup.target.object,
                    SNAPSHOT_READ,
                )
                .map_err(BridgeDenial::as_error)
                .map_err(super::security_error)?;
            (label, permit)
        };
        let output = VerifiedSpan::verify_signed(caller, args[3], args[4] as usize, true)
            .map_err(|_| RpcError::Fault)?;
        let sample = state.sample.as_ref().ok_or(RpcError::Again)?;
        sample
            .observation
            .check_scope(setup.boot_epoch, setup.target)
            .map_err(rpc_error)?;
        let (ledger, cores) = sample.observation.generations();
        let now = now_ns();
        // Re-read the view-owned watermark and record right before the only
        // action that produces a snapshot: an ALLOW validated above cannot be
        // replayed across a view revocation.
        #[cfg(feature = "v040-cap-validate-native-gate-trial")]
        {
            let gate = state.view_gates[caller.index]
                .as_ref()
                .ok_or(RpcError::Auth)?;
            let current = state.views[caller.index]
                .as_ref()
                .filter(|current| **current == cap)
                .ok_or(RpcError::Auth)?;
            gate.admit(&view_permit, current, view_label)
                .map_err(BridgeDenial::as_error)
                .map_err(super::security_error)?;
        }
        state
            .snapshots
            .read_protected_into(
                caller.member.actor,
                cpu::slot(),
                selector,
                setup.target.domain,
                args[2],
                ledger,
                cores,
                now,
                &mut wire,
                |grant| {
                    if grant.view == view
                        && grant.allowed_fields == mask
                        && grant.endpoint == selector
                        && grant.target == setup.target.object
                    {
                        Ok(())
                    } else {
                        Err(Error::Denied)
                    }
                },
            )
            .map_err(rpc_error)?;
        Ok(output)
    })?;
    copy_out(&output, wire.bytes())
}

fn derive_candidates(
    setup: &Setup,
    snapshot: PreparedSnapshot,
    observation: &Observation,
    weight_hold: bool,
) -> Result<PreparedCandidates, Error> {
    if observation.domain().target != setup.target {
        return Err(Error::Stale);
    }
    let current = observation.current();
    let (used, healthy) = match observation {
        Observation::Weight(_) => (None, Some(true)),
        #[cfg(cyxia_business_task_services)]
        Observation::Tokens { origin, .. } => (origin.used(), origin.healthy()),
    };
    let values = ActionV2::values(setup.target.domain)?;
    if values.len() != 4 {
        return Err(Error::Invalid);
    }
    let current_index = values
        .iter()
        .position(|v| *v == current)
        .ok_or(Error::Stale)?;
    let catalog: [CatalogEntry; 4] = core::array::from_fn(|i| CatalogEntry {
        ordinal: i as u16,
        value: values[i],
    });
    // ActionSchema fixes the compiled ordinals. The signed startup catalog
    // digest binds them to this deployment's authenticated rule inputs.
    PreparedCandidates::derive(
        snapshot,
        &catalog,
        setup.catalog_digest,
        current,
        used,
        healthy,
        false,
        |entries, digest| {
            if entries == catalog && digest == setup.catalog_digest {
                Ok(())
            } else {
                Err(Error::Denied)
            }
        },
        |value| {
            #[cfg(cyxia_business_task_services)]
            if let Observation::Tokens { origin, .. } = observation {
                return Ok(origin.permits(value));
            }
            Ok(values.iter().position(|v| *v == value).is_some_and(|i| {
                i == current_index || (!weight_hold && current_index.abs_diff(i) == 1)
            }))
        },
    )
}

impl Plan {
    fn matches(&self, wire: &[u8; PLAN_BYTES], decision: &[u8; DECISION_BYTES]) -> bool {
        &self.wire == wire && &self.decision == decision
    }
}

pub(super) fn register(
    caller: &SignedCaller,
    args: [u64; 6],
    decision: &[u8; DECISION_BYTES],
    record: DecisionRecordV3,
    output: VerifiedSpan<'_>,
) -> Result<(), RpcError> {
    with_control(|state| {
        let setup = state.setup.as_ref().ok_or(RpcError::Again)?;
        let owners = state.owners.as_ref().ok_or(RpcError::Again)?;
        if owners.controller.holder != caller.member.actor || owners.controller.cap != args[0] {
            return Err(RpcError::Auth);
        }
        let key = setup.key(&record).map_err(rpc_error)?;
        if (record.domain_id, record.target_id, record.target_generation)
            != (
                setup.target.domain,
                setup.target.object.id,
                setup.target.object.generation,
            )
        {
            return Err(RpcError::Stale);
        }
        if record.source != DecisionSource::RuleOnly || record.mode != 0 {
            return Err(RpcError::Auth);
        }
        let now = now_ns();
        if state.gate.has_unpublished()
            && state
                .gate
                .expire_unpublished(owners.controller.holder, now)
                .map_err(rpc_error)?
        {
            state.plan = None;
        }
        if let Some(t) = state
            .terminal_history()
            .find(|t| t.key == key || t.decision_seq == record.decision_seq)
        {
            return if t.decision_digest == sha(decision) {
                Ok(())
            } else {
                Err(RpcError::Conflict)
            };
        }
        if let Some(plan) = &state.plan {
            if plan.key != key && plan.decision_seq != record.decision_seq {
                return Err(RpcError::Busy);
            }
            if &plan.decision != decision {
                return Err(RpcError::Conflict);
            }
            match plan.stage {
                Stage::Prepared => (),
                Stage::Unknown => return Err(RpcError::Again),
                _ => return Ok(()),
            }
        }
        if recovery::audit_degraded() || policy_lock::admission_closed() {
            return Err(RpcError::Again);
        }
        register_prepared(state, &record, key, decision, caller, args, now).map_err(rpc_error)
    })?;
    copy_out(&output, &record.decision_seq.to_le_bytes())?;
    if signed_business::is_staged_epoch(record.boot_epoch) {
        with_control(|state| state.startup_decision = Some(record.decision_seq));
    }
    Ok(())
}

fn register_prepared(
    state: &mut NativeControl,
    record: &DecisionRecordV3,
    key: PlanKey,
    decision: &[u8; DECISION_BYTES],
    caller: &SignedCaller,
    args: [u64; 6],
    now: u64,
) -> Result<(), Error> {
    // Borrow the live owner state for this synchronous registration. Only
    // the retained plan and its exact sidecar outlive the control borrow.
    let setup = state.setup.as_ref().ok_or(Error::NotReady)?;
    let owners = state.owners.as_ref().ok_or(Error::NotReady)?;
    let sample = state.sample.as_ref().ok_or(Error::NotReady)?;
    if sample.seq != record.snapshot_seq
        || sample.base_version != state.desired.version()
        || now.checked_sub(sample.at).ok_or(Error::Clock)? >= MAX_AGE_NS
    {
        return Err(Error::Stale);
    }
    // Terminal and accepted replays have already been resolved. A new
    // registration cannot use an expired row even if its target is live.
    let expires_ns = sample.at.checked_add(MAX_AGE_NS).ok_or(Error::Clock)?;
    if record.decision_expires_ns > expires_ns || record.decision_expires_ns <= now {
        return Err(Error::Expired);
    }
    sample.observation.recheck(setup.boot_epoch, setup.target)?;
    let observation = &sample.observation;
    let snapshot = state.snapshots.frozen_for_owner_ref(
        setup.target,
        observation.generations().0,
        observation.generations().1,
        now,
        |target| {
            if target == observation.domain().target {
                Ok(())
            } else {
                Err(Error::Stale)
            }
        },
    )?;
    let candidates = state
        .sample_candidates
        .as_ref()
        .filter(|frozen| frozen.snapshot_ref() == snapshot)
        .ok_or(Error::Stale)?;
    let view = candidates.view();
    // The proposed index only selects bytes from the locally frozen set.
    // The registration gate independently derives the rule and fallback.
    let local = view.selected(record.selected_index)?;
    let selected = ActionV2::decode(setup.target.domain, 1, local.action_payload)?;
    let reason_valid = match record.reason_code {
        1 => selected == sample.observation.current(),
        2 => selected == ActionV2::GroupWeight(1) || selected == ActionV2::SpawnTokens(1),
        3 => true,
        _ => false,
    };
    if !reason_valid {
        return Err(Error::Denied);
    }
    let context = sample.context(setup, now);
    let mut wire = [0; PLAN_BYTES];
    let encoded = encode_single_action_validated(
        PlanHeaderV2 {
            plan_seq: key.plan_seq,
            base_plan_version: context.base_plan_version,
            active_model_generation: 0,
            controller_epoch: context.controller_epoch,
            snapshot_seq: context.snapshot_seq,
            active_until_local_ns: sample.at.checked_add(LEASE_NS).ok_or(Error::Clock)?,
            action_count: 1,
            flags: 0,
        },
        PolicyActionV2 {
            domain_id: setup.target.domain,
            action_kind: 1,
            controller_epoch: context.controller_epoch,
            decision_seq: record.decision_seq,
            snapshot_seq: context.snapshot_seq,
            target_id: setup.target.object.id,
            target_generation: setup.target.object.generation,
            ledger_generation: context.ledger_generation,
            core_generation: context.core_generation,
            expires_local_ns: record.decision_expires_ns,
            model_hash: [0; 32],
            candidate_set_hash: candidates.digest(),
            candidate_index: record.selected_index,
            action_payload: local.action_payload,
        },
        &mut wire,
    )?;
    let frozen = FrozenNativePlan {
        bytes: encoded.bytes(),
        sidecars: core::slice::from_ref(decision),
        rules: &setup.rules,
        actions: core::slice::from_ref(&local),
        context,
    };
    let mut bridge = SvcV3Bridge {
        gate: &mut state.gate,
        decision_endpoint_cap: owners.controller.cap,
        publisher_cap: owners.publisher.cap,
    };
    bridge.register_encoded_rule_only(
        native_caller(caller, args[0]),
        args,
        decision,
        &frozen,
        &encoded,
    )?;
    state.plan = Some(Plan {
        wire,
        decision: *decision,
        key,
        decision_seq: record.decision_seq,
        sampled_ns: sample.at,
        expires_ns: record.decision_expires_ns,
        prior_action: sample.observation.current(),
        stage: Stage::Prepared,
    });
    Ok(())
}

pub(super) fn read_decision(
    caller: &SignedCaller,
    args: [u64; 6],
    copied: &CopiedRequest<'_>,
    output: VerifiedSpan<'_>,
) -> Result<(), RpcError> {
    with_control(|state| {
        let setup = state.setup.as_ref().ok_or(RpcError::Again)?;
        let owner = state.owners.as_ref().ok_or(RpcError::Again)?.publisher;
        let now = now_ns();
        let startup = startup_publisher_request(setup, copied);
        let startup_reply_copied = with_rpc(|table| {
            read_copied_decision_rpc(
                &state.gate,
                table,
                owner,
                native_caller(caller, args[0]),
                args,
                copied,
                now,
                now.saturating_add(MAX_WAIT_NS),
                |reply| {
                    let bytes = reply.bytes();
                    copy_out(&output, bytes)?;
                    Ok(startup
                        && reply.state() == State::Done
                        && bytes.len() == HEADER_BYTES
                        && bytes[12..16] == (RpcError::Stale as i32).to_le_bytes())
                },
            )
        })?;
        if startup_reply_copied {
            state.startup_publisher = true;
        }
        Ok(())
    })
}

fn startup_publisher_request(setup: &Setup, copied: &CopiedRequest<'_>) -> bool {
    let request = copied.request();
    // Only an in-scope stale lookup returning through a verified copy
    // demonstrates the signed publisher's transport during startup.
    request.op == Op::DecisionRead
        && signed_business::is_staged_epoch(setup.boot_epoch)
        && request.payload[..8] == setup.boot_epoch.to_le_bytes()
        && request.payload[8..16] == setup.controller_epoch.to_le_bytes()
}

pub(super) fn freeze_publisher_reply(
    caller: &SignedCaller,
    args: [u64; 6],
    copied: &CopiedRequest<'_>,
    reply: &mut PublisherReply,
) -> Result<(), RpcError> {
    with_control(|state| {
        let setup = state.setup.as_ref().ok_or(RpcError::Again)?;
        let owner = state.owners.as_ref().ok_or(RpcError::Again)?.publisher;
        let now = now_ns();
        with_rpc(|table| {
            freeze_copied_decision_rpc(
                &state.gate,
                table,
                owner,
                native_caller(caller, args[0]),
                args,
                copied,
                now,
                now.saturating_add(MAX_WAIT_NS),
                &mut reply.frame,
            )
        })?;
        reply.startup_candidate = startup_publisher_request(setup, copied);
        Ok(())
    })
}

pub(super) fn copy_publisher_reply(
    caller: &SignedCaller,
    args: [u64; 6],
    reply: &PublisherReply,
    output: &VerifiedSpan<'_>,
) -> Result<(), RpcError> {
    with_control(|state| {
        let setup = state.setup.as_ref().ok_or(RpcError::Again)?;
        let owner = state.owners.as_ref().ok_or(RpcError::Again)?.publisher;
        let stale_copied = with_rpc(|table| {
            copy_frozen_decision_reply(
                &state.gate,
                table,
                owner,
                native_caller(caller, args[0]),
                args,
                &reply.frame,
                |bytes| copy_out(output, bytes),
            )
        })?;
        if stale_copied
            && reply.startup_candidate
            && signed_business::is_staged_epoch(setup.boot_epoch)
        {
            state.startup_publisher = true;
        }
        Ok(())
    })
}

pub(super) fn publish(
    caller: &SignedCaller,
    selector: u64,
    args: [u64; 6],
) -> Result<(), RpcError> {
    with_control(|state| {
        let setup = state.setup.as_ref().ok_or(RpcError::Again)?;
        let owners = state.owners.as_ref().ok_or(RpcError::Again)?;
        if caller.member.actor != owners.publisher.holder || selector != owners.publisher.cap {
            return Err(RpcError::Auth);
        }
        if !signed_business::is_live_epoch(setup.boot_epoch) {
            return Err(RpcError::Again);
        }
        if args[1] != PLAN_BYTES as u64 || args[3] != 1 {
            return Err(RpcError::Format);
        }
        let mut wire = [0; PLAN_BYTES];
        let mut decision = [0; DECISION_BYTES];
        for (address, dest) in [
            (args[0], wire.as_mut_slice()),
            (args[2], decision.as_mut_slice()),
        ] {
            VerifiedSpan::verify_signed(caller, address, dest.len(), false)
                .and_then(|span| span.copy_in(dest))
                .map_err(|_| RpcError::Fault)?;
        }
        let record = DecisionRecordV3::decode(&decision).map_err(rpc_error)?;
        let key = setup.key(&record).map_err(rpc_error)?;
        if let Some(t) = state
            .terminal_history()
            .find(|t| t.key == key || t.decision_seq == record.decision_seq)
        {
            return if t.plan_digest == sha(&wire) && t.decision_digest == sha(&decision) {
                Ok(())
            } else {
                Err(RpcError::Conflict)
            };
        }
        let plan = state.plan.as_ref().ok_or(RpcError::Stale)?;
        if key != plan.key && record.decision_seq != plan.decision_seq {
            return Err(RpcError::Stale);
        }
        if !plan.matches(&wire, &decision) {
            return Err(RpcError::Conflict);
        }
        match plan.stage {
            Stage::Published | Stage::Applying(_) | Stage::Cancelled(_) => return Ok(()),
            Stage::Unknown => return Err(RpcError::Again),
            Stage::Prepared => (),
        }
        // Audit backpressure fences the first publication. Retained
        // results and the foreground's accepted work remain reachable.
        if recovery::audit_degraded() || policy_lock::admission_closed() {
            return Err(RpcError::Again);
        }
        if policy_lock::held() {
            return Err(RpcError::Busy);
        }
        let now = now_ns();
        if now >= plan.expires_ns {
            return Err(RpcError::Expired);
        }
        let sample = state.sample.as_ref().ok_or(RpcError::Again)?;
        if sample.seq != record.snapshot_seq || sample.base_version != state.desired.version() {
            return Err(RpcError::Stale);
        }
        sample
            .observation
            .recheck(setup.boot_epoch, setup.target)
            .map_err(rpc_error)?;
        // The checked sample and candidates were committed together. The
        // exact retained plan also binds the candidate digest from its
        // own registration.
        let candidates = state.sample_candidates.as_ref().ok_or(RpcError::Again)?;
        if candidates.snapshot_ref().snapshot_seq != record.snapshot_seq
            || candidates.digest() != record.candidate_set_hash
        {
            return Err(RpcError::Stale);
        }
        let view = candidates.view();
        let local = view.selected(record.selected_index).map_err(rpc_error)?;
        let context = sample.context(setup, now);
        let frozen = FrozenNativePlan {
            bytes: &plan.wire,
            sidecars: core::slice::from_ref(&plan.decision),
            rules: &setup.rules,
            actions: core::slice::from_ref(&local),
            context,
        };
        let mut bridge = SvcV3Bridge {
            gate: &mut state.gate,
            decision_endpoint_cap: owners.controller.cap,
            publisher_cap: owners.publisher.cap,
        };
        let mut entered_owner = false;
        let policy_root = &mut state.policy_root;
        let result = bridge.publish_plan(
            native_caller(caller, selector),
            args,
            &wire,
            core::slice::from_ref(&decision),
            &frozen,
            || {
                entered_owner = true;
                state
                    .desired
                    .publish_registered(
                        owners.publisher.holder,
                        cpu::slot(),
                        &wire,
                        context,
                        |actions| {
                            let [Some(action)] = actions else {
                                return Err(Error::Denied);
                            };
                            if action.binding != binding(setup.target) {
                                return Err(Error::Denied);
                            }
                            // The bank makes the corresponding publication
                            // visible after this last fallible preflight.
                            policy_lock::replace(policy_root, *action)
                        },
                    )
                    .map(|_| ())
            },
        );
        let plan = state.plan.as_mut().unwrap();
        match result {
            Ok(Publication::AdapterAccepted) => plan.stage = Stage::Published,
            Ok(Publication::ReplayNoEffect) => (),
            Err(_) if entered_owner => plan.stage = Stage::Unknown,
            Err(_) => (),
        }
        result.map(|_| ()).map_err(rpc_error)
    })
}

pub(super) fn query(caller: &SignedCaller, selector: u64, args: [u64; 6]) -> Result<(), RpcError> {
    let (output, response) = with_control(|state| {
        let setup = state.setup.ok_or(RpcError::Auth)?;
        let owners = state.owners.ok_or(RpcError::Auth)?;
        if caller.member.role == Role::Supervisor && state.supervisor_closed {
            return Err(RpcError::Auth);
        }
        if ![owners.controller, owners.publisher, owners.supervisor]
            .iter()
            .any(|owner| owner.holder == caller.member.actor && owner.cap == selector)
        {
            return Err(RpcError::Auth);
        }
        let mut raw = [0; 24];
        VerifiedSpan::verify_signed(caller, args[0], raw.len(), false)
            .and_then(|span| span.copy_in(&mut raw))
            .map_err(|_| RpcError::Fault)?;
        let output = VerifiedSpan::verify_signed(caller, args[2], args[3] as usize, true)
            .map_err(|_| RpcError::Fault)?;
        let key = PlanKey::decode(&raw).map_err(rpc_error)?;
        if (key.boot_epoch, key.controller_epoch) != (setup.boot_epoch(), setup.controller_epoch) {
            return Err(RpcError::Stale);
        }
        Ok((
            output,
            state
                .query_plan(setup, key, now_ns())
                .and_then(PlanQueryReplyV3::encode)
                .map_err(rpc_error)?,
        ))
    })?;
    copy_out(&output, &response)
}

impl NativeControl {
    fn query_plan(&self, setup: Setup, key: PlanKey, now: u64) -> Result<PlanQueryReplyV3, Error> {
        let mut reply = PlanQueryReplyV3 {
            key,
            plan_version: 0,
            state: 1,
            result: 0,
            action_count: 1,
            terminal_count: 0,
        };
        if let Some(t) = self.terminal_history().find(|t| t.key == key) {
            let report = ApplyReportV1::decode(&t.report)?;
            reply.plan_version = report.plan_version;
            reply.state = 4;
            reply.result = report.result;
            reply.terminal_count = 1;
            return Ok(reply);
        }
        let plan = self
            .plan
            .as_ref()
            .filter(|p| p.key == key)
            .ok_or(Error::Stale)?;
        reply.state = match plan.stage {
            Stage::Prepared if now >= plan.expires_ns => return Err(Error::Stale),
            Stage::Prepared => 1,
            Stage::Published => 2,
            Stage::Applying(_) => 3,
            Stage::Unknown => {
                reply.result = RpcError::Io as i32;
                5
            }
            Stage::Cancelled(_) => 5,
        };
        if let Some(a) = self
            .desired
            .pending(setup.target.domain, setup.target.object)?
        {
            if a.key != key {
                return Err(Error::Stale);
            }
            reply.plan_version = a.version;
            if now.saturating_sub(a.published_ns) >= APPLY_DEADLINE_NS {
                reply.state = 5;
                reply.result = RpcError::Timeout as i32;
            }
        }
        Ok(reply)
    }
}

pub(crate) use apply::tick_native;

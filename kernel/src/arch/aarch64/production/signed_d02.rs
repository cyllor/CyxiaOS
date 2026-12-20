//! Protected D02 (`SpawnTokens`) policy APPLY adapter.
//!
//! The signed control path currently publishes only the fixed D01 group-weight
//! target (`signed_control::native` declares `DOMAIN = 1`). This module is the
//! D02 sibling of [`super::signed_d01`]: it checks a desired-bank publication
//! against the frozen D02 scope and object generation, accepts exactly one
//! `SpawnTokens` action through the protected [`Owner::accept`] method, and
//! returns only the owner-produced `ApplyReportV1` receipt for terminal
//! custody. The adapter never invents a token limit, a version, a target or a
//! receipt; the D02 owner remains the sole custodian of creation admission and
//! exact native effects.
//!
//! # Pre-open registration and the runtime owner boundary
//!
//! `task_services` now exposes the signed group identity
//! (`signed_business::d02_target`) and a CPU0-only owner borrow
//! (`signed_business::with_d02`) while the business epoch is still unpublished.
//! `signed_control::native::install_native` uses the live owner observation
//! and schema tiers to validate the D02 desired target before handoff.
//!
//! Full DOMAIN2 dispatch is still open for two independent reasons:
//!
//! 1. **No signed D02 rule profile.** `register`/`register_prepared` accept only the
//!    fixed D01 record (`native.rs` `DOMAIN = 1`), candidate derivation uses
//!    `ActionV2::values(1)`/`GroupWeight`, the snapshot store carries only the
//!    D01 observation, the boot rule profile is D01-shaped, and the EL0
//!    controller/publisher role hardcodes the D01 target. None of those can
//!    originate a domain-2 plan, so a `publish`/`apply` branch alone would be
//!    unreachable and untestable.
//! 2. **No run-time owner exclusion.** `Owner::accept` itself is safe only
//!    when CPU0 is the sole D02 user. Once `signed_business::open` publishes
//!    the epoch, the group CPU owns `&mut Group` in the default profile and
//!    some D02 retirement calls (`Group::retire_child`, `Group::retire`) run
//!    outside `try_scheduler`; CPU0 has no lock that excludes them.
//!    `with_d02` therefore fails closed after the handoff. Run-time policy
//!    application needs a serial group-owned operation channel or one D02 gate
//!    held by every call site (including the parallel retirement drains).
//!
//! Until those exist this module is compiled and its target is registered, but
//! `native.rs`/`native/apply.rs` do not call `accept`/`verify_effect` and the
//! production DOMAIN2 dispatch remains open.
#![allow(dead_code)] // DOMAIN2 dispatch is pending the origination + owner channel above.

use cyxia_kernel_core::control_plane::{
    Error, Identity,
    action_schema_v2::ActionV2,
    apply_report_v1::{
        APPLY_HEADER_BYTES, ActionStatus, ApplyReportV1, ExecutorBindingV1, MAX_APPLY_REPORT_BYTES,
        ReportOrigin,
    },
    apply_work_v1::ApplyWorkV1,
    d02_owner_v0199::Owner,
    d02_policy_origin::{Origin, Target},
    desired_plan_v0199::{DesiredBank, PublishedAction},
};

/// D02 action-schema domain for task-group creation tokens.
pub(super) const DOMAIN: u16 = 2;
/// A published policy is valid from the sampled snapshot for ten seconds.
pub(super) const LEASE_NS: u64 = 10_000_000_000;
/// The desired bank refuses publications older than this snapshot window.
pub(super) const PUBLICATION_AGE_NS: u64 = 100_000_000;
/// D01 and D02 share the bounded native APPLY window after publication.
pub(super) const APPLY_DEADLINE_NS: u64 = 50_000_000;
/// Canonical receipt size: the report header plus the two-byte `SpawnTokens`
/// action payload. The D02 owner only ever emits this exact length.
pub(super) const REPORT_BYTES: usize = APPLY_HEADER_BYTES + 2;
const NO_HOLDER: Identity = Identity {
    id: 0,
    generation: 0,
};

/// Frozen protected D02 target scope supplied by the signed control owner.
///
/// `executor_generation` is the D02 owner generation bound at boot and
/// `target` is the signed task group (`grant.group_id`, boot-epoch
/// generation). `sampled_ns`, `published_ns`, `plan_version` and
/// `apply_deadline_ns` are the exact values the desired bank froze at
/// publication; the adapter re-derives the rule deadline from `sampled_ns`
/// instead of trusting a caller-supplied deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Scope {
    pub boot_epoch: u64,
    pub controller_epoch: u64,
    pub executor_generation: u64,
    pub target: Identity,
    pub plan_version: u64,
    pub sampled_ns: u64,
    pub published_ns: u64,
    pub apply_deadline_ns: u64,
}

/// Kernel-origin executor binding for one signed D02 group generation. Only
/// the protected CPU0 kernel role may carry `SpawnTokens`; there is no EL0
/// endpoint binding. Used both at target registration and at APPLY validation.
pub(super) const fn target_binding(
    executor_generation: u64,
    target: Identity,
) -> ExecutorBindingV1 {
    ExecutorBindingV1 {
        domain: DOMAIN,
        role: 1,
        active: true,
        target,
        executor_generation,
        holder: NO_HOLDER,
        endpoint_cap_id: 0,
    }
}

/// Kernel-origin executor binding frozen by this exact D02 scope.
pub(super) const fn binding(scope: Scope) -> ExecutorBindingV1 {
    target_binding(scope.executor_generation, scope.target)
}

/// The signed task owner binds both its executor and its group to this boot.
/// Keep the observation within the CPU0 borrow. Only the target identity
/// survives handoff, with no creation credit or policy publication.
pub(super) fn register_origin(
    owner: &Owner,
    desired: &mut DesiredBank,
    boot_epoch: u64,
    group: Identity,
    now: u64,
) -> Result<(), Error> {
    if group.generation != boot_epoch || owner.version(group)? != 0 {
        return Err(Error::Stale);
    }
    let origin = Origin::capture(owner, Target::new(boot_epoch, boot_epoch, group), now)?;
    let binding = target_binding(origin.target().executor, origin.target().group);
    desired.register_target(binding, |actual| {
        if actual != binding || actual.domain != origin.domain() {
            return Err(Error::Denied);
        }
        origin.revalidate(owner, now)
    })
}

/// Validate the frozen scope and derive the exact rule deadline:
/// `sampled_ns + LEASE_NS`. Rejects a wrong boot/target generation, a
/// non-fresh publication or an inconsistent APPLY deadline.
fn rule_deadline(scope: Scope) -> Result<u64, Error> {
    if scope.boot_epoch == 0
        || scope.controller_epoch == 0
        || scope.executor_generation == 0
        || scope.plan_version == 0
        || !scope.target.valid()
    {
        return Err(Error::Denied);
    }
    // A new boot epoch re-registers the signed group; an older object
    // generation is never a valid D02 target.
    if scope.target.generation != scope.boot_epoch {
        return Err(Error::Stale);
    }
    if scope.executor_generation != scope.boot_epoch {
        return Err(Error::Denied);
    }
    if scope.published_ns < scope.sampled_ns
        || scope.published_ns - scope.sampled_ns >= PUBLICATION_AGE_NS
    {
        return Err(Error::Expired);
    }
    if scope.apply_deadline_ns < scope.published_ns
        || scope.apply_deadline_ns - scope.published_ns > APPLY_DEADLINE_NS
    {
        return Err(Error::Denied);
    }
    scope.sampled_ns.checked_add(LEASE_NS).ok_or(Error::Clock)
}

/// Bind both fresh and previously accepted work to the original publication.
fn check_binding(
    scope: Scope,
    action: &PublishedAction,
    work: ApplyWorkV1<'_>,
    origin: ReportOrigin,
    until: u64,
) -> Result<ActionV2, Error> {
    // D02 has only the kernel-origin executor binding (role 1). A user origin
    // is a different executor and must not be admitted to SpawnTokens.
    if !matches!(origin, ReportOrigin::Kernel) {
        return Err(Error::Denied);
    }
    // Reject the default D01 domain and every unknown domain before decoding.
    if work.domain != DOMAIN || !work.key.valid() || work.action_index >= 16 {
        return Err(Error::Denied);
    }
    let decoded = ActionV2::decode(DOMAIN, 1, work.payload)?;
    if !matches!(decoded, ActionV2::SpawnTokens(_)) || decoded != action.value {
        return Err(Error::Denied);
    }
    // The exact frozen binding, target identity and executor generation.
    if action.binding != binding(scope)
        || work.target != scope.target
        || work.executor_generation != scope.executor_generation
        || work.key.boot_epoch != scope.boot_epoch
        || work.key.controller_epoch != scope.controller_epoch
        || work.key != action.key
        || work.action_index != action.index
        || work.plan_version != scope.plan_version
        || action.version != scope.plan_version
    {
        return Err(Error::Denied);
    }
    if action.version <= action.prior_target_version || action.plan_digest == [0; 32] {
        return Err(Error::Stale);
    }
    // The rule deadline is derived from the protected sampled clock; the
    // publication values may not be widened or shifted by the caller.
    if action.until_ns != until || action.published_ns != scope.published_ns {
        return Err(Error::Denied);
    }
    Ok(decoded)
}

fn check_acceptance_time(scope: Scope, now: u64, until: u64) -> Result<(), Error> {
    if now < scope.published_ns {
        return Err(Error::Clock);
    }
    if now >= until || now > scope.apply_deadline_ns {
        return Err(Error::Expired);
    }
    Ok(())
}

/// The registered gate supplies the work and calls this from its claim
/// callback with exclusive access to both owners. No plan is created here.
pub(super) fn accept_registered(
    owner: &mut Owner,
    desired: &mut DesiredBank,
    scope: Scope,
    work: ApplyWorkV1<'_>,
    now: u64,
    verify_live: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    desired.accept(&work, ReportOrigin::Kernel, now, |action| {
        accept(
            owner,
            scope,
            action,
            work,
            ReportOrigin::Kernel,
            now,
            verify_live,
        )
    })
}

/// Accept one `SpawnTokens` work item through the protected D02 owner.
///
/// Must be called from inside the desired bank's exact acceptance callback.
/// `verify_live` is the caller's independent proof that the registered group
/// generation and live task resources still exist; the owner invokes it
/// before changing any state, so a failed proof leaves the policy untouched.
pub(super) fn accept(
    owner: &mut Owner,
    scope: Scope,
    action: PublishedAction,
    work: ApplyWorkV1<'_>,
    origin: ReportOrigin,
    now: u64,
    verify_live: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let until = rule_deadline(scope)?;
    let value = check_binding(scope, &action, work, origin, until)?;
    if action.accepted_ns.is_some() {
        return Err(Error::Busy);
    }
    check_acceptance_time(scope, now, until)?;
    if owner.version(scope.target)? != action.prior_target_version {
        return Err(Error::Stale);
    }
    let target = Target::new(scope.boot_epoch, scope.executor_generation, scope.target);
    if !Origin::capture(owner, target, now)?.permits(value) {
        return Err(Error::Busy);
    }
    // The owner re-checks boot/executor/group/version/action/legal window and
    // is the only method that records the accepted SpawnTokens policy.
    owner.accept(&work, action.prior_target_version, until, now, verify_live)
}

/// Owner-produced receipt for the current D02 policy work, if the owner has a
/// terminal effect. Returns the exact owner bytes; no local report is built.
pub(super) fn report(owner: &Owner, scope: Scope) -> Result<Receipt, Error> {
    rule_deadline(scope)?;
    let mut raw = [0u8; MAX_APPLY_REPORT_BYTES];
    let n = owner.report(scope.target, &mut raw)?;
    if n != REPORT_BYTES {
        return Err(Error::Invalid);
    }
    let receipt = Receipt {
        bytes: raw[..REPORT_BYTES].try_into().map_err(|_| Error::Invalid)?,
        len: REPORT_BYTES as u16,
    };
    check_receipt(scope, &receipt)?;
    Ok(receipt)
}

/// Validate that an already decoded report belongs to this exact D02 scope.
fn check_receipt(scope: Scope, receipt: &Receipt) -> Result<ApplyReportV1<'_>, Error> {
    let r = receipt.decode()?;
    if r.domain_id != DOMAIN
        || r.target != scope.target
        || r.executor_generation != scope.executor_generation
        || r.key.boot_epoch != scope.boot_epoch
        || r.key.controller_epoch != scope.controller_epoch
        || r.plan_version != scope.plan_version
        || r.action_index >= 16
    {
        return Err(Error::Denied);
    }
    if !matches!(
        ActionV2::decode(DOMAIN, 1, r.action)?,
        ActionV2::SpawnTokens(_)
    ) {
        return Err(Error::Denied);
    }
    Ok(r)
}

/// Verify that the D02 owner actually reports this exact `work` as Applied and
/// return the owner-produced receipt. Mirrors `signed_d01::verify_applied`:
/// verification must happen while the accepted rule window is still live.
pub(super) fn verify_effect(
    owner: &Owner,
    scope: Scope,
    work: ApplyWorkV1<'_>,
    now: u64,
) -> Result<Receipt, Error> {
    let until = rule_deadline(scope)?;
    if work.domain != DOMAIN
        || !work.key.valid()
        || work.action_index >= 16
        || work.target != scope.target
        || work.executor_generation != scope.executor_generation
        || work.key.boot_epoch != scope.boot_epoch
        || work.key.controller_epoch != scope.controller_epoch
        || work.plan_version != scope.plan_version
        || !matches!(
            ActionV2::decode(DOMAIN, 1, work.payload)?,
            ActionV2::SpawnTokens(_)
        )
    {
        return Err(Error::Denied);
    }
    if now < scope.published_ns {
        return Err(Error::Clock);
    }
    if now >= until {
        return Err(Error::Expired);
    }
    let receipt = report(owner, scope)?;
    let r = receipt.decode()?;
    if r.state != ActionStatus::Applied {
        return Err(match r.state {
            ActionStatus::Cancelled => Error::Expired,
            ActionStatus::Rejected => Error::Denied,
            _ => Error::NotReady,
        });
    }
    if !work.matches_report(r) || r.completed_ns < scope.published_ns || r.completed_ns > now {
        return Err(Error::Denied);
    }
    // Independent read-back of the exact owner receipt against owner state.
    owner.verify_report(&r)?;
    Ok(receipt)
}

/// The terminal gate callback for a D02 report. Only the owner's own report
/// for this exact scope is accepted; any forged target/action/version/state is
/// denied.
pub(super) fn verify_report(
    owner: &Owner,
    scope: Scope,
    report: &ApplyReportV1<'_>,
) -> Result<(), Error> {
    rule_deadline(scope)?;
    if report.domain_id != DOMAIN
        || report.target != scope.target
        || report.executor_generation != scope.executor_generation
        || report.key.boot_epoch != scope.boot_epoch
        || report.key.controller_epoch != scope.controller_epoch
        || report.plan_version != scope.plan_version
        || report.action_index >= 16
    {
        return Err(Error::Denied);
    }
    if !matches!(
        ActionV2::decode(DOMAIN, 1, report.action)?,
        ActionV2::SpawnTokens(_)
    ) {
        return Err(Error::Denied);
    }
    owner.verify_report(report)
}

/// Late completion is reconciled against the original acceptance window.
/// Expiry of the rule cannot destroy an already accepted create obligation.
fn accepted_work(
    owner: &Owner,
    desired: &DesiredBank,
    scope: Scope,
    work: ApplyWorkV1<'_>,
) -> Result<PublishedAction, Error> {
    let until = rule_deadline(scope)?;
    let action = desired.pending(DOMAIN, scope.target)?.ok_or(Error::Stale)?;
    check_binding(scope, &action, work, ReportOrigin::Kernel, until)?;
    let accepted = action.accepted_ns.ok_or(Error::NotReady)?;
    check_acceptance_time(scope, accepted, until)?;
    owner.verify_policy_work(&work, accepted, until)?;
    Ok(action)
}

/// Seal a no-effect expiry through the protected D02 owner after its rule
/// deadline has elapsed. The returned receipt is the owner's Cancelled report
/// (`result = -7`); no token limit is refunded by the adapter.
pub(super) fn expire(
    owner: &mut Owner,
    desired: &DesiredBank,
    scope: Scope,
    work: ApplyWorkV1<'_>,
    now: u64,
    verify_no_effect: impl FnOnce() -> Result<(), Error>,
) -> Result<Receipt, Error> {
    accepted_work(owner, desired, scope, work)?;
    owner.expire(scope.target, now, verify_no_effect)?;
    let receipt = report(owner, scope)?;
    if receipt.decode()?.state != ActionStatus::Cancelled {
        return Err(Error::Denied);
    }
    Ok(receipt)
}

/// Invoked only by the registered gate's terminal callback. A failed
/// independent handoff leaves both the owner receipt and the desired slot
/// intact. After successful handoff neither owner needs a fallible write.
pub(super) fn finish_registered(
    owner: &mut Owner,
    desired: &mut DesiredBank,
    scope: Scope,
    work: ApplyWorkV1<'_>,
    now: u64,
    take_custody: impl FnOnce(&Receipt) -> Result<(), Error>,
) -> Result<Receipt, Error> {
    let action = accepted_work(owner, desired, scope, work)?;
    let receipt = report(owner, scope)?;
    let terminal = receipt.decode()?;
    if !work.matches_report(terminal) {
        return Err(Error::Denied);
    }
    desired.finish(&terminal, ReportOrigin::Kernel, now, |current| {
        if current != action {
            return Err(Error::Stale);
        }
        retire(owner, scope, &receipt, || take_custody(&receipt))
    })?;
    Ok(receipt)
}

/// Close the exact owner receipt after the terminal gate consumed it. The
/// caller supplies the independent physical-resource/custody proof.
pub(super) fn retire(
    owner: &mut Owner,
    scope: Scope,
    receipt: &Receipt,
    verify_custody: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    rule_deadline(scope)?;
    let r = receipt.decode()?;
    verify_report(owner, scope, &r)?;
    owner.retire(scope.target, receipt.as_bytes(), verify_custody)
}

/// Exact D02 owner receipt bytes, copied from `Owner::report`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Receipt {
    bytes: [u8; REPORT_BYTES],
    len: u16,
}

impl Receipt {
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub(super) fn decode(&self) -> Result<ApplyReportV1<'_>, Error> {
        ApplyReportV1::decode(self.as_bytes())
    }
}

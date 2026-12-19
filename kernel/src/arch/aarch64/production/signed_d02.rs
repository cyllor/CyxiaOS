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
//! # Deliberately not wired into `signed_control::native` yet
//!
//! The only production [`Owner`] is the private
//! `signed_business::task_services::D02` static and the signed D02 group
//! identity is hidden behind `task_services::Grant::group`. Neither is
//! reachable from `signed_control`: `task_services` is a private sibling
//! module and its owner/grant accessors are `pub(super)` only, while the
//! `D02` static itself is private. `signed_control` also owns only one fixed
//! D01 `Setup` target and one `policy_lock` root, so publishing/claiming a
//! domain-2 action needs a registered D02 target and a second routing path.
//! Wiring therefore requires two minimal `task_services` accessors (a
//! CPU0-serialized `&mut Owner` borrow and the signed group `Identity` for the
//! live boot epoch) plus a `native.rs` routing change; neither may be made
//! from this lane's write scope. Until then this module is compiled as part of
//! the signed business package but is not called by
//! `native.rs`/`native/apply.rs`, and the production DOMAIN2 dispatch remains
//! open.
#![allow(dead_code)] // DOMAIN2 dispatch is pending the accessors above.

use cyxia_kernel_core::control_plane::{
    Error, Identity,
    action_schema_v2::ActionV2,
    apply_report_v1::{
        APPLY_HEADER_BYTES, ActionStatus, ApplyReportV1, ExecutorBindingV1, MAX_APPLY_REPORT_BYTES,
        ReportOrigin,
    },
    apply_work_v1::ApplyWorkV1,
    d02_owner_v0199::Owner,
    desired_plan_v0199::PublishedAction,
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

/// Kernel-origin executor binding for the exact D02 group. Only the protected
/// CPU0 kernel role may carry `SpawnTokens`; there is no EL0 endpoint binding.
pub(super) const fn binding(scope: Scope) -> ExecutorBindingV1 {
    ExecutorBindingV1 {
        domain: DOMAIN,
        role: 1,
        active: true,
        target: scope.target,
        executor_generation: scope.executor_generation,
        holder: NO_HOLDER,
        endpoint_cap_id: 0,
    }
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

/// Check that `action` is the exact desired-bank publication this `work` was
/// built from and that the kernel-origin authority and rule window still hold.
fn check_work(
    scope: Scope,
    action: &PublishedAction,
    work: ApplyWorkV1<'_>,
    origin: ReportOrigin,
    now: u64,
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
    if action.accepted_ns.is_some() {
        return Err(Error::Busy);
    }
    if action.version <= action.prior_target_version || action.plan_digest == [0; 32] {
        return Err(Error::Stale);
    }
    // The rule deadline is derived from the protected sampled clock; the
    // publication values may not be widened or shifted by the caller.
    if action.until_ns != until || action.published_ns != scope.published_ns {
        return Err(Error::Denied);
    }
    if now < scope.published_ns {
        return Err(Error::Clock);
    }
    if now >= until || now > scope.apply_deadline_ns {
        return Err(Error::Expired);
    }
    Ok(decoded)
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
    check_work(scope, &action, work, origin, now, until)?;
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

/// Seal a no-effect expiry through the protected D02 owner after its rule
/// deadline has elapsed. The returned receipt is the owner's Cancelled report
/// (`result = -7`); no token limit is refunded by the adapter.
pub(super) fn expire(
    owner: &mut Owner,
    scope: Scope,
    now: u64,
    verify_no_effect: impl FnOnce() -> Result<(), Error>,
) -> Result<Receipt, Error> {
    rule_deadline(scope)?;
    owner.expire(scope.target, now, verify_no_effect)?;
    let receipt = report(owner, scope)?;
    if receipt.decode()?.state != ActionStatus::Cancelled {
        return Err(Error::Denied);
    }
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

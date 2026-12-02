//! Owner evidence for the opt-in group publication path.
//!
//! The native scheduler and the protected SnapshotStore currently supply
//! D01. The selector, wire target and DecisionRecord cannot supply missing
//! family, other domain-owner, or resource ledger authority.

#![cfg(all(feature = "v0301-sharded-tickets", cyxia_startup_catalog))]

use super::{NativeControl, now_ns, signed_business, signed_d01::OrdinaryD01};
use cyxia_kernel_core::control_plane::{
    Error, candidate_registry_v0199::FrozenCandidates, decision_record_v3::DECISION_BYTES,
    plan_wire_v2::PlanV2, registered_gate_v3::TrustedRegistrationScope, snapshot_store_v3::Target,
};

/// Use the owning CPU0 state, not a cached group registration. The returned
/// target and candidates share custody with that state. Family and PREPARE
/// checks belong to their independent owners and are still required.
pub(super) fn preflight_group_registration<'a>(
    state: &'a NativeControl,
    plan: &PlanV2<'_>,
    sidecars: &[[u8; DECISION_BYTES]],
    context: TrustedRegistrationScope,
) -> Result<(Target, &'a FrozenCandidates, OrdinaryD01), Error> {
    if sidecars.len() != usize::from(plan.header.action_count) {
        return Err(Error::Invalid);
    }
    // D01 has one boot-admitted target. Adding an action for any other target
    // needs its native observation and independently frozen candidates.
    let [record] = sidecars else {
        return Err(Error::NotReady);
    };
    let setup = state.setup.ok_or(Error::NotReady)?;
    let target = setup.target;
    let action = plan.action(0)?;
    if action.domain_id != target.domain {
        return Err(Error::NotReady);
    }
    if action.target_id != target.object.id {
        return Err(Error::Denied);
    }
    let sample = state.sample.ok_or(Error::NotReady)?;
    if action.target_generation != target.object.generation
        || context.boot_epoch != setup.boot_epoch
        || context.controller_epoch != setup.controller_epoch
        || context.rules_generation != setup.rules.generation
        || context.base_plan_version != sample.base_version
        || sample.base_version != state.desired.version()
        || !signed_business::is_live_epoch(setup.boot_epoch)
    {
        return Err(Error::Stale);
    }
    let observation = setup.observe(context.now_ns)?;
    // Check the real scheduler identity, generations, and current weight
    // before reading the protected capture. Sample time only narrows here.
    if !sample.matches(observation) {
        return Err(Error::Stale);
    }
    let ordinary = observation.ordinary_for(target)?;
    let now = now_ns();
    if now < context.now_ns {
        return Err(Error::Clock);
    }
    let context = TrustedRegistrationScope {
        now_ns: now,
        ..context
    };
    let candidates = FrozenCandidates::resolve_group_registration(
        &state.snapshots,
        target,
        state.sample_candidates.as_ref(),
        context,
        |registered| {
            if registered == observation.domain.target {
                Ok(())
            } else {
                Err(Error::Stale)
            }
        },
    )?;
    candidates.check_group_selection(plan, 0, record, context)?;
    Ok((target, candidates, ordinary))
}

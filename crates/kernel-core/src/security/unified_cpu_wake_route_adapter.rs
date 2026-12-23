//! Default-off W08 route adapter: model-minted CPU eligibility to the A09-08
//! wake-route hint model.
//!
//! Compiled only with the non-default `unified-cpu-pool` Cargo feature. It is
//! a pure host-verifiable seam: no hardware access, no SGIR, no GIC enable,
//! no scheduler state and no budget accounting.
//!
//! # Protected eligibility input seam
//!
//! This adapter does not accept a caller-asserted CPU list, a mask bit, a
//! `CpuLayout`, a slot number or a "hint" as eligibility. Its input is either
//! an [`EligibilityObservation`] that is re-evaluated through
//! [`EligibilityObservation::authorize`] for every candidate CPU, or a slice
//! of [`EligibleCpu`] verdicts that only [`UnifiedCpuProfile::authorize`] /
//! [`EligibilityObservation::authorize`] can mint (the fields are private and
//! there is no public constructor). A denied verdict is simply not a member
//! of the route's eligible set; it never widens an audience.
//!
//! The eligibility locator is a 32-bit model value while the wake-route model
//! carries the 16-bit `cyxia_contracts::CpuId`. The conversion is checked and
//! fails closed instead of truncating a wider locator.
//!
//! # What this is not
//!
//! The result is only a [`WakeHintPlan`]: it is not an acknowledgement, a
//! dispatch token, a grant, a capacity reservation or a stop proof. WakeRouteTable
//! remains the only target-bit selector and an eligible CPU without a matching
//! registration still fails the whole route inside that model. This module
//! neither enables SGI 11/12/13/14/15 nor changes any default route; G1-IF-01
//! has no frozen protected observation source in this tree, so the
//! feature-gated `signed_business` seam fails closed before calling it.
#![forbid(unsafe_code)]

use cyxia_contracts::CpuId;

use super::unified_cpu::{
    CpuEligibilityRequest, EligibleCpu, ObservationIdentity, UNIFIED_CPU_PROFILE_VERSION,
};
use super::unified_cpu_observation::{
    EligibilityObservation, ObservationDenial, ObservationEpochField, ObservationEpochs,
};
use super::unified_cpu_wake_route::{
    MAX_WAKE_TARGETS, UNIFIED_CPU_WAKE_ROUTE_VERSION, WakeAudience, WakeEligibleCpu, WakeHintPlan,
    WakeNoticeKind, WakeRouteError, WakeRouteTable, WakeTargetRegistration,
};

/// Fail-closed reason the adapter refuses to produce a wake-hint plan.
///
/// None of these variants is authority, a receipt or a stop fact: a refusal
/// only means no hint task is emitted by this adapter for that input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeRouteAdapterError {
    /// The caller's current epoch tuple is not the captured observation's
    /// tuple. The whole view is stale; no partial route is produced.
    StaleObservation(ObservationEpochField),
    /// A model CPU locator does not fit the 16-bit wake-route locator. It is
    /// rejected, never truncated.
    LocatorOutOfRange(u32),
    /// More model-minted verdicts than the bounded GICv2 target table.
    TooManyEligible(usize),
    /// More eligibility requests than the bounded GICv2 target table.
    TooManyRequests(usize),
    /// A verdict carries a model schema version this adapter does not
    /// implement.
    UnsupportedEligibilityVersion(u16),
    /// Verdicts supplied for one plan come from more than one eligibility
    /// profile generation; that set is not one coherent observation.
    MixedProfileGeneration,
    /// Verdicts supplied for one plan carry more than one complete
    /// observation identity (same profile generation, different
    /// topology/config/snapshot epoch).
    MixedObservationIdentity,
    /// A verdict came from a bare profile evaluation without a captured
    /// observation identity, so its epoch tuple is unknown.
    UnboundObservationIdentity,
    /// The pure route table rejected the registration snapshot or audience.
    Route(WakeRouteError),
}

fn check_observation_epochs(
    observation: &EligibilityObservation<'_>,
    current: ObservationEpochs,
) -> Result<(), WakeRouteAdapterError> {
    let observed = observation.epochs();
    if observed.topology_epoch != current.topology_epoch {
        return Err(WakeRouteAdapterError::StaleObservation(
            ObservationEpochField::Topology,
        ));
    }
    if observed.config_epoch != current.config_epoch {
        return Err(WakeRouteAdapterError::StaleObservation(
            ObservationEpochField::Config,
        ));
    }
    if observed.snapshot_seq != current.snapshot_seq {
        return Err(WakeRouteAdapterError::StaleObservation(
            ObservationEpochField::SnapshotSequence,
        ));
    }
    Ok(())
}

/// Convert one model-minted eligibility verdict into the wake-route eligible
/// member shape.
///
/// This is the protected input seam: an [`EligibleCpu`] is not constructible
/// from raw values, and the 32-bit model locator is checked rather than
/// truncated into the 16-bit route locator. The conversion grants nothing and
/// sends nothing.
pub fn wake_cpu_from_eligible(
    verdict: EligibleCpu,
) -> Result<WakeEligibleCpu, WakeRouteAdapterError> {
    if verdict.version() != UNIFIED_CPU_PROFILE_VERSION {
        return Err(WakeRouteAdapterError::UnsupportedEligibilityVersion(
            verdict.version(),
        ));
    }
    let raw = verdict.cpu().raw();
    let cpu = u16::try_from(raw).map_err(|_| WakeRouteAdapterError::LocatorOutOfRange(raw))?;
    Ok(WakeEligibleCpu::new(CpuId(cpu), verdict.cpu_generation()))
}

/// Plan one wake hint from eligibility verdicts the A09-02 model already
/// produced.
///
/// Every verdict must carry the same complete observation identity: profile
/// generation plus topology/config/snapshot epochs. Profile generation alone
/// is not enough to make two verdicts one coherent observation. A verdict
/// minted directly by [`UnifiedCpuProfile::authorize`] has no epoch identity
/// and is refused. The pure
/// [`WakeRouteTable::plan`] rules still apply unchanged: the set must be
/// non-empty, every member needs a matching registration row (same CPU and
/// CPU generation) and every target bit comes from that row. The result is a
/// hint destination only.
pub fn plan_from_eligible(
    table: &WakeRouteTable<'_>,
    kind: WakeNoticeKind,
    eligible: &[EligibleCpu],
    audience: WakeAudience<'_>,
) -> Result<WakeHintPlan, WakeRouteAdapterError> {
    if eligible.len() > MAX_WAKE_TARGETS {
        return Err(WakeRouteAdapterError::TooManyEligible(eligible.len()));
    }
    let mut mapped = [WakeEligibleCpu::new(CpuId(0), 0); MAX_WAKE_TARGETS];
    let mut identity: Option<ObservationIdentity> = None;
    for (index, verdict) in eligible.iter().copied().enumerate() {
        let Some(verdict_identity) = verdict.observation_identity() else {
            return Err(WakeRouteAdapterError::UnboundObservationIdentity);
        };
        if index == 0 {
            identity = Some(verdict_identity);
        } else if let Some(expected) = identity {
            if verdict_identity.profile_generation() != expected.profile_generation() {
                return Err(WakeRouteAdapterError::MixedProfileGeneration);
            }
            if verdict_identity != expected {
                return Err(WakeRouteAdapterError::MixedObservationIdentity);
            }
        } else {
            return Err(WakeRouteAdapterError::UnboundObservationIdentity);
        }
        mapped[index] = wake_cpu_from_eligible(verdict)?;
    }
    table
        .plan(kind, &mapped[..eligible.len()], audience)
        .map_err(WakeRouteAdapterError::Route)
}

/// Re-evaluate a captured eligibility observation for each candidate CPU and
/// plan one wake hint over the resulting eligible set.
///
/// The epoch tuple is checked before any request. Each request is evaluated
/// on every call through [`EligibilityObservation::authorize`]; a denied
/// request is not a member of the eligible set (so an explicit recipient
/// subset naming it is rejected by the route model with
/// `RecipientNotEligible`). No decision is cached. A changed epoch returns
/// [`WakeRouteAdapterError::StaleObservation`] rather than a stale allow.
pub fn plan_from_observation(
    table: &WakeRouteTable<'_>,
    kind: WakeNoticeKind,
    observation: &EligibilityObservation<'_>,
    current: ObservationEpochs,
    requests: &[CpuEligibilityRequest<'_>],
    audience: WakeAudience<'_>,
) -> Result<WakeHintPlan, WakeRouteAdapterError> {
    if requests.len() > MAX_WAKE_TARGETS {
        return Err(WakeRouteAdapterError::TooManyRequests(requests.len()));
    }
    check_observation_epochs(observation, current)?;
    let mut mapped = [WakeEligibleCpu::new(CpuId(0), 0); MAX_WAKE_TARGETS];
    let mut count = 0usize;
    for request in requests.iter().copied() {
        match observation.authorize(current, request) {
            Ok(verdict) => {
                mapped[count] = wake_cpu_from_eligible(verdict)?;
                count += 1;
            }
            Err(ObservationDenial::Stale(field)) => {
                return Err(WakeRouteAdapterError::StaleObservation(field));
            }
            // The model did not admit this CPU. It is not an eligible member
            // of the route, and the audience is never widened to compensate.
            Err(_) => {}
        }
    }
    table
        .plan(kind, &mapped[..count], audience)
        .map_err(WakeRouteAdapterError::Route)
}

/// Input to the default-off settlement wake classification.
///
/// This is the same protected eligibility-input shape the kernel seam would
/// supply once G1-IF-01 has a real source. The classification itself is a
/// pure model function so the default-off decision can be tested without
/// touching GIC state.
#[derive(Clone, Copy, Debug)]
pub struct SettlementWakeInput<'a> {
    /// One captured eligibility observation.
    pub observation: EligibilityObservation<'a>,
    /// Caller's current epoch tuple.
    pub current: ObservationEpochs,
    /// Candidate requests re-evaluated through the observation.
    pub requests: &'a [CpuEligibilityRequest<'a>],
    /// Per-CPU hardware target registration rows.
    pub registrations: &'a [WakeTargetRegistration],
}

/// Why a present settlement wake input was denied by the candidate route.
///
/// Every variant is a refusal: the caller must not use the legacy target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettlementWakeSuppression {
    /// The executing CPU is not a registered worker sender slot.
    SenderNotWorker,
    /// The registration snapshot itself was rejected.
    Registration(WakeRouteError),
    /// Eligibility evaluation or route planning was refused.
    Route(WakeRouteAdapterError),
    /// The route did not produce exactly one recipient.
    RecipientCount(usize),
    /// The legacy slot-0 settlement target is not registered.
    Slot0TargetUnavailable,
    /// The single target is not the target already enabled for slot 0.
    TargetNotSlot0(u8),
}

/// Result of classifying the default-off settlement wake candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettlementWakeDecision {
    /// The protected input seam is absent; the legacy route may run.
    NoInput,
    /// The protected input existed and the candidate refused it. No wake
    /// hint may be sent and the caller must not fall back to the legacy path.
    Suppress(SettlementWakeSuppression),
    /// The candidate selected exactly the slot-0 settlement target.
    Target(u8),
}

/// Decide the settlement wake route from an optional protected input.
///
/// Only [`SettlementWakeDecision::NoInput`] permits the caller's legacy
/// fallback. Once any protected input exists, an empty eligible set, a stale
/// epoch, a denied CPU 0, a non-slot-0 single target, a bad registration or a
/// non-worker sender all become [`SettlementWakeDecision::Suppress`].
pub fn settlement_wake_decision(
    input: Option<SettlementWakeInput<'_>>,
    sender_slot: Option<usize>,
    slot0_target: Option<u8>,
) -> SettlementWakeDecision {
    let Some(input) = input else {
        return SettlementWakeDecision::NoInput;
    };
    if sender_slot.is_none() {
        return SettlementWakeDecision::Suppress(SettlementWakeSuppression::SenderNotWorker);
    }
    let table = match WakeRouteTable::new(UNIFIED_CPU_WAKE_ROUTE_VERSION, input.registrations) {
        Ok(table) => table,
        Err(error) => {
            return SettlementWakeDecision::Suppress(SettlementWakeSuppression::Registration(
                error,
            ));
        }
    };
    let plan = match plan_from_observation(
        &table,
        WakeNoticeKind::SettlementHint,
        &input.observation,
        input.current,
        input.requests,
        WakeAudience::AllEligible,
    ) {
        Ok(plan) => plan,
        Err(error) => {
            return SettlementWakeDecision::Suppress(SettlementWakeSuppression::Route(error));
        }
    };
    if plan.recipient_count() != 1 {
        return SettlementWakeDecision::Suppress(SettlementWakeSuppression::RecipientCount(
            plan.recipient_count(),
        ));
    }
    let Some(slot0_target) = slot0_target else {
        return SettlementWakeDecision::Suppress(SettlementWakeSuppression::Slot0TargetUnavailable);
    };
    let target = plan.target_mask();
    if target != slot0_target {
        return SettlementWakeDecision::Suppress(SettlementWakeSuppression::TargetNotSlot0(target));
    }
    SettlementWakeDecision::Target(target)
}

/// Resolve the actual target after the candidate decision.
///
/// Only [`SettlementWakeDecision::NoInput`] returns the legacy target. Any
/// present-but-refused input returns `None`, which the caller must interpret
/// as "suppress this notification", not as an invitation to fall back.
pub const fn resolve_settlement_wake_target(
    decision: SettlementWakeDecision,
    legacy_target: u8,
) -> Option<u8> {
    match decision {
        SettlementWakeDecision::NoInput => Some(legacy_target),
        SettlementWakeDecision::Target(target) => Some(target),
        SettlementWakeDecision::Suppress(_) => None,
    }
}

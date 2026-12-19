//! W08 default-off candidate seam: settlement wake through the model-minted
//! eligibility adapter.
//!
//! Compiled only with the non-default `unified-cpu-pool` Cargo feature. It
//! does not change `WAKE_TARGETS`, the SGI numbers, `register_realtime_wake`,
//! `realtime_routes`, `valid_settlement_wake` or `valid_realtime_wake`; the
//! legacy CPU0 SGI11 route stays in force unless a protected input is present.
//!
//! # Why the candidate route refuses today
//!
//! `WakeRouteTable` needs one hardware target registration row per CPU with
//! that CPU's instance generation, and the adapter needs a coherent
//! eligibility observation (`UnifiedCpuRecord` facts, epochs and per-request
//! generations). This tree has no protected source for those facts
//! (G1-IF-01 is NOT_READY: no protected live inventory, qualification
//! observation, coherent epochs or target-generation source). A
//! `CpuLayout` mask, a slot number, `WAKE_TARGETS` or a wake hint is not
//! eligibility and is never converted into a record here.
//!
//! `protected_settlement_input` is the seam the future G1-IF-01 owner must
//! fill. It has no implementation in this tree and returns `None`, so
//! `settlement_wake_target` returns `None` and the legacy route runs.
//!
//! # Hardware enablement is still authoritative
//!
//! Even when a protected input exists, this candidate refuses any plan that
//! the current fixed hardware route cannot serve:
//! * `register_realtime_wake` enables SGI11 only on the slot-0 settlement
//!   consumer and SGI12 only on worker slots;
//! * `valid_settlement_wake` accepts only `slot == 0 && on_signed_cpu(0)` and
//!   requires the sender's GIC source target to be one of the registered
//!   worker targets.
//!
//! An eligible plan must therefore be sent by a registered worker slot and
//! select exactly the one target already registered for slot 0. Anything else
//! is an unservable (muted or fatal) SGI and is refused. No interrupt number
//! is allocated or changed and the result remains only a hint.

use super::{BUSINESS_CORES, WAKE_TARGETS};
use cyxia_arch_aarch64::cpu;
use cyxia_kernel_core::security::unified_cpu::CpuEligibilityRequest;
use cyxia_kernel_core::security::unified_cpu_observation::{
    EligibilityObservation, ObservationEpochs,
};
use cyxia_kernel_core::security::unified_cpu_wake_route::{
    UNIFIED_CPU_WAKE_ROUTE_VERSION, WakeAudience, WakeNoticeKind, WakeRouteTable,
    WakeTargetRegistration,
};
use cyxia_kernel_core::security::unified_cpu_wake_route_adapter::plan_from_observation;

/// One candidate wake-route input for the settlement hint.
///
/// This is the protected eligibility-input seam the future G1-IF-01 owner
/// supplies: one coherent observation, the current epoch tuple, the candidate
/// requests the model re-evaluates and the self-reported hardware target
/// registration row for each CPU. There is intentionally no constructor in
/// this module deriving a field from `CpuLayout`, `BUSINESS_MASK`,
/// `WAKE_TARGETS`, a CPU number or a wake hint.
pub(super) struct ProtectedSettlementWakeInput<'a> {
    pub(super) observation: EligibilityObservation<'a>,
    pub(super) current: ObservationEpochs,
    pub(super) requests: &'a [CpuEligibilityRequest<'a>],
    pub(super) registrations: &'a [WakeTargetRegistration],
}

/// The G1-IF-01 protected observation seam. No protected source exists in
/// this tree, so it fails closed. This function must never infer eligibility
/// from a mask bit, slot classification, online bit or hint.
fn protected_settlement_input<'a>() -> Option<ProtectedSettlementWakeInput<'a>> {
    None
}

/// Candidate settlement wake target derived through `WakeRouteTable`.
///
/// Returns `None` whenever the protected input is absent (today) or the plan
/// is not exactly the single target already enabled for the slot-0 settlement
/// consumer. The caller then keeps the unmodified legacy route.
pub(super) fn settlement_wake_target() -> Option<u8> {
    let sender = cpu::registered_slot()?;
    if !(1..=BUSINESS_CORES).contains(&sender) {
        return None;
    }
    let input = protected_settlement_input()?;
    let table = WakeRouteTable::new(UNIFIED_CPU_WAKE_ROUTE_VERSION, input.registrations).ok()?;
    let plan = plan_from_observation(
        &table,
        WakeNoticeKind::SettlementHint,
        &input.observation,
        input.current,
        input.requests,
        WakeAudience::AllEligible,
    )
    .ok()?;
    if plan.recipient_count() != 1 {
        return None;
    }
    let target = plan.target_mask();
    (target == WAKE_TARGETS.target(0)?).then_some(target)
}

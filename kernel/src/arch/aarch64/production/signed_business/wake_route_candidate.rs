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
//! `settlement_wake_decision` returns `NoInput` and the legacy route runs.
//! Once an input exists, every refusal is `Suppress`, never a fallback to the
//! legacy CPU0 SGI.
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
use cyxia_kernel_core::security::unified_cpu_wake_route_adapter::SettlementWakeInput;
use cyxia_kernel_core::security::unified_cpu_wake_route_adapter::settlement_wake_decision as classify_settlement_wake;
pub(super) use cyxia_kernel_core::security::unified_cpu_wake_route_adapter::{
    SettlementWakeDecision, resolve_settlement_wake_target,
};

/// One candidate wake-route input for the settlement hint.
///
/// This is the protected eligibility-input seam the future G1-IF-01 owner
/// supplies: one coherent observation, the current epoch tuple, the candidate
/// requests the model re-evaluates and the self-reported hardware target
/// registration row for each CPU. There is intentionally no constructor in
/// this module deriving a field from `CpuLayout`, `BUSINESS_MASK`,
/// `WAKE_TARGETS`, a CPU number or a wake hint.
/// The G1-IF-01 protected observation seam. No protected source exists in
/// this tree, so it fails closed. This function must never infer eligibility
/// from a mask bit, slot classification, online bit or hint.
fn protected_settlement_input<'a>() -> Option<SettlementWakeInput<'a>> {
    None
}

/// Candidate settlement wake decision derived through `WakeRouteTable`.
///
/// Returns `NoInput` only while the protected input seam is absent (today).
/// With any present input, a non-worker sender, a rejected registration,
/// stale/denied/empty eligibility, a non-single recipient set or a target
/// other than the one already enabled for the slot-0 settlement consumer is
/// `Suppress`: the caller must not send the legacy CPU0 SGI.
pub(super) fn settlement_wake_decision() -> SettlementWakeDecision {
    let input = protected_settlement_input();
    let sender = cpu::registered_slot().filter(|slot| (1..=BUSINESS_CORES).contains(slot));
    classify_settlement_wake(input, sender, WAKE_TARGETS.target(0))
}

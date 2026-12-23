#![cfg(feature = "unified-cpu-pool")]

//! Public-API contract for the A09/W09 completion-supply adapter.
//!
//! The behavioural positive/negative cases live inside the crate
//! (`src/domains/tasks/scheduler/unified_completion_supply/tests.rs`) because
//! the protected admission token has a crate-private constructor: host code
//! outside the crate cannot fabricate it from a public `EligibilityObservation`.
//! This integration target only pins the shape of the public API and the error
//! classification that does not need a token.

use cyxia_kernel_core::security::unified_cpu::{CpuAffinity, CpuId, IsaFeatures, PartitionAccess};
use cyxia_kernel_core::security::unified_cpu_observation::{ObservationDenial, ObservationEpochs};
use cyxia_prototype::domains::{
    Error,
    tasks::{
        CpuLayout, PlacementDenial, ProtectedCompletionAdmission, Scheduler,
        UnifiedCompletionBinding, UnifiedCompletionError, UnifiedCompletionSupply,
    },
};

/// Compile-time pin: `reserve` takes the crate-private protected admission
/// token (not a raw `EligibilityObservation`) plus an explicit current profile
/// generation. Any drift in this signature stops this target from compiling.
type ReserveSignature = fn(
    &mut Scheduler,
    &ProtectedCompletionAdmission<'static>,
    CpuId,
    u64,
    ObservationEpochs,
    IsaFeatures,
    CpuAffinity<'static>,
    PartitionAccess<'static>,
    CpuLayout,
    u64,
    u64,
    u64,
    u64,
) -> Result<Option<UnifiedCompletionSupply>, UnifiedCompletionError>;

#[test]
fn reserve_consumes_the_protected_admission_token_and_explicit_current_generation() {
    let _: ReserveSignature = UnifiedCompletionSupply::reserve;
    // The placement entry itself is inert public data; only the crate-private
    // admission token can carry it into the scheduler.
    assert!(core::mem::size_of::<UnifiedCompletionBinding>() > 0);
}

#[test]
fn placement_denials_are_not_reported_as_eligibility_denials() {
    assert_eq!(
        UnifiedCompletionError::Placement(PlacementDenial::NotBound).eligibility_denial(),
        None
    );
    assert_eq!(
        UnifiedCompletionError::Placement(PlacementDenial::Ambiguous).eligibility_denial(),
        None
    );
    assert_eq!(
        UnifiedCompletionError::Scheduler(Error::Busy).eligibility_denial(),
        None
    );
    assert_eq!(
        UnifiedCompletionError::Eligibility(ObservationDenial::NotDeclared).eligibility_denial(),
        Some(ObservationDenial::NotDeclared)
    );
}

#![cfg(feature = "unified-cpu-pool")]

//! Host-only A09/W09 cross tests: the real F02-01 completion-supply sequence
//! (`CompletionSupply`/`Scheduler`) behind the real A09-02 unified CPU
//! eligibility observation.
//!
//! These tests exercise the model layer only. They do not run a native task
//! body, capture a hardware stop, establish CPU0 native admission, or change
//! any default path. CPU ids, generations, features and time values here are
//! synthetic candidate inputs, not DeploymentProfile values.

use cyxia_kernel_core::security::unified_cpu::{
    CpuAdmissionState, CpuAffinity, CpuEligibilityDenial, CpuHealthState, CpuId, CpuIsaCapability,
    CpuOnlineState, IsaFeatures, PartitionAccess, PartitionId, UnifiedCpuRecord,
};
use cyxia_kernel_core::security::unified_cpu_observation::{
    EligibilityObservation, ObservationDenial, ObservationEpochs,
};
use cyxia_prototype::domains::{
    ObjectKey, WINDOW_NS,
    tasks::{
        BusinessReceipt, CompletionReceipt, CpuLayout, ExecutionStop, RunState, Scheduler,
        ThreadSpec, UnifiedCompletionBinding, UnifiedCompletionError, UnifiedCompletionSupply,
    },
};

const PROFILE_GEN: u64 = 9;
const CPU0_GEN: u64 = 21;
const SPARSE_CPU: u32 = 40;
const SPARSE_GEN: u64 = 31;
const LAYOUT_GEN: u64 = 7;
const EPOCHS: ObservationEpochs = ObservationEpochs {
    topology_epoch: 3,
    config_epoch: 4,
    snapshot_seq: 5,
};
const FEATURES: IsaFeatures = IsaFeatures::BASE.union(IsaFeatures::FP);
const PARTITION: PartitionId = PartitionId::new(2);

fn record(cpu: u32, generation: u64) -> UnifiedCpuRecord {
    UnifiedCpuRecord {
        cpu: CpuId::new(cpu),
        generation,
        online: CpuOnlineState::Online,
        health: CpuHealthState::Healthy,
        admission: CpuAdmissionState::Admitted,
        isa: CpuIsaCapability::Known(FEATURES),
        partition: PARTITION,
    }
}

fn records() -> [UnifiedCpuRecord; 2] {
    [record(0, CPU0_GEN), record(SPARSE_CPU, SPARSE_GEN)]
}

fn key(id: u64) -> ObjectKey {
    ObjectKey {
        id,
        generation: LAYOUT_GEN,
    }
}

fn layout_for(slot: u32) -> CpuLayout {
    CpuLayout {
        business_mask: 1u64 << slot,
        healthy_mask: 1u64 << slot,
        generation: LAYOUT_GEN,
    }
}

fn spec(cpu: u16, budget_ns: u64) -> ThreadSpec {
    ThreadSpec {
        key: key(0x100 + u64::from(cpu)),
        group: key(0x100),
        cpu,
        allowed_mask: 1u64 << cpu,
        minimum_ns: 0,
        budget_ns,
    }
}

fn scheduler_on(slot: u32) -> Scheduler {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(0x100)).unwrap();
    scheduler
        .admit(spec(slot as u16, 32_000_000), layout_for(slot), 1)
        .unwrap();
    scheduler
}

fn binding(slot: u32, generation: u64) -> UnifiedCompletionBinding {
    UnifiedCompletionBinding::new(slot as usize, CpuId::new(slot), generation)
}

#[test]
fn eligible_cpu0_gets_the_paired_supply_and_settles_business_then_completion() {
    // CPU0 is an ordinary eligible CPU: no mask or ID privilege is required.
    let records = records();
    let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, &records).unwrap();
    let layout = layout_for(0);
    let mut scheduler = scheduler_on(0);

    // Profile values are caller supplied; this deliberately uses values that
    // are not the old 89 ms / 1 ms candidate allocation.
    let maximum_ns = 2_000_000;
    let headroom_ns = 8_000_000;
    let completion_ns = 250_000;
    let supply = UnifiedCompletionSupply::reserve(
        &mut scheduler,
        binding(0, CPU0_GEN),
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout,
        1,
        maximum_ns,
        headroom_ns,
        completion_ns,
    )
    .unwrap()
    .expect("eligible CPU0 must be able to get the paired completion grant");

    let dispatch = supply.dispatch();
    assert_eq!(dispatch.cpu, 0);
    assert_eq!(dispatch.core_generation, LAYOUT_GEN);
    assert_eq!(dispatch.reserved_ns, maximum_ns);
    assert_eq!(supply.eligible().cpu(), CpuId::new(0));
    assert_eq!(supply.eligible().profile_generation(), PROFILE_GEN);
    assert_eq!(supply.eligible().cpu_generation(), CPU0_GEN);
    assert_eq!(supply.binding(), binding(0, CPU0_GEN));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(maximum_ns + completion_ns));

    // Exact Dispatch stop fact: the callback compares the actual grant and
    // reports only the trusted Returned/NotEntered observation.
    supply
        .confirm_stop(&mut scheduler, |observed| {
            assert_eq!(observed, dispatch);
            Ok(ExecutionStop::Returned)
        })
        .unwrap();
    assert!(supply.is_stopped(&scheduler).unwrap());
    // The original business debt remains active while only its stop is proven.
    assert_eq!(scheduler.active(0), Some(dispatch));

    let turn = supply
        .begin_completion(&mut scheduler, layout, 2_000_000)
        .unwrap();
    assert_eq!(turn.reserved_ns(), completion_ns);

    // Business and completion are independently measured and settled in that
    // order against the one scheduler ledger. Only the business interval is
    // attributed to the thread.
    supply
        .settle(
            &mut scheduler,
            turn,
            BusinessReceipt {
                actual_ns: 1_500_000,
                state: RunState::Runnable,
                finished_ns: 2_000_000,
                ran_workload: true,
            },
            CompletionReceipt {
                actual_ns: 120_000,
                finished_ns: 2_200_000,
            },
        )
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_620_000));
    assert_eq!(scheduler.thread_cpu_ns(dispatch.thread), Ok(1_500_000));
}

#[test]
fn ineligible_cpu0_is_refused_before_any_scheduler_debit() {
    let mut blocked = records();
    blocked[0].admission = CpuAdmissionState::NotAdmitted;
    let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, &blocked).unwrap();
    let layout = layout_for(0);
    let mut scheduler = scheduler_on(0);

    let result = UnifiedCompletionSupply::reserve(
        &mut scheduler,
        binding(0, CPU0_GEN),
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout,
        1,
        2_000_000,
        8_000_000,
        250_000,
    );
    assert_eq!(
        result,
        Err(UnifiedCompletionError::Eligibility(
            ObservationDenial::Model(CpuEligibilityDenial::NotAdmitted)
        ))
    );
    // The refusal happened before scheduler admission accounting.
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));

    // The legacy unpaired path still works for the same CPU: the adapter
    // gates only the paired completion supply, it does not become a new
    // placement authority.
    let legacy = scheduler
        .dispatch_with_window_headroom(0, layout, 1, 2_000_000, 8_000_000)
        .unwrap()
        .expect("the unchanged legacy dispatch path must remain available");
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(2_000_000));
    scheduler.cancel_unstarted(legacy, 2).unwrap();
    assert_eq!(scheduler.active(0), None);
}

#[test]
fn sparse_cpu_id_uses_the_same_adapter_without_special_casing() {
    let records = records();
    let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, &records).unwrap();
    let layout = layout_for(SPARSE_CPU);
    let mut scheduler = scheduler_on(SPARSE_CPU);

    let supply = UnifiedCompletionSupply::reserve(
        &mut scheduler,
        binding(SPARSE_CPU, SPARSE_GEN),
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Only(&[CpuId::new(SPARSE_CPU)]),
        PartitionAccess::Only(&[PARTITION]),
        layout,
        1,
        2_000_000,
        8_000_000,
        250_000,
    )
    .unwrap()
    .expect("a sparse eligible CPU uses the same paired supply path");
    let dispatch = supply.dispatch();
    assert_eq!(dispatch.cpu, SPARSE_CPU as u16);
    assert_eq!(supply.eligible().cpu(), CpuId::new(SPARSE_CPU));
    assert_eq!(scheduler.cpu_spent_ns(SPARSE_CPU as usize), Ok(2_250_000));
}

#[test]
fn stale_or_incomplete_observations_fail_closed_for_cpu0() {
    let layout = layout_for(0);

    // Every eligibility gate that the A09-02 model can refuse is checked
    // before any scheduler debit; none of them can become "CPU0 is special".
    let deny = |records: &[UnifiedCpuRecord],
                current: ObservationEpochs,
                required: IsaFeatures,
                affinity: CpuAffinity<'_>,
                partitions: PartitionAccess<'_>|
     -> UnifiedCompletionError {
        let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, records).unwrap();
        let mut scheduler = scheduler_on(0);
        let refused = UnifiedCompletionSupply::reserve(
            &mut scheduler,
            binding(0, CPU0_GEN),
            &observation,
            current,
            required,
            affinity,
            partitions,
            layout,
            1,
            2_000_000,
            8_000_000,
            250_000,
        )
        .unwrap_err();
        assert_eq!(scheduler.active(0), None);
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
        refused
    };
    let base = records();

    let mut stale_profile_epochs = EPOCHS;
    stale_profile_epochs.config_epoch += 1;
    assert_eq!(
        deny(
            &base,
            stale_profile_epochs,
            FEATURES,
            CpuAffinity::Any,
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Stale(
            cyxia_kernel_core::security::unified_cpu_observation::ObservationEpochField::Config
        ))
    );

    let mut offline = base;
    offline[0].online = CpuOnlineState::Offline;
    assert_eq!(
        deny(
            &offline,
            EPOCHS,
            FEATURES,
            CpuAffinity::Any,
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::Offline
        ))
    );

    let mut draining = base;
    draining[0].health = CpuHealthState::Draining;
    assert_eq!(
        deny(
            &draining,
            EPOCHS,
            FEATURES,
            CpuAffinity::Any,
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::Draining
        ))
    );

    let mut unknown_admission = base;
    unknown_admission[0].admission = CpuAdmissionState::Unknown;
    assert_eq!(
        deny(
            &unknown_admission,
            EPOCHS,
            FEATURES,
            CpuAffinity::Any,
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::AdmissionUnknown
        ))
    );

    let mut unknown_isa = base;
    unknown_isa[0].isa = CpuIsaCapability::Unknown;
    assert_eq!(
        deny(
            &unknown_isa,
            EPOCHS,
            FEATURES,
            CpuAffinity::Any,
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::CapabilityUnknown
        ))
    );

    assert_eq!(
        deny(
            &base,
            EPOCHS,
            IsaFeatures::CRYPTO,
            CpuAffinity::Any,
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::IsaIncompatible
        ))
    );
    assert_eq!(
        deny(
            &base,
            EPOCHS,
            FEATURES,
            CpuAffinity::Only(&[]),
            PartitionAccess::Any
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::AffinityDenied
        ))
    );
    assert_eq!(
        deny(
            &base,
            EPOCHS,
            FEATURES,
            CpuAffinity::Any,
            PartitionAccess::Only(&[PartitionId::new(99)])
        ),
        UnifiedCompletionError::Eligibility(ObservationDenial::Model(
            CpuEligibilityDenial::PartitionDenied
        ))
    );

    // Wrong CPU generation is stale (the observation is not "repaired"), and
    // an undeclared locator is denied rather than defaulting to CPU0.
    let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, &base).unwrap();
    let mut scheduler = scheduler_on(0);
    let stale_cpu_result = UnifiedCompletionSupply::reserve(
        &mut scheduler,
        binding(0, CPU0_GEN + 1),
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout,
        1,
        2_000_000,
        8_000_000,
        250_000,
    );
    assert_eq!(
        stale_cpu_result,
        Err(UnifiedCompletionError::Eligibility(
            ObservationDenial::Model(CpuEligibilityDenial::StaleCpuGeneration)
        ))
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));

    let mut undeclared_scheduler = Scheduler::new();
    undeclared_scheduler.register_group(key(0x100)).unwrap();
    let undeclared_binding = UnifiedCompletionBinding::new(5, CpuId::new(5), 1);
    let undeclared = UnifiedCompletionSupply::reserve(
        &mut undeclared_scheduler,
        undeclared_binding,
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout_for(5),
        1,
        2_000_000,
        8_000_000,
        250_000,
    );
    assert_eq!(
        undeclared,
        Err(UnifiedCompletionError::Eligibility(
            ObservationDenial::NotDeclared
        ))
    );
}

#[test]
fn admitted_pair_is_not_revoked_by_a_later_observation_change() {
    // The observation is the admission gate for a new pair. Once admitted,
    // the exact business stop and its prepaid completion interval remain an
    // accepted obligation even if the observation epochs later move.
    let records = records();
    let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, &records).unwrap();
    let layout = layout_for(0);
    let mut scheduler = scheduler_on(0);
    let supply = UnifiedCompletionSupply::reserve(
        &mut scheduler,
        binding(0, CPU0_GEN),
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout,
        1,
        2_000_000,
        8_000_000,
        250_000,
    )
    .unwrap()
    .unwrap();
    let dispatch = supply.dispatch();

    let mut later_epochs = EPOCHS;
    later_epochs.topology_epoch += 1;
    // A new admission is measured against the now-stale current epoch and
    // would be refused; the admitted pair below does not consume it again.
    let mut fresh_scheduler = scheduler_on(0);
    let refused = UnifiedCompletionSupply::reserve(
        &mut fresh_scheduler,
        binding(0, CPU0_GEN),
        &observation,
        later_epochs,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout,
        1,
        2_000_000,
        8_000_000,
        250_000,
    );
    assert_eq!(
        refused,
        Err(UnifiedCompletionError::Eligibility(ObservationDenial::Stale(
            cyxia_kernel_core::security::unified_cpu_observation::ObservationEpochField::Topology
        )))
    );
    assert_eq!(fresh_scheduler.cpu_spent_ns(0), Ok(0));

    supply
        .confirm_stop(&mut scheduler, |observed| {
            assert_eq!(observed, dispatch);
            Ok(ExecutionStop::Returned)
        })
        .unwrap();
    let turn = supply
        .begin_completion(&mut scheduler, layout, 2_000_000)
        .unwrap();
    supply
        .settle(
            &mut scheduler,
            turn,
            BusinessReceipt {
                actual_ns: 1_500_000,
                state: RunState::Runnable,
                finished_ns: 2_000_000,
                ran_workload: true,
            },
            CompletionReceipt {
                actual_ns: 120_000,
                finished_ns: 2_200_000,
            },
        )
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1_620_000));
}

#[test]
fn not_entered_settles_zero_business_and_the_paid_completion_only() {
    let records = records();
    let observation = EligibilityObservation::new(PROFILE_GEN, EPOCHS, &records).unwrap();
    let layout = layout_for(0);
    let mut scheduler = scheduler_on(0);
    let supply = UnifiedCompletionSupply::reserve(
        &mut scheduler,
        binding(0, CPU0_GEN),
        &observation,
        EPOCHS,
        FEATURES,
        CpuAffinity::Any,
        PartitionAccess::Any,
        layout,
        1,
        2_000_000,
        8_000_000,
        250_000,
    )
    .unwrap()
    .unwrap();
    let dispatch = supply.dispatch();
    supply
        .confirm_stop(&mut scheduler, |observed| {
            assert_eq!(observed, dispatch);
            Ok(ExecutionStop::NotEntered)
        })
        .unwrap();
    let turn = supply
        .begin_completion(&mut scheduler, layout, 2_000_000)
        .unwrap();
    supply
        .settle(
            &mut scheduler,
            turn,
            BusinessReceipt {
                actual_ns: 0,
                state: RunState::Runnable,
                finished_ns: 2_000_000,
                ran_workload: false,
            },
            CompletionReceipt {
                actual_ns: 120_000,
                finished_ns: 2_200_000,
            },
        )
        .unwrap();
    assert_eq!(scheduler.thread_cpu_ns(dispatch.thread), Ok(0));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(120_000));
    // The paired window still has to respect WINDOW_NS; this is just a guard
    // that the candidate did not accidentally use a different cadence.
    assert!(2_200_000 < WINDOW_NS);
}

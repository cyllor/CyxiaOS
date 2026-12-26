//! Signed diagnostic path, using the actual scheduler and explicit clock samples.
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/capacity_observation.rs"]
mod capacity_observation;

use capacity_observation::{CapacityObservation, MISSING_CAPACITY, MISSING_CLOCK, MISSING_LAYOUT};
use cyxia_kernel_core::v0302::time_quality_v040::{
    ClockDomain, ClockDomainId, ClockGeneration, Frequency, TimeQuality, TimeRead,
    read_clock_quality_v3,
};
use cyxia_prototype::domains::{
    ObjectKey,
    tasks::{CpuLayout, Scheduler, SchedulingProfile, ThreadSpec},
};

const LAYOUT: CpuLayout = CpuLayout {
    generation: 7,
    healthy_mask: 0b101,
    business_mask: 0b111,
};

fn bounded(at: u64, generation: u64) -> Option<TimeRead> {
    Some(
        ClockDomain::new(
            ClockDomainId(1),
            ClockGeneration(generation),
            Frequency::hz(1_000_000_000).unwrap(),
            TimeQuality::Bounded {
                error_ns: 0,
                valid_span_ns: 1_000,
            },
        )
        .read_ns(at),
    )
}

fn scheduler() -> Scheduler {
    Scheduler::new_with_profile(SchedulingProfile::from_window_ns(1_000).unwrap())
}

#[test]
fn reads_live_commitments_including_cpu_zero_and_uses_eligible_window_only() {
    let mut scheduler = scheduler();
    let group = ObjectKey {
        id: 10,
        generation: 1,
    };
    scheduler.register_group(group).unwrap();
    let mut capacity = CapacityObservation::new();
    assert_eq!(
        capacity.sample(&scheduler, bounded(0, 1), || Some(LAYOUT)),
        MISSING_CAPACITY
    );
    assert_eq!(
        capacity.sample(&scheduler, bounded(100, 1), || Some(LAYOUT)),
        0
    );
    for cpu in [0, 2] {
        scheduler
            .admit(
                ThreadSpec {
                    key: ObjectKey {
                        id: u64::from(cpu) + 1,
                        generation: 1,
                    },
                    group,
                    cpu,
                    allowed_mask: LAYOUT.business_mask,
                    minimum_ns: 0,
                    budget_ns: 90,
                },
                LAYOUT,
                100,
            )
            .unwrap();
    }
    // 180 ns committed over 250 ns x two eligible CPUs x 90%.
    assert_eq!(
        capacity.sample(&scheduler, bounded(250, 1), || Some(LAYOUT)),
        400
    );
    assert_eq!(
        capacity.sample(&scheduler, bounded(1000, 1), || Some(LAYOUT)),
        MISSING_CAPACITY
    );
    assert_eq!(
        CapacityObservation::new().sample(&scheduler, bounded(99, 1), || Some(LAYOUT)),
        MISSING_CLOCK
    );
    assert_eq!(scheduler.committed_ns(0), 90);
    assert_eq!(scheduler.last_now_ns(), 100);
}

#[test]
fn unknown_clock_skips_roster_and_invalidates_previous_interval() {
    let scheduler = scheduler();
    let mut capacity = CapacityObservation::new();
    for bad in [None, read_clock_quality_v3(50, 1_000_000_000).ok()] {
        capacity.sample(&scheduler, bounded(0, 1), || Some(LAYOUT));
        assert_eq!(
            capacity.sample(&scheduler, bad, || panic!("no roster scan")),
            MISSING_CLOCK
        );
        assert_eq!(
            capacity.sample(&scheduler, bounded(100, 1), || Some(LAYOUT)),
            MISSING_CAPACITY
        );
        assert_eq!(
            capacity.sample(&scheduler, bounded(150, 2), || Some(LAYOUT)),
            MISSING_CLOCK
        );
    }
}

#[test]
fn unpublished_changed_and_empty_masks_have_no_numeric_sample() {
    let scheduler = scheduler();
    let mut capacity = CapacityObservation::new();
    let empty = CpuLayout {
        healthy_mask: 0,
        ..LAYOUT
    };
    assert_eq!(
        capacity.sample(&scheduler, bounded(0, 1), || None),
        MISSING_LAYOUT
    );
    capacity.sample(&scheduler, bounded(100, 1), || Some(empty));
    assert_eq!(
        capacity.sample(&scheduler, bounded(200, 1), || Some(empty)),
        MISSING_CAPACITY
    );
    assert_eq!(
        capacity.sample(&scheduler, bounded(300, 1), || Some(LAYOUT)),
        MISSING_LAYOUT
    );
    assert_eq!(
        capacity.sample(&scheduler, bounded(400, 1), || Some(LAYOUT)),
        MISSING_LAYOUT
    );
    // A clock outage must not let the same conflicted roster become valid.
    assert_eq!(
        capacity.sample(&scheduler, None, || Some(LAYOUT)),
        MISSING_CLOCK
    );
    for at in [500, 600] {
        assert_eq!(
            capacity.sample(&scheduler, bounded(at, 1), || Some(LAYOUT)),
            MISSING_LAYOUT
        );
    }
    let new_layout = CpuLayout {
        generation: 8,
        ..LAYOUT
    };
    assert_eq!(
        capacity.sample(&scheduler, bounded(1000, 1), || Some(new_layout)),
        MISSING_CAPACITY
    );
    assert_eq!(
        capacity.sample(&scheduler, bounded(1100, 1), || Some(new_layout)),
        0
    );
}

#[test]
fn signed_sample_shares_gate_end_timestamp_and_metadata_charge() {
    let business = include_str!("../../../kernel/src/arch/aarch64/production/signed_business.rs");
    let access = business
        .split_once("fn access_scheduler<T>")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    assert_eq!(access.matches("read_clock_quality_v3()").count(), 1);
    let sample = access
        .find("V040_SIGNED_BUSINESS_COMMITMENT.store(")
        .expect("signed sample");
    assert!(access.find("read_clock_quality_v3()").unwrap() < sample);
    assert!(sample < access.find("release_scheduler();").unwrap());
    let charge = business
        .split_once("pub(super) const CLOCK_OBSERVATION_BYTES: usize =")
        .unwrap()
        .1
        .split_once(';')
        .unwrap()
        .0;
    assert!(charge.contains("capacity_observation::CapacityObservation"));
    assert!(charge.contains("V040_SIGNED_BUSINESS_COMMITMENT"));
}

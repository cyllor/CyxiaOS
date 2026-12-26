// Exercise the signed scheduler's real interval accounting with explicit
// endpoint readings. No host clock is used as a guest calibration.
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/clock_observation.rs"]
mod clock_observation;

use clock_observation::AccessObservations;
use cyxia_kernel_core::v0302::time_quality_v040::{
    ClockDomain, ClockDomainId, ClockGeneration, Frequency, TimeQuality, read_clock_quality_v3,
};

fn domain(generation: u64, error_ns: u64, valid_span_ns: u64) -> ClockDomain {
    ClockDomain::new(
        ClockDomainId(1),
        ClockGeneration(generation),
        Frequency::hz(1_000_000_000).unwrap(),
        TimeQuality::Bounded {
            error_ns,
            valid_span_ns,
        },
    )
}

#[test]
fn failed_or_unknown_read_still_runs_the_owner_once() {
    let stats = AccessObservations::new();
    let unknown = read_clock_quality_v3(123, 1_000_000_000).ok();
    let bounded = Some(domain(1, 1, 50).read_ns(130));
    let mut calls = 0;
    for pair in [
        [None, bounded],
        [unknown, bounded],
        [bounded, None],
        [unknown, unknown],
    ] {
        let mut reads = pair.into_iter();
        let value = stats.measure(
            || reads.next().unwrap(),
            || {
                calls += 1;
                Err::<(), _>(7)
            },
        );
        assert_eq!(value, Err(7));
        assert_eq!(reads.len(), 0);
    }
    assert_eq!(calls, 4);
    assert_eq!(stats.snapshot(), (0, 4, 0));
}

#[test]
fn only_same_epoch_bounded_intervals_contribute_to_maximum() {
    let stats = AccessObservations::new();
    let a = domain(1, 3, 50);
    let b = domain(1, 5, 100);
    for end in [
        b.read_ns(110),
        b.read_ns(105),
        b.read_ns(146),
        b.read_ns(99),
        domain(2, 1, 50).read_ns(101),
    ] {
        let mut reads = [a.read_ns(100), end].into_iter();
        assert_eq!(stats.measure(|| reads.next(), || 42), 42);
    }
    assert_eq!(stats.snapshot(), (2, 3, 18));
    let mut reads = [domain(1, u64::MAX, 50).read_ns(100), b.read_ns(110)].into_iter();
    stats.measure(|| reads.next(), || ());
    assert_eq!(stats.snapshot(), (2, 4, 18));
}

#[test]
fn clock_switch_and_counter_wrap_do_not_replace_a_measured_maximum() {
    let stats = AccessObservations::new();
    let a = domain(1, 1, 100);
    let b = ClockDomain::new(
        ClockDomainId(2),
        ClockGeneration(1),
        Frequency::hz(1_000_000_000).unwrap(),
        TimeQuality::Bounded {
            error_ns: 1,
            valid_span_ns: 100,
        },
    );
    for pair in [
        [a.read_ns(10), a.read_ns(15)],
        [a.read_ns(10), b.read_ns(50)],
        [a.read_ns(u64::MAX - 1), a.read_ns(u64::MAX)],
    ] {
        let mut reads = pair.into_iter();
        stats.measure(|| reads.next(), || ());
    }
    assert_eq!(stats.snapshot(), (1, 2, 7));
}

#[test]
fn signed_intervals_reject_counter_rate_changes_even_if_nanoseconds_increase() {
    let stats = AccessObservations::new();
    let first = domain(1, 1, 500);
    let clock =
        |frequency| ClockDomain::new(first.id(), first.generation(), frequency, first.quality());
    let same = clock(Frequency::new(2_000_000_000, 2).unwrap());
    let changed = clock(Frequency::hz(500_000_000).unwrap());
    for pair in [
        [
            first.read_ticks(100).unwrap(),
            same.read_ticks(110).unwrap(),
        ],
        [
            first.read_ticks(120).unwrap(),
            changed.read_ticks(130).unwrap(),
        ],
    ] {
        let mut reads = pair.into_iter();
        assert_eq!(stats.measure(|| reads.next(), || 42), 42);
    }
    assert_eq!(stats.snapshot(), (1, 1, 12));
}

#[test]
fn signed_scheduler_observation_is_inside_the_charged_owner_section() {
    // Wiring guard only. The behavioral tests above execute the same module.
    let business = include_str!("../../../kernel/src/arch/aarch64/production/signed_business.rs");
    let resident = include_str!("../../../kernel/src/arch/aarch64/production/signed_resident.rs");
    let access = business
        .split_once("fn access_scheduler<T>")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    let observation = access
        .find("V040_SIGNED_SCHEDULER_OBSERVATIONS.measure(")
        .unwrap();
    let read = access
        .find("super::role_loader::read_clock_quality_v3()")
        .unwrap();
    let release = access.find("release_scheduler();").unwrap();
    assert!(observation < read && read < release);
    assert!(resident.contains("bytes + signed_business::CLOCK_OBSERVATION_BYTES"));
}

#[test]
fn restarted_counter_only_qualifies_intervals_inside_the_new_calibration() {
    use cyxia_kernel_core::v0302::time_quality_v040::{ClockReader, TimeError};

    let stats = AccessObservations::new();
    let mut reader = ClockReader::new(domain(1, 1, 100));
    let before = reader.read_ticks(100).unwrap();
    let slower = Frequency::hz(500_000_000).unwrap();
    assert_eq!(
        reader.resume(ClockGeneration(1), slower),
        Err(TimeError::SameGeneration)
    );
    assert_eq!(reader.domain(), domain(1, 1, 100));
    reader.resume(ClockGeneration(2), slower).unwrap();
    let after = reader.read_ticks(55).unwrap();
    assert_eq!(after.time_ns(), 110);
    assert_eq!(after.error_ns(), None);
    assert_eq!(
        reader.restore_calibration(domain(2, 1, 30).read_ns(120)),
        Err(TimeError::Stale)
    );

    let calibrated = ClockDomain::new(
        after.clock_domain(),
        after.generation(),
        slower,
        domain(2, 1, 30).quality(),
    );
    reader
        .restore_calibration(calibrated.read_ticks(60).unwrap())
        .unwrap();
    let start = reader.read_ticks(65).unwrap();
    let end = reader.read_ticks(70).unwrap();
    let expired = reader.read_ticks(75).unwrap();
    let mut calls = 0;
    for pair in [
        [before, after],
        [after, start],
        [start, end],
        [end, expired],
    ] {
        let mut reads = pair.into_iter();
        stats.measure(|| reads.next(), || calls += 1);
    }
    assert_eq!(calls, 4);
    assert_eq!(stats.snapshot(), (1, 3, 12));
}

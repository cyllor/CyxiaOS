//! Host pure-model tests for the unlinked F09 R7.10 `TimeRead` /
//! `TimestampCorrelate` time-quality and cross-domain correlation slice.
//!
//! These only exercise `v0302::time_quality_v040` with arithmetic vectors.
//! They do not bind F01 clock hardware, a real timer/IRQ, any F09 owner,
//! syscall/ABI, scheduler, device, QEMU or TestRegistry gate. R7.10 remains
//! Proposed and every formal gate stays NOT_RUN. No measured platform value
//! is implied by any constant below.

use cyxia_kernel_core::time::{ClockError, ticks_to_ns};
use cyxia_kernel_core::v0302::time_quality_v040::*;

const A: ClockDomainId = ClockDomainId(1);
const B: ClockDomainId = ClockDomainId(2);
const G1: ClockGeneration = ClockGeneration(1);
const G2: ClockGeneration = ClockGeneration(2);

fn hz(hz: u64) -> Frequency {
    Frequency::hz(hz).expect("positive Hz")
}

fn calibrated(
    id: ClockDomainId,
    generation: u64,
    error_ns: u64,
    valid_span_ns: u64,
) -> ClockDomain {
    ClockDomain::new(
        id,
        ClockGeneration(generation),
        hz(1),
        TimeQuality::Bounded {
            error_ns,
            valid_span_ns,
        },
    )
}

fn unknown_domain(id: ClockDomainId) -> ClockDomain {
    ClockDomain::new(id, G1, hz(1), TimeQuality::Unknown)
}

fn policy(max_error_ns: u64, valid_span_ns: u64) -> CorrelationPolicy {
    CorrelationPolicy {
        max_error_ns,
        valid_span_ns,
    }
}

#[test]
fn time_read_carries_domain_generation_error_and_validity() {
    let domain = ClockDomain::new(
        A,
        G1,
        hz(1_000_000_000),
        TimeQuality::Bounded {
            error_ns: 7,
            valid_span_ns: 100,
        },
    );
    let read = domain.read_ticks(42).unwrap();

    assert_eq!(read.clock_domain(), A);
    assert_eq!(read.generation(), G1);
    assert_eq!(read.time_ns(), 42);
    assert_eq!(
        read.quality(),
        TimeQuality::Bounded {
            error_ns: 7,
            valid_span_ns: 100,
        }
    );
    assert_eq!(read.error_ns(), Some(7));
    assert_eq!(read.valid_span_ns(), Some(100));
    assert_eq!(read.valid_until_ns(), Some(142));
    read.check_current(&domain).unwrap();

    // A rational frequency is still checked integer arithmetic.
    let third = Frequency::new(3, 1).unwrap();
    assert_eq!(third.ticks_to_ns(1), Some(333_333_333));
    let three_halves = Frequency::new(3, 2).unwrap();
    assert_eq!(three_halves.ticks_to_ns(1), Some(666_666_666));
    let slow = ClockDomain::new(A, G1, third, TimeQuality::Unknown);
    assert_eq!(slow.read_ticks(3).unwrap().time_ns(), 1_000_000_000);
}

#[test]
fn zero_or_degenerate_frequency_is_rejected() {
    assert_eq!(Frequency::hz(0), None);
    assert_eq!(Frequency::new(0, 1), None);
    assert_eq!(Frequency::new(1, 0), None);
    assert_eq!(Frequency::new(0, 0), None);

    // Checked conversion: a result beyond u64 is explicit Overflow, not wrap.
    assert_eq!(hz(1).ticks_to_ns(u64::MAX), None);
    let domain = ClockDomain::new(
        A,
        G1,
        hz(1),
        TimeQuality::Bounded {
            error_ns: 0,
            valid_span_ns: 10,
        },
    );
    assert_eq!(domain.read_ticks(u64::MAX), Err(TimeError::Overflow));
    assert_eq!(domain.read_ticks(0).unwrap().time_ns(), 0);
}

#[test]
fn uncalibrated_read_is_unknown_and_never_ordered_or_due() {
    let unknown = unknown_domain(A);
    let unknown_read = unknown.read_ns(500);
    assert_eq!(unknown_read.quality(), TimeQuality::Unknown);
    assert_eq!(unknown_read.error_ns(), None);
    assert_eq!(unknown_read.valid_span_ns(), None);
    assert_eq!(unknown_read.valid_until_ns(), None);

    let calibrated_domain = calibrated(A, 1, 5, 100);
    let calibrated_read = calibrated_domain.read_ns(500);
    assert_eq!(
        unknown_read.compare_same_domain(&calibrated_read),
        Ok(TimeComparison::Unknown)
    );
    assert_eq!(
        calibrated_read.compare_same_domain(&unknown_read),
        Ok(TimeComparison::Unknown)
    );

    let deadline = AbsoluteDeadline::new(A, G1, 100);
    assert_eq!(
        deadline.status(&unknown_read, &unknown),
        Ok(DeadlineState::Unknown)
    );
    assert_eq!(
        deadline.status(&calibrated_read, &calibrated_domain),
        Ok(DeadlineState::Due)
    );
}

#[test]
fn generation_change_makes_old_reads_and_deadlines_stale() {
    let domain = calibrated(A, 1, 0, 1_000);
    let mut reader = ClockReader::new(domain);
    let old = reader.read_ns(1_000).unwrap();
    let deadline = AbsoluteDeadline::new(A, G1, 1_010);
    assert_eq!(
        deadline.status(&old, &reader.domain()),
        Ok(DeadlineState::NotDue)
    );

    reader.advance_generation(G2).unwrap();
    let current = reader.domain();
    assert_eq!(old.check_current(&current), Err(TimeError::Stale));
    assert_eq!(deadline.status(&old, &current), Err(TimeError::Stale));

    // A new generation is a new time base: it may start below the old one.
    let new = reader.read_ns(5).unwrap();
    assert_eq!(new.generation(), G2);
    new.check_current(&current).unwrap();
    assert_eq!(old.compare_same_domain(&new), Err(TimeError::Stale));
    assert_eq!(deadline.status(&new, &current), Err(TimeError::Stale));
    assert_eq!(
        reader.advance_generation(G2),
        Err(TimeError::SameGeneration)
    );
}

#[test]
fn regressing_read_is_rejected_without_moving_the_watermark() {
    let mut reader = ClockReader::new(calibrated(A, 1, 0, 1_000));
    assert_eq!(reader.last_ns(), None);
    assert_eq!(reader.read_ns(100).unwrap().time_ns(), 100);
    assert_eq!(reader.read_ns(99), Err(TimeError::TimeRegression));
    assert_eq!(reader.last_ns(), Some(100));
    assert_eq!(reader.read_ns(100).unwrap().time_ns(), 100);
    assert_eq!(reader.read_ns(101).unwrap().time_ns(), 101);
    assert_eq!(reader.last_ns(), Some(101));

    // A declared new generation is a new epoch, not a numeric comparison.
    reader.advance_generation(G2).unwrap();
    assert_eq!(reader.last_ns(), None);
    reader.read_ns(1).unwrap();
    assert_eq!(reader.last_ns(), Some(1));

    // The tick path applies the same regression rule.
    let ticks = ClockDomain::new(
        A,
        G1,
        hz(1_000),
        TimeQuality::Bounded {
            error_ns: 0,
            valid_span_ns: 1_000,
        },
    );
    let mut tick_reader = ClockReader::new(ticks);
    tick_reader.read_ticks(10).unwrap();
    assert_eq!(tick_reader.read_ticks(9), Err(TimeError::TimeRegression));
}

#[test]
fn same_domain_deadline_uses_the_error_interval_and_equal_is_due() {
    let deadline = AbsoluteDeadline::new(A, G1, 100);
    let bounded = calibrated(A, 1, 5, 1_000);

    // Interval [time-5, time+5] must be wholly before/after the deadline.
    assert_eq!(
        deadline.status(&bounded.read_ns(94), &bounded),
        Ok(DeadlineState::NotDue)
    );
    assert_eq!(
        deadline.status(&bounded.read_ns(95), &bounded),
        Ok(DeadlineState::Unknown)
    );
    assert_eq!(
        deadline.status(&bounded.read_ns(100), &bounded),
        Ok(DeadlineState::Unknown)
    );
    assert_eq!(
        deadline.status(&bounded.read_ns(104), &bounded),
        Ok(DeadlineState::Unknown)
    );
    assert_eq!(
        deadline.status(&bounded.read_ns(105), &bounded),
        Ok(DeadlineState::Due)
    );

    // With a zero error, equality at the deadline is on time.
    let exact = ClockDomain::new(
        A,
        G1,
        hz(1),
        TimeQuality::Bounded {
            error_ns: 0,
            valid_span_ns: 1_000,
        },
    );
    assert_eq!(
        deadline.status(&exact.read_ns(99), &exact),
        Ok(DeadlineState::NotDue)
    );
    assert_eq!(
        deadline.status(&exact.read_ns(100), &exact),
        Ok(DeadlineState::Due)
    );
}

#[test]
fn cross_domain_deadline_and_direct_comparison_are_rejected() {
    let a = calibrated(A, 1, 0, 1_000);
    let b = calibrated(B, 1, 0, 1_000);
    let deadline = AbsoluteDeadline::new(A, G1, 100);
    let b_now = b.read_ns(1_000_000);

    // A naive numeric comparison would say "after 100 and due"; the domain
    // binding rejects it instead of subtracting two unrelated time bases.
    assert_eq!(deadline.status(&b_now, &b), Err(TimeError::CrossDomain));
    assert_eq!(deadline.status(&b_now, &a), Err(TimeError::CrossDomain));
    assert_eq!(
        a.read_ns(1).compare_same_domain(&b_now),
        Err(TimeError::CrossDomain)
    );
    assert_eq!(b_now.check_current(&a), Err(TimeError::CrossDomain));
}

#[test]
fn bounded_correlation_requires_pair_error_and_reports_max_error_and_span() {
    let a = calibrated(A, 1, 2, 1_000);
    let b = calibrated(B, 1, 3, 800);
    let pair = TimestampPair {
        source: a.read_ns(100),
        target: b.read_ns(1_000),
        pairing_error_ns: Some(4),
    };

    // Combined error = 2 + 3 + 4 = 9; inclusive at max_error_ns.
    let outcome = TimestampCorrelate::correlate(
        &a,
        &b,
        pair,
        &a.read_ns(110),
        &b.read_ns(1_010),
        policy(9, 100),
    );
    assert_eq!(outcome.unavailable(), None);
    let correlation = outcome.bounded().expect("bounded correlation");

    assert_eq!(correlation.source_domain(), A);
    assert_eq!(correlation.source_generation(), G1);
    assert_eq!(correlation.target_domain(), B);
    assert_eq!(correlation.target_generation(), G1);
    assert_eq!(correlation.offset_ns(), 900);
    assert_eq!(correlation.max_error_ns(), 9);
    assert_eq!(correlation.offset_lower_ns(), 891);
    assert_eq!(correlation.offset_upper_ns(), 909);
    // Effective span = min(calibration span, policy cap).
    assert_eq!(correlation.source_valid_span_ns(), 100);
    assert_eq!(correlation.target_valid_span_ns(), 100);
    assert_eq!(correlation.source_valid_until_ns(), 200);
    assert_eq!(correlation.target_valid_until_ns(), 1_100);
    assert!(correlation.is_valid_at(&a.read_ns(110), &b.read_ns(1_010)));
    assert!(!correlation.is_valid_at(&a.read_ns(200), &b.read_ns(1_010)));

    // A too-tight max_error is Unavailable, never rounded up to "exact".
    let too_wide = TimestampCorrelate::correlate(
        &a,
        &b,
        pair,
        &a.read_ns(110),
        &b.read_ns(1_010),
        policy(8, 100),
    );
    assert_eq!(
        too_wide,
        CorrelationOutcome::Unavailable(CorrelationUnavailable::ErrorBoundTooWide)
    );

    // A pair without a pairing-error bound has no relation.
    let missing_bound = TimestampPair {
        pairing_error_ns: None,
        ..pair
    };
    let missing = TimestampCorrelate::correlate(
        &a,
        &b,
        missing_bound,
        &a.read_ns(110),
        &b.read_ns(1_010),
        policy(9, 100),
    );
    assert_eq!(
        missing,
        CorrelationOutcome::Unavailable(CorrelationUnavailable::MissingPairingBound)
    );
}

#[test]
fn correlation_is_unavailable_when_quality_or_domain_is_missing() {
    let a = calibrated(A, 1, 2, 1_000);
    let b = calibrated(B, 1, 3, 800);
    let pair = TimestampPair {
        source: a.read_ns(100),
        target: b.read_ns(1_000),
        pairing_error_ns: Some(4),
    };

    // An uncalibrated sample cannot be correlated.
    let unknown_a = unknown_domain(A);
    let unknown_sample = TimestampPair {
        source: unknown_a.read_ns(100),
        ..pair
    };
    assert_eq!(
        TimestampCorrelate::correlate(
            &a,
            &b,
            unknown_sample,
            &a.read_ns(110),
            &b.read_ns(1_010),
            policy(100, 100),
        ),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::UnknownQuality)
    );

    // An uncalibrated "now" cannot prove freshness either.
    assert_eq!(
        TimestampCorrelate::correlate(
            &a,
            &b,
            pair,
            &unknown_a.read_ns(110),
            &b.read_ns(1_010),
            policy(100, 100),
        ),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::UnknownQuality)
    );

    // Correlation is only between two distinct, expected domains.
    assert_eq!(
        TimestampCorrelate::correlate(
            &a,
            &a,
            pair,
            &a.read_ns(110),
            &a.read_ns(110),
            policy(100, 100),
        ),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::DomainMismatch)
    );
}

#[test]
fn correlation_rejects_stale_regressed_expired_or_uncertain_samples() {
    let a = calibrated(A, 1, 2, 1_000);
    let b = calibrated(B, 1, 3, 800);
    let pair = TimestampPair {
        source: a.read_ns(100),
        target: b.read_ns(1_000),
        pairing_error_ns: Some(4),
    };
    let p = policy(100, 100);

    // Source valid until 100 + min(1000, 100) = 200. Its whole now interval
    // at 210 (+/-2) is past that end: expired.
    assert_eq!(
        TimestampCorrelate::correlate(&a, &b, pair, &a.read_ns(210), &b.read_ns(1_010), p,),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::Expired)
    );

    // At 200 (+/-2) the now interval crosses the validity end: UNKNOWN,
    // never treated as still valid.
    assert_eq!(
        TimestampCorrelate::correlate(&a, &b, pair, &a.read_ns(200), &b.read_ns(1_010), p,),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::ValidityUnknown)
    );

    // A "now" earlier than the sample is a time regression.
    assert_eq!(
        TimestampCorrelate::correlate(&a, &b, pair, &a.read_ns(99), &b.read_ns(1_010), p,),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::TimeRegression)
    );

    // A generation change makes the old sample/now pair stale.
    let a2 = a.with_generation(G2);
    assert_eq!(
        TimestampCorrelate::correlate(&a2, &b, pair, &a2.read_ns(110), &b.read_ns(1_010), p,),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::Stale)
    );

    // The policy cap can shorten the effective validity span (100+50=150).
    assert_eq!(
        TimestampCorrelate::correlate(
            &a,
            &b,
            pair,
            &a.read_ns(160),
            &b.read_ns(1_010),
            policy(100, 50),
        ),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::Expired)
    );

    // The sample's own calibration span can be even shorter (100+20=120).
    let short = ClockDomain::new(
        A,
        G1,
        hz(1),
        TimeQuality::Bounded {
            error_ns: 0,
            valid_span_ns: 20,
        },
    );
    let short_pair = TimestampPair {
        source: short.read_ns(100),
        target: b.read_ns(1_000),
        pairing_error_ns: Some(0),
    };
    assert_eq!(
        TimestampCorrelate::correlate(
            &short,
            &b,
            short_pair,
            &short.read_ns(121),
            &b.read_ns(1_010),
            policy(100, 100),
        ),
        CorrelationOutcome::Unavailable(CorrelationUnavailable::Expired)
    );

    // A previously valid result is not valid after generation change or
    // after the bounded validity end.
    let bounded =
        TimestampCorrelate::correlate(&a, &b, pair, &a.read_ns(110), &b.read_ns(1_010), p)
            .bounded()
            .expect("bounded correlation");
    assert!(bounded.is_valid_at(&a.read_ns(110), &b.read_ns(1_010)));
    assert!(!bounded.is_valid_at(&a.read_ns(210), &b.read_ns(1_010)));
    assert!(!bounded.is_valid_at(&a2.read_ns(110), &b.read_ns(1_010)));
}

#[test]
fn clock_v3_quality_adapter_matches_ticks_to_ns_and_keeps_quality_unknown() {
    for frequency in [1, 3, 24_000_000, 62_500_000, 1_000_000_000, u64::MAX] {
        let domain = clock_v3_domain(frequency).expect("non-zero frequency");
        assert_eq!(domain.id(), CLOCK_V3_DOMAIN);
        assert_eq!(domain.generation(), CLOCK_V3_GENERATION);
        assert_eq!(domain.frequency().numerator_hz(), frequency);
        assert_eq!(domain.frequency().denominator(), 1);
        assert_eq!(domain.quality(), TimeQuality::Unknown);

        for ticks in [
            0,
            1,
            frequency.saturating_sub(1),
            frequency,
            3_124_999,
            u64::MAX,
        ] {
            let got = read_clock_quality_v3(ticks, frequency).map(|read| read.time_ns());
            let want = ticks_to_ns(ticks, frequency).map(|ns| ns.0);
            assert_eq!(got, want, "ticks={ticks} frequency={frequency}");
            let Ok(read) = read_clock_quality_v3(ticks, frequency) else {
                continue;
            };
            assert_eq!(read.clock_domain(), CLOCK_V3_DOMAIN);
            assert_eq!(read.generation(), CLOCK_V3_GENERATION);
            assert_eq!(read.quality(), TimeQuality::Unknown);
            assert_eq!(read.error_ns(), None);
            assert_eq!(read.valid_span_ns(), None);
            assert_eq!(read.valid_until_ns(), None);
            read.check_current(&domain).unwrap();
            // No calibrated error bound means no ordering or deadline claim.
            assert_eq!(read.compare_same_domain(&read), Ok(TimeComparison::Unknown));
            let deadline = AbsoluteDeadline::new(CLOCK_V3_DOMAIN, CLOCK_V3_GENERATION, 0);
            assert_eq!(deadline.status(&read, &domain), Ok(DeadlineState::Unknown));
        }
    }
}

#[test]
fn clock_v3_quality_adapter_reports_invalid_frequency_and_overflow() {
    assert!(clock_v3_domain(0).is_none());
    assert_eq!(read_clock_quality_v3(0, 0), Err(ClockError::Invalid));
    assert_eq!(read_clock_quality_v3(u64::MAX, 0), Err(ClockError::Invalid));
    assert_eq!(
        read_clock_quality_v3(u64::MAX, 1),
        Err(ClockError::Overflow)
    );
    assert_eq!(ticks_to_ns(u64::MAX, 1), Err(ClockError::Overflow));
    assert_eq!(read_clock_quality_v3(0, 1).unwrap().time_ns(), 0);
}

#[test]
fn observation_interval_requires_bounded_same_domain_generation_reads() {
    let bounded = calibrated(A, 1, 5, 1_000);
    let unknown = unknown_domain(A);
    let start = bounded.read_ns(100);
    let end = bounded.read_ns(200);

    assert!(start.bounds_interval_with(&end));
    assert!(start.bounds_interval_with(&start));
    assert!(!end.bounds_interval_with(&start));

    // The later read's whole error interval must fit in the validity window.
    let short = calibrated(A, 1, 5, 100);
    assert!(short.read_ns(100).bounds_interval_with(&short.read_ns(195)));
    assert!(!short.read_ns(100).bounds_interval_with(&short.read_ns(196)));

    // Unknown quality is missing error information, not a zero error bound.
    assert!(
        !unknown
            .read_ns(100)
            .bounds_interval_with(&unknown.read_ns(200))
    );
    assert!(!start.bounds_interval_with(&unknown.read_ns(200)));
    assert!(!unknown.read_ns(100).bounds_interval_with(&end));

    // A different domain or generation cannot be compared directly.
    let other = calibrated(B, 1, 0, 1_000);
    assert!(!start.bounds_interval_with(&other.read_ns(200)));
    let next = calibrated(A, 2, 0, 1_000);
    assert!(!start.bounds_interval_with(&next.read_ns(200)));
    assert_eq!(start.check_current(&next), Err(TimeError::Stale));
}

#[test]
fn counter_rate_change_invalidates_current_read_and_cached_correlation() {
    let a = calibrated(A, 1, 1, 100);
    let b = calibrated(B, 1, 1, 100);
    let shifted = ClockDomain::new(A, G1, hz(2), a.quality());
    let pair = TimestampPair {
        source: a.read_ns(100),
        target: b.read_ns(300),
        pairing_error_ns: Some(1),
    };
    let now = shifted.read_ns(120);
    assert_eq!(pair.source.check_current(&shifted), Err(TimeError::Stale));
    assert_eq!(pair.source.compare_same_domain(&now), Err(TimeError::Stale));
    let deadline = AbsoluteDeadline::from_read(&pair.source, 115);
    assert_eq!(deadline.status(&now, &a), Err(TimeError::Stale));
    assert_eq!(deadline.status(&now, &shifted), Err(TimeError::Stale));
    assert_eq!(deadline.status(&a.read_ns(120), &a), Ok(DeadlineState::Due));
    let correlate = |domain, source_now| {
        TimestampCorrelate::correlate(
            domain,
            &b,
            pair,
            &source_now,
            &b.read_ns(320),
            policy(5, 100),
        )
    };
    let relation = correlate(&a, a.read_ns(120)).bounded().unwrap();
    assert!(!relation.is_valid_at(&now, &b.read_ns(320)));
    let changed_b = ClockDomain::new(B, G1, hz(2), b.quality());
    assert!(!relation.is_valid_at(&a.read_ns(120), &changed_b.read_ns(320)));
    for domain in [&a, &shifted] {
        assert_eq!(
            correlate(domain, now),
            CorrelationOutcome::Unavailable(CorrelationUnavailable::Stale)
        );
    }
}

#[test]
fn rational_rate_comparison_preserves_large_equivalent_scales() {
    let a = calibrated(A, 1, 0, 100);
    let scaled = |denominator| {
        ClockDomain::new(
            A,
            G1,
            Frequency::new(u64::MAX, denominator).unwrap(),
            a.quality(),
        )
    };
    let same = scaled(u64::MAX);
    let changed = scaled(u64::MAX - 1);
    let start = same.read_ns(0);
    assert!(start.bounds_interval_with(&a.read_ns(100)));
    assert!(start.bounds_interval_with(&same.read_ns(100)));
    assert!(!start.bounds_interval_with(&changed.read_ns(100)));
}

#[test]
fn unknown_clock_quality_observation_is_counted_unmeasured_not_in_budget() {
    use cyxia_kernel_core::control_plane::policy_lock_v0199::{
        CompletedSectionObservations, SectionKind,
    };

    let mut observations = CompletedSectionObservations::new();
    observations.record(SectionKind::EffectiveWork, 10, 20);
    assert_eq!(observations.counts(), (1, 0, 0));
    assert_eq!(observations.max_elapsed_ns(), 10);

    // F09 `TimeQuality::Unknown` has no calibrated error bound, so the
    // quality consumer records the attempt as unmeasured, never in budget.
    observations.record_unmeasured();
    assert_eq!(observations.counts(), (1, 0, 1));
    assert_eq!(observations.max_elapsed_ns(), 10);
}

const METER_SOURCE: &str = include_str!("../../../kernel/src/arch/aarch64/production/meter.rs");
const ROLE_LOADER_SOURCE: &str =
    include_str!("../../../kernel/src/arch/aarch64/production/role_loader.rs");
const KERNEL_CARGO: &str = include_str!("../../../kernel/Cargo.toml");

#[test]
fn default_off_feature_wires_the_clock_helper_into_the_policy_lock_meter() {
    let default = KERNEL_CARGO
        .lines()
        .find(|line| line.starts_with("default = ["))
        .expect("kernel default feature list");
    assert!(!default.contains("v040-time-quality-candidate"));
    assert!(KERNEL_CARGO.contains("\nv040-time-quality-candidate = []"));

    // Source-structure guard only: the feature-gated production observation
    // path calls the real helper and consumes the F09 quality predicate.
    assert!(METER_SOURCE.contains("super::role_loader::read_clock_quality_v3()"));
    assert!(METER_SOURCE.contains("start.bounds_interval_with(end)"));
    assert!(METER_SOURCE.contains("m.record_with_uncertainty("));
    assert!(METER_SOURCE.contains("start.time_ns(),"));
    assert!(METER_SOURCE.contains("end.time_ns(),"));
    assert!(METER_SOURCE.contains("m.record_unmeasured()"));
    assert!(ROLE_LOADER_SOURCE.contains("pub(super) fn read_clock_quality_v3()"));
}

#[test]
fn qualified_observations_charge_both_endpoint_errors_without_advancing_raw_watermark() {
    use cyxia_kernel_core::control_plane::policy_lock_v0199::{
        CompletedSectionObservations, SectionKind,
    };

    let mut observations = CompletedSectionObservations::new();
    let kind = SectionKind::EffectiveWork;
    let budget = kind.budget_ns();
    observations.record_with_uncertainty(kind, 100, 100 + budget - 1, 1, 1);
    assert_eq!(observations.counts(), (0, 1, 0));
    assert_eq!(observations.max_elapsed_ns(), budget + 1);

    // The uncertainty bound must not change the raw clock watermark.
    let next = 100 + budget - 1;
    observations.record_with_uncertainty(kind, next, next + 1, 1, 1);
    assert_eq!(observations.counts(), (1, 1, 0));
    observations.record_with_uncertainty(kind, next + 1, next + 2, u64::MAX, 1);
    assert_eq!(observations.counts(), (1, 1, 1));
    assert_eq!(observations.max_elapsed_ns(), budget + 1);
}

#[test]
fn lost_or_changed_calibration_invalidates_deadline_and_cached_relation() {
    let a = calibrated(A, 1, 1, 100);
    let b = calibrated(B, 1, 1, 100);
    let pair = TimestampPair {
        source: a.read_ns(100),
        target: b.read_ns(300),
        pairing_error_ns: Some(1),
    };
    let now = a.read_ns(120);
    let later = b.read_ns(320);
    let deadline = AbsoluteDeadline::from_read(&pair.source, 115);
    let correlate = |domain: &ClockDomain| {
        TimestampCorrelate::correlate(domain, &b, pair, &now, &later, policy(5, 100))
    };
    let relation = correlate(&a).bounded().unwrap();
    for changed in [
        unknown_domain(A),
        calibrated(A, 1, 2, 100),
        calibrated(A, 1, 1, 5),
    ] {
        assert_eq!(deadline.status(&now, &changed), Err(TimeError::Stale));
        assert_eq!(
            correlate(&changed).unavailable(),
            Some(CorrelationUnavailable::Stale)
        );
        let after = changed.read_ns(125);
        assert!(!relation.is_valid_at(&after, &later));
    }
}

#[test]
fn large_equivalent_rational_rate_does_not_overflow_intermediate_product() {
    let scaled = Frequency::new(u64::MAX, u64::MAX).unwrap();
    let max_seconds = u64::MAX / 1_000_000_000;
    assert_eq!(
        scaled.ticks_to_ns(max_seconds),
        hz(1).ticks_to_ns(max_seconds)
    );
    assert_eq!(scaled.ticks_to_ns(max_seconds + 1), None);
}

#[test]
fn signed_generic_timer_is_scoped_without_upgrading_clock_quality() {
    let read = read_clock_quality_v3(7, 62_500_000).unwrap();
    let first = read.in_signed_boot(42, false).unwrap();
    let virtual_read = read.in_signed_boot(42, true).unwrap();
    assert_eq!(first.clock_domain(), SIGNED_CNTPCT);
    assert_eq!(virtual_read.clock_domain(), SIGNED_CNTVCT);
    assert_eq!(
        first.compare_same_domain(&virtual_read),
        Err(TimeError::CrossDomain)
    );
    let second = read.in_signed_boot(43, false).unwrap();
    assert_eq!(first.time_ns(), 112);
    assert_eq!(first.generation(), ClockGeneration(42));
    assert_eq!(first.quality(), TimeQuality::Unknown);
    assert!(!first.bounds_interval_with(&first));
    assert_eq!(first.compare_same_domain(&second), Err(TimeError::Stale));
    assert!(read.in_signed_boot(0, false).is_none());
    assert!(read.in_signed_boot(u64::MAX, false).is_none());
    assert!(first.in_signed_boot(43, false).is_none());
    assert!(
        calibrated(A, 1, 0, 99)
            .read_ns(2)
            .in_signed_boot(42, false)
            .is_none()
    );
}

#[test]
fn a_counter_restart_drops_calibration_and_cannot_replay_a_prior_epoch() {
    let a = calibrated(A, 1, 1, 100);
    let b = calibrated(B, 1, 1, 100);
    let mut clock = ClockReader::new(a);
    let old = clock.read_ns(100).unwrap();
    let pair = TimestampPair {
        source: old,
        target: b.read_ns(300),
        pairing_error_ns: Some(1),
    };
    let target = b.read_ns(310);
    let cached = TimestampCorrelate::correlate(
        &a,
        &b,
        pair,
        &clock.read_ns(110).unwrap(),
        &target,
        policy(5, 100),
    )
    .bounded()
    .unwrap();

    clock.advance_generation(G2).unwrap();
    let restarted = clock.read_ns(1).unwrap();
    let current = clock.domain();
    assert_eq!(current.quality(), TimeQuality::Unknown);
    assert_eq!(restarted.error_ns(), None);
    assert!(!cached.is_valid_at(&restarted, &target));
    let deadline = AbsoluteDeadline::from_read(&restarted, 7);
    assert_eq!(
        deadline.status(&restarted, &current),
        Ok(DeadlineState::Unknown)
    );
    let uncalibrated = TimestampPair {
        source: restarted,
        ..pair
    };
    assert_eq!(
        TimestampCorrelate::correlate(
            &current,
            &b,
            uncalibrated,
            &restarted,
            &target,
            policy(5, 100),
        )
        .unavailable(),
        Some(CorrelationUnavailable::UnknownQuality),
    );
    assert_eq!(clock.advance_generation(G1), Err(TimeError::Stale));
    assert_eq!(clock.last_ns(), Some(1));
    assert_eq!(old.check_current(&clock.domain()), Err(TimeError::Stale));
}

#[test]
fn rollback_and_wrap_do_not_resurrect_old_correlations_or_clear_the_watermark() {
    let mut clock = ClockReader::new(calibrated(A, u64::MAX, 1, 100));
    clock.read_ns(150).unwrap();
    for generation in [G1, ClockGeneration(0)] {
        assert_eq!(clock.advance_generation(generation), Err(TimeError::Stale));
        assert_eq!(clock.last_ns(), Some(150));
        assert_eq!(clock.read_ns(149), Err(TimeError::TimeRegression));
    }
}

#[test]
fn restored_quality_is_bound_to_the_owner_sample_and_never_refreshes_its_end() {
    let mut clock = ClockReader::new(calibrated(A, 1, 1, 100));
    let old = clock.read_ns(500).unwrap();
    clock.advance_generation(G2).unwrap();
    let unknown = clock.read_ns(5).unwrap();
    let fresh = calibrated(A, 2, 1, 20);
    for invalid in [
        old,
        unknown,
        calibrated(B, 2, 1, 20).read_ns(8),
        ClockDomain::new(A, G2, hz(2), fresh.quality()).read_ns(8),
        fresh.read_ns(4),
        fresh.read_ns(u64::MAX),
        calibrated(A, 2, 9, 8).read_ns(8),
    ] {
        assert!(clock.restore_calibration(invalid).is_err());
        assert_eq!(clock.last_ns(), Some(5));
        assert_eq!(clock.domain().quality(), TimeQuality::Unknown);
    }
    clock.restore_calibration(fresh.read_ns(10)).unwrap();
    assert_eq!(clock.last_ns(), Some(10));
    let active = clock.domain();
    assert_eq!(active.read_ns(9).error_ns(), None);
    assert_eq!(unknown.error_ns(), None);
    let start = clock.read_ns(12).unwrap();
    assert_eq!(start.valid_until_ns(), Some(30));
    let target = calibrated(B, 1, 1, 100);
    let pair = TimestampPair {
        source: start,
        target: target.read_ns(20),
        pairing_error_ns: Some(1),
    };
    let later = target.read_ns(25);
    let now = clock.read_ns(15).unwrap();
    let relation =
        TimestampCorrelate::correlate(&active, &target, pair, &now, &later, policy(5, 100))
            .bounded()
            .unwrap();
    assert_eq!(relation.source_valid_until_ns(), 30);
    let last = clock.read_ns(29).unwrap();
    assert_eq!(last.valid_span_ns(), Some(1));
    assert!(relation.is_valid_at(&last, &later));
    let expired = clock.read_ns(30).unwrap();
    assert_eq!(expired.quality(), TimeQuality::Unknown);
    assert_eq!(clock.domain().quality(), TimeQuality::Unknown);
    assert!(!relation.is_valid_at(&expired, &later));
    assert_eq!(start.check_current(&clock.domain()), Err(TimeError::Stale));
    assert!(clock.restore_calibration(fresh.read_ns(31)).is_err());
    clock.advance_generation(ClockGeneration(3)).unwrap();
    clock
        .restore_calibration(calibrated(A, 3, 1, 20).read_ns(1))
        .unwrap();
    assert_eq!(clock.read_ns(3).unwrap().valid_until_ns(), Some(21));
}

#[test]
fn signed_observation_keeps_the_counter_rate_and_watermark_across_gaps() {
    let mut clock = None;
    let read = |ns, epoch, frequency, virtual_counter| {
        clock_v3_domain(frequency)
            .unwrap()
            .read_ns(ns)
            .in_signed_boot(epoch, virtual_counter)
            .unwrap()
    };
    let first = read(90, 10, 1000, false);
    assert_eq!(ClockReader::observe_signed(&mut clock, first), Ok(first));
    for stale in [
        read(80, 10, 1000, false),
        read(100, 10, 999, false),
        read(100, 10, 1000, true),
        read(100, 9, 1000, false),
        calibrated(A, 11, 1, 10).read_ns(100),
        read_clock_quality_v3(9, 1000).unwrap(),
    ] {
        assert!(ClockReader::observe_signed(&mut clock, stale).is_err());
        assert_eq!(clock.as_ref().unwrap().last_ns(), Some(90));
    }
    let next = read(3, 11, 900, true);
    assert_eq!(ClockReader::observe_signed(&mut clock, next), Ok(next));
    assert_eq!(next.quality(), TimeQuality::Unknown);
    assert!(ClockReader::observe_signed(&mut clock, first).is_err());
    assert_eq!(clock.unwrap().last_ns(), Some(3));
}

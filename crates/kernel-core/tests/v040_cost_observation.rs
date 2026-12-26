//! Host tests for the candidate-only F10 CostRead / MeasurementStatus pure
//! model (R7.10). They exercise a model boundary only: no native/EL1 path,
//! no syscall and no runtime gate is claimed by these tests.

use cyxia_kernel_core::control_plane::cost_observation_v040::{
    CostError, CostFact, CostObservation, CostRead, CostSource, MAX_FACTS_PER_UNIT, MAX_WINDOW_NS,
    MeasurementKey, MeasurementStatus, MeasurementWindow, Quality, ScopeId, Unit,
};

const SCOPE: ScopeId = ScopeId::new(7);
const CLOCK: u64 = 11;
const SOURCE: CostSource = CostSource::new(3, 2);

fn window(start: u64, end: u64) -> MeasurementWindow {
    MeasurementWindow::new(start, end)
}

fn key(unit: Unit, start: u64, end: u64) -> MeasurementKey {
    MeasurementKey::new(SCOPE, unit, window(start, end), CLOCK)
}

fn fact(unit: Unit, start: u64, end: u64, quality: Quality, value: u64) -> CostFact {
    CostFact::new(key(unit, start, end), SOURCE, quality, value)
}

fn ledger() -> CostObservation {
    CostObservation::new(SCOPE, CLOCK).expect("valid scope and clock generation")
}

#[test]
fn valid_cpu_nanosecond_fact_is_readable() {
    let mut ledger = ledger();
    let recorded = fact(Unit::Nanoseconds, 100, 200, Quality::Measured, 90);
    ledger.record(recorded).expect("valid CPU ns fact");

    let read = ledger
        .cost_read(window(100, 200), Unit::Nanoseconds)
        .expect("valid query window");
    assert_eq!(read, CostRead::Present(recorded));
    assert_eq!(read.status(), MeasurementStatus::Present);
    assert_eq!(
        ledger.measurement_status(Unit::Nanoseconds),
        MeasurementStatus::Present
    );

    let present = read.fact().expect("present fact");
    assert_eq!(present.key.scope, SCOPE);
    assert_eq!(present.key.window, window(100, 200));
    assert_eq!(present.key.clock_generation, CLOCK);
    assert_eq!(present.key.unit, Unit::Nanoseconds);
    assert_eq!(present.source, SOURCE);
    assert_eq!(present.quality, Quality::Measured);
    assert_eq!(present.value, 90);
    assert_eq!(ledger.scope(), SCOPE);
    assert_eq!(ledger.clock_generation(), CLOCK);
}

#[test]
fn missing_energy_sensor_is_not_measurable_and_never_numeric() {
    let mut ledger = ledger();
    assert_eq!(
        ledger.measurement_status(Unit::Joules),
        MeasurementStatus::NotRun
    );
    assert_eq!(
        ledger.cost_read(window(0, 100), Unit::Joules),
        Ok(CostRead::NotRun)
    );

    ledger.declare_measurement_status(Unit::Joules, MeasurementStatus::NotMeasurable);
    assert_eq!(
        ledger.cost_read(window(0, 100), Unit::Joules),
        Ok(CostRead::NotMeasurable)
    );

    // No numeric energy claim is accepted or returned without a sensor.
    let joules = fact(Unit::Joules, 0, 100, Quality::Measured, 5);
    assert_eq!(ledger.record(joules), Err(CostError::NotMeasurable));
    let read = ledger
        .cost_read(window(0, 100), Unit::Joules)
        .expect("valid query window");
    assert_eq!(read, CostRead::NotMeasurable);
    assert_eq!(read.fact(), None);
    assert_eq!(read.status(), MeasurementStatus::NotMeasurable);
}

#[test]
fn unknown_quality_is_refused_before_it_can_be_read() {
    let mut ledger = ledger();
    ledger.declare_measurement_status(Unit::Joules, MeasurementStatus::Present);

    let unknown = fact(Unit::Joules, 0, 10, Quality::Unknown, 7);
    assert_eq!(ledger.record(unknown), Err(CostError::InvalidQuality));
    assert!(!Quality::Unknown.is_known());
    assert_eq!(
        ledger.cost_read(window(0, 10), Unit::Joules),
        Ok(CostRead::NotMeasurable)
    );
    assert_eq!(
        ledger.measurement_status(Unit::Joules),
        MeasurementStatus::Present
    );
}

#[test]
fn window_boundaries_are_enforced() {
    assert!(window(10, 11).is_valid());
    assert!(!window(10, 10).is_valid());
    assert!(!window(11, 10).is_valid());
    assert!(!window(0, u64::MAX).is_valid());
    assert_eq!(window(0, MAX_WINDOW_NS).span_ns(), Some(MAX_WINDOW_NS));
    assert_eq!(window(0, MAX_WINDOW_NS + 1).span_ns(), None);

    let mut ledger = ledger();
    for (start, end) in [(10, 10), (11, 10), (0, MAX_WINDOW_NS + 1)] {
        let bad = fact(Unit::Nanoseconds, start, end, Quality::Measured, 1);
        assert_eq!(ledger.record(bad), Err(CostError::InvalidWindow));
    }
    assert_eq!(
        ledger.cost_read(window(10, 10), Unit::Nanoseconds),
        Err(CostError::InvalidWindow)
    );

    // A window exactly at the model bound is accepted.
    let boundary = fact(Unit::Nanoseconds, 0, MAX_WINDOW_NS, Quality::Measured, 3);
    ledger.record(boundary).expect("window at the model bound");
    assert_eq!(
        ledger.cost_read(window(0, MAX_WINDOW_NS), Unit::Nanoseconds),
        Ok(CostRead::Present(boundary))
    );
}

#[test]
fn wrong_clock_generation_and_scope_are_refused() {
    let mut ledger = ledger();

    let mut wrong_clock = fact(Unit::Nanoseconds, 0, 10, Quality::Measured, 1);
    wrong_clock.key.clock_generation = CLOCK + 1;
    assert_eq!(
        ledger.record(wrong_clock),
        Err(CostError::ClockGenerationMismatch)
    );

    let other_scope = CostFact::new(
        MeasurementKey::new(
            ScopeId::new(SCOPE.raw() + 1),
            Unit::Nanoseconds,
            window(0, 10),
            CLOCK,
        ),
        SOURCE,
        Quality::Measured,
        1,
    );
    assert_eq!(ledger.record(other_scope), Err(CostError::ScopeMismatch));

    assert_eq!(
        CostObservation::new(SCOPE, 0).unwrap_err(),
        CostError::InvalidClockGeneration
    );
    assert_eq!(
        CostObservation::new(ScopeId::new(0), CLOCK).unwrap_err(),
        CostError::InvalidScope
    );

    // The rejected facts left no observation behind.
    assert_eq!(
        ledger.cost_read(window(0, 10), Unit::Nanoseconds),
        Ok(CostRead::NotRun)
    );
    let good = fact(Unit::Nanoseconds, 0, 10, Quality::Measured, 2);
    ledger
        .record(good)
        .expect("same scope and clock generation");
    assert_eq!(
        ledger.cost_read(window(0, 10), Unit::Nanoseconds),
        Ok(CostRead::Present(good))
    );
}

#[test]
fn units_are_isolated_and_cannot_be_added() {
    let mut ledger = ledger();
    let ns = fact(Unit::Nanoseconds, 0, 100, Quality::Measured, 40);
    let bytes = fact(Unit::Bytes, 0, 100, Quality::Measured, 512);
    ledger.record(ns).expect("ns fact");
    ledger.record(bytes).expect("bytes fact in the same window");

    assert_eq!(
        ledger.cost_read(window(0, 100), Unit::Nanoseconds),
        Ok(CostRead::Present(ns))
    );
    assert_eq!(
        ledger.cost_read(window(0, 100), Unit::Bytes),
        Ok(CostRead::Present(bytes))
    );
    assert_eq!(
        ledger.cost_read(window(0, 100), Unit::Pages),
        Ok(CostRead::NotRun)
    );
    assert_eq!(
        ledger.cost_read(window(0, 100), Unit::Joules),
        Ok(CostRead::NotRun)
    );

    assert_eq!(ns.checked_add(bytes), Err(CostError::UnitMismatch));
    assert_eq!(bytes.checked_add(ns), Err(CostError::UnitMismatch));
    assert_eq!(ns.checked_add(ns), Ok(CostFact { value: 80, ..ns }));

    let max = fact(Unit::Bytes, 0, 100, Quality::Measured, u64::MAX);
    assert_eq!(max.checked_add(max), Err(CostError::Overflow));
}

#[test]
fn capacity_is_bounded_per_unit_and_failures_preserve_cpu_observation() {
    let mut ledger = ledger();
    let first = fact(Unit::Nanoseconds, 0, 10, Quality::Measured, 1);
    ledger.record(first).expect("first CPU ns fact");

    // Missing sensor, invalid inputs and duplicate writes fail without
    // disturbing the existing ordinary CPU observation.
    ledger.declare_measurement_status(Unit::Joules, MeasurementStatus::NotMeasurable);
    assert_eq!(
        ledger.record(fact(Unit::Joules, 0, 10, Quality::Measured, 1)),
        Err(CostError::NotMeasurable)
    );
    assert_eq!(
        ledger.record(fact(Unit::Nanoseconds, 50, 50, Quality::Measured, 1)),
        Err(CostError::InvalidWindow)
    );
    assert_eq!(
        ledger.record(fact(Unit::Nanoseconds, 0, 10, Quality::Unknown, 1)),
        Err(CostError::InvalidQuality)
    );
    assert_eq!(ledger.record(first), Err(CostError::Duplicate));

    for i in 1..MAX_FACTS_PER_UNIT {
        let start = (i as u64) * 10 + 10;
        let next = fact(
            Unit::Nanoseconds,
            start,
            start + 10,
            Quality::Measured,
            i as u64,
        );
        ledger.record(next).expect("within the per-unit capacity");
    }
    let over = fact(Unit::Nanoseconds, 1_000, 1_010, Quality::Measured, 1);
    assert_eq!(ledger.record(over), Err(CostError::Capacity));
    assert_eq!(
        ledger.cost_read(window(0, 10), Unit::Nanoseconds),
        Ok(CostRead::Present(first))
    );

    // Capacity is per unit: energy overload cannot evict the CPU table.
    ledger.declare_measurement_status(Unit::Joules, MeasurementStatus::Present);
    let joules = fact(Unit::Joules, 0, 10, Quality::Measured, 2);
    ledger.record(joules).expect("joules has its own capacity");
    assert_eq!(
        ledger.cost_read(window(0, 10), Unit::Nanoseconds),
        Ok(CostRead::Present(first))
    );
    assert_eq!(
        ledger.cost_read(window(0, 10), Unit::Joules),
        Ok(CostRead::Present(joules))
    );
}

#[test]
fn estimated_quality_stays_explicitly_labelled() {
    let mut ledger = ledger();
    let estimate = fact(Unit::Bytes, 0, 10, Quality::Estimated, 100);
    ledger.record(estimate).expect("known quality");

    let read = ledger
        .cost_read(window(0, 10), Unit::Bytes)
        .expect("valid window");
    assert_eq!(read, CostRead::Present(estimate));
    assert_eq!(read.fact().expect("fact").quality, Quality::Estimated);
    assert!(Quality::Unknown < Quality::Estimated);
    assert!(Quality::Estimated < Quality::Measured);
}

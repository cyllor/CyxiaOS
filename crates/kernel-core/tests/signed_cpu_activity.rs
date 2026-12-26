//! Execute the production CPU0 projection and pressure decision without
//! treating the host counter inputs as native timing evidence.
use cyxia_kernel_core::control_plane::cost_observation_v040::{
    CpuActivitySampler, CpuCounters, MAX_WINDOW_NS, MeasurementStatus, Quality,
};
use cyxia_kernel_core::control_plane::energy_policy_v040::OptionalProgress;

fn sample(t: u64, total: u64, direct: u64, shared: u64) -> CpuCounters {
    CpuCounters {
        boot_epoch: 17,
        frequency_hz: 62_500_000,
        virtual_counter: false,
        wall_ns: t,
        observed_ns: total,
        scheduler_ns: direct,
        service_ns: shared,
    }
}

#[test]
fn disjoint_groups_reconcile_and_omit_energy_without_sensors() {
    let mut meter = CpuActivitySampler::default();
    let baseline = sample(100, 80, 20, 30);
    let end = sample(150, 120, 37, 44);
    assert_eq!(meter.observe(Some(baseline)), None);
    let active = meter.observe(Some(end)).unwrap();
    assert_eq!(active.window.start_ns, 100);
    assert_eq!(active.window.end_ns, 150);
    assert_eq!(active.direct_cpu_ns, 17);
    assert_eq!(active.shared_service_cpu_ns, 14);
    assert_eq!(active.unattributed_cpu_ns, 9);
    assert_eq!(active.covered_cpu_ns(), 40);
    assert_eq!(active.quality(), Quality::Estimated);
    assert_eq!(active.clock_quality(), Quality::Unknown);
    assert_eq!(active.energy_status(), MeasurementStatus::NotMeasurable);
    assert_eq!(meter.observe(Some(end)), None);
    assert_eq!(meter.observe(Some(baseline)), None);
    assert_eq!(meter.observe(Some(end)), None);
    // A discontinuity requires a fresh baseline; the old delta is never reused.
    meter.observe(Some(sample(175, 125, 37, 44)));
    let next = meter.observe(Some(sample(225, 130, 38, 45))).unwrap();
    assert_eq!((next.window.start_ns, next.covered_cpu_ns()), (175, 5));
}

#[test]
fn regressions_resets_bad_intervals_and_missing_samples_cannot_bridge_gaps() {
    let base = sample(100, 50, 20, 20);
    let end = sample(150, 80, 30, 40);
    for point in [
        None,
        Some(CpuCounters {
            virtual_counter: true,
            ..end
        }),
        Some(CpuCounters {
            boot_epoch: 0,
            ..end
        }),
        Some(CpuCounters {
            boot_epoch: 18,
            ..end
        }),
        Some(CpuCounters {
            frequency_hz: 0,
            ..end
        }),
        Some(CpuCounters {
            frequency_hz: 1_000,
            ..end
        }),
        Some(sample(150, 49, 20, 20)),
        Some(sample(150, 80, 19, 40)),
        Some(sample(150, 80, 30, 19)),
        Some(sample(150, 80, 30, 45)), // since baseline direct + service > total
        Some(sample(150, u64::MAX, u64::MAX, 1)),
        Some(sample(100 + MAX_WINDOW_NS + 1, 80, 30, 40)),
    ] {
        let mut meter = CpuActivitySampler::default();
        assert!(meter.observe(Some(base)).is_none());
        assert!(meter.observe(point).is_none());
        assert!(meter.observe(Some(sample(200, 100, 30, 45))).is_none());
    }
}

#[test]
fn only_new_optional_reentries_are_limited_until_a_clean_interval() {
    let mut meter = CpuActivitySampler::default();
    let mut policy = OptionalProgress::default();
    let mut run = |window: u64, foreground, recovery| {
        let activity = meter.observe(Some(sample(window * 100, window * 10, window, window)));
        policy.limit_reentry(window, activity.as_ref(), foreground, recovery)
    };
    assert!(run(1, false, false)); // no interval yet
    assert!(run(2, false, false)); // first clean window
    assert!(!run(3, false, false));
    assert!(run(4, true, false));
    assert!(run(5, false, false));
    assert!(run(6, false, true));
    assert!(run(7, false, false));
    assert!(!run(8, false, false));
    assert!(run(10, false, false)); // skipped admission window
    assert!(run(10, false, false)); // duplicate
    assert!(run(9, false, false)); // regressed
}

#[path = "../../../kernel/src/arch/aarch64/production/signed_resident/activity.rs"]
mod activity;

#[test]
fn stopped_guest_report_is_invalidated_on_gaps_and_keeps_coverage() {
    use core::sync::atomic::Ordering;
    let report = || {
        activity::REPORT
            .each_ref()
            .map(|cell| cell.load(Ordering::Acquire))
    };
    assert_eq!(
        activity::METADATA_BYTES,
        core::mem::size_of_val(&activity::REPORT)
    );
    let mut feedback = activity::Feedback::default();
    assert!(feedback.update(1, 100, Some(sample(100, 80, 20, 30)), false, false));
    assert_eq!(&report()[..4], &[1, 1, 1, 1]);
    assert!(feedback.update(2, 150, Some(sample(150, 120, 37, 44)), false, false));
    assert_eq!(
        report(),
        [
            2, 2, 1, 1, 17, 62_500_000, 100, 150, 40, 17, 14, 9, 0, 1, 1, 1
        ]
    );
    assert!(!feedback.update(3, 200, Some(sample(200, 130, 40, 45)), false, false));
    assert_eq!(&report()[..4], &[2, 3, 1, 0]);
    assert!(feedback.update(4, 222, None, false, false));
    assert_eq!(&report()[..4], &[1, 4, 2, 1]);

    // A new boot gets a new baseline. It cannot bridge the old counters.
    let next = |t, n| CpuCounters {
        boot_epoch: 18,
        ..sample(t, n, 3, 3)
    };
    assert!(feedback.update(1, 15, Some(next(15, 8)), false, false));
    assert_eq!(report()[0], 1);
    assert!(feedback.update(2, 40, Some(next(40, 20)), false, false));
    assert_eq!(&report()[4..9], &[18, 62_500_000, 15, 40, 12]);
    assert!(!feedback.update(3, 90, Some(next(90, 22)), false, false));
    assert!(feedback.update(4, 300, Some(sample(300, 200, 45, 60)), false, false));
    assert_eq!(report()[0], 1);

    // The accounting bracket may be one tick ahead, but a regressed
    // timer or a larger discrepancy breaks the interval.
    assert!(feedback.update(5, 104, Some(next(120, 26)), false, false));
    assert!(feedback.update(6, 103, Some(next(121, 28)), false, false));
    assert_eq!(report()[0], 1);
    assert!(feedback.update(7, 154, Some(next(170, 30)), false, false));
    assert_eq!(report()[0], 1);
    assert!(feedback.update(8, 174, Some(next(190, 32)), false, false));
    assert_eq!(report()[0], 2);
    // A regression within a tick must fail even as the ceiling rises.
    assert!(!feedback.update(9, 241, Some(next(222, 34)), false, false));
    assert!(feedback.update(10, 240, Some(next(235, 37)), false, false));
    assert_eq!(report()[0], 1);
    assert!(feedback.update(11, 280, Some(next(297, 40)), false, false));
    assert_eq!(report()[0], 1);
}

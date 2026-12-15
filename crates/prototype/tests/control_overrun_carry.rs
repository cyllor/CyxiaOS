//! A known failed control turn still owns its full late-window debit.
//! These public-API cases exercise accounting, not native execution timing.
use cyxia_prototype::domains::{
    Error, WINDOW_NS,
    tasks::{CONTROL_BUDGET_NS, CPU_BUDGET_NS, CpuLayout, Scheduler},
};

fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0,
        healthy_mask: 1,
        generation: 7,
    }
}

#[test]
fn known_late_control_overrun_survives_subsequent_metered_work() {
    for finished in [WINDOW_NS + 5, 2 * WINDOW_NS + 5] {
        let mut scheduler = Scheduler::new();
        let credit = scheduler
            .reserve_control(0, layout(), WINDOW_NS - 100, 10)
            .unwrap()
            .unwrap();
        assert_eq!(
            scheduler.complete_control(credit, 11, finished),
            Err(Error::Budget)
        );
        assert_eq!(scheduler.control_active(0), None);
        assert_eq!(scheduler.cpu_window_usage(0, finished), Ok((11, 0)));
        assert_eq!(scheduler.stats().overruns, 1);
        assert_eq!(scheduler.stats().quarantine_mask, 1);
        assert_eq!(
            scheduler.reserve_control(0, layout(), finished + 1, 1),
            Err(Error::NotReady),
            "known overrun must not authorize a replacement turn"
        );

        // This records independently prepaid work that already happened.
        // It does not grant execution or remove the quarantine. Its lawful
        // window roll must not erase the failed turn's measured CPU cost.
        scheduler
            .record_control_cost(0, 1, finished + 2, 7)
            .unwrap();
        assert_eq!(scheduler.cpu_window_usage(0, finished + 2), Ok((12, 0)));
        assert_eq!(scheduler.cpu_spent_ns(0), Ok(12));
        assert_eq!(scheduler.stats().quarantine_mask, 1);
        assert_eq!(
            scheduler.complete_control(credit, 11, finished),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.cpu_window_usage(0, finished + 2), Ok((12, 0)));
        assert_eq!(scheduler.stats().overruns, 1);
    }
}

#[test]
fn late_control_ceiling_faults_keep_the_entire_cost_through_a_roll() {
    for actual in [CONTROL_BUDGET_NS + 1, CPU_BUDGET_NS + 1] {
        let mut scheduler = Scheduler::new();
        let credit = scheduler
            .reserve_control(0, layout(), WINDOW_NS - 20_000_000, 10_000_000)
            .unwrap()
            .unwrap();
        let finished = 2 * WINDOW_NS - 10;
        assert_eq!(
            scheduler.complete_control(credit, actual, finished),
            Err(Error::Budget)
        );
        assert_eq!(scheduler.stats().overruns, 1);
        assert_eq!(scheduler.cpu_window_usage(0, finished), Ok((actual, 0)));
        assert_eq!(
            scheduler.record_control_cost(0, 1, finished + 2, 7),
            Err(Error::Budget)
        );
        assert_eq!(
            scheduler.cpu_window_usage(0, finished + 2),
            Ok((actual + 1, 0)),
            "neither the original failure nor the additional debit may be clipped"
        );
        assert_eq!(scheduler.control_active(0), None);
    }
}

#[test]
fn malformed_late_receipts_keep_the_original_reservation_before_settlement() {
    let mut scheduler = Scheduler::new();
    let credit = scheduler
        .reserve_control(0, layout(), WINDOW_NS - 100, 10)
        .unwrap()
        .unwrap();
    let mut forged = credit;
    forged.sequence += 1;
    assert_eq!(
        scheduler.complete_control(forged, 11, WINDOW_NS + 5),
        Err(Error::Stale)
    );
    assert_eq!(
        scheduler.complete_control(credit, 11, WINDOW_NS - 101),
        Err(Error::Range)
    );
    assert_eq!(scheduler.control_active(0), Some(credit));
    assert_eq!(scheduler.cpu_window_usage(0, WINDOW_NS + 5), Ok((0, 10)));
    assert_eq!(scheduler.stats().overruns, 0);
}

#[test]
fn successful_late_control_receipts_continue_to_carry_exactly_once() {
    let mut scheduler = Scheduler::new();
    let credit = scheduler
        .reserve_control(0, layout(), WINDOW_NS - 100, 10)
        .unwrap()
        .unwrap();
    scheduler
        .complete_control(credit, 10, WINDOW_NS + 5)
        .unwrap();
    scheduler
        .record_control_cost(0, 1, WINDOW_NS + 7, 7)
        .unwrap();
    assert_eq!(scheduler.cpu_window_usage(0, WINDOW_NS + 7), Ok((11, 0)));
    assert_eq!(scheduler.stats().quarantine_mask, 0);
    assert_eq!(scheduler.stats().overruns, 0);
}

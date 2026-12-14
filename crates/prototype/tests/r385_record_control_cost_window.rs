//! Diagnostic only: known CPU cost is recorded after independent prepayment.
use cyxia_prototype::domains::{
    Error, WINDOW_NS,
    tasks::{CONTROL_BUDGET_NS, Scheduler},
};

#[test]
fn exact_end_boundary_does_not_debit_the_following_window() {
    let mut s = Scheduler::new();
    assert_eq!(s.record_control_cost(0, 2, WINDOW_NS, 7), Ok(()));
    assert_eq!(s.cpu_window_usage(0, WINDOW_NS - 1), Ok((2, 0)));
    assert_eq!(s.cpu_window_usage(0, WINDOW_NS), Ok((0, 0)));
    assert_eq!(s.record_control_cost(0, 1, WINDOW_NS + 3, 7), Ok(()));
    assert_eq!(s.cpu_window_usage(0, WINDOW_NS + 3), Ok((1, 0)));
    assert_eq!(s.stats().quarantine_mask, 0);
}

#[test]
fn known_cross_window_cost_survives_lawful_metered_work() {
    let mut s = Scheduler::new();
    // Contiguous interval [W-1,W+1), CPU cost 2, no clock ambiguity.
    assert_eq!(
        s.record_control_cost(0, 2, WINDOW_NS + 1, 7),
        Err(Error::Budget)
    );
    assert_eq!(s.stats().quarantine_mask, 1);
    assert_eq!(s.cpu_window_usage(0, WINDOW_NS + 1), Ok((2, 0)));
    // An already independently paid cost, not permission to execute.
    assert_eq!(s.record_control_cost(0, 1, WINDOW_NS + 3, 7), Ok(()));
    assert_eq!(s.cpu_window_usage(0, WINDOW_NS + 3), Ok((3, 0)));
    assert_eq!(s.stats().quarantine_mask, 1);
}

#[test]
fn known_cross_window_ceiling_fault_cannot_be_clipped_or_forgotten() {
    let mut s = Scheduler::new();
    let actual = CONTROL_BUDGET_NS + 1;
    assert_eq!(
        s.record_control_cost(0, actual, WINDOW_NS + 1, 7),
        Err(Error::Budget)
    );
    assert_eq!(s.stats().quarantine_mask, 1);
    assert_eq!(
        s.record_control_cost(0, 1, WINDOW_NS + 3, 7),
        Err(Error::Budget)
    );
    assert_eq!(s.cpu_window_usage(0, WINDOW_NS + 3), Ok((actual + 1, 0)));
    assert_eq!(s.stats().quarantine_mask, 1);
}

#[test]
fn impossible_start_is_rejected_without_debit() {
    let mut s = Scheduler::new();
    assert_eq!(s.record_control_cost(0, 2, 1, 7), Err(Error::Range));
    assert_eq!(s.cpu_window_usage(0, 1), Ok((0, 0)));
    assert_eq!(s.stats().quarantine_mask, 0);
}

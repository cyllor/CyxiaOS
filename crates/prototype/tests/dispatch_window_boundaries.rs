//! Host checks of the real Scheduler's business/control accounting. Native
//! stop capture, clocks, physical timing and platform qualification are separate.
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{
        CONTROL_BUDGET_NS, CpuLayout, PeriodicContract, RealtimeFailure, RunState, Scheduler,
        ThreadSpec,
    },
};

const BUDGET: u64 = 20_000_000;
const RESERVE: u64 = 1_000_000;
const ACTUAL: u64 = 20_000;

fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 7 }
}

fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 15,
        healthy_mask: 15,
        generation: 7,
    }
}

fn control_layout() -> CpuLayout {
    CpuLayout {
        business_mask: 14,
        ..layout()
    }
}

fn spec(id: u64, cpu: u16) -> ThreadSpec {
    ThreadSpec {
        key: key(id),
        group: key(900),
        cpu,
        allowed_mask: 15,
        minimum_ns: 0,
        budget_ns: BUDGET,
    }
}

fn scheduler() -> Scheduler {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(900)).unwrap();
    scheduler.admit(spec(256, 0), layout(), 1).unwrap();
    scheduler
}

#[test]
fn business_receipts_charge_the_last_occupied_window_and_preserve_actual_finish() {
    for boundary in [WINDOW_NS, 2 * WINDOW_NS] {
        for finish in [boundary - 1, boundary, boundary + 1] {
            let mut scheduler = scheduler();
            let grant = scheduler
                .dispatch(0, layout(), 1, RESERVE)
                .unwrap()
                .unwrap();
            let mut forged = grant;
            forged.sequence += 1;
            assert_eq!(
                scheduler.settle_dispatch(forged, ACTUAL, RunState::Runnable, finish, true),
                Err(Error::Stale)
            );
            assert_eq!(
                scheduler.settle_dispatch(grant, ACTUAL, RunState::Runnable, 0, true),
                Err(Error::Range)
            );
            assert_eq!(scheduler.active(0), Some(grant));
            scheduler
                .settle_dispatch(grant, ACTUAL, RunState::Runnable, finish, true)
                .unwrap();

            let (now, carried) = if finish <= boundary {
                assert_eq!(scheduler.cpu_window_usage(0, boundary - 1), Ok((ACTUAL, 0)));
                assert_eq!(scheduler.cpu_window_usage(0, boundary), Ok((0, 0)));
                (boundary, 0)
            } else {
                assert_eq!(scheduler.cpu_window_usage(0, finish), Ok((ACTUAL, 0)));
                (finish, ACTUAL)
            };
            assert_eq!(scheduler.thread_cpu_ns(grant.thread), Ok(ACTUAL));
            assert_eq!(scheduler.stats().actual_ns, ACTUAL);
            assert_eq!(scheduler.quarantine_mask(), 0);
            assert_eq!(
                scheduler.dispatch(0, layout(), finish - 1, 1),
                Err(Error::Stale),
                "accounting at the previous window must not rewind the real monotonic finish"
            );
            let next = scheduler
                .dispatch(0, layout(), now, BUDGET)
                .unwrap()
                .unwrap();
            assert_eq!(next.reserved_ns, BUDGET - carried);
            assert_eq!(scheduler.cpu_spent_ns(0), Ok(BUDGET));
            assert_eq!(
                scheduler.settle_dispatch(grant, ACTUAL, RunState::Runnable, finish, true),
                Err(Error::Stale)
            );
            assert_eq!(scheduler.active(0), Some(next));
            scheduler.cancel_unstarted(next, now).unwrap();
            assert_eq!(scheduler.cpu_window_usage(0, now), Ok((carried, 0)));
            assert_eq!(scheduler.thread_cpu_ns(grant.thread), Ok(ACTUAL));
        }
    }
}

#[test]
fn control_receipts_charge_the_last_occupied_window_and_preserve_actual_finish() {
    for boundary in [WINDOW_NS, 2 * WINDOW_NS] {
        for finish in [boundary - 1, boundary, boundary + 1] {
            let mut scheduler = Scheduler::new();
            let grant = scheduler
                .reserve_control(0, control_layout(), 1, RESERVE)
                .unwrap()
                .unwrap();
            let mut forged = grant;
            forged.sequence += 1;
            assert_eq!(
                scheduler.complete_control(forged, ACTUAL, finish),
                Err(Error::Stale)
            );
            assert_eq!(
                scheduler.complete_control(grant, ACTUAL, 0),
                Err(Error::Range)
            );
            assert_eq!(scheduler.control_active(0), Some(grant));
            scheduler.complete_control(grant, ACTUAL, finish).unwrap();

            let (now, carried) = if finish <= boundary {
                assert_eq!(scheduler.cpu_window_usage(0, boundary - 1), Ok((ACTUAL, 0)));
                assert_eq!(scheduler.cpu_window_usage(0, boundary), Ok((0, 0)));
                (boundary, 0)
            } else {
                assert_eq!(scheduler.cpu_window_usage(0, finish), Ok((ACTUAL, 0)));
                (finish, ACTUAL)
            };
            assert_eq!(
                scheduler.stats().actual_ns,
                0,
                "control does not become business CPU time"
            );
            assert_eq!(scheduler.quarantine_mask(), 0);
            assert_eq!(
                scheduler.reserve_control(0, control_layout(), finish - 1, 1),
                Err(Error::Stale)
            );
            let next = scheduler
                .reserve_control(0, control_layout(), now, CONTROL_BUDGET_NS - carried)
                .unwrap()
                .unwrap();
            assert_eq!(next.control_total_ns, CONTROL_BUDGET_NS);
            assert_eq!(next.physical_total_ns, CONTROL_BUDGET_NS);
            assert_eq!(
                scheduler.complete_control(grant, ACTUAL, finish),
                Err(Error::Stale)
            );
            assert_eq!(scheduler.control_active(0), Some(next));
            scheduler.complete_control(next, 0, now).unwrap();
            assert_eq!(scheduler.cpu_window_usage(0, now), Ok((carried, 0)));
        }
    }
}

#[test]
fn coincident_wall_samples_keep_positive_business_and_control_measurements() {
    for boundary in [WINDOW_NS, 2 * WINDOW_NS] {
        let mut business = scheduler();
        let grant = business
            .dispatch(0, layout(), boundary, RESERVE)
            .unwrap()
            .unwrap();
        business
            .settle_dispatch(grant, ACTUAL, RunState::Runnable, boundary, true)
            .unwrap();
        assert_eq!(business.cpu_window_usage(0, boundary), Ok((ACTUAL, 0)));
        assert_eq!(business.thread_cpu_ns(grant.thread), Ok(ACTUAL));
        let next = business
            .dispatch(0, layout(), boundary, BUDGET)
            .unwrap()
            .unwrap();
        assert_eq!(next.reserved_ns, BUDGET - ACTUAL);

        let mut control = Scheduler::new();
        let grant = control
            .reserve_control(0, control_layout(), boundary, RESERVE)
            .unwrap()
            .unwrap();
        control.complete_control(grant, ACTUAL, boundary).unwrap();
        assert_eq!(control.cpu_window_usage(0, boundary), Ok((ACTUAL, 0)));
        assert_eq!(
            control.reserve_control(0, control_layout(), boundary, CONTROL_BUDGET_NS),
            Ok(None)
        );
    }
}

#[test]
fn delegated_boundary_receipts_preserve_home_carry_behind_an_active_peer() {
    let boundary = 2 * WINDOW_NS;
    for finish in [boundary, boundary + 1] {
        for actual in [ACTUAL, RESERVE + 1] {
            let mut scheduler = Scheduler::new();
            scheduler.register_group(key(900)).unwrap();
            scheduler.admit(spec(256, 1), layout(), 1).unwrap();
            scheduler.admit(spec(257, 1), layout(), 1).unwrap();
            scheduler.set_runnable(key(256), false, 1).unwrap();
            let started = WINDOW_NS - RESERVE;
            let service = scheduler
                .dispatch_service(key(256), 0, layout(), started, RESERVE)
                .unwrap()
                .unwrap();
            let peer = scheduler
                .dispatch(1, layout(), started, RESERVE)
                .unwrap()
                .unwrap();
            assert_eq!(peer.thread, key(257));
            let expected = if actual > RESERVE {
                Err(Error::Budget)
            } else {
                Ok(())
            };
            assert_eq!(
                scheduler.settle_dispatch(service, actual, RunState::Blocked, finish, true),
                expected
            );
            // The home CPU cannot roll while its peer still owns execution.
            // The remote caller's carry must survive until that peer settles.
            assert_eq!(scheduler.active(1), Some(peer));
            assert_eq!(scheduler.cpu_window_usage(1, finish), Ok((0, RESERVE)));
            let occupied = if finish == boundary {
                boundary - 1
            } else {
                finish
            };
            assert_eq!(scheduler.cpu_window_usage(0, occupied), Ok((actual, 0)));
            if finish == boundary {
                assert_eq!(scheduler.cpu_window_usage(0, boundary), Ok((0, 0)));
            }
            let peer_actual = 30_000;
            scheduler
                .settle_dispatch(peer, peer_actual, RunState::Blocked, finish, true)
                .unwrap();
            assert_eq!(
                scheduler.cpu_window_usage(1, occupied),
                Ok((peer_actual, 0)),
                "home physical CPU must not also pay for remote execution"
            );
            assert_eq!(
                scheduler.admission_observation(1).0,
                2 * BUDGET - actual - peer_actual,
                "both home-thread carries survive the deferred roll"
            );
            assert_eq!(scheduler.thread_cpu_ns(key(256)), Ok(actual));
            assert_eq!(scheduler.thread_cpu_ns(key(257)), Ok(peer_actual));
            assert_eq!(scheduler.stats().actual_ns, actual + peer_actual);
            assert_eq!(scheduler.quarantine_mask(), u64::from(actual > RESERVE));
            assert_eq!(scheduler.stats().overruns, u64::from(actual > RESERVE));
            scheduler.set_runnable(key(256), true, finish).unwrap();
            let next = scheduler
                .dispatch(1, layout(), finish, BUDGET)
                .unwrap()
                .unwrap();
            assert_eq!(next.thread, key(256));
            assert_eq!(
                next.reserved_ns,
                BUDGET - if finish == boundary { 0 } else { actual }
            );
            assert_eq!(
                scheduler.settle_dispatch(service, actual, RunState::Blocked, finish, true),
                Err(Error::Stale)
            );
            assert_eq!(scheduler.active(1), Some(next));
            scheduler.cancel_unstarted(next, finish).unwrap();
            assert_eq!(scheduler.thread_cpu_ns(key(256)), Ok(actual));
        }
    }
}

#[test]
fn rt_deadline_uses_real_finish_even_when_cost_belongs_before_the_boundary() {
    for deadline in [WINDOW_NS - 1, WINDOW_NS] {
        let mut scheduler = Scheduler::new();
        scheduler.register_group(key(900)).unwrap();
        scheduler
            .admit_realtime(
                spec(256, 0),
                PeriodicContract {
                    anchor_ns: 0,
                    period_ns: 2 * WINDOW_NS,
                    deadline_ns: deadline,
                    budget_ns: RESERVE,
                    priority: 3,
                },
                layout(),
                0,
            )
            .unwrap();
        let grant = scheduler
            .dispatch(0, layout(), 0, RESERVE)
            .unwrap()
            .unwrap();
        scheduler
            .settle_dispatch(grant, ACTUAL, RunState::Blocked, WINDOW_NS, true)
            .unwrap();
        let on_time = deadline == WINDOW_NS;
        assert_eq!(
            scheduler
                .finish_realtime_job(key(256), 2 * WINDOW_NS, WINDOW_NS)
                .is_ok(),
            on_time
        );
        let status = scheduler.realtime_status(key(256)).unwrap().unwrap();
        assert_eq!(status.completed, on_time);
        assert_eq!(
            status.failure,
            if on_time {
                None
            } else {
                Some(RealtimeFailure::Deadline)
            }
        );
        assert_eq!(status.consumed_ns, ACTUAL);
        assert_eq!(
            scheduler.cpu_window_usage(0, WINDOW_NS - 1),
            Ok((ACTUAL, 0))
        );
        assert_eq!(scheduler.cpu_window_usage(0, WINDOW_NS), Ok((0, 0)));
    }
}

//! Actual Scheduler receipts across aligned window boundaries. These are
//! host accounting checks, not native stop, clock or timing qualification.
use cyxia_prototype::domains::{
    Error, ObjectKey, WINDOW_NS,
    tasks::{
        CompletionDispatch, CompletionTurn, CpuLayout, ExecutionStop, RunState, Scheduler,
        ThreadSpec,
    },
};

const BUSINESS_ACTUAL: u64 = 10_000;
const COMPLETION_ACTUAL: u64 = 20_000;
const COMPLETION_RESERVE: u64 = 100_000;
const JOB_RESERVE: u64 = 2_000_000;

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

fn pending_completion(started: u64) -> (Scheduler, CompletionDispatch, CompletionTurn) {
    let mut scheduler = Scheduler::new();
    scheduler.register_group(key(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: key(256),
                group: key(900),
                cpu: 0,
                allowed_mask: 15,
                minimum_ns: 0,
                budget_ns: 50_000_000,
            },
            layout(),
            1,
        )
        .unwrap();
    let pair = scheduler
        .dispatch_with_completion_reserve(0, layout(), 1, JOB_RESERVE, 0, COMPLETION_RESERVE)
        .unwrap()
        .unwrap();
    scheduler
        .confirm_dispatch_stopped(pair.completion(), |observed| {
            assert_eq!(observed, pair.dispatch());
            Ok(ExecutionStop::Returned)
        })
        .unwrap();
    let completion = scheduler
        .begin_completion(0, pair.completion(), layout(), started)
        .unwrap();
    scheduler
        .settle_dispatch(
            pair.dispatch(),
            BUSINESS_ACTUAL,
            RunState::Runnable,
            BUSINESS_ACTUAL + 1,
            true,
        )
        .unwrap();
    (scheduler, pair, completion)
}

#[test]
fn delayed_completion_ends_in_the_previous_window_without_releasing_unknown_custody() {
    for boundary in [2 * WINDOW_NS, 3 * WINDOW_NS] {
        let started = boundary - 30_000;
        let (mut scheduler, pair, completion) = pending_completion(started);
        assert_eq!(completion.reserved_ns(), COMPLETION_RESERVE);
        assert_eq!(
            scheduler.cpu_window_usage(0, started),
            Ok((BUSINESS_ACTUAL, COMPLETION_RESERVE))
        );
        assert_eq!(scheduler.remove(pair.dispatch().thread), Err(Error::Busy));
        assert_eq!(
            scheduler.dispatch(0, layout(), started, JOB_RESERVE),
            Err(Error::Busy)
        );
        assert_eq!(
            scheduler.complete_completion(0, completion, 0, boundary),
            Err(Error::NotReady)
        );
        assert_eq!(
            scheduler.complete_completion(1, completion, COMPLETION_ACTUAL, boundary),
            Err(Error::Auth)
        );
        assert_eq!(
            scheduler.cpu_window_usage(0, started),
            Ok((BUSINESS_ACTUAL, COMPLETION_RESERVE))
        );

        scheduler
            .complete_completion(0, completion, COMPLETION_ACTUAL, boundary)
            .unwrap();
        assert_eq!(
            scheduler.cpu_window_usage(0, boundary),
            Ok((0, 0)),
            "a completed half-open interval did not execute in the new window"
        );
        assert_eq!(
            scheduler.cpu_window_usage(0, boundary - 1),
            Ok((COMPLETION_ACTUAL, 0)),
            "the complete measured cost remains charged in its occupied window"
        );
        assert_eq!(
            scheduler.thread_cpu_ns(pair.dispatch().thread),
            Ok(BUSINESS_ACTUAL)
        );
        assert_eq!(scheduler.stats().actual_ns, BUSINESS_ACTUAL);
        assert_eq!(
            scheduler.complete_completion(0, completion, COMPLETION_ACTUAL, boundary),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.cpu_window_usage(0, boundary), Ok((0, 0)));

        let next = scheduler
            .dispatch_with_completion_reserve(
                0,
                layout(),
                boundary,
                JOB_RESERVE,
                0,
                COMPLETION_RESERVE,
            )
            .unwrap()
            .unwrap();
        assert_eq!(next.dispatch().window, boundary / WINDOW_NS);
        assert_eq!(next.dispatch().reserved_ns, JOB_RESERVE);
        assert_eq!(
            scheduler.cpu_spent_ns(0),
            Ok(JOB_RESERVE + COMPLETION_RESERVE)
        );
        assert_eq!(
            scheduler.thread_cpu_ns(pair.dispatch().thread),
            Ok(BUSINESS_ACTUAL)
        );
        assert_eq!(
            scheduler.complete_completion(0, completion, COMPLETION_ACTUAL, boundary),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.active(0), Some(next.dispatch()));
    }
}

#[test]
fn completion_before_at_and_after_a_boundary_keeps_its_entire_measured_cost() {
    for boundary in [WINDOW_NS, 2 * WINDOW_NS] {
        for finish in [boundary - 1, boundary, boundary + 1] {
            let (mut scheduler, pair, completion) = pending_completion(boundary - 30_000);
            scheduler
                .complete_completion(0, completion, COMPLETION_ACTUAL, finish)
                .unwrap();
            if finish <= boundary {
                let old_business = if boundary == WINDOW_NS {
                    BUSINESS_ACTUAL
                } else {
                    0
                };
                assert_eq!(
                    scheduler.cpu_window_usage(0, boundary - 1),
                    Ok((old_business + COMPLETION_ACTUAL, 0))
                );
                assert_eq!(scheduler.cpu_window_usage(0, boundary), Ok((0, 0)));
            } else {
                assert_eq!(
                    scheduler.cpu_window_usage(0, finish),
                    Ok((COMPLETION_ACTUAL, 0)),
                    "a true late interval must retain the full conservative carry"
                );
            }
            assert_eq!(
                scheduler.thread_cpu_ns(pair.dispatch().thread),
                Ok(BUSINESS_ACTUAL)
            );
            assert_eq!(scheduler.quarantine_mask(), 0);
        }
    }
}

#[test]
fn positive_cpu_at_one_wall_timestamp_belongs_to_that_start_window() {
    // Wall and CPU counters are independent. Equal wall samples are valid;
    // moving every boundary endpoint back one tick would lose real CPU cost.
    for boundary in [WINDOW_NS, 2 * WINDOW_NS] {
        let (mut scheduler, pair, completion) = pending_completion(boundary);
        scheduler
            .complete_completion(0, completion, COMPLETION_ACTUAL, boundary)
            .unwrap();
        assert_eq!(
            scheduler.cpu_window_usage(0, boundary),
            Ok((COMPLETION_ACTUAL, 0))
        );
        let next = scheduler
            .dispatch_with_completion_reserve(
                0,
                layout(),
                boundary,
                JOB_RESERVE,
                0,
                COMPLETION_RESERVE,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            scheduler.cpu_spent_ns(0),
            Ok(COMPLETION_ACTUAL + JOB_RESERVE + COMPLETION_RESERVE)
        );
        assert_eq!(
            scheduler.thread_cpu_ns(pair.dispatch().thread),
            Ok(BUSINESS_ACTUAL)
        );
        assert_eq!(scheduler.active(0), Some(next.dispatch()));
    }
}

#[test]
fn late_completion_overrun_is_not_clipped_or_cleared_by_the_boundary() {
    let boundary = 2 * WINDOW_NS;
    for finish in [boundary, boundary + 1] {
        let (mut scheduler, pair, completion) = pending_completion(boundary - 30_000);
        let actual = COMPLETION_RESERVE + 1;
        assert_eq!(
            scheduler.complete_completion(0, completion, actual, finish),
            Err(Error::Budget)
        );
        if finish == boundary {
            assert_eq!(scheduler.cpu_window_usage(0, boundary - 1), Ok((actual, 0)));
            assert_eq!(scheduler.cpu_window_usage(0, boundary), Ok((0, 0)));
        } else {
            assert_eq!(scheduler.cpu_window_usage(0, finish), Ok((actual, 0)));
        }
        assert_eq!(
            scheduler.thread_cpu_ns(pair.dispatch().thread),
            Ok(BUSINESS_ACTUAL)
        );
        assert_eq!(scheduler.quarantine_mask(), 1);
        assert_eq!(scheduler.stats().overruns, 1);
        assert_eq!(
            scheduler.dispatch(0, layout(), finish, JOB_RESERVE),
            Err(Error::NotReady)
        );
        assert_eq!(
            scheduler.complete_completion(0, completion, actual, finish),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.quarantine_mask(), 1);
    }
}

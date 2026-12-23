#![cfg(feature = "unified-cpu-pool")]
//! Host-only candidate checks for the direct G2 parent-domain accounting
//! path: the ordinary `Scheduler::dispatch_with_window_headroom` /
//! `dispatch` / `settle_dispatch` calls consume one attached kernel-core
//! `DomainBudget`. These are mechanism checks, not a deployment profile,
//! native timing evidence or a formal G1/G2 gate.

use core::num::NonZeroU64;
use cyxia_contracts::TimeNs;
use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::v0302::budget::reference_profile::{
    REF_A53_PER_CPU_SUPPLY_NS, REF_A53_PER_CPU_SYSTEM_RESERVE_NS, REF_A53_SUBJECT,
    reference_a53_qemu4,
};
use cyxia_kernel_core::v0302::budget::{Cadence, GrantKey, GrantRegistry, Interval, Limit};
use cyxia_kernel_core::v0302::time::{ExecutionSample, ExecutionTime, Instant};
use cyxia_kernel_core::v0302::topology::CpuRef;
use cyxia_prototype::domains::{
    Error, ObjectKey,
    tasks::{
        CpuLayout, DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS,
        Dispatch, RunState, Scheduler, SchedulerDomainBudget, SchedulingProfile, ThreadSpec,
    },
};

const EPOCH: NonZeroU64 = NonZeroU64::MIN;
const HZ: NonZeroU64 = NonZeroU64::new(1_000_000_000).unwrap();
const PERIOD_NS: u64 = 100_000_000;
const SUBJECT: Identity = Identity {
    id: 100,
    generation: 1,
};
const GRANT: Identity = Identity {
    id: 1,
    generation: 1,
};

fn at(ns: u64) -> Instant {
    Instant {
        timebase: EPOCH,
        time: TimeNs(ns),
    }
}

fn cpu(id: u64) -> CpuRef {
    CpuRef::new(id, EPOCH)
}

fn layout() -> CpuLayout {
    CpuLayout {
        business_mask: 0b11,
        healthy_mask: 0b11,
        generation: EPOCH.get(),
    }
}

fn object(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 11 }
}

fn sample(cpu_id: u64, ticks: u64) -> ExecutionSample {
    ExecutionSample {
        cpu: cpu(cpu_id),
        counter_generation: EPOCH,
        ticks,
    }
}

fn interval_at_hz(cpu_id: u64, start_ns: u64, end_ns: u64, ticks: u64, hz: NonZeroU64) -> Interval {
    Interval {
        start: at(start_ns),
        end: at(end_ns),
        execution: Some(
            ExecutionTime::measure(sample(cpu_id, 0), sample(cpu_id, ticks), hz).unwrap(),
        ),
    }
}

fn interval(cpu_id: u64, start_ns: u64, end_ns: u64, ticks: u64) -> Interval {
    interval_at_hz(cpu_id, start_ns, end_ns, ticks, HZ)
}

fn cadence() -> Cadence {
    Cadence {
        timebase: EPOCH,
        anchor_ns: 0,
        period_ns: NonZeroU64::new(PERIOD_NS).unwrap(),
    }
}

fn budget(total_ns: u64, subject_ns: u64, supplies: [u64; 2]) -> SchedulerDomainBudget {
    let mut grants = GrantRegistry::<4>::new(EPOCH);
    let mut budget = grants
        .register_domain::<DOMAIN_SCHEDULER_CPUS, DOMAIN_SCHEDULER_SUBJECTS, DOMAIN_SCHEDULER_TURNS>(
            GrantKey {
                boot_epoch: EPOCH,
                grant: GRANT,
                config_epoch: EPOCH,
                authority_epoch: EPOCH,
            },
            cadence(),
            Limit {
                cpu_ns: total_ns,
                parallel: 2,
            },
            EPOCH,
            at(0),
        )
        .unwrap();
    for (id, supply_ns) in supplies.into_iter().enumerate() {
        budget.register_cpu(cpu(id as u64), supply_ns, 0).unwrap();
    }
    budget
        .delegate_subject(
            SUBJECT,
            Limit {
                cpu_ns: subject_ns,
                parallel: 2,
            },
        )
        .unwrap();
    budget
}

fn fixture(thread_budget_ns: u64, total_ns: u64, subject_ns: u64, supplies: [u64; 2]) -> Scheduler {
    let mut scheduler = Scheduler::new_with_domain_budget(
        SchedulingProfile::LEGACY,
        cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
        budget(total_ns, subject_ns, supplies),
        SUBJECT,
    )
    .unwrap();
    scheduler.register_group(object(900)).unwrap();
    for (id, home) in [(256u64, 0u16), (257, 1)] {
        scheduler
            .admit(
                ThreadSpec {
                    key: object(id),
                    group: object(900),
                    cpu: home,
                    allowed_mask: 0b11,
                    minimum_ns: 0,
                    budget_ns: thread_budget_ns,
                },
                layout(),
                0,
            )
            .unwrap();
    }
    scheduler
}

fn dispatch(
    scheduler: &mut Scheduler,
    cpu_id: u64,
    now: u64,
    maximum_ns: u64,
    headroom_ns: u64,
) -> Result<Option<cyxia_prototype::domains::tasks::Dispatch>, Error> {
    scheduler
        .stage_domain_start(cpu_id as usize, sample(cpu_id, 0))
        .unwrap();
    scheduler.dispatch_with_window_headroom(cpu_id as usize, layout(), now, maximum_ns, headroom_ns)
}

fn stage_and_settle(
    scheduler: &mut Scheduler,
    dispatch: cyxia_prototype::domains::tasks::Dispatch,
    start_ns: u64,
    end_ns: u64,
    actual_ns: u64,
) {
    scheduler
        .stage_domain_measurement(
            dispatch,
            interval(u64::from(dispatch.cpu), start_ns, end_ns, actual_ns),
            None,
        )
        .unwrap();
    scheduler
        .settle_dispatch(dispatch, actual_ns, RunState::Runnable, end_ns, true)
        .unwrap();
}

#[test]
fn long_wall_lease_keeps_the_execution_cap_and_charges_before_quarantine() {
    let mut scheduler = Scheduler::new();
    scheduler
        .attach_domain_with_dispatch_deadline(
            budget(45_000_000, 45_000_000, [17_500_000; 2]),
            SUBJECT,
        )
        .unwrap();
    scheduler.register_group(object(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: object(256),
                group: object(900),
                cpu: 0,
                allowed_mask: 1,
                minimum_ns: 0,
                budget_ns: 30_000_000,
            },
            layout(),
            0,
        )
        .unwrap();
    let d = dispatch(&mut scheduler, 0, 0, 4_000_000, 0)
        .unwrap()
        .unwrap();
    stage_and_settle(&mut scheduler, d, 0, 8_246_992, 137_999);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(137_999));
    let d = dispatch(&mut scheduler, 0, 9_000_000, 4_000_000, 0)
        .unwrap()
        .unwrap();
    scheduler
        .stage_domain_measurement(d, interval(0, 9_000_000, 14_000_000, 4_000_001), None)
        .unwrap();
    assert_eq!(
        scheduler.settle_dispatch(d, 4_000_001, RunState::Runnable, 14_000_000, true),
        Err(Error::Budget)
    );
    assert_eq!(scheduler.quarantine_mask(), 1);
    assert_eq!(scheduler.domain_budget().unwrap().debt_ns(), 1);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(4_138_000));
    assert_eq!(
        scheduler
            .domain_budget()
            .unwrap()
            .subject_account(SUBJECT)
            .unwrap()
            .consumed_ns,
        4_137_999
    );
}

#[test]
fn ordinary_dispatch_and_settle_consume_one_parent_budget_across_cpus() {
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000, 45_000_000]);
    assert_eq!(scheduler.domain_subject(), Some(SUBJECT));

    let first = dispatch(&mut scheduler, 0, 1, 25_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(first.reserved_ns, 25_000_000);
    assert_eq!(scheduler.active(0), Some(first));
    assert_eq!(scheduler.stats().dispatches, 1);
    {
        let parent = scheduler.domain_budget().unwrap();
        assert_eq!(parent.outstanding_turns(), 1);
        assert_eq!(parent.subject_account(SUBJECT).unwrap().held_ns, 25_000_000);
        assert_eq!(parent.cpu_account(cpu(0)).unwrap().held_ns, 25_000_000);
        assert_eq!(parent.cpu_account(cpu(1)).unwrap().held_ns, 0);
    }

    stage_and_settle(&mut scheduler, first, 1, 10_000_001, 10_000_000);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    {
        let parent = scheduler.domain_budget().unwrap();
        let subject = parent.subject_account(SUBJECT).unwrap();
        assert_eq!((subject.consumed_ns, subject.held_ns), (10_000_000, 0));
        assert_eq!(subject.actual_ns, 10_000_000);
        assert_eq!(parent.lifetime_actual_ns(), 10_000_000);
        assert_eq!(parent.debt_ns(), 0);
        assert!(parent.audit().is_ok());
    }

    // CPU1 consumes the same single parent subject/root quota after CPU0.
    let second = dispatch(&mut scheduler, 1, 12_000_000, 25_000_000, 0)
        .unwrap()
        .unwrap();
    stage_and_settle(&mut scheduler, second, 12_000_000, 24_000_000, 12_000_000);
    {
        let parent = scheduler.domain_budget().unwrap();
        let subject = parent.subject_account(SUBJECT).unwrap();
        assert_eq!((subject.consumed_ns, subject.held_ns), (22_000_000, 0));
        assert_eq!(subject.actual_ns, 22_000_000);
        assert_eq!(parent.cpu_account(cpu(0)).unwrap().consumed_ns, 10_000_000);
        assert_eq!(parent.cpu_account(cpu(1)).unwrap().consumed_ns, 12_000_000);
        assert_eq!(parent.lifetime_actual_ns(), 22_000_000);
        assert_eq!(parent.outstanding_turns(), 0);
        assert!(parent.audit().is_ok());
    }
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    assert_eq!(scheduler.cpu_spent_ns(1), Ok(12_000_000));

    // CPU0 has local budget for 25 ms, and both CPU supplies allow it, but the
    // single parent subject has only 23 ms left. `reserve_exact` must refuse
    // the partial authorization instead of creating a smaller parent turn;
    // the successful local selection is refunded completely.
    let stats_before = scheduler.stats();
    let spent_before = scheduler.cpu_spent_ns(0).unwrap();
    scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
    let error = scheduler
        .dispatch_with_window_headroom(0, layout(), 25_000_000, 25_000_000, 0)
        .unwrap_err();
    assert_eq!(error, Error::Budget);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(spent_before));
    assert_eq!(scheduler.stats(), stats_before);
    {
        let parent = scheduler.domain_budget().unwrap();
        let subject = parent.subject_account(SUBJECT).unwrap();
        assert_eq!((subject.consumed_ns, subject.held_ns), (22_000_000, 0));
        assert_eq!(parent.cpu_account(cpu(0)).unwrap().held_ns, 0);
        assert_eq!(parent.outstanding_turns(), 0);
        assert_eq!(parent.lifetime_actual_ns(), 22_000_000);
        assert!(parent.audit().is_ok());
    }
}

#[test]
fn parent_cpu_supply_shortfall_rolls_back_the_local_grant() {
    let mut scheduler = fixture(80_000_000, 80_000_000, 80_000_000, [10_000_000, 80_000_000]);
    scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
    let error = scheduler
        .dispatch_with_window_headroom(0, layout(), 1, 15_000_000, 0)
        .unwrap_err();
    assert_eq!(error, Error::Budget);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
    assert_eq!(scheduler.stats().dispatches, 0);
    {
        let parent = scheduler.domain_budget().unwrap();
        assert_eq!(parent.outstanding_turns(), 0);
        assert_eq!(parent.cpu_account(cpu(0)).unwrap().held_ns, 0);
        assert_eq!(parent.subject_account(SUBJECT).unwrap().held_ns, 0);
        assert_eq!(parent.lifetime_actual_ns(), 0);
        assert!(parent.audit().is_ok());
    }

    // The exact 10 ms supply is still available after the failed local grant
    // was refunded, so the ordinary `dispatch` entry point can succeed.
    scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
    let grant = scheduler
        .dispatch(0, layout(), 2, 10_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(grant.reserved_ns, 10_000_000);
    assert_eq!(
        scheduler
            .domain_budget()
            .unwrap()
            .cpu_account(cpu(0))
            .unwrap()
            .held_ns,
        10_000_000
    );
    assert_eq!(scheduler.stats().dispatches, 1);
}

#[test]
fn local_deferral_or_refusal_does_not_touch_the_parent_budget() {
    let mut scheduler = fixture(80_000_000, 80_000_000, 80_000_000, [80_000_000; 2]);

    // Local window-headroom deferral: no local grant and no parent turn.
    scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
    assert!(
        scheduler
            .dispatch_with_window_headroom(0, layout(), 1, 10_000_000, PERIOD_NS)
            .unwrap()
            .is_none()
    );
    assert_eq!(scheduler.stats().dispatches, 0);
    assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);

    // The staged sample was not consumed by the deferral, so a retry with the
    // same ordinary call and normal headroom succeeds.
    let grant = scheduler
        .dispatch_with_window_headroom(0, layout(), 2, 10_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(grant.reserved_ns, 10_000_000);
    assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);

    // A local placement refusal on CPU1 never reaches the parent.
    let mut excluded = layout();
    excluded.healthy_mask = 0b01;
    scheduler.stage_domain_start(1, sample(1, 0)).unwrap();
    let error = scheduler
        .dispatch_with_window_headroom(1, excluded, 3, 10_000_000, 0)
        .unwrap_err();
    assert_eq!(error, Error::Auth);
    assert_eq!(scheduler.active(1), None);
    assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 1);
    assert_eq!(
        scheduler
            .domain_budget()
            .unwrap()
            .cpu_account(cpu(1))
            .unwrap()
            .held_ns,
        0
    );
}

#[test]
fn wrong_cpu_missing_evidence_and_duplicate_settle_leave_no_double_charge() {
    let mut scheduler = fixture(80_000_000, 80_000_000, 80_000_000, [80_000_000; 2]);

    // A CPU1 starting sample cannot be staged for CPU0, and a CPU0 dispatch
    // without its own staged sample is refused before local selection. Neither
    // ledger gets a reservation in either case.
    scheduler.stage_domain_start(1, sample(1, 0)).unwrap();
    let error = scheduler
        .dispatch_with_window_headroom(0, layout(), 1, 25_000_000, 0)
        .unwrap_err();
    assert_eq!(error, Error::NotReady);
    assert_eq!(
        scheduler.stage_domain_start(0, sample(1, 0)).unwrap_err(),
        Error::Stale
    );
    // Right CPU id but a different CPU generation than the dispatch layout is
    // also a stale binding and is refused before the local selection.
    scheduler
        .stage_domain_start(
            0,
            ExecutionSample {
                cpu: CpuRef::new(0, NonZeroU64::new(2).unwrap()),
                counter_generation: EPOCH,
                ticks: 0,
            },
        )
        .unwrap();
    let error = scheduler
        .dispatch_with_window_headroom(0, layout(), 1, 25_000_000, 0)
        .unwrap_err();
    assert_eq!(error, Error::Stale);
    assert_eq!(scheduler.stats().dispatches, 0);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
    assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);

    let grant = dispatch(&mut scheduler, 0, 2, 25_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(25_000_000));

    // Without staged measured evidence the local and parent ledgers stay put.
    let error = scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, 10_000_002, true)
        .unwrap_err();
    assert_eq!(error, Error::NotReady);
    assert_eq!(scheduler.active(0), Some(grant));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(25_000_000));
    {
        let parent = scheduler.domain_budget().unwrap();
        assert_eq!(parent.outstanding_turns(), 1);
        assert_eq!(parent.unknown_turns(), 0);
        assert_eq!(parent.subject_account(SUBJECT).unwrap().actual_ns, 0);
        assert_eq!(parent.lifetime_actual_ns(), 0);
    }

    // Evidence with a CPU1 execution sample is rejected before either ledger
    // changes; the parent turn does not become Unknown.
    scheduler
        .stage_domain_measurement(grant, interval(1, 2, 10_000_002, 10_000_000), None)
        .unwrap();
    let error = scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, 10_000_002, true)
        .unwrap_err();
    assert_eq!(error, Error::Stale);
    assert_eq!(scheduler.active(0), Some(grant));
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(25_000_000));
    {
        let parent = scheduler.domain_budget().unwrap();
        assert_eq!(parent.outstanding_turns(), 1);
        assert_eq!(parent.unknown_turns(), 0);
        assert_eq!(parent.subject_account(SUBJECT).unwrap().actual_ns, 0);
        assert_eq!(parent.lifetime_actual_ns(), 0);
        assert!(parent.audit().is_ok());
    }

    // Correct evidence settles both ledgers from the same measured interval.
    scheduler
        .stage_domain_measurement(grant, interval(0, 2, 10_000_002, 10_000_000), None)
        .unwrap();
    scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, 10_000_002, true)
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    assert_eq!(
        scheduler
            .domain_budget()
            .unwrap()
            .subject_account(SUBJECT)
            .unwrap()
            .actual_ns,
        10_000_000
    );

    // Replaying the consumed dispatch (and its measurement) is refused and
    // does not charge either ledger a second time.
    let error = scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, 10_000_002, true)
        .unwrap_err();
    assert_eq!(error, Error::Stale);
    assert_eq!(
        scheduler
            .stage_domain_measurement(grant, interval(0, 2, 10_000_002, 10_000_000), None,)
            .unwrap_err(),
        Error::Stale
    );
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    {
        let parent = scheduler.domain_budget().unwrap();
        assert_eq!(parent.lifetime_actual_ns(), 10_000_000);
        assert_eq!(parent.outstanding_turns(), 0);
        assert_eq!(parent.unknown_turns(), 0);
        assert!(parent.audit().is_ok());
    }
}

#[test]
fn shared_validation_uses_the_parent_checked_sub_nanosecond_rounding() {
    // At 3 GHz one tick is one third of a nanosecond: ExecutionTime floors
    // that to 0 ns, while the parent and the local commitment both use the
    // same rounded-up 1 ns. The staged evidence must validate and settle.
    let hz = NonZeroU64::new(3_000_000_000).unwrap();
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000; 2]);
    let grant = dispatch(&mut scheduler, 0, 1, 25_000_000, 0)
        .unwrap()
        .unwrap();
    scheduler
        .stage_domain_measurement(grant, interval_at_hz(0, 1, 2, 1, hz), None)
        .unwrap();
    scheduler
        .settle_dispatch(grant, 1, RunState::Runnable, 2, true)
        .unwrap();
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(1));
    let parent = scheduler.domain_budget().unwrap();
    assert_eq!(parent.lifetime_actual_ns(), 1);
    assert_eq!(parent.subject_account(SUBJECT).unwrap().actual_ns, 1);
    assert_eq!(parent.debt_ns(), 0);
    assert!(parent.audit().is_ok());
}

#[test]
fn observed_nonzero_start_and_end_samples_settle_the_same_tick_delta() {
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000; 2]);
    let started_ticks = 123_456_789u64;
    scheduler
        .stage_domain_start(0, sample(0, started_ticks))
        .unwrap();
    let now = 1;
    let grant = scheduler
        .dispatch_with_window_headroom(0, layout(), now, 25_000_000, 0)
        .unwrap()
        .unwrap();
    let ticks = 10_000_000u64;
    let execution = ExecutionTime::measure(
        sample(0, started_ticks),
        sample(0, started_ticks + ticks),
        HZ,
    )
    .unwrap();
    let finished = now + ticks + 1;
    let interval = Interval {
        start: at(grant.started_ns),
        end: at(finished),
        execution: Some(execution),
    };
    scheduler
        .stage_domain_measurement(grant, interval, None)
        .unwrap();
    scheduler
        .settle_dispatch(
            grant,
            execution.as_ns().0,
            RunState::Runnable,
            finished,
            true,
        )
        .unwrap();
    assert_eq!(execution.as_ns().0, ticks);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(ticks));
    let parent = scheduler.domain_budget().unwrap();
    assert_eq!(parent.lifetime_actual_ns(), u128::from(ticks));
    assert_eq!(
        parent.subject_account(SUBJECT).unwrap().actual_ns,
        u128::from(ticks)
    );
    assert_eq!(
        parent.cpu_account(cpu(0)).unwrap().actual_ns,
        u128::from(ticks)
    );
    assert_eq!(parent.debt_ns(), 0);
    assert!(parent.audit().is_ok());
}

#[test]
fn default_scheduler_has_no_parent_and_requires_no_new_staging() {
    let mut scheduler = Scheduler::new();
    assert!(scheduler.domain_budget().is_none());
    assert_eq!(
        scheduler.stage_domain_start(0, sample(0, 0)),
        Err(Error::Unsupported)
    );
    assert_eq!(scheduler.roll_domain_window(0), Err(Error::Unsupported));
}

// K2 native-adapter host semantics (attach + ns-equivalent interval bridge).
// The reference deployment remains a candidate and the ns counter is not PMU
// evidence; no G1/G2 gate is claimed.

fn key(id: u64) -> GrantKey {
    GrantKey {
        boot_epoch: EPOCH,
        grant: Identity { id, generation: 1 },
        config_epoch: EPOCH,
        authority_epoch: EPOCH,
    }
}

fn reference_scheduler() -> Scheduler {
    let mut grants = GrantRegistry::<1>::new(EPOCH);
    let budget = Scheduler::reference_domain_budget(&mut grants, key(77), at(0))
        .expect("checked reference deployment must issue the scheduler ledger");
    let mut scheduler = Scheduler::new_with_capacity(
        SchedulingProfile::LEGACY,
        cyxia_contracts::task_capacity::TaskCapacity::REFERENCE,
    );
    assert!(scheduler.domain_budget().is_none());
    scheduler
        .attach_domain(budget, REF_A53_SUBJECT)
        .expect("reference candidate budget must attach");
    scheduler.register_group(object(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: object(256),
                group: object(900),
                cpu: 0,
                allowed_mask: 0b11,
                minimum_ns: 0,
                budget_ns: 80_000_000,
            },
            layout(),
            0,
        )
        .unwrap();
    scheduler
}

fn dispatch_at(scheduler: &mut Scheduler, now: u64, maximum_ns: u64) -> Dispatch {
    scheduler
        .stage_domain_start(0, sample(0, now))
        .expect("staged start sample");
    scheduler
        .dispatch_with_window_headroom(0, layout(), now, maximum_ns, 0)
        .expect("dispatch must not fail")
        .expect("dispatch must issue a grant")
}

#[test]
fn reference_deployment_issues_and_attaches_the_fixed_capacity_ledger() {
    let reference = reference_a53_qemu4();
    let mut grants = GrantRegistry::<1>::new(EPOCH);
    let budget = Scheduler::reference_domain_budget(&mut grants, key(88), at(0)).unwrap();
    assert_eq!(budget.cadence(), reference.cadence());
    assert_eq!(budget.total_limit(), reference.total());
    assert_eq!(budget.owner_epoch(), reference.owner_epoch());
    // The scheduler capacity (64/8/16) came through the explicit-field
    // registration path, so the deployment digest is not part of this ledger.
    assert_eq!(budget.profile_digest(), None);
    for id in 0..4u64 {
        let account = budget.cpu_account(cpu(id)).unwrap();
        assert_eq!(account.supply_ns, REF_A53_PER_CPU_SUPPLY_NS);
        assert_eq!(account.system_reserve_ns, REF_A53_PER_CPU_SYSTEM_RESERVE_NS);
    }
    assert!(budget.cpu_account(cpu(4)).is_err());
    let subject = budget.subject_account(REF_A53_SUBJECT).unwrap();
    assert_eq!(subject.limit.cpu_ns, reference.total().cpu_ns);
    assert!(budget.audit().is_ok());

    // A repeated grant key is refused by the boot-scoped registry.
    assert!(matches!(
        Scheduler::reference_domain_budget(&mut grants, key(88), at(0)),
        Err(Error::Conflict)
    ));

    // The default scheduler keeps domain = None and rejects late attachment
    // of a second ledger.
    let mut scheduler = Scheduler::new();
    assert!(scheduler.domain_budget().is_none());
    assert_eq!(scheduler.domain_subject(), None);
    scheduler.attach_domain(budget, REF_A53_SUBJECT).unwrap();
    assert_eq!(scheduler.domain_subject(), Some(REF_A53_SUBJECT));
    assert_eq!(
        scheduler.domain_budget().unwrap().window_end_ns(),
        100_000_000
    );
    let mut other = GrantRegistry::<1>::new(EPOCH);
    let second = Scheduler::reference_domain_budget(&mut other, key(89), at(0)).unwrap();
    assert_eq!(
        scheduler
            .attach_domain(second, REF_A53_SUBJECT)
            .unwrap_err(),
        Error::Conflict
    );
}

#[test]
fn ns_bridge_settles_the_existing_measured_cost_in_one_window() {
    let mut scheduler = reference_scheduler();
    let now = 1_000_000;
    let grant = dispatch_at(&mut scheduler, now, 15_000_000);
    assert_eq!(grant.reserved_ns, 15_000_000);
    let finished = now + 10_000_001;
    scheduler
        .stage_domain_measurement_ns(grant, 10_000_000, finished)
        .unwrap();
    scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, finished, true)
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    let parent = scheduler.domain_budget().unwrap();
    let subject = parent.subject_account(REF_A53_SUBJECT).unwrap();
    assert_eq!((subject.consumed_ns, subject.held_ns), (10_000_000, 0));
    assert_eq!(subject.actual_ns, 10_000_000);
    assert_eq!(parent.cpu_account(cpu(0)).unwrap().consumed_ns, 10_000_000);
    assert_eq!(parent.lifetime_actual_ns(), 10_000_000);
    assert_eq!(parent.debt_ns(), 0);
    assert!(parent.audit().is_ok());
}

#[test]
fn ns_bridge_splits_a_boundary_crossing_settlement_deterministically() {
    let mut scheduler = reference_scheduler();
    // The local window ends at 100 ms; this grant can reserve at most 4 ms.
    let now = 96_000_000;
    let grant = dispatch_at(&mut scheduler, now, 25_000_000);
    assert_eq!(grant.reserved_ns, 4_000_000);
    let actual = 2_000_000;
    let finished = 101_000_000;
    scheduler
        .stage_domain_measurement_ns(grant, actual, finished)
        .unwrap();
    // The interval ends past the turn's 100 ms deadline even though the
    // measured CPU is within its reservation. DomainBudget marks that
    // settlement late and closes admission; the adapter must surface it.
    let error = scheduler
        .settle_dispatch(grant, actual, RunState::Runnable, finished, true)
        .unwrap_err();
    assert_eq!(error, Error::Budget);
    assert_eq!(scheduler.active(0), None);
    let parent = scheduler.domain_budget().unwrap();
    assert!(parent.admissions_closed());
    // The split attributes the 1 ms tail past the boundary to this turn
    // without a matching reservation charge, so the adapter also exercises
    // the parent debt arm (not only the late arm).
    assert_eq!(parent.debt_ns(), 1_000_000);
    assert_eq!(parent.lifetime_actual_ns(), u128::from(actual));
    assert_eq!(
        parent.subject_account(REF_A53_SUBJECT).unwrap().actual_ns,
        2_000_000
    );
    assert_eq!(parent.outstanding_turns(), 0);
    assert!(parent.audit().is_ok());
}

#[test]
fn ns_bridge_is_opt_in_and_refuses_an_unstaged_or_out_of_range_measurement() {
    let mut default = Scheduler::new();
    let grant = {
        let now = 1;
        default.register_group(object(900)).unwrap();
        default
            .admit(
                ThreadSpec {
                    key: object(256),
                    group: object(900),
                    cpu: 0,
                    allowed_mask: 0b11,
                    minimum_ns: 0,
                    budget_ns: 80_000_000,
                },
                layout(),
                now,
            )
            .unwrap();
        default
            .dispatch_with_window_headroom(0, layout(), now + 1, 10_000_000, 0)
            .unwrap()
            .unwrap()
    };
    // No domain attached: the bridge is Unsupported, exactly like the direct
    // stage/roll entry points.
    assert_eq!(
        default
            .stage_domain_measurement_ns(grant, 1_000_000, 1_000_002)
            .unwrap_err(),
        Error::Unsupported
    );

    let mut scheduler = reference_scheduler();
    let now = 10_000_000;
    let grant = dispatch_at(&mut scheduler, now, 15_000_000);
    // A finish before the staged start or a CPU cost larger than wall time is
    // rejected before any evidence is staged or either ledger moves.
    assert_eq!(
        scheduler
            .stage_domain_measurement_ns(grant, 1, now - 1)
            .unwrap_err(),
        Error::Range
    );
    assert_eq!(
        scheduler
            .stage_domain_measurement_ns(grant, 10_000_002, now + 10_000_001)
            .unwrap_err(),
        Error::Range
    );
    assert_eq!(
        scheduler
            .stage_domain_measurement_ns(grant, 1_000_000, 100_000_000 + 100_000_000 + 1)
            .unwrap_err(),
        Error::Range
    );
    assert!(scheduler.domain_budget().unwrap().outstanding_turns() == 1);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(15_000_000));
    assert!(scheduler.domain_budget().unwrap().audit().is_ok());
}

#[test]
fn rebound_cpu_generation_matches_a_non_reference_live_layout() {
    // The native scheduler's layout generation is the opened boot epoch, not
    // the reference candidate's fixed CPU generation 1. The adapter rebinds
    // the four candidate CPU supplies to that live generation; the dispatch
    // path then matches the exact CpuRef.
    let live = NonZeroU64::new(7).unwrap();
    let scenario = CpuLayout {
        business_mask: 0b11,
        healthy_mask: 0b11,
        generation: live.get(),
    };
    let mut grants = GrantRegistry::<1>::new(EPOCH);
    let budget = Scheduler::domain_budget_from_deployment_with_cpu_generation(
        &mut grants,
        key(91),
        &reference_a53_qemu4(),
        at(0),
        live,
    )
    .unwrap();
    assert!(budget.cpu_account(CpuRef::new(0, live)).is_ok());
    assert!(budget.cpu_account(CpuRef::new(0, EPOCH)).is_err());

    let mut scheduler = Scheduler::new();
    scheduler.attach_domain(budget, REF_A53_SUBJECT).unwrap();
    scheduler.register_group(object(900)).unwrap();
    scheduler
        .admit(
            ThreadSpec {
                key: object(256),
                group: object(900),
                cpu: 0,
                allowed_mask: 0b11,
                minimum_ns: 0,
                budget_ns: 80_000_000,
            },
            scenario,
            0,
        )
        .unwrap();
    let now = 1_000_000;
    scheduler
        .stage_domain_start(
            0,
            ExecutionSample {
                cpu: CpuRef::new(0, live),
                counter_generation: live,
                ticks: now,
            },
        )
        .unwrap();
    let grant = scheduler
        .dispatch_with_window_headroom(0, scenario, now, 15_000_000, 0)
        .unwrap()
        .unwrap();
    scheduler
        .stage_domain_measurement_ns(grant, 5_000_000, now + 5_000_001)
        .unwrap();
    scheduler
        .settle_dispatch(grant, 5_000_000, RunState::Runnable, now + 5_000_001, true)
        .unwrap();
    let parent = scheduler.domain_budget().unwrap();
    assert_eq!(
        parent.cpu_account(CpuRef::new(0, live)).unwrap().actual_ns,
        5_000_000
    );
    assert_eq!(parent.lifetime_actual_ns(), 5_000_000);
    assert!(parent.audit().is_ok());
}

#[test]
fn domain_bound_cancel_unstarted_refunds_parent_and_local_grant() {
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000, 45_000_000]);
    let grant = dispatch(&mut scheduler, 0, 1, 25_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(scheduler.active(0), Some(grant));

    scheduler.cancel_unstarted(grant, grant.started_ns).unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(0));
    {
        let parent = scheduler.domain_budget().unwrap();
        let subject = parent.subject_account(SUBJECT).unwrap();
        assert_eq!((subject.consumed_ns, subject.held_ns), (0, 0));
        assert_eq!(subject.actual_ns, 0);
        assert_eq!(parent.outstanding_turns(), 0);
        assert_eq!(parent.cpu_account(cpu(0)).unwrap().held_ns, 0);
        assert_eq!(parent.lifetime_actual_ns(), 0);
        assert!(parent.audit().is_ok());
    }

    // The parent turn was retired with zero execution, so a subsequent
    // dispatch still gets the full local and parent quota.
    let next = dispatch(&mut scheduler, 0, 1, 10_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(next.reserved_ns, 10_000_000);
}

#[test]
fn late_parent_settlement_returns_budget_after_local_commit_and_stays_closed() {
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000, 45_000_000]);
    let grant = dispatch(&mut scheduler, 0, 1, 25_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(grant.reserved_ns, 25_000_000);

    // Actual CPU time is inside the reservation (debt stays zero), but the
    // measured interval ends four nanoseconds after the turn deadline.
    scheduler
        .stage_domain_measurement(
            grant,
            interval(0, grant.started_ns, 26_000_000, 10_000_000),
            None,
        )
        .unwrap();
    let error = scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, 26_000_000, true)
        .unwrap_err();
    assert_eq!(error, Error::Budget);

    // The error is after the local settle commit: local state is retired and
    // charged once, and the parent turn is consumed with no debt/outstanding
    // turn. DomainBudget itself remains closed (late is sticky).
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    assert_eq!(scheduler.stats().overruns, 0);
    {
        let parent = scheduler.domain_budget().unwrap();
        assert!(parent.admissions_closed());
        assert_eq!(parent.outstanding_turns(), 0);
        assert_eq!(parent.debt_ns(), 0);
        assert_eq!(parent.lifetime_actual_ns(), 10_000_000);
        assert!(parent.audit().is_ok());
    }

    // The closed parent must never admit another turn in the same window.
    scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
    let next = scheduler.dispatch_with_window_headroom(0, layout(), 27_000_000, 10_000_000, 0);
    assert_eq!(next.unwrap_err(), Error::Budget);
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
}

#[test]
fn settlement_exactly_at_deadline_is_not_late_and_keeps_admissions_open() {
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000, 45_000_000]);
    let grant = dispatch(&mut scheduler, 0, 1, 25_000_000, 0)
        .unwrap()
        .unwrap();
    assert_eq!(grant.reserved_ns, 25_000_000);

    // measured_until == started_ns + reserved_ns is not late (late is strict >).
    scheduler
        .stage_domain_measurement(
            grant,
            interval(0, grant.started_ns, 25_000_001, 10_000_000),
            None,
        )
        .unwrap();
    scheduler
        .settle_dispatch(grant, 10_000_000, RunState::Runnable, 25_000_001, true)
        .unwrap();
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.cpu_spent_ns(0), Ok(10_000_000));
    let parent = scheduler.domain_budget().unwrap();
    assert!(!parent.admissions_closed());
    assert_eq!(parent.outstanding_turns(), 0);
    assert_eq!(parent.debt_ns(), 0);
    assert_eq!(parent.lifetime_actual_ns(), 10_000_000);
    assert!(parent.audit().is_ok());
}

#[test]
fn domain_bound_resize_service_and_completion_paths_fail_closed() {
    let mut scheduler = fixture(80_000_000, 45_000_000, 45_000_000, [45_000_000, 45_000_000]);
    let grant = dispatch(&mut scheduler, 0, 1, 25_000_000, 0)
        .unwrap()
        .unwrap();
    let stats_before = scheduler.stats();
    let parent_before = {
        let parent = scheduler.domain_budget().unwrap();
        (
            parent.outstanding_turns(),
            parent.subject_account(SUBJECT).unwrap().held_ns,
            parent.cpu_account(cpu(0)).unwrap().held_ns,
        )
    };

    // The legacy resize/service paths are not migrated to the domain ledger;
    // they must fail closed rather than silently returning an unsized grant.
    assert_eq!(
        scheduler.resize_dispatch(grant, 20_000_000),
        Err(Error::Unsupported)
    );
    assert_eq!(scheduler.active(0), Some(grant));
    assert_eq!(scheduler.stats(), stats_before);
    assert_eq!(
        {
            let parent = scheduler.domain_budget().unwrap();
            (
                parent.outstanding_turns(),
                parent.subject_account(SUBJECT).unwrap().held_ns,
                parent.cpu_account(cpu(0)).unwrap().held_ns,
            )
        },
        parent_before
    );

    assert_eq!(
        scheduler.dispatch_service(object(256), 1, layout(), 2, 10_000_000),
        Err(Error::Unsupported)
    );
    assert_eq!(
        scheduler.dispatch_service_exact(object(256), 1, layout(), 2, 10_000_000),
        Err(Error::Unsupported)
    );
    assert_eq!(scheduler.active(0), Some(grant));
    assert_eq!(scheduler.stats(), stats_before);

    // A paired completion reservation cannot be issued with a parent ledger:
    // dispatch_inner refuses completion_ns when domain is attached. Ordinary
    // dispatch remains the only migrated path.
    scheduler.cancel_unstarted(grant, grant.started_ns).unwrap();
    scheduler.stage_domain_start(0, sample(0, 0)).unwrap();
    assert_eq!(
        scheduler
            .dispatch_with_completion_reserve(0, layout(), 2, 10_000_000, 0, 1_000_000)
            .unwrap_err(),
        Error::Unsupported
    );
    assert_eq!(scheduler.active(0), None);
    assert_eq!(scheduler.domain_budget().unwrap().outstanding_turns(), 0);
}

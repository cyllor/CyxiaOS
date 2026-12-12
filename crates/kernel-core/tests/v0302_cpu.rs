#![cfg(feature = "v0302-candidate")]

use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TaskId, TimeNs};
use cyxia_kernel_core::v0302::{
    recovery::{Fault, Impact, Incident},
    scheduling as sched, time,
    topology::*,
};

const FIRST: NonZeroU64 = NonZeroU64::MIN;
const DEFAULT_REQUIREMENTS: Requirements<'static> = Requirements {
    features: 1,
    code_generation: FIRST,
    affinity: None,
    partition: None,
};

fn qualification(cpu: CpuRef) -> Qualification {
    Qualification {
        cpu,
        protection_verified: true,
        clock_verified: true,
        resources_reserved: true,
        code_ack: FIRST,
    }
}

fn pair() -> (CpuTopology<2>, CpuRef, CpuRef) {
    let mut topology = CpuTopology::new(0, FIRST);
    let zero = topology.discover(0, 3).unwrap();
    let sparse = topology.discover(1 << 39, 1).unwrap();
    for cpu in [zero, sparse] {
        topology.qualify(qualification(cpu)).unwrap();
    }
    (topology, zero, sparse)
}

#[test]
fn one_cpu_satisfies_the_same_intersection_as_a_sparse_pair() {
    let mut single = CpuTopology::<1>::new(0, FIRST);
    let cpu = single.discover(0, 1).unwrap();
    assert!(!single.permits(cpu, DEFAULT_REQUIREMENTS));
    assert_eq!(
        single.qualify(Qualification {
            clock_verified: false,
            ..qualification(cpu)
        }),
        Err(Error::Evidence)
    );
    single.qualify(qualification(cpu)).unwrap();
    assert_eq!(
        single.eligible(DEFAULT_REQUIREMENTS).collect::<Vec<_>>(),
        [cpu]
    );
    assert_eq!(single.discover(5, 1), Err(Error::Capacity));
    assert_eq!(single.discover(0, 1), Err(Error::Duplicate));

    let (mut topology, zero, sparse) = pair();
    assert_eq!(
        topology.eligible(DEFAULT_REQUIREMENTS).collect::<Vec<_>>(),
        [zero, sparse],
    );
    let two = FIRST.checked_add(1).unwrap();
    topology.acknowledge_code(sparse, two).unwrap();
    assert!(topology.permits(zero, DEFAULT_REQUIREMENTS));
    assert!(!topology.permits(sparse, DEFAULT_REQUIREMENTS));
    assert_eq!(topology.acknowledge_code(sparse, FIRST), Err(Error::Stale));
    assert!(topology.permits(
        sparse,
        Requirements {
            code_generation: two,
            ..DEFAULT_REQUIREMENTS
        }
    ));
    assert!(!topology.permits(
        sparse,
        Requirements {
            features: 2,
            code_generation: two,
            ..DEFAULT_REQUIREMENTS
        }
    ));
    assert!(!topology.permits(
        zero,
        Requirements {
            affinity: Some(&[]),
            ..DEFAULT_REQUIREMENTS
        }
    ));
    assert!(!topology.permits(
        zero,
        Requirements {
            partition: Some(&[sparse]),
            ..DEFAULT_REQUIREMENTS
        }
    ));
    assert!(!topology.permits(
        zero,
        Requirements {
            partition: Some(&[zero, sparse, zero]),
            ..DEFAULT_REQUIREMENTS
        }
    ));
}

#[test]
fn draining_and_quarantine_keep_identity_until_stop_and_reference_proofs() {
    let (mut topology, zero, _) = pair();
    let before = topology.epoch();
    topology.begin_drain(zero).unwrap();
    assert!(topology.epoch() > before);
    assert!(!topology.permits(zero, DEFAULT_REQUIREMENTS));
    topology.mark_suspect(zero).unwrap();
    topology.quarantine(zero).unwrap();
    let incident = Incident {
        boot_epoch: FIRST,
        sequence: FIRST,
    };
    let mut impact = Impact::<1>::capture(incident, Fault::Cpu(zero), &[]).unwrap();
    assert!(impact.cpu_retirement().is_err());
    impact.confirm_physical_stop(incident, zero).unwrap();
    assert!(impact.cpu_retirement().is_err());
    impact.seal_cpu_census(incident, zero, &[]).unwrap();
    let complete = impact.cpu_retirement().unwrap();
    assert_eq!(topology.retire(&complete, false), Err(Error::Evidence));
    assert_eq!(topology.discover(0, 1), Err(Error::Duplicate));
    topology.retire(&complete, true).unwrap();
    let replacement = topology.discover(zero.id(), 1).unwrap();
    assert!(replacement.generation() > zero.generation());
    assert!(topology.cpu(zero).is_none());
    assert_eq!(topology.qualify(qualification(zero)), Err(Error::Stale));
    assert_eq!(topology.retire(&complete, true), Err(Error::Stale));
}

#[test]
fn topology_epoch_exhaustion_stops_new_dispatch() {
    let before_last = NonZeroU64::new(u64::MAX - 2).unwrap();
    let mut topology = CpuTopology::<1>::new(0, before_last);
    let cpu = topology.discover(42, 1).unwrap();
    topology.qualify(qualification(cpu)).unwrap();
    assert_eq!(topology.epoch(), NonZeroU64::MAX);
    assert_eq!(topology.mark_suspect(cpu), Err(Error::Exhausted));
    assert!(!topology.permits(cpu, DEFAULT_REQUIREMENTS));
    assert!(topology.eligible(DEFAULT_REQUIREMENTS).next().is_none());
    let mut cpu_generation = CpuTopology::<1>::new(u64::MAX, FIRST);
    assert_eq!(cpu_generation.discover(42, 1), Err(Error::Exhausted));
}

#[test]
fn migration_revalidates_target_and_never_exposes_two_owners() {
    let (mut topology, zero, other) = pair();
    let src = sched::Owner {
        task: TaskId::new(4).unwrap(),
        task_generation: Generation::new(10).unwrap(),
        owner_epoch: FIRST,
        cpu: zero,
    };
    let mut placement = sched::TaskPlacement::new(src, &topology, DEFAULT_REQUIREMENTS).unwrap();
    let reserve = sched::TargetReservation {
        cpu: other,
        receipt: FIRST,
    };
    let moving = placement
        .begin_migration(reserve, &topology, DEFAULT_REQUIREMENTS)
        .unwrap();
    assert!(!placement.permits_dispatch(src, &topology, DEFAULT_REQUIREMENTS));
    let stopped = sched::SourceStopped {
        migration: moving,
        context_saved: true,
        execution_retired: true,
    };
    assert_eq!(
        placement.commit_migration(
            sched::SourceStopped {
                execution_retired: false,
                ..stopped
            },
            &topology,
            DEFAULT_REQUIREMENTS
        ),
        Err(sched::Error::Unproven)
    );
    let no_target = Requirements {
        partition: Some(&[zero]),
        ..DEFAULT_REQUIREMENTS
    };
    assert_eq!(
        placement.commit_migration(stopped, &topology, no_target),
        Err(sched::Error::Ineligible),
    );
    assert_eq!(placement.owner(), src);
    assert_eq!(placement.cancel_migration(stopped), Ok(reserve));
    let moving = placement
        .begin_migration(reserve, &topology, DEFAULT_REQUIREMENTS)
        .unwrap();
    assert_eq!(
        placement.commit_migration(stopped, &topology, DEFAULT_REQUIREMENTS),
        Err(sched::Error::Stale)
    );
    topology.begin_drain(zero).unwrap();
    let new_owner = placement
        .commit_migration(
            sched::SourceStopped {
                migration: moving,
                ..stopped
            },
            &topology,
            DEFAULT_REQUIREMENTS,
        )
        .unwrap();
    assert_eq!(new_owner.cpu, other);
    assert_eq!(new_owner.task_generation, src.task_generation);
    assert!(new_owner.owner_epoch > src.owner_epoch);
    assert!(!placement.permits_dispatch(src, &topology, DEFAULT_REQUIREMENTS));
    assert!(placement.permits_dispatch(new_owner, &topology, DEFAULT_REQUIREMENTS));
}

#[test]
fn unused_target_can_be_withdrawn_without_reopening_an_unknown_source() {
    let (topology, zero, other) = pair();
    let source = sched::Owner {
        task: TaskId::new(4).unwrap(),
        task_generation: Generation::new(10).unwrap(),
        owner_epoch: FIRST,
        cpu: zero,
    };
    let mut placement = sched::TaskPlacement::new(source, &topology, DEFAULT_REQUIREMENTS).unwrap();
    let target = sched::TargetReservation {
        cpu: other,
        receipt: FIRST,
    };
    let migration = placement
        .begin_migration(target, &topology, DEFAULT_REQUIREMENTS)
        .unwrap();
    let stopped = sched::SourceStopped {
        migration,
        context_saved: true,
        execution_retired: true,
    };
    let unknown = sched::SourceStopped {
        execution_retired: false,
        ..stopped
    };

    let mut held_at_target = Some(target);
    assert_eq!(
        placement.finish_target_withdrawal(stopped),
        Err(sched::Error::Stale)
    );
    assert_eq!(
        placement.withdraw_target(migration, |checked| {
            assert_eq!(checked, migration);
            assert_eq!(held_at_target, Some(checked.target));
            Err(sched::Error::Unproven)
        }),
        Err(sched::Error::Unproven)
    );
    assert_eq!(held_at_target, Some(target));
    let wrong_target = [
        sched::TargetReservation {
            cpu: CpuRef::new(other.id(), other.generation().checked_add(1).unwrap()),
            ..target
        },
        sched::TargetReservation {
            receipt: target.receipt.checked_add(1).unwrap(),
            ..target
        },
    ];
    for target in wrong_target {
        let mut mismatched = migration;
        mismatched.target = target;
        assert_eq!(
            placement.withdraw_target(mismatched, |_| panic!(
                "obsolete target reached the verifier"
            )),
            Err(sched::Error::Stale)
        );
    }
    assert_eq!(
        placement.cancel_migration(unknown),
        Err(sched::Error::Unproven)
    );
    assert_eq!(
        placement.withdraw_target(migration, |checked| {
            assert_eq!(checked.source, source);
            assert_eq!(held_at_target, Some(checked.target));
            held_at_target = None;
            Ok(())
        }),
        Ok(())
    );
    assert_eq!(held_at_target, None);
    assert_eq!(placement.owner(), source);
    assert!(!placement.permits_dispatch(source, &topology, DEFAULT_REQUIREMENTS));
    assert!(!placement.permits_dispatch(
        sched::Owner {
            cpu: other,
            ..source
        },
        &topology,
        DEFAULT_REQUIREMENTS
    ));
    assert_eq!(
        placement.begin_migration(target, &topology, DEFAULT_REQUIREMENTS),
        Err(sched::Error::Busy)
    );
    assert_eq!(
        placement.withdraw_target(migration, |_| panic!("a retry returned the target twice")),
        Ok(())
    );
    assert_eq!(
        placement.commit_migration(stopped, &topology, DEFAULT_REQUIREMENTS),
        Err(sched::Error::Stale)
    );
    assert_eq!(
        placement.cancel_migration(stopped),
        Err(sched::Error::Stale)
    );
    assert_eq!(
        placement.finish_target_withdrawal(unknown),
        Err(sched::Error::Unproven)
    );
    assert!(!placement.permits_dispatch(source, &topology, DEFAULT_REQUIREMENTS));

    let returned_source = placement.finish_target_withdrawal(stopped).unwrap();
    assert_eq!(
        returned_source,
        sched::Owner {
            owner_epoch: source.owner_epoch.checked_add(1).unwrap(),
            ..source
        }
    );
    assert!(!placement.permits_dispatch(source, &topology, DEFAULT_REQUIREMENTS));
    assert!(placement.permits_dispatch(returned_source, &topology, DEFAULT_REQUIREMENTS));
    let new_attempt = placement
        .begin_migration(target, &topology, DEFAULT_REQUIREMENTS)
        .unwrap();
    assert_eq!(
        placement.withdraw_target(migration, |_| panic!("old attempt reached verifier")),
        Err(sched::Error::Stale)
    );
    assert_eq!(
        placement.finish_target_withdrawal(stopped),
        Err(sched::Error::Stale)
    );
    assert_eq!(
        placement.withdraw_target(new_attempt, |_| Err(sched::Error::Unproven)),
        Err(sched::Error::Unproven)
    );
    assert_eq!(
        placement.cancel_migration(sched::SourceStopped {
            migration: new_attempt,
            ..stopped
        }),
        Ok(target)
    );
}

fn instant(ns: u64) -> time::Instant {
    time::Instant {
        timebase: FIRST,
        time: TimeNs(ns),
    }
}

#[test]
fn retargeted_hard_timer_keeps_deadline_and_consumes_only_the_current_arm() {
    let (topology, zero, other) = pair();
    let key = time::TimerKey {
        id: FIRST,
        generation: Generation::new(8).unwrap(),
    };
    let mut timer = time::Timer::new(key);
    let armed = timer
        .arm(
            &topology,
            DEFAULT_REQUIREMENTS,
            zero,
            instant(80),
            time::TimerClass::HardDeadline,
        )
        .unwrap();
    let moved = timer
        .retarget(armed, other, &topology, DEFAULT_REQUIREMENTS)
        .unwrap();
    assert_eq!(moved.deadline(), armed.deadline());
    assert_eq!(moved.class(), time::TimerClass::HardDeadline);
    assert_eq!(
        timer.take_due(armed, zero, instant(81)),
        Err(time::Error::Stale)
    );
    assert_eq!(timer.cancel(armed), Err(time::Error::Stale));
    assert_eq!(
        timer.take_due(moved, zero, instant(81)),
        Err(time::Error::Stale)
    );
    assert_eq!(
        timer.take_due(moved, other, instant(79)),
        Err(time::Error::TooEarly)
    );
    assert_eq!(timer.take_due(moved, other, instant(80)), Ok(key));
    assert_eq!(
        timer.take_due(moved, other, instant(81)),
        Err(time::Error::Stale)
    );
}

#[test]
fn guest_wall_pause_does_not_become_execution_and_cross_cpu_reads_are_rejected() {
    let (_, zero, other) = pair();
    let start = time::ExecutionSample {
        cpu: zero,
        ticks: 121,
        counter_generation: FIRST,
    };
    let end = time::ExecutionSample {
        ticks: 125,
        ..start
    };
    let hz = NonZeroU64::new(1_000_000_000).unwrap();
    let used = time::ExecutionTime::measure(start, end, hz).unwrap();
    assert_eq!(
        time::ExecutionTime::measure(start, time::ExecutionSample { cpu: other, ..end }, hz),
        Err(time::Error::Clock),
    );
    assert_eq!(
        time::ExecutionTime::measure(end, start, hz),
        Err(time::Error::Clock)
    );
    assert_eq!(used.start_sample(), start);
    assert_eq!(used.end_sample(), end);
    assert_eq!(used.frequency_hz(), hz);
    let period = time::TimeObservation::between(
        instant(100),
        instant(200),
        Some(used),
        time::StealTime::Unknown,
    )
    .unwrap();
    assert_eq!(period.wall_elapsed, TimeNs(100));
    assert_eq!(period.execution.unwrap().as_ns(), TimeNs(4));
    assert_eq!(period.steal_elapsed, time::StealTime::Unknown);
    let unknown =
        time::TimeObservation::between(instant(100), instant(200), None, time::StealTime::Unknown)
            .unwrap();
    assert_eq!(unknown.execution, None);
    let native = time::TimeObservation::between(
        instant(100),
        instant(200),
        None,
        time::StealTime::NotApplicable,
    )
    .unwrap();
    assert_eq!(native.steal_elapsed, time::StealTime::NotApplicable);
    assert_eq!(
        time::TimeObservation::between(
            instant(100),
            instant(200),
            Some(used),
            time::StealTime::Measured(TimeNs(97))
        ),
        Err(time::Error::Clock),
    );
}

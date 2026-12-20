#![cfg(any(feature = "v0302-candidate", feature = "v0303-realtime"))]

use core::num::NonZeroU64;
use cyxia_contracts::{Generation, TimeNs};
use cyxia_kernel_core::v0302::{
    time::{Error, Instant, Timer, TimerClass, TimerKey},
    topology::{CpuRef, CpuTopology, Qualification, Requirements},
};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const REQUIREMENTS: Requirements<'static> = Requirements {
    features: 1,
    code_generation: ONE,
    affinity: None,
    partition: None,
};

fn setup() -> (CpuTopology<2>, [CpuRef; 2]) {
    let mut topology = CpuTopology::new(0, ONE);
    let cpus = [
        topology.discover(0, 1).unwrap(),
        topology.discover(1 << 39, 1).unwrap(),
    ];
    for cpu in cpus {
        topology
            .qualify(Qualification {
                cpu,
                protection_verified: true,
                clock_verified: true,
                resources_reserved: true,
                code_ack: ONE,
            })
            .unwrap();
    }
    (topology, cpus)
}

fn key() -> TimerKey {
    TimerKey {
        id: ONE,
        generation: Generation::new(1).unwrap(),
    }
}

fn instant(ns: u64) -> Instant {
    Instant {
        timebase: ONE,
        time: TimeNs(ns),
    }
}

fn deferred(slack: u64) -> TimerClass {
    TimerClass::Deferred {
        slack: TimeNs(slack),
    }
}

#[test]
fn deferred_bounds_and_no_sequence_consumption() {
    let (topology, cpus) = setup();
    let mut cases = 0;
    let mut invalid = 0;
    let mut mismatches = 0;
    for cpu in cpus {
        for deadline in [0, 1, u64::MAX - 2, u64::MAX - 1, u64::MAX] {
            for slack in [0, 1, 2, 3, u64::MAX] {
                cases += 1;
                let mut timer = Timer::new(key());
                let result = timer.arm(
                    &topology,
                    REQUIREMENTS,
                    cpu,
                    instant(deadline),
                    deferred(slack),
                );
                if u128::from(deadline) + u128::from(slack) <= u128::from(u64::MAX) {
                    let arm = result.unwrap();
                    assert_eq!(arm.deadline(), instant(deadline));
                    assert_eq!(arm.class(), deferred(slack));
                    assert_eq!(timer.cancel(arm), Ok(()));
                } else {
                    invalid += 1;
                    if result != Err(Error::Clock) {
                        mismatches += 1;
                        if let Ok(arm) = result {
                            timer.cancel(arm).unwrap();
                        }
                        continue;
                    }
                    // A rejected request consumes neither active state nor sequence.
                    let expected = Timer::new(key())
                        .arm(&topology, REQUIREMENTS, cpu, instant(0), deferred(0))
                        .unwrap();
                    let actual = timer
                        .arm(&topology, REQUIREMENTS, cpu, instant(0), deferred(0))
                        .unwrap();
                    assert_eq!(actual, expected);
                }
            }
        }
    }
    println!("bounds cases={cases} overflow={invalid} mismatches={mismatches}");
    assert_eq!((cases, invalid, mismatches), (50, 20, 0));
}

#[test]
fn max_deadline_and_retarget_preserve_original_token_rules() {
    for (src, dst) in [(0, 1), (1, 0)] {
        for (deadline, class) in [
            (u64::MAX, TimerClass::HardDeadline),
            (u64::MAX, deferred(0)),
            (u64::MAX - 1, deferred(1)),
        ] {
            let (mut topology, cpus) = setup();
            let mut timer = Timer::new(key());
            let old = timer
                .arm(&topology, REQUIREMENTS, cpus[src], instant(deadline), class)
                .unwrap();
            assert_eq!(
                timer.arm(
                    &topology,
                    REQUIREMENTS,
                    cpus[src],
                    instant(u64::MAX),
                    deferred(1)
                ),
                Err(Error::Busy)
            );
            topology.begin_drain(cpus[src]).unwrap();
            let new = timer
                .retarget(old, cpus[dst], &topology, REQUIREMENTS)
                .unwrap();
            assert_eq!((new.deadline(), new.class()), (old.deadline(), old.class()));
            assert_ne!(old, new);
            assert_eq!(timer.cancel(old), Err(Error::Stale));
            assert_eq!(
                timer.take_due(old, cpus[src], instant(deadline)),
                Err(Error::Stale)
            );
            assert_eq!(
                timer.retarget(new, cpus[src], &topology, REQUIREMENTS),
                Err(Error::Ineligible)
            );
            assert_eq!(
                timer.take_due(new, cpus[dst], instant(deadline - 1)),
                Err(Error::TooEarly)
            );
            assert_eq!(timer.take_due(new, cpus[dst], instant(deadline)), Ok(key()));
            assert_eq!(
                timer.take_due(new, cpus[dst], instant(deadline)),
                Err(Error::Stale)
            );
            assert_eq!(
                timer.arm(
                    &topology,
                    REQUIREMENTS,
                    cpus[src],
                    instant(u64::MAX),
                    deferred(1)
                ),
                Err(Error::Ineligible)
            );
        }
    }
}

#[test]
fn shutdown_stops_both_producers_and_drains_each_original_reference() {
    use cyxia_kernel_core::v0302::time::ShutdownStatus;
    let (topology, [src, dst]) = setup();
    let mut timer = Timer::new(key());
    let arm = |timer: &mut Timer| timer.arm(&topology, REQUIREMENTS, src, instant(20), deferred(0));
    let cancelled = arm(&mut timer).unwrap();
    timer.cancel(cancelled).unwrap();
    let first = arm(&mut timer).unwrap();
    assert_ne!(cancelled, first);
    let callback = timer.start_callback(first, src, instant(21)).unwrap();
    assert_eq!(timer.cancel(first), Err(Error::Busy));
    let first_work = timer.queue_work(callback).unwrap();
    assert_eq!(timer.queue_work(callback), Err(Error::Busy));
    timer.start_work(first_work).unwrap();
    timer.finish_callback(callback).unwrap();
    assert_eq!(timer.queue_work(callback), Err(Error::Stale));

    // The worker can rearm and a second callback can queue one successor.
    let next = timer
        .rearm_from_work(first_work, &topology, REQUIREMENTS, instant(25))
        .unwrap();
    assert_eq!(
        (next.cpu(), next.class(), next.deadline()),
        (src, first.class(), instant(25))
    );
    let old_cpu_ref = timer.retain_backend(next).unwrap();
    let new = timer.retarget(next, dst, &topology, REQUIREMENTS).unwrap();
    let new_cpu_ref = timer.retain_backend(new).unwrap();
    assert_eq!(timer.retain_backend(new), Err(Error::Busy));
    assert_eq!(
        timer.start_callback(next, src, instant(30)),
        Err(Error::Stale)
    );
    let other_clock = Instant {
        timebase: NonZeroU64::new(2).unwrap(),
        ..instant(30)
    };
    assert_eq!(
        timer.start_callback(new, dst, other_clock),
        Err(Error::Clock)
    );
    let running = timer.start_callback(new, dst, instant(30)).unwrap();
    let queued = timer.queue_work(running).unwrap();
    assert_eq!(timer.start_work(queued), Err(Error::Busy));

    let close = timer.begin_shutdown();
    assert_eq!(timer.queue_work(running), Err(Error::Closed));
    assert_eq!(
        timer.rearm_from_work(first_work, &topology, REQUIREMENTS, instant(35)),
        Err(Error::Closed)
    );
    assert_eq!(arm(&mut timer), Err(Error::Closed));
    assert_eq!(timer.finish_callback(callback), Err(Error::Stale));
    for _ in 0..3 {
        // A wait may expire while the owner is outside the gate.
        assert_eq!(timer.begin_shutdown(), close);
        assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Draining));
    }
    timer.finish_callback(running).unwrap();
    timer.finish_work(first_work).unwrap();
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Draining));
    timer.start_work(queued).unwrap();
    assert_eq!(timer.finish_work(first_work), Err(Error::Stale));
    assert_eq!(
        timer.rearm_from_work(queued, &topology, REQUIREMENTS, instant(35)),
        Err(Error::Closed)
    );
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Draining));
    timer.finish_work(queued).unwrap();
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Draining));
    timer.release_backend(old_cpu_ref).unwrap();
    assert_eq!(timer.release_backend(old_cpu_ref), Err(Error::Stale));
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Draining));
    timer.release_backend(new_cpu_ref).unwrap();
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Drained));
    assert_eq!(timer.begin_shutdown(), close);
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Drained));
    assert_eq!(timer.start_work(queued), Err(Error::Stale));
    assert_eq!(arm(&mut timer), Err(Error::Closed));
}

#[test]
fn rearm_requires_a_live_worker_and_the_original_clock_and_cpu() {
    let (mut topology, [cpu, _]) = setup();
    let mut timer = Timer::new(key());
    let origin = timer
        .arm(
            &topology,
            REQUIREMENTS,
            cpu,
            instant(10),
            TimerClass::HardDeadline,
        )
        .unwrap();
    let callback = timer.start_callback(origin, cpu, instant(10)).unwrap();
    let work = timer.queue_work(callback).unwrap();
    timer.finish_callback(callback).unwrap();
    let repeat = |timer: &mut Timer, ticket, topology: &CpuTopology<2>| {
        timer.rearm_from_work(ticket, topology, REQUIREMENTS, instant(20))
    };
    assert_eq!(repeat(&mut timer, work, &topology), Err(Error::Stale));
    timer.start_work(work).unwrap();
    let changed_clock = Instant {
        timebase: NonZeroU64::new(2).unwrap(),
        ..instant(20)
    };
    assert_eq!(
        timer.rearm_from_work(work, &topology, REQUIREMENTS, changed_clock),
        Err(Error::Clock)
    );
    let next = repeat(&mut timer, work, &topology).unwrap();
    assert_eq!((next.cpu(), next.class()), (cpu, TimerClass::HardDeadline));
    assert_eq!(repeat(&mut timer, work, &topology), Err(Error::Busy));
    timer.finish_work(work).unwrap();
    let callback = timer.start_callback(next, cpu, instant(20)).unwrap();
    let later = timer.queue_work(callback).unwrap();
    timer.finish_callback(callback).unwrap();
    timer.start_work(later).unwrap();
    assert_eq!(repeat(&mut timer, work, &topology), Err(Error::Stale));
    topology.begin_drain(cpu).unwrap();
    assert_eq!(repeat(&mut timer, later, &topology), Err(Error::Ineligible));
    let close = timer.begin_shutdown();
    timer.finish_work(later).unwrap();
    timer.retire(close).unwrap();
}

#[test]
fn closing_during_migration_keeps_the_target_until_cancel_and_rejects_late_irq() {
    use cyxia_kernel_core::v0302::time::ShutdownStatus;
    let (topology, [src, dst]) = setup();
    let mut timer = Timer::new(key());
    let old = timer
        .arm(&topology, REQUIREMENTS, src, instant(10), deferred(0))
        .unwrap();
    let current = timer.retarget(old, dst, &topology, REQUIREMENTS).unwrap();
    let close = timer.begin_shutdown();
    assert_eq!(
        timer.retarget(current, src, &topology, REQUIREMENTS),
        Err(Error::Closed)
    );
    assert_eq!(timer.retain_backend(current), Err(Error::Closed));
    assert_eq!(
        timer.take_due(current, dst, instant(u64::MAX)),
        Err(Error::Closed)
    );
    assert_eq!(timer.cancel(old), Err(Error::Stale));
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Draining));
    timer.cancel(current).unwrap();
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Drained));

    let mut replacement = Timer::new(TimerKey {
        generation: Generation::new(2).unwrap(),
        ..key()
    });
    let rearmed = replacement
        .arm(&topology, REQUIREMENTS, dst, instant(10), deferred(0))
        .unwrap();
    assert_eq!(
        replacement.start_callback(current, dst, instant(20)),
        Err(Error::Stale)
    );
    assert_eq!(
        replacement.take_due(rearmed, dst, instant(10)),
        Ok(rearmed.key())
    );
    let second = replacement.begin_shutdown();
    assert_eq!(replacement.poll_shutdown(close), Err(Error::Stale));
    assert_eq!(
        replacement.poll_shutdown(second),
        Ok(ShutdownStatus::Drained)
    );
}

#[test]
fn shutdown_waits_for_every_subset_of_the_five_owners() {
    use cyxia_kernel_core::v0302::time::ShutdownStatus;
    let (topology, [cpu, _]) = setup();
    let arm = |timer: &mut Timer| {
        timer
            .arm(&topology, REQUIREMENTS, cpu, instant(10), deferred(0))
            .unwrap()
    };
    // Enumerate the complete set of independent obligations held at close.
    // Only the final successful release can change the observed status.
    for mask in 0u8..32 {
        let mut timer = Timer::new(key());
        let initial = arm(&mut timer);
        let retained = (mask & 1 != 0).then(|| timer.retain_backend(initial).unwrap());
        let callback = timer.start_callback(initial, cpu, instant(10)).unwrap();
        let running = (mask & 2 != 0).then(|| {
            let work = timer.queue_work(callback).unwrap();
            timer.start_work(work).unwrap();
            work
        });
        let queued = (mask & 4 != 0).then(|| timer.queue_work(callback).unwrap());
        if mask & 8 == 0 {
            timer.finish_callback(callback).unwrap();
        }
        let pending = (mask & 16 != 0).then(|| arm(&mut timer));
        let close = timer.begin_shutdown();
        let check = |timer: &Timer, outstanding: u8| {
            let expected = if outstanding == 0 {
                ShutdownStatus::Drained
            } else {
                ShutdownStatus::Draining
            };
            assert_eq!(
                timer.poll_shutdown(close),
                Ok(expected),
                "initial set {mask}"
            );
        };
        check(&timer, mask);
        if let Some(reference) = retained {
            timer.release_backend(reference).unwrap();
            assert_eq!(timer.release_backend(reference), Err(Error::Stale));
        }
        check(&timer, mask & !1);
        if let Some(work) = running {
            timer.finish_work(work).unwrap();
        }
        check(&timer, mask & !3);
        if let Some(work) = queued {
            timer.start_work(work).unwrap();
            check(&timer, mask & !3);
            timer.finish_work(work).unwrap();
        }
        check(&timer, mask & !7);
        if mask & 8 != 0 {
            timer.finish_callback(callback).unwrap();
        }
        check(&timer, mask & !15);
        if let Some(pending) = pending {
            timer.cancel(pending).unwrap();
        }
        check(&timer, 0);
    }
}

#[test]
fn only_unstarted_work_can_be_withdrawn_and_retirement_happens_once() {
    use cyxia_kernel_core::v0302::time::ShutdownStatus;
    let (topology, [cpu, _]) = setup();
    let mut timer = Timer::new(key());
    let arm = timer
        .arm(&topology, REQUIREMENTS, cpu, instant(1), deferred(0))
        .unwrap();
    let callback = timer.start_callback(arm, cpu, instant(1)).unwrap();
    let running = timer.queue_work(callback).unwrap();
    timer.start_work(running).unwrap();
    let queued = timer.queue_work(callback).unwrap();
    timer.finish_callback(callback).unwrap();
    let close = timer.begin_shutdown();
    assert_eq!(timer.retire(close), Err(Error::Busy));
    assert_eq!(timer.cancel_work(running), Err(Error::Busy));
    timer.cancel_work(queued).unwrap();
    assert_eq!(timer.cancel_work(queued), Err(Error::Stale));
    assert_eq!(timer.start_work(queued), Err(Error::Stale));
    assert_eq!(timer.retire(close), Err(Error::Busy));
    timer.finish_work(running).unwrap();
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Drained));
    timer.retire(close).unwrap();
    assert_eq!(timer.begin_shutdown(), close);
    assert_eq!(timer.poll_shutdown(close), Ok(ShutdownStatus::Retired));
    assert_eq!(timer.retire(close), Err(Error::Stale));
    assert_eq!(
        timer.start_callback(arm, cpu, instant(2)),
        Err(Error::Closed)
    );
    assert_eq!(
        timer.arm(&topology, REQUIREMENTS, cpu, instant(3), deferred(0)),
        Err(Error::Closed)
    );
}

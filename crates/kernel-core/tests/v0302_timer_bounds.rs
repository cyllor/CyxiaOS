#![cfg(feature = "v0302-candidate")]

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

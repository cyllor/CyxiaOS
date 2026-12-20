//! Host-only synthetic observations and the existing test authority. Compile
//! the actual production driver without any trial or SMP selftest feature.
use super::*;
use cyxia_kernel_core::v0302::scheduling::{Error, Execution};
use native::{Executor, Measured, Step, StrictBoot, install};

fn boot<'a>(
    v: &'a Valid<2>,
    current: &'a native::Live<2>,
    registry: &'a mut GrantRegistry<2>,
) -> StrictBoot<'a, 2, 3> {
    StrictBoot {
        profile: v.profile.clone(),
        topology: &v.top,
        registry,
        now: at(0),
        live: Some(current),
        qualification: Some((&v.evidence, &v.certificate)),
    }
}

#[derive(Clone, Copy, Default)]
enum Outcome {
    #[default]
    Complete,
    Preempted,
    NoReturn,
    NoAck,
    Regressed,
    Foreign,
    Zero,
}

struct Probe {
    outcome: Outcome,
    cpu: CpuRef,
    at: u64,
    entries: Vec<Dispatch>,
    stopped: Option<Execution>,
    confirms: usize,
}

impl Probe {
    fn new(v: &Valid<2>) -> Self {
        Self {
            outcome: Outcome::Complete,
            cpu: v.target.cpu,
            at: 100,
            entries: Vec::new(),
            stopped: None,
            confirms: 0,
        }
    }
}

impl Executor for Probe {
    fn enter(&mut self, dispatch: Dispatch) -> Option<Measured> {
        let t = self.at;
        assert!(t < dispatch.alarm().time.0);
        assert!(self.stopped.is_none());
        self.entries.push(dispatch);
        if matches!(self.outcome, Outcome::NoReturn) {
            return None;
        }
        let before = ExecutionSample {
            cpu: self.cpu,
            counter_generation: ONE,
            ticks: t,
        };
        let ticks = match self.outcome {
            Outcome::Regressed => t - 1,
            Outcome::Zero => t,
            _ => t + 1,
        };
        let mut after = ExecutionSample { ticks, ..before };
        if matches!(self.outcome, Outcome::Foreign) {
            after.counter_generation = Nz::new(2).unwrap();
        }
        if !matches!(self.outcome, Outcome::NoAck) {
            self.stopped = Some(dispatch.run().execution());
        }
        Some(Measured {
            start: at(t),
            end: at(t + 1),
            before,
            after,
            exit: if matches!(self.outcome, Outcome::Preempted) {
                Exit::Preempted
            } else {
                Exit::Published(t)
            },
        })
    }

    fn confirm_stop(&mut self, expected: Execution) -> Result<(), Error> {
        self.confirms += 1;
        if self.stopped.take() == Some(expected) {
            Ok(())
        } else {
            Err(Error::Unproven)
        }
    }
}

#[test]
fn no_candidate_or_missing_issuer_never_consumes_the_registry() {
    let v = Valid::<2>::new();
    let current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    assert_eq!(install::<2, 4, 3>(None).err(), Some(Fault::Unqualified));
    for failure in 0..5 {
        let mut input = boot(&v, &current, &mut registry);
        let mut changed = current;
        let mut cert = production::Certificate {
            signature: v.certificate.signature,
        };
        match failure {
            0 => input.live = None,
            1 => input.qualification = None,
            2 => {
                changed.supply = Supply::Throttled;
                input.live = Some(&changed);
            }
            3 => {
                cert.signature[0] ^= 1;
                input.qualification = Some((&v.evidence, &cert));
            }
            _ => input.now = at(VALID_UNTIL + 1),
        }
        assert_eq!(
            install::<2, 4, 3>(Some(input)).err(),
            Some(match failure {
                2 => Fault::Unsupported,
                4 => Fault::Stale,
                _ => Fault::Unqualified,
            })
        );
    }
    let _installed = install::<2, 4, 3>(Some(boot(&v, &current, &mut registry))).unwrap();
    assert_eq!(
        install::<2, 4, 3>(Some(boot(&v, &current, &mut registry))).err(),
        Some(Fault::Occupied)
    );
}

#[test]
fn one_production_set_drives_its_original_jobs_to_exact_retained_receipts() {
    let v = Valid::<2>::new();
    let current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    let mut domain = install::<2, 4, 3>(Some(boot(&v, &current, &mut registry))).unwrap();
    let mut owner = Probe::new(&v);
    for (t, expected) in [
        (1, Step::IdleUntil(at(100))),
        (100, Step::Settled),
        (102, Step::Settled),
        (104, Step::IdleUntil(at(1100))),
        (1100, Step::Settled),
        (1102, Step::Settled),
        (1104, Step::Finished),
    ] {
        owner.at = t;
        let mut clock = t;
        let step = domain.step(
            &v.top,
            || {
                let observed = Some((at(clock), v.target.cpu, current));
                clock += 1;
                observed
            },
            &mut owner,
        );
        assert_eq!(step, Ok(expected));
        assert_eq!(clock - t, if expected == Step::Settled { 2 } else { 1 });
        assert_eq!(domain.pending(), None);
    }
    assert_eq!(
        owner.entries.iter().map(|d| d.index()).collect::<Vec<_>>(),
        [0, 1, 0, 1]
    );
    assert_eq!(owner.confirms, 4);
    assert_eq!(
        domain
            .receipts()
            .map(|r| (r.output, r.sealed.time.0, r.consumed_ns))
            .collect::<Vec<_>>(),
        [
            (100, 101, 1),
            (102, 103, 1),
            (1100, 1101, 1),
            (1102, 1103, 1)
        ]
    );
}

#[test]
fn unavailable_facts_or_wrong_execution_cpu_close_before_entry_or_sealing() {
    let v = Valid::<2>::new();
    let current = live(&v);
    for before in [true, false] {
        for mismatch in 0..3 {
            let mut registry = GrantRegistry::new(ONE);
            let mut domain = install::<2, 4, 3>(Some(boot(&v, &current, &mut registry))).unwrap();
            let mut owner = Probe::new(&v);
            let mut calls = 0;
            let result = domain.step(
                &v.top,
                || {
                    calls += 1;
                    if before || calls == 2 {
                        let mut changed = current;
                        changed.target.evidence_generation = ONE;
                        match mismatch {
                            0 => None,
                            1 => Some((at(101), v.cpu1, current)),
                            _ => Some((at(101), v.target.cpu, changed)),
                        }
                    } else {
                        Some((at(100), v.target.cpu, current))
                    }
                },
                &mut owner,
            );
            assert_eq!(result, Err(Fault::Changed));
            assert_eq!(owner.entries.len(), usize::from(!before));
            assert_eq!(owner.confirms, usize::from(!before));
            assert_eq!(domain.receipts().count(), 0);
            assert_eq!(domain.pending(), None);
            assert_eq!(
                domain.dispatch(&v.top, &current, at(102)),
                Err(Fault::Changed)
            );
        }
    }
}

#[test]
fn missing_stop_or_bad_physical_counter_keeps_the_original_dispatch_until_late_payment() {
    let v = Valid::<2>::new();
    let current = live(&v);
    for outcome in [
        Outcome::NoReturn,
        Outcome::NoAck,
        Outcome::Regressed,
        Outcome::Foreign,
        Outcome::Zero,
    ] {
        let mut registry = GrantRegistry::new(ONE);
        let mut domain = install::<2, 4, 3>(Some(boot(&v, &current, &mut registry))).unwrap();
        let mut owner = Probe::new(&v);
        owner.outcome = outcome;
        let mut calls = 0;
        let reason = if matches!(outcome, Outcome::NoAck | Outcome::NoReturn) {
            Fault::Stop
        } else {
            Fault::Counter
        };
        assert_eq!(
            domain.step(
                &v.top,
                || {
                    calls += 1;
                    Some((at(100), v.target.cpu, current))
                },
                &mut owner
            ),
            Err(reason)
        );
        assert_eq!(calls, 1);
        assert_eq!(
            owner.confirms,
            usize::from(matches!(outcome, Outcome::NoAck))
        );
        let dispatch = owner.entries[0];
        assert_eq!(domain.pending(), Some(dispatch));
        let held = domain.budget(dispatch.index()).unwrap();
        assert_eq!(held.held_ns, dispatch.run().ticket().reserved_ns());
        assert_eq!(held.available_ns(), 0);
        assert_eq!(held.consumed_ns, 0);
        assert_eq!(
            domain.step(
                &v.top,
                || Some((at(102), v.target.cpu, current)),
                &mut owner
            ),
            Err(reason)
        );
        assert_eq!(owner.entries.len(), 1);
        assert_eq!(
            domain.settle(
                &v.top,
                dispatch,
                measured(dispatch, 100, 101),
                Exit::Published(41),
                |e| {
                    assert_eq!(e, dispatch.run().execution());
                    Ok(())
                },
                || (at(103), current)
            ),
            Err(reason)
        );
        assert_eq!(domain.pending(), None);
        let paid = domain.budget(dispatch.index()).unwrap();
        assert_eq!(paid.held_ns, 0);
        assert_eq!(paid.consumed_ns, 1);
        assert_eq!(domain.receipts().count(), 0);
    }
}

#[test]
fn intervening_release_preempts_without_minting_budget_or_changing_the_job() {
    let mut v = Valid::<2>::new();
    v.profile.tasks[1].contract.cadence.anchor_ns = 101;
    v.resign();
    let current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    let mut domain = install::<2, 4, 3>(Some(boot(&v, &current, &mut registry))).unwrap();
    let mut owner = Probe::new(&v);
    for (t, outcome) in [
        (100, Outcome::Preempted),
        (101, Outcome::Complete),
        (102, Outcome::Complete),
    ] {
        owner.at = t;
        owner.outcome = outcome;
        let mut when = t;
        assert_eq!(
            domain.step(
                &v.top,
                || {
                    let sample = Some((at(when), v.target.cpu, current));
                    when += 1;
                    sample
                },
                &mut owner
            ),
            Ok(Step::Settled)
        );
        if t == 100 {
            assert_eq!(owner.entries[0].alarm(), at(101));
            assert_eq!(domain.receipts().count(), 0);
            assert_eq!(domain.budget(0).unwrap().consumed_ns, 1);
        }
    }
    let a = owner.entries[0].run().ticket();
    let b = owner.entries[1].run().ticket();
    assert_eq!(a.job(), b.job());
    assert_ne!(a.serial(), b.serial());
    assert_eq!(a.reserved_ns(), b.reserved_ns() + 1);
    assert_eq!(owner.entries[2].index(), 1);
    assert_eq!(
        domain
            .receipts()
            .map(|r| (r.nominal.time.0, r.consumed_ns))
            .collect::<Vec<_>>(),
        [(100, 2), (101, 1)]
    );
}

//! Ten distinct, pre-mapped EL0 roots. All work is local to CPU0. Keep UART
//! and heap activity outside the measured dispatch loop. No hardware issuer.
use super::*;
use crate::smp::strict_realtime::{Executor, Measured, Step, StrictBoot, drive_serial, install};
use core::num::NonZeroU16;
use cyxia_kernel_core::v0302::scheduling::{
    Error as OwnerError, Execution,
    realtime::strict::{
        Approval, Demand, Dispatch, Epochs, Fault, Mode, Periodic, Profile, Schedule, Supply,
    },
};

const N: usize = 10;
const LAST: usize = N - 1;
const JOBS: usize = 2 * N + 1;
const LEASES: u16 = 12;
const MS: u64 = 1_000_000;
const T: u64 = 1600 * MS;
const D: u64 = 1300 * MS;
const PHASE: u64 = 14 * MS;
const LIVE: Epochs = Epochs {
    mapping: ONE,
    supply: ONE,
    authority: ONE,
    configuration: ONE,
    platform: ONE,
    counter: ONE,
};
const _: () = assert!(crate::smp::PRIVATE_SPACES > N);
type Set = Schedule<N, JOBS>;

fn terms(i: usize) -> u64 {
    if i == LAST {
        22_000_000
    } else {
        120_000 + (i as u64) * 10_000
    }
}

fn profile(cpu: CpuRef, anchor: u64) -> Profile<N> {
    let tasks = core::array::from_fn(|i| {
        let id = (i + 1) as u64;
        let q = if i == LAST { 250 * MS } else { 35 * MS };
        let owner = Owner {
            task: TaskId::new(id as u32).unwrap(),
            task_generation: Generation::new(1).unwrap(),
            cpu,
            owner_epoch: ONE,
        };
        Periodic {
            contract: Contract {
                grant: GrantKey {
                    boot_epoch: ONE,
                    grant: Identity { id, generation: 1 },
                    config_epoch: ONE,
                    authority_epoch: ONE,
                },
                cadence: Cadence {
                    timebase: ONE,
                    anchor_ns: anchor + if i == LAST { 0 } else { PHASE },
                    period_ns: Nz::new(T).unwrap(),
                },
                deadline_ns: D,
                jitter_ns: 80 * MS,
                budget_ns: q,
                max_leases: LEASES,
                tail_per_lease_ns: MS,
                stop_reserve_ns: MS * u64::from(LEASES),
                code_generation: ONE,
                counter_generation: ONE,
                frequency_hz: Nz::new(timer::cpu_frequency()).unwrap(),
                model: Model::Serial,
                nodes: [Node {
                    owner,
                    priority: (N - i) as u8,
                    predecessors: 0,
                    budget_ns: q,
                    supply: 0..D,
                }],
            },
            wcet_ns: Nz::new(if i == LAST { 225 * MS } else { 30 * MS }),
            stop_lead_ns: if i == LAST { 20 * MS } else { 4 * MS },
            blocking_ns: Some(5 * MS),
            // Two normal periods. The final deliberate overrun must close
            // the complete set, so no later positive result can mask it.
            releases: NonZeroU16::new(if i == LAST { 3 } else { 2 }).unwrap(),
        }
    });
    let interference = Demand {
        cost_ns: Nz::new(MS).unwrap(),
        period_ns: Nz::new(100 * MS).unwrap(),
        jitter_ns: 0,
    };
    Profile {
        tasks,
        irq: interference,
        maintenance: interference,
        dispatch_ns: Nz::new(MS).unwrap(),
        stop_latency_ns: Nz::new(30 * MS).unwrap(),
        supply: Supply::Direct,
        epochs: LIVE,
    }
}

#[derive(Clone, Copy, Default)]
struct Trace {
    index: u64,
    sequence: u64,
    serial: u64,
    selected: u64,
    alarm: u64,
    reserved: u64,
    start: u64,
    end: u64,
    seal: u64,
    kind: u64,
    before: u64,
    after: u64,
    consumed: u64,
    held: u64,
    free: u64,
}

impl Trace {
    fn emit(&self) {
        if self.index == N as u64 {
            report("RT_IDLE", self.start, self.alarm, self.end);
        } else {
            report("RT_PICK", self.index, self.sequence, self.serial);
            report("RT_CLOCK", self.selected, self.alarm, self.reserved);
            report("RT_WALL", self.start, self.end, self.seal);
            report("RT_PMU", self.kind, self.before, self.after);
            report("RT_DEBIT", self.consumed, self.held, self.free);
        }
    }
}

/// Only the fixture's context mapping and injected workload live here.
/// The admission mode is Trial. Alarm selection, counter checks, exact
/// settlement and per-job publication run through the native driver.
struct TrialExecutor<'a> {
    cpu: CpuRef,
    contexts: &'a mut [user::Context; N],
    returned: Option<(Dispatch, Capture)>,
    confirmed: bool,
}

impl Executor for TrialExecutor<'_> {
    fn enter(&mut self, dispatch: Dispatch) -> Option<Measured> {
        let i = dispatch.index();
        let owner = dispatch.run().execution().owner();
        assert_eq!(owner.cpu, self.cpu);
        assert_eq!(owner.task, TaskId::new((i + 1) as u32).unwrap());
        assert_eq!(cpu::slot(), 0);
        assert!(self.returned.is_none());
        let ticket = dispatch.run().ticket();
        let seq = ticket.job().sequence.get();
        let injection = i == LAST && seq == 3;
        let initial = i as u64 + (seq - 1) * N as u64;
        if ticket.serial() == 1 {
            self.contexts[i] = computation(i, if injection { u64::MAX } else { terms(i) }, initial);
        }
        let expected = initial + terms(i) * (terms(i) + 1) / 2;
        let cap = execute_checked(&mut self.contexts[i], i, dispatch.alarm().time.0, expected);
        let sample = |ticks| ExecutionSample {
            cpu: self.cpu,
            counter_generation: ONE,
            ticks,
        };
        let measured = Measured {
            start: instant(cap.start),
            end: instant(cap.end),
            before: sample(cap.before),
            after: sample(cap.after),
            exit: if cap.kind == 9 {
                Exit::Preempted
            } else {
                Exit::Published(cap.result)
            },
        };
        // execute_checked returns after leaving the private root and saving
        // its exact context. The timer interrupt alone never sets this slot.
        self.returned = Some((dispatch, cap));
        Some(measured)
    }

    fn confirm_stop(&mut self, execution: Execution) -> Result<(), OwnerError> {
        let (dispatch, cap) = self.returned.as_ref().ok_or(OwnerError::Unproven)?;
        if self.confirmed
            || dispatch.run().execution() != execution
            || cpu::slot() != 0
            || self.contexts[dispatch.index()].kind != cap.kind
            || !matches!(cap.kind, 8 | 9)
        {
            return Err(OwnerError::Unproven);
        }
        self.confirmed = true;
        Ok(())
    }
}

pub(super) fn run() -> ! {
    assert!(cfg!(cyxia_control_plane_disabled));
    assert_eq!(cpu::slot(), 0);
    let mut top = CpuTopology::<1>::new(0, ONE);
    let cpu = top.discover(0, 0).unwrap();
    top.qualify(Qualification {
        cpu,
        protection_verified: true,
        clock_verified: true,
        resources_reserved: true,
        code_ack: ONE,
    })
    .unwrap();
    let mut registry = GrantRegistry::<N>::new(ONE);
    let mut contexts: [user::Context; N] =
        core::array::from_fn(|i| computation(i, terms(i), i as u64));
    let mut trace = [Trace::default(); JOBS * (LEASES as usize + 1)];
    let anchor = now().time.0 + 100 * MS;
    let p = profile(cpu, anchor);
    // Exercise the same native production gate with this board's actual
    // absence of a direct-supply reservation and a hardware issuer. A failed
    // attempt must leave the original registry free for the isolated trial.
    assert!(matches!(
        install::<N, JOBS, 1>(Some(StrictBoot {
            profile: p.clone(),
            topology: &top,
            registry: &mut registry,
            now: now(),
            live: None,
            qualification: None,
        })),
        Err(Fault::Unqualified)
    ));
    // The embedded fixture is trusted only for trial requests. A strict
    // request with the same profile and no hardware evidence must fail.
    let denied = matches!(
        Set::admit(
            p.clone(),
            &top,
            &mut registry,
            now(),
            Mode::Strict,
            |_, _| Some(Approval::Trial(LIVE))
        ),
        Err(Fault::Unqualified)
    );
    assert!(denied);
    let mut bad = p.clone();
    bad.tasks[LAST].contract.deadline_ns = 350 * MS;
    bad.tasks[LAST].contract.nodes[0].supply.end = 350 * MS;
    let overloaded = bad.analyze() == Err(Fault::Unschedulable);
    assert!(overloaded);
    let mut set = Set::admit(p, &top, &mut registry, now(), Mode::Trial, |request, _| {
        (request.epochs == LIVE
            && request.tasks.iter().enumerate().all(|(i, spec)| {
                let owner = spec.contract.nodes[0].owner;
                owner.cpu == cpu && owner.task.get() as usize == i + 1
            }))
        .then_some(Approval::Trial(LIVE))
    })
    .unwrap();
    let hardware = set.mode() == Some(Mode::Strict);
    assert!(!hardware);
    let mut filled = 0;
    let mut interrupted = 0;
    for row in &mut trace {
        let mut owner = TrialExecutor {
            cpu,
            contexts: &mut contexts,
            returned: None,
            confirmed: false,
        };
        let mut seal = 0;
        let selected = now();
        let result = drive_serial(
            &mut set,
            &top,
            LIVE,
            selected,
            Nz::new(timer::cpu_frequency()).unwrap(),
            &mut owner,
            || {
                let high = now();
                seal = high.time.0;
                Ok((high, LIVE))
            },
        );
        match result {
            Ok(Step::Finished) => panic!("overrun escaped"),
            Ok(Step::IdleUntil(until)) => {
                let cap = execute(&mut context(N), N, until.time.0);
                assert_eq!(cap.kind, 9);
                *row = Trace {
                    index: N as u64,
                    start: cap.start,
                    end: cap.end,
                    alarm: until.time.0,
                    ..Trace::default()
                };
                filled += 1;
            }
            Ok(Step::Settled) | Err(Fault::Budget) => {
                assert!(owner.confirmed);
                let (d, cap) = owner.returned.unwrap();
                let i = d.index();
                let ticket = d.run().ticket();
                let seq = ticket.job().sequence.get();
                let injection = i == LAST && seq == 3;
                let b = set.budget(i).unwrap();
                *row = Trace {
                    index: i as u64,
                    sequence: seq,
                    serial: u64::from(ticket.serial()),
                    selected: selected.time.0,
                    alarm: d.alarm().time.0,
                    reserved: ticket.reserved_ns(),
                    start: cap.start,
                    end: cap.end,
                    seal,
                    kind: cap.kind,
                    before: cap.before,
                    after: cap.after,
                    consumed: b.consumed_ns,
                    held: b.held_ns,
                    free: b.available_ns(),
                };
                filled += 1;
                if injection {
                    assert_eq!(result, Err(Fault::Budget));
                    assert_eq!(cap.kind, 9);
                    assert_eq!(set.dispatch(&top, LIVE, now()), Err(Fault::Budget));
                    break;
                }
                assert_eq!(result, Ok(Step::Settled));
                if cap.kind == 9 && i == LAST {
                    interrupted += 1;
                }
            }
            Err(fault) => panic!("strict trial failed: {fault:?}"),
        }
    }
    assert_eq!(set.fault(), Some(Fault::Budget));
    assert_eq!(set.pending(), None);
    assert_eq!(set.receipts().count(), 2 * N);
    assert!(interrupted > 0);
    report(
        "RT_STRICT",
        N as u64,
        2,
        u64::from(cfg!(cyxia_control_plane_disabled)),
    );
    report(
        "RT_GATE",
        u64::from(denied),
        u64::from(overloaded),
        u64::from(hardware),
    );
    report("RT_BASE", anchor, T, PHASE);
    for (i, &bound) in set.response_ns().iter().enumerate() {
        report(
            "RT_BOUND",
            i as u64,
            bound,
            set.budget(i).unwrap().limit.cpu_ns,
        );
    }
    for row in &trace[..filled] {
        row.emit();
    }
    for r in set.receipts() {
        report(
            "RT_JOB",
            r.job.grant.grant.id,
            r.job.sequence.get(),
            r.output,
        );
        report("RT_TIME", r.nominal.time.0, r.ready.time.0, r.sealed.time.0);
        report(
            "RT_TOTAL",
            r.consumed_ns,
            r.sealed.time.0 - r.nominal.time.0,
            0,
        );
    }
    report(
        "RT_ABORT",
        set.actual_ns(LAST).unwrap() as u64,
        set.budget(LAST).unwrap().held_ns,
        interrupted,
    );
    report(
        "RT_END",
        filled as u64,
        set.receipts().count() as u64,
        u64::from(set.mode().is_some()),
    );
    crate::halt()
}

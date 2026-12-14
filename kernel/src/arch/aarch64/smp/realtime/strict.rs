//! Ten distinct, pre-mapped EL0 roots. All work is local to CPU0. Keep UART
//! and heap activity outside the measured dispatch loop. No hardware issuer.
use super::*;
use core::num::NonZeroU16;
use cyxia_kernel_core::v0302::scheduling::realtime::strict::{
    Action, Approval, Demand, Epochs, Fault, Mode, Periodic, Profile, Schedule, Supply,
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
const _: () = assert!(super::super::PRIVATE_SPACES > N);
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

fn interval(cpu: CpuRef, cap: &Capture) -> Interval {
    let sample = |ticks| ExecutionSample {
        cpu,
        counter_generation: ONE,
        ticks,
    };
    Interval {
        start: instant(cap.start),
        end: instant(cap.end),
        execution: ExecutionTime::measure(
            sample(cap.before),
            sample(cap.after),
            Nz::new(timer::cpu_frequency()).unwrap(),
        )
        .ok(),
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
        let selected = now();
        match set.dispatch(&top, LIVE, selected).unwrap() {
            Action::Finished => panic!("overrun escaped"),
            Action::IdleUntil(until) => {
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
            Action::Enter(d) => {
                let i = d.index();
                let ticket = d.run().ticket();
                let seq = ticket.job().sequence.get();
                let injection = i == LAST && seq == 3;
                let initial = i as u64 + (seq - 1) * N as u64;
                if ticket.serial() == 1 {
                    contexts[i] =
                        computation(i, if injection { u64::MAX } else { terms(i) }, initial);
                }
                let expected = initial + terms(i) * (terms(i) + 1) / 2;
                let cap = execute_checked(&mut contexts[i], i, d.alarm().time.0, expected);
                let exit = if cap.kind == 9 {
                    Exit::Preempted
                } else {
                    Exit::Published(cap.result)
                };
                let mut seal = 0;
                let result = set.settle(
                    &top,
                    d,
                    interval(cpu, &cap),
                    exit,
                    |run| {
                        // execute_checked returned only after this CPU left
                        // the exact private root and saved its EL0 context.
                        assert_eq!(run, d.run().execution());
                        assert_eq!(run.owner().task, TaskId::new((i + 1) as u32).unwrap());
                        Ok(())
                    },
                    || {
                        let high = now();
                        seal = high.time.0;
                        (high, LIVE)
                    },
                );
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
                result.unwrap();
                if cap.kind == 9 && i == LAST {
                    interrupted += 1;
                }
            }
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
    super::super::super::halt()
}

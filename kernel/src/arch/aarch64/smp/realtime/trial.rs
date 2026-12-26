//! R1.2 CPU-only closed workload. CPU0 owns F02/F12, CPU1 has a single
//! command slot. Handoff is committed before publication; only a matching
//! reply after user::enter returns can discharge the execution obligation.
#[cfg(feature = "v0303-realtime-strict-selftest")]
#[path = "strict.rs"]
mod strict;

use crate::smp::{
    CODE, IRQS, Page, ROOTS, context, cpu, gic, phys, report, smp_user_start, timer, user, wait,
};
use core::{
    num::NonZeroU64 as Nz,
    sync::atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};
use cyxia_contracts::{Generation, TaskId, TimeNs};
#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
use cyxia_kernel_core::v0302::{
    budget::Interval,
    time::{ExecutionTime, Timer, TimerClass, TimerKey},
    topology::Requirements,
};
use cyxia_kernel_core::{
    control_plane::Identity,
    v0302::{
        budget::{Cadence, GrantKey, GrantRegistry},
        scheduling::{Owner, realtime::*},
        time::{ExecutionSample, Instant},
        topology::{CpuRef, CpuTopology, Qualification},
    },
};

#[cfg(any(
    feature = "v020-production",
    feature = "v0199-cpu0-role-selftest",
    feature = "v0199-advice-e2e-selftest",
    feature = "prototype-runtime",
    feature = "net-selftest",
    feature = "storage-v13-selftest",
    feature = "legacy-coreset",
    feature = "register-v15-selftest"
))]
compile_error!("use the isolated --no-default-features --features v0303-realtime-selftest image");

const ONE: Nz = Nz::MIN;
#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
const PERIOD: u64 = 500_000_000;
#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
const NODE_Q: u64 = 100_000_000;
const SLICE: u64 = 4_000_000;
const TERMS: u64 = 8_000_000;
#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
const MAX_LEASES: u16 = 64;
const ZERO: AtomicU64 = AtomicU64::new(0);
static TRAP_CPU: [AtomicU64; 2] = [ZERO, ZERO];
static TRAP_WALL: [AtomicU64; 2] = [ZERO, ZERO];
static REQUEST: AtomicU64 = ZERO;
static UNTIL: AtomicU64 = ZERO;
static ENTERED: AtomicU64 = ZERO;
static ACK: AtomicU64 = ZERO;
static REPLY: [AtomicU64; 6] = [ZERO; 6];

unsafe extern "C" {
    static smp_rt_sum: u8;
}

fn ns(ticks: u64) -> u64 {
    timer::wall_ns_from_ticks(ticks, timer::frequency()).unwrap()
}

fn instant(time: u64) -> Instant {
    Instant {
        timebase: ONE,
        time: TimeNs(time),
    }
}
fn now() -> Instant {
    instant(ns(timer::ticks()))
}

/// End the measured segment before Rust IRQ service. The entry wrapper
/// and vector prologue are included in this diagnostic's charge.
pub(in crate::smp) fn trap(slot: usize, kind: u64) {
    if kind == 9 && slot < 2 {
        TRAP_CPU[slot].store(timer::cpu_ticks(), Relaxed);
        TRAP_WALL[slot].store(timer::ticks(), Relaxed);
    }
}

fn computation(i: usize, terms: u64, initial: u64) -> user::Context {
    let mut ctx = context(i);
    let entry = core::ptr::addr_of!(smp_rt_sum) as u64 - core::ptr::addr_of!(smp_user_start) as u64;
    assert!(entry < 4096);
    ctx.pc = CODE + entry;
    ctx.regs[3] = terms;
    ctx.regs[4] = initial;
    ctx
}

struct Capture {
    start: u64,
    end: u64,
    before: u64,
    after: u64,
    kind: u64,
    result: u64,
}

fn execute(ctx: &mut user::Context, root: usize, until: u64) -> Capture {
    let expected = if matches!(root, 2 | 4) {
        TERMS * (TERMS + 1) + 1
    } else {
        TERMS * (TERMS + 1) / 2
    };
    execute_checked(ctx, root, until, expected)
}

fn execute_checked(ctx: &mut user::Context, root: usize, until: u64, expected: u64) -> Capture {
    let slot = cpu::slot();
    let address = phys(unsafe { core::ptr::addr_of!(ROOTS).cast::<Page>().add(root) } as u64);
    let ticks = (u128::from(until) * u128::from(timer::frequency())).div_ceil(1_000_000_000);
    let irqs = IRQS[slot].load(Relaxed);
    let start = now().time.0;
    assert!(start < until);
    // SAFETY: init_memory pinned distinct private roots and context stacks.
    // IRQs are masked in EL1. Only EL0 can take this CPU's one-shot PPI.
    let before;
    unsafe {
        timer::arm(ticks.try_into().unwrap());
        before = timer::cpu_ticks();
        user::enter(ctx, address);
        cpu::disable_timer();
    }
    let (after, end) = match ctx.kind {
        9 => {
            assert_eq!(IRQS[slot].load(Acquire), irqs + 1);
            (
                TRAP_CPU[slot].load(Relaxed),
                ns(TRAP_WALL[slot].load(Relaxed)),
            )
        }
        8 => {
            assert_eq!(ctx.esr >> 26, 0x15);
            assert_eq!(ctx.esr & 0xffff, 4);
            assert_eq!(ctx.regs[3], 0);
            // The immutable result in the saved context, including the
            // join's arithmetic and validation, is the CPU endpoint.
            assert_eq!(ctx.regs[4], expected);
            (timer::cpu_ticks(), now().time.0)
        }
        _ => panic!("unexpected RT trap"),
    };
    Capture {
        start,
        end,
        before,
        after,
        kind: ctx.kind,
        result: ctx.regs[4],
    }
}

pub(in crate::smp) fn worker(slot: usize) -> ! {
    if slot != 1 || cfg!(feature = "v0303-realtime-strict-selftest") {
        loop {
            timer::idle();
        }
    }
    // SAFETY: once on this registered CPU, before entering EL0.
    unsafe { timer::init_cpu_accounting() };
    let mut ctx = computation(1, TERMS, 0);
    let mut last = 0;
    loop {
        wait(|| REQUEST.load(Acquire) != last);
        let key = REQUEST.load(Acquire);
        if key == u64::MAX {
            loop {
                timer::idle();
            }
        }
        assert!(key > last);
        if key >> 16 != last >> 16 {
            ctx = computation(1, TERMS, 0);
        }
        let until = UNTIL.load(Relaxed).min(now().time.0 + SLICE);
        ENTERED.store(key, Release);
        let cap = execute(&mut ctx, 1, until);
        for (word, value) in REPLY.iter().zip([
            cap.start, cap.end, cap.before, cap.after, cap.kind, cap.result,
        ]) {
            word.store(value, Relaxed);
        }
        last = key;
        ACK.store(key, Release);
    }
}

// Two static grants, at most two releases each, and a 16-bit lease serial.
// No command is overwritten until its reply has been acquired.
#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn key(run: Run) -> u64 {
    let job = run.ticket().job();
    ((job.grant.grant.id - 1) << 32) | (job.sequence.get() << 16) | u64::from(run.ticket().serial())
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn until(run: Run) -> u64 {
    run.stop_at()
        .time
        .0
        .min(now().time.0 + SLICE.min(run.ticket().reserved_ns()))
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn send(run: Run) {
    assert_eq!(run.ticket().node(), 1);
    assert_eq!(run.ticket().cpu().id(), 1);
    UNTIL.store(
        run.stop_at()
            .time
            .0
            .min(now().time.0 + run.ticket().reserved_ns()),
        Relaxed,
    );
    REQUEST.store(key(run), Release);
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn receive(run: Run) -> Capture {
    wait(|| ACK.load(Acquire) == key(run));
    let [start, end, before, after, kind, result] =
        core::array::from_fn(|i| REPLY[i].load(Relaxed));
    Capture {
        start,
        end,
        before,
        after,
        kind,
        result,
    }
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn retire<const N: usize>(task: &mut Task<N>, run: Run, cap: Capture, owner_start: u64) -> bool {
    let ticket = run.ticket();
    let sample = |ticks| ExecutionSample {
        cpu: ticket.cpu(),
        counter_generation: ONE,
        ticks,
    };
    let interval = Interval {
        start: instant(cap.start),
        end: instant(cap.end),
        execution: ExecutionTime::measure(
            sample(cap.before),
            sample(cap.after),
            Nz::new(timer::cpu_frequency()).unwrap(),
        )
        .ok(),
    };
    let exit = if cap.kind == 9 {
        Exit::Preempted
    } else {
        Exit::Published(cap.result)
    };
    // Local return or exact ACK acquired after context save and root exit.
    task.settle(run, interval, exit, |execution| {
        assert_eq!(execution.owner().cpu, ticket.cpu());
        assert!(ticket.cpu().id() == 0 || ACK.load(Acquire) == key(run));
        Ok(())
    })
    .unwrap();
    // Take the conservative response endpoint after owner settlement and
    // output readback (or a confirmed stop), before printing this segment.
    let seal = match task.state() {
        State::Complete(Verdict::OnTime) => {
            assert_eq!(task.output(ticket.job(), ticket.node()), Some(cap.result));
            Some((timer::cpu_ticks(), now()))
        }
        State::Failed => Some((timer::cpu_ticks(), now())),
        State::Active => None,
        _ => panic!("unexpected RT settlement"),
    };
    report(
        "RT_LEASE",
        key(run),
        ticket.node() as u64,
        ticket.reserved_ns(),
    );
    report("RT_WALL", ticket.cpu().id(), cap.start, cap.end);
    report("RT_PMU", cap.kind, cap.before, cap.after);
    let b = task.budget();
    report("RT_BALANCE", b.consumed_ns, b.held_ns, b.available_ns());
    if let Some((end, sealed)) = seal {
        assert!(sealed.time <= task.deadline().unwrap().time);
        report("RT_SEAL", owner_start, end, sealed.time.0);
    }
    cap.kind == 8
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn dispatch<const N: usize>(task: &mut Task<N>, cpu: CpuRef, topology: &CpuTopology<2>) -> Run {
    let ticket = task.issue(cpu, now(), 3 * NODE_Q).unwrap();
    task.enter(ticket, cpu, now(), topology).unwrap()
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn release<const N: usize>(
    task: &mut Task<N>,
    nominal: u64,
    timer: &mut Timer,
    topology: &CpuTopology<2>,
    cpu: CpuRef,
) -> (JobKey, u64) {
    let req = Requirements {
        features: 0,
        code_generation: ONE,
        affinity: None,
        partition: None,
    };
    let arm = timer
        .arm(
            topology,
            req,
            cpu,
            instant(nominal),
            TimerClass::HardDeadline,
        )
        .unwrap();
    // The unbounded, non-yielding background context can only return by IRQ.
    let cap = execute(&mut context(3), 3, arm.deadline().time.0);
    assert_eq!(cap.kind, 9);
    timer.take_due(arm, cpu, instant(cap.end)).unwrap();
    let owner_start = timer::cpu_ticks();
    let ready = now();
    let job = task.release(ready).unwrap();
    assert_eq!(task.deadline(), Some(instant(nominal + PERIOD)));
    report("RT_WAKE", cap.start, cap.end, cap.kind);
    report("RT_RELEASE", nominal, ready.time.0, nominal + PERIOD);
    (job, owner_start)
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn profile<const N: usize>(
    grant: GrantKey,
    anchor: u64,
    model: Model,
    nodes: [Node; N],
) -> Contract<N> {
    Contract {
        grant,
        cadence: Cadence {
            timebase: ONE,
            anchor_ns: anchor,
            period_ns: Nz::new(PERIOD).unwrap(),
        },
        deadline_ns: PERIOD,
        jitter_ns: 100_000_000,
        budget_ns: 3 * NODE_Q,
        max_leases: MAX_LEASES,
        tail_per_lease_ns: 1_000_000,
        stop_reserve_ns: 64_000_000,
        code_generation: ONE,
        counter_generation: ONE,
        frequency_hz: Nz::new(timer::cpu_frequency()).unwrap(),
        model,
        nodes,
    }
}

pub(in crate::smp) fn run(irq: u32) -> ! {
    gic().enable(irq).unwrap();
    // SAFETY: once on the boot CPU before this isolated fixture issues work.
    unsafe { timer::init_cpu_accounting() };
    #[cfg(feature = "v0303-realtime-strict-selftest")]
    strict::run();
    #[cfg(not(feature = "v0303-realtime-strict-selftest"))]
    run_soft()
}

#[cfg(not(feature = "v0303-realtime-strict-selftest"))]
fn run_soft() -> ! {
    let mut topology = CpuTopology::<2>::new(0, ONE);
    let [a, b] = [0, 1].map(|id| {
        let cpu = topology.discover(id, 0).unwrap();
        topology
            .qualify(Qualification {
                cpu,
                protection_verified: true,
                clock_verified: true,
                resources_reserved: true,
                code_ack: ONE,
            })
            .unwrap();
        cpu
    });
    let node = |id, cpu, predecessors| Node {
        owner: Owner {
            task: TaskId::new(id).unwrap(),
            task_generation: Generation::new(1).unwrap(),
            cpu,
            owner_epoch: ONE,
        },
        priority: 1,
        predecessors,
        budget_ns: NODE_Q,
        supply: 0..PERIOD,
    };
    let mut registry = GrantRegistry::<2>::new(ONE);
    let anchor = now().time.0 + 20_000_000;
    let grant = GrantKey {
        boot_epoch: ONE,
        grant: Identity {
            id: 1,
            generation: 1,
        },
        config_epoch: ONE,
        authority_epoch: ONE,
    };
    let contract = profile(
        grant,
        anchor,
        Model::Parallel { width: 2 },
        [node(1, a, 0), node(2, b, 0), node(3, a, 3)],
    );
    // The image prepares CPU0 for the local branch and join, and CPU1 for
    // the remote branch. These are soft limits for this isolated exercise.
    let worker = |cpu, normal_ns| WorkerWindow {
        cpu,
        supply: 0..PERIOD,
        normal_ns,
    };
    let deployment = SoftDeployment {
        grant,
        model: Model::Parallel { width: 2 },
        cadence: Cadence {
            timebase: ONE,
            anchor_ns: anchor,
            period_ns: Nz::new(PERIOD).unwrap(),
        },
        topology_epoch: topology.epoch(),
        code_generation: ONE,
        counter_generation: ONE,
        frequency_hz: Nz::new(timer::cpu_frequency()).unwrap(),
        workers: &[worker(a, 2 * NODE_Q), worker(b, NODE_Q)],
    };
    let mut task = Task::admit_soft(contract, &topology, &mut registry, &deployment).unwrap();
    report(
        "RT_PROFILE",
        u64::from(cfg!(cyxia_control_plane_disabled)),
        TERMS,
        3 * NODE_Q,
    );
    let mut timer = Timer::new(TimerKey {
        id: ONE,
        generation: Generation::new(1).unwrap(),
    });
    let (job, owner_start) = release(&mut task, anchor, &mut timer, &topology, a);
    let mut left = computation(0, TERMS, 0);
    let mut done = [false; 2];
    for _ in 0..MAX_LEASES {
        let l = (!done[0]).then(|| dispatch(&mut task, a, &topology));
        let r = (!done[1]).then(|| dispatch(&mut task, b, &topology));
        if let Some(run) = r {
            send(run);
        }
        if let Some(run) = l {
            let capture = execute(&mut left, 0, until(run));
            done[0] = retire(&mut task, run, capture, owner_start);
        }
        if let Some(run) = r {
            done[1] = retire(&mut task, run, receive(run), owner_start);
        }
        if done == [true, true] {
            break;
        }
    }
    assert_eq!(done, [true, true]);
    let join = task.issue(a, now(), NODE_Q).unwrap();
    let sum = task.input(join, 0).unwrap() + task.input(join, 1).unwrap();
    let mut ctx = computation(2, 1, sum);
    let mut run = task.enter(join, a, now(), &topology).unwrap();
    loop {
        let cap = execute(&mut ctx, 2, until(run));
        if retire(&mut task, run, cap, owner_start) {
            break;
        }
        run = dispatch(&mut task, a, &topology);
    }
    assert_eq!(task.output(job, 2), Some(TERMS * (TERMS + 1) + 1));
    report(
        "RT_JOIN",
        task.output(job, 2).unwrap(),
        task.actual_ns() as u64,
        task.budget().held_ns,
    );

    // Stop a second job with one issued ticket and one committed entry.
    // Neither the CPU mask nor the local cancellation discharges CPU1.
    let (next, owner_start) = release(&mut task, anchor + PERIOD, &mut timer, &topology, a);
    let pending = task.issue(a, now(), NODE_Q).unwrap();
    let remote = dispatch(&mut task, b, &topology);
    send(remote);
    wait(|| ENTERED.load(Acquire) == key(remote));
    let closing = now();
    let set = task.close();
    let held = task.budget().held_ns;
    assert!(task.enter(pending, a, now(), &topology).is_err());
    task.cancel(pending, |ticket| ticket == pending).unwrap();
    assert_eq!(task.state(), State::Stopping);
    report("RT_FENCE", set.tickets, set.running, task.budget().held_ns);
    report("RT_CLOSE", closing.time.0, key(remote), held);
    retire(&mut task, remote, receive(remote), owner_start);
    assert_eq!(task.state(), State::Failed);
    assert_eq!(task.output(next, 2), None);
    REQUEST.store(u64::MAX, Release);
    report(
        "RT_STOP",
        task.actual_ns() as u64,
        task.budget().held_ns,
        task.budget().permits_in_use as u64,
    );
    // Same protected image, CPU work, Q, D, and interrupt policy. The
    // single-context reference starts only after the last remote stop proof.
    let anchor = now().time.0 + 20_000_000;
    let grant = GrantKey {
        grant: Identity {
            id: 2,
            generation: 1,
        },
        ..grant
    };
    let contract = profile(
        grant,
        anchor,
        Model::Serial,
        [Node {
            budget_ns: 3 * NODE_Q,
            ..node(4, a, 0)
        }],
    );
    let reference = SoftDeployment {
        grant,
        model: Model::Serial,
        cadence: Cadence {
            anchor_ns: anchor,
            ..deployment.cadence
        },
        workers: &[worker(a, 3 * NODE_Q)],
        ..deployment
    };
    let mut serial = Task::admit_soft(contract, &topology, &mut registry, &reference).unwrap();
    let (job, owner_start) = release(&mut serial, anchor, &mut timer, &topology, a);
    let mut ctx = computation(4, TERMS, 1);
    ctx.regs[5] = TERMS;
    for _ in 0..MAX_LEASES {
        let run = dispatch(&mut serial, a, &topology);
        let capture = execute(&mut ctx, 4, until(run));
        if retire(&mut serial, run, capture, owner_start) {
            break;
        }
    }
    report(
        "RT_SERIAL",
        serial.output(job, 0).unwrap(),
        serial.actual_ns() as u64,
        serial.budget().held_ns,
    );
    crate::halt()
}

use cyxia_prototype::domains::{ApplyId, Error, ObjectKey, PolicyStamp, platform::*};

fn ipi_key(request_id: u64, cpu: u16, cpu_generation: u64) -> IpiKey {
    IpiKey {
        request_id,
        cpu,
        cpu_generation,
    }
}

#[test]
fn ipi_sticky_completion_blocks_reuse_until_the_exact_receipt_is_consumed() {
    let mailboxes = IpiMailboxes::new();
    let first = ipi_key(1, 3, 9);
    let second = ipi_key(2, 3, 9);
    assert_eq!(mailboxes.publish(first), Err(Error::Stale));
    mailboxes.register(3, 9).unwrap();
    assert_eq!(mailboxes.publish(first), Ok(IpiPublication::New));
    assert_eq!(
        mailboxes.publish(first),
        Ok(IpiPublication::Existing(IpiProgress::Pending))
    );
    assert_eq!(mailboxes.publish(second), Err(Error::Busy));
    assert_eq!(mailboxes.consume(first), Err(Error::NotReady));
    assert_eq!(mailboxes.receive(2, 9, 10), None);
    let ack = mailboxes.receive(3, 9, 11).unwrap();
    assert_eq!(ack.key, first);
    assert_eq!(ack.result, IpiResult::Observed);
    assert_eq!(mailboxes.receive(3, 9, 12), None);
    assert_eq!(mailboxes.query(first), Ok(IpiProgress::Acknowledged(ack)));
    assert_eq!(mailboxes.publish(second), Err(Error::Busy));
    assert_eq!(mailboxes.consume(second), Err(Error::Stale));
    assert_eq!(mailboxes.consume(first), Ok(ack));
    assert_eq!(mailboxes.consume(first), Ok(ack));
    assert_eq!(
        mailboxes.publish(first),
        Ok(IpiPublication::Existing(IpiProgress::Acknowledged(ack)))
    );
    assert_eq!(mailboxes.publish(second), Ok(IpiPublication::New));
    assert_eq!(mailboxes.publish(first), Err(Error::Busy));
    let second_ack = mailboxes.receive(3, 9, 13).unwrap();
    mailboxes.consume(second).unwrap();
    assert_eq!(mailboxes.publish(first), Err(Error::Stale));
    assert_eq!(
        mailboxes.query(second),
        Ok(IpiProgress::Acknowledged(second_ack))
    );
}

#[test]
fn ipi_generation_change_retains_old_intent_and_reports_the_actual_cpu_generation() {
    let mailboxes = IpiMailboxes::new();
    mailboxes.register(2, 4).unwrap();
    let old = ipi_key(33, 2, 4);
    let next = ipi_key(1, 2, 5);
    mailboxes.publish(old).unwrap();
    mailboxes.register(2, 5).unwrap();
    assert_eq!(mailboxes.register(2, 4), Err(Error::Stale));
    assert_eq!(mailboxes.publish(next), Err(Error::Busy));
    let ack = mailboxes.receive(2, 5, 100).unwrap();
    assert_eq!(ack.key, old);
    assert_eq!(ack.observed_generation, 5);
    assert_eq!(ack.result, IpiResult::StaleGeneration);
    assert_eq!(mailboxes.query(old), Ok(IpiProgress::Acknowledged(ack)));
    assert_eq!(mailboxes.publish(next), Err(Error::Busy));
    mailboxes.consume(old).unwrap();
    assert_eq!(mailboxes.publish(next), Ok(IpiPublication::New));
    assert_eq!(
        mailboxes.receive(2, 5, 101).unwrap().result,
        IpiResult::Observed
    );
}

#[test]
fn ipi_unknown_cpu_request_uses_no_slot_and_each_cpu_has_its_own_reserved_mailbox() {
    let mailboxes = IpiMailboxes::new();
    assert_eq!(mailboxes.register(64, 1), Err(Error::Range));
    assert_eq!(mailboxes.register(0, 0), Err(Error::Format));
    for cpu in 0..64 {
        mailboxes.register(cpu, 1).unwrap();
        assert_eq!(
            mailboxes.publish(ipi_key(1, cpu, 1)),
            Ok(IpiPublication::New)
        );
    }
    // No ordinary completion allocator or shared queue is consulted. One CPU's
    // retained UNKNOWN request cannot consume another CPU's preallocated slot.
    assert_eq!(mailboxes.receive(64, 1, 1), None);
    let key = ipi_key(1, 63, 1);
    let ack = mailboxes.receive(63, 1, 2).unwrap();
    assert_eq!(ack.key, key);
    assert_eq!(mailboxes.query(ipi_key(1, 0, 1)), Ok(IpiProgress::Pending));
    assert_eq!(mailboxes.query(key), Ok(IpiProgress::Acknowledged(ack)));
}

#[test]
fn ipi_concurrent_sender_and_receiver_keep_keys_and_completion_results_together() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    let mailboxes = Arc::new(IpiMailboxes::new());
    mailboxes.register(3, 9).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let received = Arc::new(AtomicUsize::new(0));
    let (rx, stop, count) = (mailboxes.clone(), done.clone(), received.clone());
    let thread = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        while !stop.load(Ordering::Acquire) {
            if let Some(ack) = rx.receive(3, 9, started.elapsed().as_nanos() as u64) {
                assert_eq!(ack.result, IpiResult::Observed);
                count.fetch_add(1, Ordering::Relaxed);
            } else {
                std::thread::yield_now();
            }
        }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    for id in 1..=512 {
        let key = ipi_key(id, 3, 9);
        assert_eq!(mailboxes.publish(key), Ok(IpiPublication::New));
        loop {
            match mailboxes.query(key) {
                Ok(IpiProgress::Acknowledged(ack)) => {
                    assert_eq!(ack.key, key);
                    assert_eq!(ack.observed_generation, 9);
                    assert_eq!(ack.result, IpiResult::Observed);
                    assert_eq!(mailboxes.consume(key), Ok(ack));
                    break;
                }
                Ok(IpiProgress::Pending) | Err(Error::Busy) => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                other => panic!("unexpected receipt: {other:?}"),
            }
        }
    }
    done.store(true, Ordering::Release);
    thread.join().unwrap();
    assert_eq!(received.load(Ordering::Acquire), 512);
}
#[path = "../../../kernel/src/platform/virt/domain_platform/irq_metrics.rs"]
mod irq_metrics;

#[test]
fn irq_histogram_keeps_every_sample_above_128_interrupts_per_window() {
    let histogram = irq_metrics::Histogram::new();
    for i in 0..20_000 {
        histogram.record(if i < 19_800 { 70 } else { 100 }, 1_000_000);
    }
    let mut snapshot = irq_metrics::Snapshot::new();
    assert!(histogram.snapshot(&mut snapshot));
    let delta = snapshot.since(&irq_metrics::Snapshot::new()).unwrap();
    assert_eq!(delta.count, 20_000);
    assert_eq!(delta.ticks, 19_800 * 70 + 200 * 100);
    assert_eq!(delta.p99_us, Some(70));
}

#[test]
fn irq_histogram_reports_unrepresented_p99_as_unavailable() {
    let histogram = irq_metrics::Histogram::new();
    for _ in 0..100 {
        histogram.record(5000, 1_000_000);
    }
    let mut snapshot = irq_metrics::Snapshot::new();
    assert!(histogram.snapshot(&mut snapshot));
    let delta = snapshot.since(&irq_metrics::Snapshot::new()).unwrap();
    assert_eq!(delta.count, 100);
    assert_eq!(delta.ticks, 500_000);
    assert_eq!(delta.p99_us, None);
    histogram.record(1, 0);
    assert!(!histogram.snapshot(&mut snapshot));
}

#[test]
fn irq_cross_cpu_atomic_snapshots_never_mix_handler_counts_and_durations() {
    let histogram = std::sync::Arc::new(irq_metrics::Histogram::new());
    let writer = histogram.clone();
    let thread = std::thread::spawn(move || {
        for _ in 0..50_000 {
            writer.record(17, 1_000_000);
        }
    });
    let mut snapshot = irq_metrics::Snapshot::new();
    for _ in 0..100 {
        if histogram.snapshot(&mut snapshot) {
            let delta = snapshot.since(&irq_metrics::Snapshot::new()).unwrap();
            assert_eq!(delta.ticks, delta.count * 17);
            assert_eq!(delta.p99_us, (delta.count != 0).then_some(17));
        }
    }
    thread.join().unwrap();
    assert!(histogram.snapshot(&mut snapshot));
    assert_eq!(
        snapshot.since(&irq_metrics::Snapshot::new()).unwrap().count,
        50_000
    );
}
fn key(id: u64) -> ObjectKey {
    ObjectKey { id, generation: 1 }
}
fn stamp(version: u64, now: u64) -> PolicyStamp {
    PolicyStamp::new(version, now, now).unwrap()
}
fn apply(id: u64, seq: u64) -> ApplyId {
    ApplyId {
        boot_epoch: 1,
        controller_epoch: 2,
        plan_seq: seq,
        action_index: 0,
        target: key(id),
    }
}

struct Irq {
    view: IrqTopology,
    masked: bool,
    quiescent: bool,
    target: u16,
    commits: usize,
}
impl IrqHardware for Irq {
    fn topology(&self, _: u32) -> Result<IrqTopology, Error> {
        Ok(self.view)
    }
    fn mask(&mut self, _: u32) -> Result<(), Error> {
        self.masked = true;
        Ok(())
    }
    fn synchronized(&mut self, _: u32) -> Result<bool, Error> {
        Ok(self.quiescent)
    }
    fn commit_route(&mut self, _: u32, guard: IrqCommitGuard) -> Result<u64, Error> {
        assert!(self.masked && self.quiescent);
        assert_eq!(guard.topology, self.view);
        assert_ne!(
            guard.allowed
                & self.view.healthy_business
                & !self.view.draining
                & (1 << guard.target_cpu),
            0
        );
        self.target = guard.target_cpu;
        self.view.route_generation += 1;
        self.commits += 1;
        self.masked = false;
        Ok(self.view.route_generation)
    }
}
fn irq() -> Irq {
    Irq {
        view: IrqTopology {
            core_generation: 1,
            ledger_generation: 1,
            route_generation: 1,
            healthy_business: 9,
            draining: 0,
        },
        masked: false,
        quiescent: false,
        target: 0,
        commits: 0,
    }
}
#[test]
fn irq_masks_before_waiting_and_rejects_a_generation_race_without_fake_commit() {
    let mut router = IrqRouter::new(key(40), 40, 9).unwrap();
    let mut hw = irq();
    assert_eq!(
        router.request(apply(40, 1), stamp(1, 0), 3, 0, &mut hw),
        Ok(IrqProgress::Pending)
    );
    assert!(hw.masked);
    assert_eq!(router.poll(1, &mut hw), Ok(IrqProgress::Pending));
    hw.quiescent = true;
    hw.view.core_generation += 1;
    hw.view.draining = 8;
    assert_eq!(
        router.poll(2, &mut hw),
        Ok(IrqProgress::Degraded(Error::Stale))
    );
    assert!(hw.masked);
    assert_eq!(hw.commits, 0);
    router.force_baseline(3, &mut hw).unwrap();
    router.poll(4, &mut hw).unwrap();
    assert_eq!((hw.target, hw.commits, hw.masked), (0, 1, false));
    assert_eq!(
        router.request(apply(40, 1), stamp(1, 0), 3, 5, &mut hw),
        Ok(IrqProgress::Degraded(Error::Stale)),
        "baseline reconciliation must preserve the original operation's result"
    );
}
#[test]
fn irq_timeout_and_illegal_interrupt_leave_obligations_intact() {
    assert!(IrqRouter::new(key(30), 30, 9).is_err());
    let mut router = IrqRouter::new(key(40), 40, 9).unwrap();
    let mut hw = irq();
    router
        .request(apply(40, 1), stamp(1, 0), 3, 0, &mut hw)
        .unwrap();
    assert_eq!(
        router.poll(IRQ_ROUTE_TIMEOUT_NS, &mut hw),
        Ok(IrqProgress::Degraded(Error::Expired))
    );
    assert!(hw.masked);
    assert_eq!(hw.commits, 0);
}
#[derive(Default)]
struct Clock {
    arms: Vec<TimerArm>,
    fired: Vec<ObjectKey>,
    fired_generations: Vec<u64>,
    cancel_attempts: Vec<ObjectKey>,
    block: bool,
    cancel_fails: bool,
}
impl TimerBackend for Clock {
    fn arm(&mut self, arm: TimerArm) -> Result<(), Error> {
        if self.block {
            Err(Error::Again)
        } else {
            self.arms.push(arm);
            Ok(())
        }
    }
    fn cancel(&mut self, key: ObjectKey) -> Result<(), Error> {
        self.cancel_attempts.push(key);
        if self.cancel_fails {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
    fn fire(&mut self, arm: TimerArm) -> Result<(), Error> {
        if self.block {
            Err(Error::Again)
        } else {
            self.fired.push(arm.key);
            self.fired_generations.push(arm.arm_generation);
            Ok(())
        }
    }
}
#[test]
fn timers_round_only_new_soft_arms_preserve_hard_and_expired_deadlines() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    timers
        .register(key(9000), TimerClass::Soft, 30_000)
        .unwrap();
    timers
        .register(key(9001), TimerClass::HardDeadline, 0)
        .unwrap();
    assert_eq!(
        timers.register(key(9002), TimerClass::Lease, 1),
        Err(Error::Auth)
    );
    timers.install(stamp(1, 0), 50, 0).unwrap();
    let soft = timers.arm(key(9000), 101_000, 0, &mut clock).unwrap();
    assert_eq!(soft.programmed_ns, 131_000);
    let hard = timers.arm(key(9001), 101_000, 0, &mut clock).unwrap();
    assert_eq!((hard.programmed_ns, hard.policy_version), (101_000, 0));
    timers.install(stamp(2, 1000), 1000, 1000).unwrap();
    assert_eq!(
        clock.arms.len(),
        2,
        "a new policy does not rewrite old hardware arms"
    );
    clock.block = true;
    assert_eq!(timers.poll(200_000, 2, &mut clock), Ok(0));
    clock.block = false;
    assert_eq!(timers.poll(200_000, 2, &mut clock), Ok(2));
    assert_eq!(timers.poll(200_000, 2, &mut clock), Ok(0));
    for arm in [soft, hard] {
        assert_eq!(timers.state(arm.key), Some(TimerState::Firing));
        assert_eq!(timers.complete_fire(arm.key, arm.arm_generation), Ok(()));
        assert_eq!(timers.state(arm.key), Some(TimerState::Terminal));
    }
    assert_eq!(
        timers
            .arm(key(9000), 100_000, 200_000, &mut clock)
            .unwrap()
            .programmed_ns,
        100_000
    );
    assert_eq!(
        timers
            .arm(key(9000), 10_001_001_000, 10_000_001_000, &mut clock)
            .unwrap()
            .programmed_ns,
        10_001_001_000
    );
    assert_eq!(timers.soft_observation(), (1, 30_000, 1, 1));
}
#[test]
fn timer_coalescing_rejects_overflow_without_replacing_live_arm() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9000);
    timers.register(timer, TimerClass::Soft, 100_000).unwrap();
    timers.install(stamp(1, 0), 50, 0).unwrap();
    let original = timers.arm(timer, 101_000, 0, &mut clock).unwrap();
    assert_eq!(original.programmed_ns, 150_000);
    assert_eq!(
        timers.arm(timer, u64::MAX - 1, 1, &mut clock),
        Err(Error::Overflow)
    );
    assert_eq!(clock.arms, vec![original]);
    assert_eq!(timers.unregister(timer), Err(Error::Busy));
    assert_eq!(timers.poll(original.programmed_ns, 1, &mut clock), Ok(1));
    assert_eq!(clock.fired, vec![timer]);
    assert_eq!(timers.poll(original.programmed_ns, 1, &mut clock), Ok(0));
}
#[test]
fn timer_coalescing_accepts_exact_upper_bound_and_zero_slack() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    timers.register(key(9000), TimerClass::Soft, 1).unwrap();
    timers.register(key(9001), TimerClass::Soft, 0).unwrap();
    timers
        .register(key(9002), TimerClass::HardDeadline, 0)
        .unwrap();
    timers.install(stamp(1, 0), 50, 0).unwrap();
    let arm = timers.arm(key(9000), u64::MAX - 1, 0, &mut clock).unwrap();
    assert_eq!(arm.programmed_ns, u64::MAX);
    for id in [9001, 9002] {
        let arm = timers.arm(key(id), u64::MAX, 0, &mut clock).unwrap();
        assert_eq!(arm.programmed_ns, u64::MAX);
    }
}
#[test]
fn timer_rearm_advances_generation_and_never_reuses_old_arm() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9100);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let first = timers.arm(timer, 10, 0, &mut clock).unwrap();
    let second = timers.arm(timer, 20, 0, &mut clock).unwrap();
    assert_eq!((first.arm_generation, second.arm_generation), (1, 2));
    timers.cancel(timer, &mut clock).unwrap();
    let third = timers.arm(timer, 30, 0, &mut clock).unwrap();
    assert_eq!(third.arm_generation, 3);
    assert_eq!(timers.generation(timer), Some(3));
    assert_eq!(timers.poll(30, 1, &mut clock), Ok(1));
    assert_eq!(clock.fired, vec![timer]);
    assert_eq!(clock.fired_generations, vec![3]);
    assert_eq!(
        timers
            .arm(timer, 40, 31, &mut clock)
            .unwrap()
            .arm_generation,
        4
    );
    assert_eq!(
        timers.complete_fire(timer, third.arm_generation),
        Err(Error::Stale),
        "a late completion from a superseded arm cannot act on a newer arm"
    );
    assert_eq!(timers.state(timer), Some(TimerState::Armed));
    assert!(!timers.delivery_permitted(timer, third.arm_generation));
}
#[test]
fn timer_close_wins_over_rearm_and_drains_an_in_flight_callback() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9200);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let first = timers.arm(timer, 10, 0, &mut clock).unwrap();
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Closed));
    assert_eq!(timers.state(timer), None);
    assert_eq!(timers.registered(), 0);
    assert_eq!(timers.arm(timer, 20, 11, &mut clock), Err(Error::Stale));

    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let armed = timers.arm(timer, 20, 11, &mut clock).unwrap();
    assert_eq!(armed.arm_generation, first.arm_generation + 1);
    assert_eq!(timers.poll(20, 1, &mut clock), Ok(1));
    assert_eq!(timers.state(timer), Some(TimerState::Firing));
    assert!(timers.delivery_permitted(timer, armed.arm_generation));
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Draining));
    assert_eq!(timers.state(timer), Some(TimerState::Pending));
    assert!(!timers.delivery_permitted(timer, armed.arm_generation));
    assert_eq!(timers.arm(timer, 30, 21, &mut clock), Err(Error::Stale));
    assert_eq!(
        timers.register(timer, TimerClass::HardDeadline, 0),
        Err(Error::Exists)
    );
    assert_eq!(timers.complete_fire(timer, armed.arm_generation), Ok(()));
    assert_eq!(timers.state(timer), None);
    assert_eq!(timers.unregister(timer), Err(Error::Stale));
}
#[test]
fn timer_close_frees_the_slot_only_after_its_drain_completes() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9300);

    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let first = timers.arm(timer, 10, 0, &mut clock).unwrap();
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Closed));
    assert_eq!(timers.state(timer), None);

    // The owner's slot arrays and Timers both reuse the first free slot.
    // A registration after Closed must advance the slot's arm generation.
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let second = timers.arm(timer, 20, 11, &mut clock).unwrap();
    assert_eq!(second.arm_generation, first.arm_generation + 1);
    assert_eq!(timers.poll(20, 1, &mut clock), Ok(1));

    // While Draining the registration still owns its slot: neither arm nor a
    // second registration is accepted, and the closed generation cannot be
    // delivered.
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Draining));
    assert!(!timers.delivery_permitted(timer, second.arm_generation));
    assert_eq!(timers.arm(timer, 30, 21, &mut clock), Err(Error::Stale));
    assert_eq!(
        timers.register(timer, TimerClass::HardDeadline, 0),
        Err(Error::Exists)
    );

    assert_eq!(timers.complete_fire(timer, second.arm_generation), Ok(()));
    assert_eq!(timers.state(timer), None);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let third = timers.arm(timer, 30, 21, &mut clock).unwrap();
    assert_eq!(third.arm_generation, second.arm_generation + 1);
    assert_eq!(
        timers.complete_fire(timer, second.arm_generation),
        Err(Error::Stale),
        "the retired registration's completion cannot touch the new one"
    );
    assert_eq!(timers.state(timer), Some(TimerState::Armed));
}
#[test]
fn timer_close_cancel_error_leaves_the_armed_timer_fully_usable() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9400);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let original = timers.arm(timer, 10, 0, &mut clock).unwrap();

    clock.cancel_fails = true;
    assert_eq!(timers.close(timer, &mut clock), Err(Error::Io));
    assert_eq!(timers.state(timer), Some(TimerState::Armed));
    assert_eq!(timers.registered(), 1);
    assert_eq!(timers.generation(timer), Some(original.arm_generation));
    assert_eq!(timers.unregister(timer), Err(Error::Busy));
    assert_eq!(clock.cancel_attempts, vec![timer]);

    // The failed close must not consume a generation or half-close rearm.
    let rearmed = timers.arm(timer, 20, 10, &mut clock).unwrap();
    assert_eq!(rearmed.arm_generation, original.arm_generation + 1);
    assert_eq!(timers.poll(20, 1, &mut clock), Ok(1));
    assert_eq!(clock.fired, vec![timer]);
    assert!(timers.delivery_permitted(timer, rearmed.arm_generation));
    assert_eq!(timers.complete_fire(timer, rearmed.arm_generation), Ok(()));
    assert_eq!(timers.state(timer), Some(TimerState::Terminal));

    clock.cancel_fails = false;
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Closed));
    assert_eq!(timers.state(timer), None);
    assert_eq!(timers.registered(), 0);
}
#[test]
fn timer_close_cancel_error_can_be_retried_and_keeps_generation_order() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9401);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let first = timers.arm(timer, 10, 0, &mut clock).unwrap();

    clock.cancel_fails = true;
    for _ in 0..2 {
        assert_eq!(timers.close(timer, &mut clock), Err(Error::Io));
        assert_eq!(timers.state(timer), Some(TimerState::Armed));
        assert_eq!(timers.registered(), 1);
        assert_eq!(timers.generation(timer), Some(first.arm_generation));
    }
    clock.cancel_fails = false;
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Closed));
    assert_eq!(timers.state(timer), None);
    assert_eq!(timers.registered(), 0);
    assert_eq!(clock.cancel_attempts, vec![timer; 3]);

    // The committed close retires the registration once, while the slot keeps
    // its generation counter for the next registration.
    assert_eq!(timers.arm(timer, 20, 11, &mut clock), Err(Error::Stale));
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let second = timers.arm(timer, 20, 11, &mut clock).unwrap();
    assert_eq!(second.arm_generation, first.arm_generation + 1);
    assert_eq!(
        timers.complete_fire(timer, first.arm_generation),
        Err(Error::Stale)
    );
    assert_eq!(timers.state(timer), Some(TimerState::Armed));
}
#[test]
fn timer_cancel_while_firing_is_pending_until_the_callback_drains() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9201);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let first = timers.arm(timer, 10, 0, &mut clock).unwrap();
    assert_eq!(timers.poll(10, 1, &mut clock), Ok(1));
    assert!(timers.delivery_permitted(timer, first.arm_generation));
    assert_eq!(timers.cancel(timer, &mut clock), Ok(()));
    assert_eq!(timers.state(timer), Some(TimerState::Pending));
    assert!(timers.delivery_permitted(timer, first.arm_generation));
    assert_eq!(timers.unregister(timer), Err(Error::Busy));
    assert_eq!(timers.arm(timer, 20, 11, &mut clock), Err(Error::Busy));
    assert_eq!(timers.complete_fire(timer, first.arm_generation), Ok(()));
    assert_eq!(timers.state(timer), Some(TimerState::Cancelled));
    let second = timers.arm(timer, 20, 11, &mut clock).unwrap();
    assert_eq!(second.arm_generation, first.arm_generation + 1);
    assert_eq!(timers.state(timer), Some(TimerState::Armed));
}
#[test]
fn timer_expiry_batch_leaves_over_budget_arms_for_the_next_continuation() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let keys: Vec<_> = (1..=5).map(key).collect();
    for &k in &keys {
        timers.register(k, TimerClass::HardDeadline, 0).unwrap();
        timers.arm(k, 10, 0, &mut clock).unwrap();
    }
    assert_eq!(timers.poll(10, 2, &mut clock), Ok(2));
    assert_eq!(clock.fired.as_slice(), &keys[..2]);
    assert_eq!(timers.state(keys[0]), Some(TimerState::Firing));
    assert_eq!(timers.state(keys[1]), Some(TimerState::Firing));
    for &k in &keys[2..] {
        assert_eq!(timers.state(k), Some(TimerState::Armed));
    }
    for &k in &keys[..2] {
        let generation = timers.generation(k).unwrap();
        assert_eq!(timers.complete_fire(k, generation), Ok(()));
    }
    clock.fired.clear();
    assert_eq!(timers.poll(10, 2, &mut clock), Ok(2));
    assert_eq!(clock.fired.as_slice(), &keys[2..4]);
    for &k in &keys[2..4] {
        let generation = timers.generation(k).unwrap();
        assert_eq!(timers.complete_fire(k, generation), Ok(()));
    }
    clock.fired.clear();
    assert_eq!(timers.poll(10, 2, &mut clock), Ok(1));
    assert_eq!(clock.fired.as_slice(), &keys[4..]);
    let generation = timers.generation(keys[4]).unwrap();
    assert_eq!(timers.complete_fire(keys[4], generation), Ok(()));
    assert_eq!(timers.poll(10, 2, &mut clock), Ok(0));
    assert!(
        keys.iter()
            .all(|&k| timers.state(k) == Some(TimerState::Terminal))
    );
    assert_eq!(timers.wakeups, 5);
}
// Count backend entries, not only successful notifications. Busy/Again still
// consume a callback attempt and must retain the exact original arm.
#[derive(Default)]
struct AttemptClock {
    attempts: Vec<ObjectKey>,
    completed: Vec<ObjectKey>,
    backpressure: bool,
    fatal: Option<ObjectKey>,
}
impl TimerBackend for AttemptClock {
    fn arm(&mut self, _: TimerArm) -> Result<(), Error> {
        Ok(())
    }
    fn cancel(&mut self, _: ObjectKey) -> Result<(), Error> {
        Ok(())
    }
    fn fire(&mut self, arm: TimerArm) -> Result<(), Error> {
        let key = arm.key;
        self.attempts.push(key);
        if self.fatal == Some(key) {
            return Err(Error::Stale);
        }
        if self.backpressure {
            return Err(if key.id % 2 == 0 {
                Error::Busy
            } else {
                Error::Again
            });
        }
        self.completed.push(key);
        Ok(())
    }
}

#[test]
fn timer_poll_bounds_attempts_under_backpressure_and_retains_due_arms() {
    let mut timers = Timers::new();
    let mut hw = AttemptClock::default();
    let keys: Vec<_> = (1..=TIMER_CAPACITY as u64).map(key).collect();
    for &k in &keys {
        timers.register(k, TimerClass::Soft, 0).unwrap();
        timers.arm(k, 10, 0, &mut hw).unwrap();
    }
    hw.backpressure = true;
    assert_eq!(timers.poll(10, 0, &mut hw), Ok(0));
    assert!(hw.attempts.is_empty());
    for (index, &k) in keys.iter().enumerate() {
        assert_eq!(timers.poll(10, 1, &mut hw), Ok(0));
        assert_eq!(
            hw.attempts.len(),
            index + 1,
            "callback attempt budget exceeded"
        );
        assert_eq!(hw.attempts[index], k, "failed arms must not block rotation");
        assert_eq!(timers.unregister(k), Err(Error::Busy));
    }
    assert_eq!(timers.wakeups, 0);
    hw.backpressure = false;
    for (index, &k) in keys.iter().enumerate() {
        assert_eq!(timers.poll(11, 1, &mut hw), Ok(1));
        assert_eq!(hw.completed[index], k);
        assert_eq!(hw.attempts.len(), keys.len() + index + 1);
        let generation = timers.generation(k).unwrap();
        assert_eq!(timers.complete_fire(k, generation), Ok(()));
        assert_eq!(timers.unregister(k), Ok(()));
    }
    assert_eq!(hw.completed, keys);
    assert_eq!(timers.wakeups, TIMER_CAPACITY as u64);
    assert_eq!(timers.late_ns, TIMER_CAPACITY as u64);
    assert_eq!(timers.poll(11, 1, &mut hw), Ok(0));
}

#[test]
fn timer_poll_reference_capacity_visits_each_due_arm_once() {
    let mut timers = Timers::new();
    let mut hw = AttemptClock::default();
    let keys: Vec<_> = (1..=TIMER_CAPACITY as u64).map(key).collect();
    for &k in &keys {
        timers.register(k, TimerClass::Soft, 0).unwrap();
        timers.arm(k, 10, 0, &mut hw).unwrap();
    }
    hw.backpressure = true;
    assert_eq!(timers.poll(9, TIMER_CAPACITY, &mut hw), Ok(0));
    assert!(hw.attempts.is_empty());
    assert_eq!(timers.poll(10, TIMER_CAPACITY, &mut hw), Ok(0));
    assert_eq!(hw.attempts, keys);
    hw.backpressure = false;
    assert_eq!(timers.poll(11, TIMER_CAPACITY, &mut hw), Ok(TIMER_CAPACITY));
    assert_eq!(hw.completed, keys);
    assert_eq!(hw.attempts.len(), TIMER_CAPACITY * 2);
    assert_eq!(timers.poll(11, TIMER_CAPACITY, &mut hw), Ok(0));
}

#[test]
fn timer_poll_fatal_error_preserves_prior_completion_and_exact_failed_arm() {
    let mut timers = Timers::new();
    let mut hw = AttemptClock::default();
    for k in [key(1), key(2), key(3)] {
        timers.register(k, TimerClass::HardDeadline, 0).unwrap();
        timers.arm(k, 10, 0, &mut hw).unwrap();
    }
    hw.fatal = Some(key(2));
    assert_eq!(timers.poll(10, 2, &mut hw), Err(Error::Stale));
    assert_eq!(hw.attempts, vec![key(1), key(2)]);
    assert_eq!(hw.completed, vec![key(1)]);
    assert_eq!(timers.complete_fire(key(1), 1), Ok(()));
    assert_eq!(timers.unregister(key(1)), Ok(()));
    assert_eq!(timers.unregister(key(2)), Err(Error::Busy));
    assert_eq!(timers.unregister(key(3)), Err(Error::Busy));
    hw.fatal = None;
    assert_eq!(timers.poll(11, 1, &mut hw), Ok(1));
    assert_eq!(timers.poll(12, 1, &mut hw), Ok(1));
    assert_eq!(hw.completed, vec![key(1), key(3), key(2)]);
    assert_eq!(timers.wakeups, 3);
    assert_eq!(timers.late_ns, 3);
}

#[test]
fn timer_registration_is_bounded_and_keys_are_opaque() {
    let mut timers = Timers::new();
    for id in 1000..1256 {
        timers.register(key(id), TimerClass::Soft, 0).unwrap();
    }
    assert_eq!(
        timers.register(key(1256), TimerClass::Soft, 0),
        Err(Error::Capacity)
    );
    assert_eq!(
        timers.register(key(1000), TimerClass::Soft, 0),
        Err(Error::Exists)
    );
}
const KERNEL_DOMAIN_PLATFORM: &str =
    include_str!("../../../kernel/src/platform/virt/domain_platform.rs");

fn source_function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing source function: {signature}"));
    let body = &source[start..];
    let open = body.find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, ch) in body[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &body[..open + offset + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated source function: {signature}");
}

fn compact_source(source: &str) -> String {
    source.split_whitespace().collect::<Vec<_>>().join(" ")
}

// Source-structure guards for the kernel close_timer wrapper, which is not in
// the default kernel compile graph. They pin the wrapper/model contract but are
// not native evidence.
#[test]
fn kernel_close_timer_wrapper_clears_owner_slot_only_after_model_closed() {
    let close = source_function(KERNEL_DOMAIN_PLATFORM, "pub fn close_timer(key: ObjectKey)");
    let slot = close
        .find("let i = timer_slot(key)?;")
        .expect("wrapper must resolve the owner slot before calling the model");
    let model = close
        .find(".close(key, &mut TimerEvents)?")
        .expect("wrapper must propagate a failed model close");
    let guard = close
        .find("if closed == TimerClose::Closed")
        .expect("wrapper must key owner-slot release on TimerClose::Closed");
    let clear = close
        .find("clear_timer_slot(i)")
        .expect("wrapper must release the owner slot after Closed");
    assert!(slot < model && model < guard && guard < clear);
    assert!(compact_source(close).contains(
        "if closed == TimerClose::Closed { clear_timer_slot(i); refresh_deadline(); publish_view(); }"
    ));
    assert!(compact_source(close).contains(
        "let closed = unsafe { (&mut *core::ptr::addr_of_mut!(TIMERS)).close(key, &mut TimerEvents)? };"
    ));
    assert_eq!(
        close.matches("clear_timer_slot(").count(),
        1,
        "Draining must keep the owner slot until complete_fire retires it"
    );
}

#[test]
fn kernel_timer_poll_retires_owner_slot_only_after_successful_complete_fire() {
    let poll = source_function(KERNEL_DOMAIN_PLATFORM, "pub fn poll(now: u64)");
    let delivery = poll
        .find("delivery_permitted(key, generation)")
        .expect("callbacks must check the model's delivery gate");
    let completed = poll
        .find(".complete_fire(key, generation)")
        .expect("the callback path must report completion to the model");
    let ok = poll
        .find("completed.is_ok()")
        .expect("owner-slot release must require a successful complete_fire");
    let retired = poll
        .find("state(key).is_none()")
        .expect("owner-slot release must observe model retirement");
    let clear = poll
        .find("clear_timer_slot(i)")
        .expect("the poll path must release a retired owner slot");
    assert!(delivery < completed && completed < ok && ok < clear && retired < clear);
    assert!(compact_source(poll).contains(
        "if completed.is_ok() && unsafe { (&*core::ptr::addr_of!(TIMERS)).state(key).is_none() } { clear_timer_slot(i); }"
    ));
    assert_eq!(poll.matches("clear_timer_slot(").count(), 1);
}
struct Send {
    reserved: usize,
    ordinary: Vec<ObjectKey>,
    ready: usize,
}
impl NetworkTx for Send {
    fn reserved(&mut self) -> Result<TxStep, Error> {
        self.reserved += 1;
        Ok(TxStep {
            sent: true,
            still_ready: true,
        })
    }
    fn send_ready(&mut self, key: ObjectKey) -> Result<TxStep, Error> {
        if self.ready == 0 {
            return Ok(TxStep {
                sent: false,
                still_ready: false,
            });
        }
        self.ready -= 1;
        self.ordinary.push(key);
        Ok(TxStep {
            sent: true,
            still_ready: self.ready != 0,
        })
    }
}
#[test]
fn send_batches_preserve_reserved_progress_fairness_and_no_fill_wait() {
    let mut scheduler = NetworkScheduler::new();
    scheduler.register(key(1)).unwrap();
    scheduler.register(key(2)).unwrap();
    scheduler.mark_ready(key(1)).unwrap();
    scheduler.mark_ready(key(2)).unwrap();
    scheduler.install(stamp(1, 0), 8, 0).unwrap();
    let mut send = Send {
        reserved: 0,
        ordinary: vec![],
        ready: 12,
    };
    let round = scheduler.service(1, &mut send).unwrap();
    assert_eq!((round.ordinary, round.reserved), (8, 4));
    assert!(send.ordinary.windows(2).all(|w| w[0] != w[1]));
    assert_eq!(scheduler.install(stamp(1, 0), 16, 1), Err(Error::Conflict));
    let expired = scheduler.service(10_000_000_000, &mut send).unwrap();
    assert_eq!(expired.ordinary, 4);
    scheduler.mark_ready(key(1)).unwrap();
    send.ready = 1;
    assert_eq!(
        scheduler
            .service(10_000_000_001, &mut send)
            .unwrap()
            .ordinary,
        1
    );
}
#[test]
fn ingress_enforces_both_buckets_and_failed_handshakes_do_not_refund() {
    let mut ingress = SecurityIngress::new(0);
    ingress.install(stamp(1, 0), 32, 0).unwrap();
    for _ in 0..4 {
        let t = ingress.begin([1, 2, 3, 4], 0).unwrap();
        ingress.finish(t, false, 0).unwrap();
    }
    assert_eq!(ingress.begin([1, 2, 3, 4], 0), Err(Error::Again));
    assert_eq!(ingress.begin([1, 2, 3, 4], 31_250_000), Err(Error::Again));
    let t = ingress.begin([4, 3, 2, 1], 31_250_000).unwrap();
    ingress.finish(t, true, 31_250_000).unwrap();
    let t = ingress.begin([1, 2, 3, 4], 125_000_000).unwrap();
    ingress.finish(t, true, 125_000_000).unwrap();
    assert_eq!(ingress.counters.failures, 4);
    assert_eq!(
        ingress.install(stamp(2, 125_000_000), 16, 125_000_000),
        Err(Error::Busy)
    );
    assert_eq!(
        ingress.install(stamp(1, 0), 16, 125_000_000),
        Err(Error::Conflict)
    );
    ingress.install(stamp(1, 0), 32, 10_000_000_000).unwrap();
    assert_eq!(ingress.effective_rate(10_000_000_000), Ok(16));
}
#[test]
fn source_capacity_cannot_evict_recent_sources_or_steal_authenticated_recovery_slots() {
    let mut ingress = SecurityIngress::new(0);
    ingress.install(stamp(1, 0), 32, 0).unwrap();
    ingress.authorize_recovery_session(key(90)).unwrap();
    let recovery = ingress.begin_recovery(key(90), 0).unwrap();
    for i in 0..32 {
        let now = if i < 4 { 0 } else { (i - 3) * 31_250_000 };
        let t = ingress.begin([10, 0, 0, i as u8], now).unwrap();
        ingress.finish(t, true, now).unwrap();
    }
    assert_eq!(
        ingress.begin([11, 0, 0, 1], 906_250_000),
        Err(Error::Capacity)
    );
    assert_eq!(ingress.active(), (0, 1));
    let t = ingress.begin([11, 0, 0, 1], 1_000_000_000).unwrap();
    ingress.finish(t, true, 1_000_000_000).unwrap();
    ingress.revoke_recovery_session(key(90)).unwrap();
    ingress.finish(recovery, true, 1_000_000_000).unwrap();
    assert_eq!(
        ingress.begin_recovery(key(90), 1_000_000_000),
        Err(Error::Auth)
    );
}
#[test]
fn wave5_network_sparse_ready_rotation_retains_failed_connection() {
    struct Sparse {
        seen: Vec<ObjectKey>,
        fail: bool,
    }
    impl NetworkTx for Sparse {
        fn reserved(&mut self) -> Result<TxStep, Error> {
            Ok(TxStep::default())
        }
        fn send_ready(&mut self, key: ObjectKey) -> Result<TxStep, Error> {
            self.seen.push(key);
            if self.fail {
                return Err(Error::Io);
            }
            Ok(TxStep {
                sent: true,
                still_ready: false,
            })
        }
    }
    let mut s = NetworkScheduler::new();
    for id in 1..=16 {
        s.register(key(id)).unwrap();
    }
    s.mark_ready(key(2)).unwrap();
    s.mark_ready(key(15)).unwrap();
    let mut backend = Sparse {
        seen: vec![],
        fail: true,
    };
    assert_eq!(s.service(1, &mut backend), Err(Error::Io));
    assert_eq!(s.ready_connections(), 2);
    backend.fail = false;
    assert_eq!(s.service(2, &mut backend).unwrap().ordinary, 2);
    assert_eq!(backend.seen, [key(2), key(15), key(2)]);
    assert_eq!(s.ready_connections(), 0);
    assert_eq!(s.service(3, &mut backend).unwrap().ordinary, 0);
}

#[test]
fn wave5_irq_bucket_matches_wide_reference_at_product_overflow() {
    for (ticks, frequency) in [
        (0, 1),
        (17, 1_000_000),
        (4095, 1_000_000),
        (4096, 1_000_000),
        (u64::MAX / 1_000_000 + 1, u64::MAX),
        (u64::MAX, u64::MAX),
        (u64::MAX, 1),
    ] {
        let histogram = irq_metrics::Histogram::new();
        histogram.record(ticks, frequency);
        let mut snapshot = irq_metrics::Snapshot::new();
        assert!(histogram.snapshot(&mut snapshot));
        let delta = snapshot.since(&irq_metrics::Snapshot::new()).unwrap();
        let us = (u128::from(ticks) * 1_000_000).div_ceil(u128::from(frequency));
        assert_eq!(delta.count, 1);
        assert_eq!(delta.ticks, ticks);
        assert_eq!(delta.p99_us, (us < 4096).then_some(us as u64));
    }
}

#[test]
fn timer_relocated_registration_refuses_old_delivery_and_drain() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(400);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let old = timers.arm(timer, 10, 0, &mut clock).unwrap();
    assert_eq!(timers.poll(10, 1, &mut clock), Ok(1));
    timers.complete_fire(timer, old.arm_generation).unwrap();
    timers.close(timer, &mut clock).unwrap();

    // Another key occupies the old slot before this same key returns.
    timers.register(key(401), TimerClass::Soft, 0).unwrap();
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let new = timers.arm(timer, 20, 10, &mut clock).unwrap();
    assert_eq!(timers.poll(20, 1, &mut clock), Ok(1));
    assert!(!timers.delivery_permitted(timer, old.arm_generation));
    assert!(new.arm_generation > old.arm_generation);
    assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Draining));
    assert_eq!(
        timers.complete_fire(timer, old.arm_generation),
        Err(Error::Stale)
    );
    assert_eq!(timers.state(timer), Some(TimerState::Pending));
    timers.complete_fire(timer, new.arm_generation).unwrap();
    assert_eq!(timers.state(timer), None);
}

#[test]
fn timer_close_after_rearm_must_drain_the_superseded_callback_before_reuse() {
    for cancel in [false, true] {
        let mut timers = Timers::new();
        let mut clock = Clock::default();
        let timer = key(9130);
        timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
        let first = timers.arm(timer, 5, 1, &mut clock).unwrap();
        assert_eq!(timers.poll(5, 1, &mut clock), Ok(1));
        let next = timers.arm(timer, 8, 5, &mut clock).unwrap();
        assert!(!timers.delivery_permitted(timer, first.arm_generation));
        if cancel {
            timers.cancel(timer, &mut clock).unwrap();
            assert_eq!(timers.unregister(timer), Err(Error::Busy));
        } else {
            clock.cancel_fails = true;
            assert_eq!(timers.close(timer, &mut clock), Err(Error::Io));
            assert_eq!(timers.state(timer), Some(TimerState::Armed));
            clock.cancel_fails = false;
        }
        assert_eq!(timers.close(timer, &mut clock), Ok(TimerClose::Draining));
        assert_eq!(timers.state(timer), Some(TimerState::Pending));
        assert_eq!(timers.unregister(timer), Err(Error::Busy));
        assert_eq!(
            timers.complete_fire(timer, next.arm_generation),
            Err(Error::Stale)
        );
        assert_eq!(
            timers.register(timer, TimerClass::Soft, 0),
            Err(Error::Exists)
        );
        assert_eq!(timers.complete_fire(timer, first.arm_generation), Ok(()));
        assert_eq!(timers.registered(), 0);
        timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
        let actual = timers.arm(timer, 10, 5, &mut clock).unwrap();
        assert!(actual.arm_generation > next.arm_generation);
        assert_eq!(
            timers.complete_fire(timer, first.arm_generation),
            Err(Error::Stale)
        );
        assert_eq!(timers.poll(10, 1, &mut clock), Ok(1));
        assert!(timers.delivery_permitted(timer, actual.arm_generation));
    }
}

#[test]
fn timer_due_replacement_waits_for_one_accepted_callback_per_slot() {
    let mut timers = Timers::new();
    let mut clock = Clock::default();
    let timer = key(9131);
    timers.register(timer, TimerClass::HardDeadline, 0).unwrap();
    let first = timers.arm(timer, 5, 1, &mut clock).unwrap();
    assert_eq!(timers.poll(5, 1, &mut clock), Ok(1));
    let next = timers.arm(timer, 6, 5, &mut clock).unwrap();
    assert_eq!(timers.poll(6, 1, &mut clock), Ok(0));
    assert_eq!(
        timers.complete_fire(timer, first.arm_generation),
        Err(Error::Stale)
    );
    assert_eq!(timers.poll(7, 1, &mut clock), Ok(1));
    assert_eq!(
        clock.fired_generations,
        vec![first.arm_generation, next.arm_generation]
    );
}

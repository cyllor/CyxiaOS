"""Exercise the native scheduler gate/settlement with real D01 accounting.

Only architectural events, terminal entry and clocks are host seams. The gate,
waiter registration, worker settlement closure and Scheduler are actual source.
These tests prove ordering and accounting, not native wait/IRQ execution time.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source


BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"


def source_program():
    business = BUSINESS.read_text()
    native = "\n".join((
        *(declaration(business, name) for name in
          ("BUSINESS_CORES", "BUSINESS_FAULT", "SCHEDULER_HELD", "SCHEDULER_WAITING")),
        declaration(business, "SCHEDULER_GATE", "static"),
        "static mut SCHEDULER: Scheduler = Scheduler::new();",
    ))
    # Generic item signatures include their type parameter before the opening
    # parenthesis. Only visibility changes for this standalone module.
    native += "\n" + "\n".join(block(business, signature) for signature in (
        "pub(super) fn try_scheduler<T>", "fn access_scheduler<T>", "fn release_scheduler(",
        "fn scheduler_terminal_check(", "fn settle_scheduler<T>",
    ))
    native = native.replace("pub(super)", "pub")
    marker = "let (settled, _cost, _finished_ns) = settle_scheduler"
    closure = block(business[business.index(marker):], "|scheduler| {")
    return (HARNESS.replace("// ACTUAL_SCHEDULER", scheduler_source())
            .replace("// ACTUAL_GATE", native)
            .replace("// ACTUAL_WORKER_SETTLEMENT", closure))


HARNESS = r'''
#![allow(dead_code)]
// ACTUAL_SCHEDULER
use domains::{Error,ObjectKey,tasks::{Scheduler,ThreadSpec,CpuLayout,RunState,Dispatch}};
use core::ptr::{addr_of,addr_of_mut};
use std::cell::Cell;
use std::sync::{Condvar,Mutex};
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
use std::time::{Duration,Instant};

// Atomic operations retain their real semantics; hooks arrange a competing
// owner's release/terminal publication at the registration boundary.
struct AtomicU8(std::sync::atomic::AtomicU8);
impl AtomicU8 {
    const fn new(v:u8)->Self {Self(std::sync::atomic::AtomicU8::new(v))}
    fn load(&self,o:Ordering)->u8 {
        let value=self.0.load(o);
        if RELEASE_ON_LOAD.swap(false,Ordering::AcqRel) {release_scheduler();}
        value
    }
    fn store(&self,v:u8,o:Ordering) {self.0.store(v,o)}
    fn compare_exchange(&self,a:u8,b:u8,s:Ordering,f:Ordering)->Result<u8,u8> {
        self.0.compare_exchange(a,b,s,f)
    }
    fn swap(&self,v:u8,o:Ordering)->u8 {self.0.swap(v,o)}
    fn fetch_and(&self,v:u8,o:Ordering)->u8 {self.0.fetch_and(v,o)}
    fn fetch_update<F>(&self,s:Ordering,f:Ordering,update:F)->Result<u8,u8>
    where F:FnMut(u8)->Option<u8> {
        let hook=HOOK.swap(0,Ordering::AcqRel);
        if hook==1 {release_scheduler();}
        if hook==2 {terminal_publication();}
        let old=self.0.fetch_update(s,f,update);
        if old.is_ok() {REGISTRATIONS.fetch_add(1,Ordering::Relaxed);}
        if hook==3 {terminal_publication();}
        if hook==4 {CPU_NOW.store(WAIT_CPU.load(Ordering::Relaxed),Ordering::Relaxed);release_scheduler();}
        if hook==5 {RELEASE_ON_LOAD.store(true,Ordering::Release);}
        old
    }
}
static HOOK:std::sync::atomic::AtomicU8=std::sync::atomic::AtomicU8::new(0);
static CLOSED:AtomicBool=AtomicBool::new(false);
static STOP_ATTEMPTS:AtomicU64=AtomicU64::new(0);
static ACKS:AtomicU64=AtomicU64::new(0);
static CALLS:AtomicU64=AtomicU64::new(0);
static CPU_NOW:AtomicU64=AtomicU64::new(0);
static WAIT_CPU:AtomicU64=AtomicU64::new(0);
static WALL_NOW:AtomicU64=AtomicU64::new(1);
static BARGE_ON_SIGNAL:AtomicBool=AtomicBool::new(false);
static BARGED:AtomicBool=AtomicBool::new(false);
static RELEASE_ON_LOAD:AtomicBool=AtomicBool::new(false);
static REGISTRATIONS:AtomicU64=AtomicU64::new(0);
static SPURIOUS_WAKES:AtomicU64=AtomicU64::new(0);
thread_local! {static CPU:Cell<usize>=const{Cell::new(0)};}
struct Events {pending:u64,sleeping:u64,waits:u64,signals:u64}
static EVENTS:Mutex<Events>=Mutex::new(Events{pending:0,sleeping:0,waits:0,signals:0});
static WAKE:Condvar=Condvar::new();
fn signal_scheduler_event() {
    let mut events=EVENTS.lock().unwrap();
    // The registered waiter cannot resume while this event seam is held.
    // Arrange a fresh ordinary contender at the real release boundary.
    if BARGE_ON_SIGNAL.swap(false,Ordering::AcqRel) {
        BARGED.store(try_scheduler(|_|()).is_some(),Ordering::Release);
    }
    events.pending|=0xff;events.signals+=1;WAKE.notify_all();
}
fn wait_scheduler_event() {
    let bit=1<<CPU.get();let mut events=EVENTS.lock().unwrap();
    events.waits+=1;
    if SPURIOUS_WAKES.fetch_update(Ordering::AcqRel,Ordering::Relaxed,|n|n.checked_sub(1)).is_ok() {
        return;
    }
    events.sleeping|=bit;WAKE.notify_all();
    let (mut events,timeout)=WAKE.wait_timeout_while(events,Duration::from_secs(3),
        |events|events.pending&bit==0).unwrap();
    assert!(!timeout.timed_out(),"lost scheduler/terminal wake");
    events.pending&=!bit;events.sleeping&=!bit;
}
fn terminal_publication() {
    CLOSED.store(true,Ordering::Release);
    signal_scheduler_event(); // a wake hint; deliberately no remote ACK
}
mod cpu {pub fn exception_admission_closed()->bool {super::CLOSED.load(super::Ordering::Acquire)}}
mod timer {pub fn cpu_elapsed_ns(start:u64)->u64 {super::CPU_NOW.load(super::Ordering::Relaxed)-start}}
fn now_ns()->u64 {WALL_NOW.load(Ordering::Relaxed)}
fn fatal(reason:u64)->! {
    assert_eq!(reason,BUSINESS_FAULT);STOP_ATTEMPTS.fetch_add(1,Ordering::Relaxed);
    panic!("existing terminal trampoline");
}
// ACTUAL_GATE
fn fixture() {
    SCHEDULER_GATE.store(0,Ordering::Relaxed);HOOK.store(0,Ordering::Relaxed);
    CLOSED.store(false,Ordering::Relaxed);STOP_ATTEMPTS.store(0,Ordering::Relaxed);
    ACKS.store(0,Ordering::Relaxed);CALLS.store(0,Ordering::Relaxed);
    CPU_NOW.store(0,Ordering::Relaxed);WAIT_CPU.store(0,Ordering::Relaxed);
    WALL_NOW.store(1,Ordering::Relaxed);CPU.set(0);
    BARGE_ON_SIGNAL.store(false,Ordering::Relaxed);BARGED.store(false,Ordering::Relaxed);
    RELEASE_ON_LOAD.store(false,Ordering::Relaxed);REGISTRATIONS.store(0,Ordering::Relaxed);
    SPURIOUS_WAKES.store(0,Ordering::Relaxed);
    *EVENTS.lock().unwrap()=Events{pending:0,sleeping:0,waits:0,signals:0};
    unsafe {addr_of_mut!(SCHEDULER).write(Scheduler::new());}
}
fn once(_: &mut Scheduler)->u64 {CALLS.fetch_add(1,Ordering::Relaxed);73}
fn await_sleeping(mask:u64) {
    let until=Instant::now()+Duration::from_secs(3);
    while EVENTS.lock().unwrap().sleeping&mask!=mask {
        assert!(Instant::now()<until,"waiter never registered");std::thread::yield_now();
    }
}
fn grant()->Dispatch {
    let group=ObjectKey{id:900,generation:7};let task=ObjectKey{id:258,generation:7};
    let layout=CpuLayout{business_mask:14,healthy_mask:15,generation:7};
    try_scheduler(|s| {
        s.register_group(group).unwrap();
        s.admit(ThreadSpec{key:task,group,cpu:2,allowed_mask:4,minimum_ns:0,budget_ns:20_000_000},layout,1).unwrap();
        s.dispatch(2,layout,1,2_000_000).unwrap().unwrap()
    }).unwrap()
}
fn actual_worker_settlement(dispatch:Dispatch,started:u64)->(Result<(),Error>,u64,u64) {
    let next=RunState::Runnable;let entered=false;let failed=false;
    settle_scheduler(// ACTUAL_WORKER_SETTLEMENT
    )
}

#[test] fn uncontended_settlement_has_no_waiter_registration() {
    fixture();
    assert_eq!(settle_scheduler(once),73);assert_eq!(CALLS.load(Ordering::Relaxed),1);
    assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),0);
    assert_eq!(REGISTRATIONS.load(Ordering::Relaxed),0);
}
#[test] fn release_before_waiter_registration_retries_without_sleeping() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);HOOK.store(1,Ordering::Release);
    assert_eq!(settle_scheduler(once),73);assert_eq!(EVENTS.lock().unwrap().waits,0);
    assert_eq!(CALLS.load(Ordering::Relaxed),1);
}
#[test] fn release_after_registration_is_acquired_without_sleeping() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);HOOK.store(4,Ordering::Release);
    assert_eq!(settle_scheduler(once),73);assert_eq!(EVENTS.lock().unwrap().waits,0);
    assert_eq!(CALLS.load(Ordering::Relaxed),1);assert_eq!(REGISTRATIONS.load(Ordering::Relaxed),1);
}
#[test] fn release_after_held_observation_before_wfe_leaves_a_sticky_event() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);HOOK.store(5,Ordering::Release);
    assert_eq!(settle_scheduler(once),73);assert_eq!(EVENTS.lock().unwrap().waits,1);
    assert_eq!(CALLS.load(Ordering::Relaxed),1);
}
#[test] fn release_after_wfe_wakes_the_exact_pending_closure_once() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    let worker=std::thread::spawn(||{CPU.set(1);settle_scheduler(once)});
    await_sleeping(2);release_scheduler();assert_eq!(worker.join().unwrap(),73);
    assert_eq!(CALLS.load(Ordering::Relaxed),1);
}
#[test] fn multiple_waiters_all_finish_without_replaying_a_closure() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    let workers:Vec<_>=(1..=3).map(|cpu|std::thread::spawn(move ||{CPU.set(cpu);settle_scheduler(once)})).collect();
    await_sleeping(14);release_scheduler();
    for worker in workers {assert_eq!(worker.join().unwrap(),73);}
    assert_eq!(CALLS.load(Ordering::Relaxed),3);assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),0);
    assert_eq!(REGISTRATIONS.load(Ordering::Relaxed),3);
}
#[test] fn ordinary_acquisition_cannot_barge_before_a_registered_settlement() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    let worker=std::thread::spawn(||{CPU.set(1);settle_scheduler(once)});
    await_sleeping(2);BARGE_ON_SIGNAL.store(true,Ordering::Release);
    release_scheduler();assert_eq!(worker.join().unwrap(),73);
    assert!(!BARGED.load(Ordering::Acquire),"new dispatch stole a registered settlement's released gate");
    assert_eq!(CALLS.load(Ordering::Relaxed),1);
}
#[test] fn retries_keep_one_registration_and_ordinary_access_waits_for_all_settlements() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    SPURIOUS_WAKES.store(3,Ordering::Release);
    let worker=std::thread::spawn(||{CPU.set(1);settle_scheduler(once)});
    await_sleeping(2);
    assert_eq!(REGISTRATIONS.load(Ordering::Acquire),1);
    assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),SCHEDULER_HELD+SCHEDULER_WAITING);
    assert_eq!(try_scheduler(once),None);
    release_scheduler();assert_eq!(worker.join().unwrap(),73);
    assert_eq!(EVENTS.lock().unwrap().waits,4);assert_eq!(CALLS.load(Ordering::Relaxed),1);
    assert_eq!(try_scheduler(|_|()),Some(()));
}
#[test] fn impossible_waiter_capacity_fails_without_wrapping_or_releasing_obligations() {
    fixture();let dispatch=grant();
    for value in [SCHEDULER_HELD+BUSINESS_CORES as u8*SCHEDULER_WAITING,u8::MAX] {
        SCHEDULER_GATE.store(value,Ordering::Release);
        assert!(std::panic::catch_unwind(||settle_scheduler(once)).is_err());
        assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire),value);
        assert_eq!(unsafe{(&*addr_of!(SCHEDULER)).active(2)},Some(dispatch));
    }
    assert_eq!(CALLS.load(Ordering::Relaxed),0);assert_eq!(REGISTRATIONS.load(Ordering::Relaxed),0);
}
#[test] fn terminal_before_registration_preserves_the_grant_without_an_ack() {
    fixture();let dispatch=grant();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    HOOK.store(2,Ordering::Release);
    assert!(std::panic::catch_unwind(||settle_scheduler(once)).is_err());
    assert_eq!(CALLS.load(Ordering::Relaxed),0);assert_eq!(ACKS.load(Ordering::Relaxed),0);
    assert_eq!(STOP_ATTEMPTS.load(Ordering::Relaxed),1);
    assert_eq!(unsafe{(&*addr_of!(SCHEDULER)).active(2)},Some(dispatch));
    assert_eq!(EVENTS.lock().unwrap().waits,0);
}
#[test] fn terminal_after_registration_is_checked_before_sleeping() {
    fixture();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);HOOK.store(3,Ordering::Release);
    assert!(std::panic::catch_unwind(||settle_scheduler(once)).is_err());
    assert_eq!(STOP_ATTEMPTS.load(Ordering::Relaxed),1);assert_eq!(CALLS.load(Ordering::Relaxed),0);
    assert_eq!(ACKS.load(Ordering::Relaxed),0);assert_eq!(EVENTS.lock().unwrap().waits,0);
}
#[test] fn terminal_wakes_an_already_sleeping_waiter_without_unlocking_or_settling() {
    fixture();let dispatch=grant();SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);
    let worker=std::thread::spawn(||{CPU.set(1);std::panic::catch_unwind(||settle_scheduler(once)).is_err()});
    await_sleeping(2);terminal_publication();assert!(worker.join().unwrap());
    assert_eq!(CALLS.load(Ordering::Relaxed),0);assert_eq!(ACKS.load(Ordering::Relaxed),0);
    assert_eq!(SCHEDULER_GATE.load(Ordering::Acquire)&SCHEDULER_HELD,SCHEDULER_HELD);
    assert_eq!(unsafe{(&*addr_of!(SCHEDULER)).active(2)},Some(dispatch));
}
#[test] fn actual_worker_charges_wait_cost_from_the_original_cpu_sample() {
    fixture();let dispatch=grant();let started=10_000;
    CPU_NOW.store(started+5_795,Ordering::Relaxed);WAIT_CPU.store(started+30_795,Ordering::Relaxed);
    WALL_NOW.store(10_000_001,Ordering::Relaxed);
    SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);HOOK.store(4,Ordering::Release);
    assert_eq!(actual_worker_settlement(dispatch,started),(Ok(()),30_795,10_000_001));
    assert_eq!(try_scheduler(|s|s.active(2)),Some(None));
}
#[test] fn r3_actual_overrun_still_fails_and_quarantines_the_real_scheduler() {
    fixture();let dispatch=grant();let started=10_000;
    CPU_NOW.store(started+5_795,Ordering::Relaxed);WAIT_CPU.store(started+4_193_665,Ordering::Relaxed);
    WALL_NOW.store(10_000_001,Ordering::Relaxed);
    SCHEDULER_GATE.store(SCHEDULER_HELD,Ordering::Release);HOOK.store(4,Ordering::Release);
    assert_eq!(actual_worker_settlement(dispatch,started),(Err(Error::Budget),4_193_665,10_000_001));
    assert_eq!(try_scheduler(|s|(s.active(2),s.quarantine_mask())),Some((None,4)));
}
'''


class SignedSchedulerSettlementTests(unittest.TestCase):
    def test_actual_gate_races_and_original_d01_accounting(self):
        with tempfile.TemporaryDirectory(prefix="cyx-settlement-") as folder:
            folder = Path(folder)
            source, binary = folder / "settlement.rs", folder / "settlement"
            source.write_text(source_program())
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                                    "--test", str(source), "-o", str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=20)
            print(ran.stdout + ran.stderr, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)

    def test_native_wait_stays_masked_and_terminal_wake_is_only_a_hint(self):
        business = BUSINESS.read_text()
        wait = block(business, "fn wait_scheduler_event(")
        self.assertIn('asm!("wfe"', wait)
        self.assertNotIn("enable_irqs", wait)
        self.assertNotIn("timer::", wait)
        self.assertNotIn("daifclr", wait)
        self.assertIn('"dsb ishst", "sev"', block(business, "fn signal_scheduler_event("))
        settle = block(business, "fn settle_scheduler<T>")
        self.assertIn("scheduler_terminal_check();\n            wait_scheduler_event();\n            scheduler_terminal_check();", settle)
        vectors = (ROOT / "crates/arch-aarch64/src/vectors.S").read_text()
        terminal = vectors[vectors.index("exception_emergency_with_reason:"):
                           vectors.index("exception_unregistered:")]
        self.assertLess(terminal.index("stlr x4, [x5]"), terminal.index(" dsb ishst\n sev"))
        self.assertLess(terminal.index(" dsb ishst\n sev"), terminal.index(" b exception_quiescent_stop"))


if __name__ == "__main__":
    unittest.main()

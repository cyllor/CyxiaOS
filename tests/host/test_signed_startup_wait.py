"""Execute the real signed resident wait against a bounded timer/IRQ model.

The hardware facade checks ownership and delivery order. It is not a native
timing oracle; the existing PMU ledger and guest checks retain that authority.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
RESIDENT = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"


def function(source, signature):
    start = source.index(signature)
    body = source.index("{", start)
    depth, end = 1, body + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def default_control_authorization(control, *, both_profiles=False):
    """Use the real placement predicate with a thread-local hardware slot."""
    multi = ('any(feature = "unified-cpu-pool", all(feature = "v040-role-handoff", '
             'cyxia_business_package, cyxia_startup_catalog))')
    default_gate = f'#[cfg(not({multi}))]\nfn control_cpu_admitted('
    unified_gate = f'#[cfg({multi})]\nfn control_cpu_admitted('
    placement = (function(control, unified_gate) + "\n" + function(control, default_gate)
                 if both_profiles else
                 function(control[control.index(default_gate):], "fn control_cpu_admitted("))
    return "\n".join((
        """
        mod cpu {
            std::thread_local! {
                pub static SLOT: std::cell::Cell<Option<usize>> =
                    const { std::cell::Cell::new(Some(super::CONTROL_CPU)) };
            }
            pub fn registered_slot() -> Option<usize> { SLOT.get() }
        }
        """,
        function(control, "const fn service_rights("),
        placement,
        function(control, "pub(super) fn authorized("),
    ))


def model_mask(wait):
    masked = r'core::arch::asm!\(\s*"msr daifset, #2",\s*"isb",\s*options\(nomem, nostack, preserves_flags\),?\s*\);'
    wait, count = re.subn(masked, "host::mask_irqs();", wait)
    if count != 1:
        raise AssertionError("the actual wait must restore one IRQ mask")
    return wait


def wait_source():
    wait = model_mask(function(RESIDENT.read_text(), "fn wait_until("))
    # Execute the pre-fix implementation too, so its failure is behavioral
    # (an unnecessary timer IRQ), rather than an incompatible test signature.
    if "mut observe:" in wait:
        call = r"""
        let mut count = 0;
        let result = wait_until(deadline, quiescent, &mut probe, |i, wall, _| {
            assert_eq!(i, count);
            host::with(|s| {
                assert!(s.armed && s.masked);
                assert_eq!(s.now, wall);
                assert_eq!(s.events.last(), Some(if i == 0 { &"arm" } else { &"wfi" }));
            });
            count += 1;
        });
        let bracketed = quiescent || cfg!(cyxia_business_realtime) && deadline >= WINDOW_NS;
        assert_eq!(count, if bracketed && result == Ok(true) { 2 } else { 0 });
        result
        """
    elif "quiescent_boot: bool" in wait:
        call = "wait_until(deadline, quiescent, &mut probe)"
    else:
        call = "wait_until(deadline, &mut probe)"
    return wait, call


def secondary_source():
    business = RESIDENT.with_name("signed_business.rs").read_text()
    worker = function(business, "pub(crate) fn worker(")
    zero_epoch = re.search(r"0 => (sleep_until\(.*\)),", worker)[1]
    rt = (RESIDENT.parent / "signed_business/realtime.rs").read_text()
    settlement = RESIDENT.parent / "signed_business/settlement.rs"
    adapter = settlement.read_text()
    sleep = model_mask(function(business, "fn sleep_until("))
    sleep = sleep.replace('core::arch::asm!("wfe", options(nostack, preserves_flags))',
                          'host::wait_event()')
    return "\n".join((
        sleep,
        f'#[path = "{settlement.with_suffix("") / "mailbox.rs"}"] mod mailbox;',
        "pub(super) mod settlement { use super::mailbox::{Key, Mailbox};",
        "    static MAILBOXES: [Mailbox<u64, u64>; 2] = [const {Mailbox::new()}; 2];",
        function(adapter, "pub(super) fn slot_occupied("),
        function(adapter, "pub(super) fn receipt_ready("),
        "    pub fn publish() { MAILBOXES[1].publish(Key { generation: 7, sequence: 1 }, 2).unwrap(); }",
        "    pub fn apply() -> super::mailbox::Applied<'static, u64, u64> {",
        "        MAILBOXES[1].claim().unwrap().applied(3)",
        "    }",
        "    pub fn complete() { apply().complete().unwrap(); }",
        "    pub fn take() -> Option<u64> { MAILBOXES[1].take() }",
        "}",
        function(business, "pub(crate) fn idle_timer_period("),
        function(business, "fn poll_later("),
        "mod realtime { use std::sync::atomic::{AtomicU64, Ordering};",
        "    pub(super) static NEXT_EVENT: [AtomicU64; 2] = [const {AtomicU64::new(u64::MAX)}; 2];",
        function(rt, "pub(super) fn idle_until("),
        "}",
        *re.findall(r"const (?:STARTUP_)?POLL_NS: u64 = [\d_]+;", business),
        "fn secondary_wait(startup: bool) {",
        "    host::with(|s| s.secondary = true);",
        f"    if startup {{ {zero_epoch}; }} else {{ poll_later(); }}",
        "}",
    ))


# Both this model and the scratch read harness exercise the same RT wait.
WINDOW = next(line for line in (ROOT / "crates/contracts/src/resource.rs").read_text().splitlines()
              if line.startswith("pub const CPU_ACCOUNTING_WINDOW_NS:"))

HARNESS = r'''
#![allow(dead_code, unused_unsafe, unused_variables)]
use std::sync::atomic::{AtomicU64, Ordering};
static IRQS: [AtomicU64; 1] = [AtomicU64::new(0)];
mod host {
    use std::cell::RefCell;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Wake { Timer, Sgi, SgiBeforeWfi, TimerAndSgi, Spurious, SoftwareTimer }
    #[derive(Debug)]
    pub struct State {
        pub now: u64, pub deadline: u64, pub armed: bool, pub masked: bool,
        pub level: bool, pub sgi: bool, pub software_timer: bool,
        pub timer_irqs: u64, pub sgi_irqs: u64, pub waits: u64,
        pub wake: Wake, pub events: Vec<&'static str>, pub secondary: bool, pub rearms: u64,
    }
    impl State {
        fn new(wake: Wake) -> Self {
            Self { now: 10, deadline: 0, armed: false, masked: true,
                level: false, sgi: false, software_timer: false,
                timer_irqs: 0, sgi_irqs: 0, waits: 0, wake, events: Vec::new(),
                secondary: false, rearms: 0 }
        }
        fn deliver(&mut self) {
            if self.masked { return; }
            if self.sgi {
                self.events.push("sgi"); self.sgi = false; self.sgi_irqs += 1;
            }
            if self.level || self.software_timer {
                self.events.push("timer_irq"); self.timer_irqs += 1;
                self.level = false; self.software_timer = false;
                // CPU0 always rearms. A secondary only rearms an active idle owner.
                let period = if self.secondary { super::production::idle_timer_period(1) }
                    else { super::IRQS[0].fetch_add(1, super::Ordering::Relaxed); Some(1) };
                self.armed = period.is_some();
                if let Some(period) = period {
                    self.rearms += 1; self.deadline = self.now + period;
                }
            }
        }
    }
    thread_local! { static STATE: RefCell<State> = RefCell::new(State::new(Wake::Timer)); }
    pub fn with<R>(f: impl FnOnce(&mut State) -> R) -> R { STATE.with(|s| f(&mut s.borrow_mut())) }
    pub fn reset(wake: Wake) {
        with(|s| *s = State::new(wake));
        super::IRQS[0].store(0, super::Ordering::Relaxed);
    }
    pub fn mask_irqs() { with(|s| { s.events.push("mask"); s.masked = true; }); }
    pub fn idle() {
        with(|s| {
            assert!(s.armed, "WFI requires this caller's armed timer");
            s.events.push("wfi"); s.waits += 1;
            match s.wake {
                Wake::Timer => { s.now = s.deadline; s.level = true; }
                Wake::Sgi => { s.now = s.deadline - 1; s.sgi = true; }
                Wake::SgiBeforeWfi => {
                    assert!(s.sgi && s.masked, "publication IRQ consumed before WFI");
                }
                Wake::TimerAndSgi => { s.now = s.deadline; s.level = true; s.sgi = true; }
                Wake::Spurious => { s.now += 1; }
                Wake::SoftwareTimer => { s.now = s.deadline; s.level = true; s.software_timer = true; }
            }
            s.deliver();
        });
    }
    thread_local! { pub static COMPLETE_ON: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    pub fn wait_event() {
        with(|s| {
            assert!(s.armed && !s.masked, "WFE needs the worker timer and enabled IRQs");
            s.events.push("wfe");
            let pass = s.events.iter().filter(|e| **e == "wfe").count();
            assert!(pass <= 2, "unrelated events cannot cause spinning");
            if COMPLETE_ON.get() == pass {
                super::production::settlement::complete();
            } else if COMPLETE_ON.get() == usize::MAX {
                s.now = s.deadline;
                s.level = true;
                s.deliver();
            }
        });
    }
    pub fn enable_irqs() { with(|s| { s.events.push("enable"); s.masked = false; s.deliver(); }); }
}
mod production {
    use super::{IRQS, Ordering, host};
    use std::sync::atomic::AtomicBool;
    static IDLE_ARMED: [AtomicBool; 1] = [AtomicBool::new(false)];
    const BUSINESS_CORES: usize = 1;
    // ACTUAL_UNIFIED_SLOTS
    // ACCOUNTING_WINDOW
    const BUSINESS_FAULT: u64 = 0;
    fn fatal(_: u64) -> ! { panic!("unexpected worker fault") }
    #[derive(Debug, PartialEq, Eq)] enum Error { Clock }
    mod timer {
        use super::host;
        std::thread_local! { pub static HZ: std::cell::Cell<u64> = const { std::cell::Cell::new(1_000_000_000) }; }
        pub fn frequency() -> u64 { HZ.get() }
        pub fn ticks() -> u64 { host::with(|s| s.now) }
        pub fn cpu_ticks() -> u64 { 0 }
        pub unsafe fn arm(deadline: u64) {
            host::with(|s| {
                assert!(s.masked); s.events.push("arm"); s.armed = true; s.deadline = deadline;
                if s.wake == host::Wake::SgiBeforeWfi { s.sgi = true; }
            });
        }
        pub unsafe fn enable_irqs() { host::enable_irqs(); }
        pub fn idle() { host::idle(); }
    }
    mod cpu {
        use super::host;
        pub fn slot() -> usize { 1 }
        pub fn registered_slot() -> Option<usize> { Some(slot()) }
        pub unsafe fn disable_timer() {
            host::with(|s| { assert!(s.masked); s.events.push("disable"); s.armed = false; s.level = false; });
        }
    }
    mod budget_trace {
        pub struct WaitProbe;
        impl WaitProbe { pub fn phase(&mut self, _: usize, _: u64, _: u64, _: u64) {} }
    }
    fn now_ns() -> u64 { timer::ticks() }
    // ACTUAL_SECONDARY
    // ACTUAL_WAIT
    fn run(deadline: u64, quiescent: bool) -> Result<bool, Error> {
    let mut probe = budget_trace::WaitProbe;
        // ACTUAL_CALL
    }
    #[test]
    fn resident_invalid_clock_is_not_an_elapsed_deadline() {
        for quiescent in [false, true] {
            for (deadline, frequency) in [(0, 0), (100, 0), (u64::MAX, u64::MAX)] {
                host::reset(host::Wake::Timer);
                timer::HZ.set(frequency);
                assert_eq!(run(deadline, quiescent), Err(Error::Clock));
                host::with(|s| {
                    assert!(s.events.is_empty() && s.masked && !s.armed);
                    assert_eq!((s.waits, s.timer_irqs, s.sgi_irqs), (0, 0, 0));
                });
            }
        }
        timer::HZ.set(1_000_000_000);
    }
    #[test]
    fn secondary_invalid_clock_faults_before_arming_or_unmasking() {
        for before_publication in [false, true] {
            for (deadline, frequency) in [(100, 0), (u64::MAX, u64::MAX)] {
                host::reset(host::Wake::Timer);
                host::with(|s| s.secondary = true);
                timer::HZ.set(frequency);
                let fault = std::panic::catch_unwind(|| sleep_until(deadline, before_publication));
                assert_eq!(fault.unwrap_err().downcast_ref::<&str>(), Some(&"unexpected worker fault"));
                host::with(|s| {
                    assert!(s.events.is_empty() && s.masked && !s.armed);
                    assert_eq!((s.waits, s.timer_irqs, s.sgi_irqs), (0, 0, 0));
                });
                assert!(!IDLE_ARMED[0].load(Ordering::Relaxed));
            }
        }
        timer::HZ.set(1_000_000_000);
    }
    #[test]
    fn resident_deadline_uses_real_upward_rounding() {
        for quiescent in [false, true] {
            host::reset(host::Wake::Timer);
            timer::HZ.set(1_000_000_000);
            assert_eq!(run(0, quiescent), Ok(false));
            host::with(|s| assert!(s.events.is_empty() && s.masked && !s.armed));
            host::reset(host::Wake::Timer);
            timer::HZ.set(62_500_000);
            assert_eq!(run(177, quiescent), Ok(true));
            host::with(|s| {
                assert_eq!((s.now, s.waits, s.timer_irqs), (12, 1, u64::from(!quiescent)));
                assert!(s.masked && !s.armed);
                assert_eq!(&s.events[..2], &["arm", "wfi"]);
            });
        }
        timer::HZ.set(1_000_000_000);
    }
    #[test]
    fn secondary_deadline_uses_real_upward_rounding() {
        host::reset(host::Wake::Timer);
        host::with(|s| s.secondary = true);
        timer::HZ.set(62_500_000);
        sleep_until(177, true);
        host::with(|s| {
            assert_eq!((s.now, s.deadline, s.waits, s.timer_irqs), (12, 12, 1, 0));
            assert!(s.masked && !s.armed);
            assert_eq!(s.events, ["arm", "wfi", "disable", "enable", "mask", "disable"]);
        });
        timer::HZ.set(1_000_000_000);
    }
    #[test]
    fn quiescent_timer_wakeup_does_not_execute_an_irq() {
        host::reset(host::Wake::Timer);
        assert_eq!(run(100, true), Ok(true));
        host::with(|s| {
            assert_eq!(s.timer_irqs, 0, "quiescent boot paid an unnecessary timer IRQ");
            assert_eq!(s.waits, 1); assert!(!s.armed && s.masked);
            assert_eq!(s.events, ["arm", "wfi", "disable", "enable", "mask", "disable"]);
        });
    }
    #[test]
    fn runtime_keeps_the_interrupt_driven_wait() {
        host::reset(host::Wake::Timer);
        assert_eq!(run(100, false), Ok(true));
        host::with(|s| {
            assert_eq!(s.timer_irqs, 1); assert!(!s.armed && s.masked);
            assert_eq!(s.events, ["arm", "wfi", "enable", "timer_irq", "mask", "disable"]);
        });
    }
    #[test]
    fn runtime_cannot_consume_a_settlement_notification_before_wfi() {
        for (wake, timers) in [(host::Wake::SgiBeforeWfi, 0), (host::Wake::Sgi, 0),
                               (host::Wake::TimerAndSgi, 1)] {
            host::reset(wake);
            assert_eq!(run(100, false), Ok(true));
            host::with(|s| {
                assert_eq!((s.waits, s.sgi_irqs, s.timer_irqs), (1, 1, timers));
                assert!(s.masked && !s.armed && !s.sgi);
                if timers == 0 { assert!(s.now < 100); }
            });
        }
    }
    #[test]
    fn rt_window_wait_observes_both_masked_edges_and_still_delivers_irqs() {
        for (wake, sgis, timers) in [(host::Wake::Timer, 0, 1), (host::Wake::SgiBeforeWfi, 1, 0),
                                     (host::Wake::Sgi, 1, 0), (host::Wake::TimerAndSgi, 1, 1)] {
            host::reset(wake);
            assert_eq!(run(WINDOW_NS, false), Ok(true));
            host::with(|s| {
                assert_eq!((s.waits, s.sgi_irqs, s.timer_irqs), (1, sgis, timers));
                assert_eq!(&s.events[..3], &["arm", "wfi", "enable"]);
                assert!(s.masked && !s.armed && !s.sgi);
            });
        }
    }
    #[test]
    fn quiescent_wait_delivers_pending_sgi_even_at_the_timer_boundary() {
        for wake in [host::Wake::Sgi, host::Wake::TimerAndSgi] {
            host::reset(wake);
            assert_eq!(run(100, true), Ok(true));
            host::with(|s| {
                assert_eq!(s.sgi_irqs, 1); assert!(!s.sgi);
                assert_eq!(s.timer_irqs, 0); assert_eq!(s.waits, 1);
                assert!(!s.armed && s.masked);
            });
        }
    }
    #[test]
    fn a_software_pending_timer_still_uses_the_normal_handler() {
        host::reset(host::Wake::SoftwareTimer);
        assert_eq!(run(100, true), Ok(true));
        host::with(|s| {
            assert_eq!(s.timer_irqs, 1); assert!(!s.software_timer);
            assert!(!s.armed && s.masked, "handler rearm leaked into the next grant");
        });
    }
    #[test]
    fn spurious_wakeup_returns_for_the_existing_budget_sample() {
        host::reset(host::Wake::Spurious);
        assert_eq!(run(100, true), Ok(true));
        host::with(|s| {
            assert_eq!(s.now, 11); assert_eq!(s.waits, 1); assert_eq!(s.timer_irqs, 0);
            assert!(!s.armed && s.masked);
        });
    }
    #[test]
    fn elapsed_deadline_does_not_arm_or_unmask() {
        for quiescent in [false, true] {
            host::reset(host::Wake::Timer);
            assert_eq!(run(10, quiescent), Ok(false));
            host::with(|s| { assert!(s.events.is_empty()); assert!(s.masked && !s.armed); });
        }
    }
    #[test]
    fn unpublished_secondary_avoids_the_timer_irq_and_preserves_other_wakes() {
        for (wake, sgis, timers) in [(host::Wake::Timer, 0, 0), (host::Wake::Sgi, 1, 0),
            (host::Wake::SgiBeforeWfi, 1, 0), (host::Wake::TimerAndSgi, 1, 0),
            (host::Wake::Spurious, 0, 0),
            (host::Wake::SoftwareTimer, 0, 1)] {
            host::reset(wake);
            secondary_wait(true);
            host::with(|s| {
                assert_eq!((s.timer_irqs, s.sgi_irqs, s.rearms), (timers, sgis, 0), "{wake:?}");
                assert_eq!((s.waits, s.deadline), (1, 10 + 100_000_000));
                assert!(s.masked && !s.armed && !s.sgi && !s.software_timer);
                assert_eq!(idle_timer_period(1), None);
            });
        }
    }
    #[test]
    fn published_secondary_keeps_its_interrupt_and_periodic_fallback() {
        host::reset(host::Wake::Timer);
        secondary_wait(false);
        host::with(|s| {
            assert_eq!((s.timer_irqs, s.rearms, s.waits), (1, 1, 1));
            assert_eq!((s.now, s.deadline), (10 + 2_000_000, 10 + 4_000_000));
            assert_eq!(s.events, ["arm", "enable", "wfi", "timer_irq", "mask", "disable"]);
            assert!(s.masked && !s.armed);
            assert_eq!(idle_timer_period(1), None);
        });
    }
    #[test]
    fn receipt_before_sleep_or_during_event_wait_bypasses_timer_without_release() {
        for pass in [0, 1, 2] {
            host::reset(host::Wake::Timer);
            settlement::publish();
            host::COMPLETE_ON.set(pass);
            if pass == 0 { settlement::complete(); }
            secondary_wait(false);
            host::with(|s| {
                assert_eq!(s.events.iter().filter(|e| **e == "wfe").count(), pass);
                assert_eq!((s.waits, s.timer_irqs, s.sgi_irqs), (0, 0, 0));
                assert!(s.masked && !s.armed);
            });
            assert!(settlement::slot_occupied(1));
            assert_eq!(settlement::take(), Some(3));
            assert_eq!(settlement::take(), None);
        }
    }
    #[test]
    fn unrelated_events_and_early_timer_keep_the_armed_deadline() {
        for pass in [0, usize::MAX] {
            host::reset(host::Wake::Timer);
            settlement::publish();
            let applied = settlement::apply();
            host::COMPLETE_ON.set(pass);
            realtime::NEXT_EVENT[1].store(101, Ordering::Release);
            secondary_wait(false);
            realtime::NEXT_EVENT[1].store(u64::MAX, Ordering::Release);
            host::with(|s| {
                let expected = if pass == 0 { (2, 1) } else { (1, 0) };
                assert_eq!((s.events.iter().filter(|e| **e == "wfe").count(), s.waits), expected);
                assert_eq!((s.now, s.timer_irqs, s.rearms), (101, 1, 1));
                assert!(s.masked && !s.armed);
            });
            assert_eq!(settlement::take(), None);
            applied.complete().unwrap();
            assert_eq!(settlement::take(), Some(3));
        }
    }
    #[test]
    fn published_secondary_uses_an_earlier_realtime_alarm() {
        host::reset(host::Wake::Timer);
        realtime::NEXT_EVENT[1].store(101, Ordering::Release);
        secondary_wait(false);
        realtime::NEXT_EVENT[1].store(u64::MAX, Ordering::Release);
        host::with(|s| {
            assert_eq!((s.now, s.timer_irqs, s.rearms, s.waits), (101, 1, 1, 1));
            assert!(s.masked && !s.armed);
            assert_eq!(idle_timer_period(1), None);
        });
    }
}
'''.replace("// ACCOUNTING_WINDOW", WINDOW.replace("CPU_ACCOUNTING_WINDOW_NS", "WINDOW_NS"))


class SignedStartupWait(unittest.TestCase):
    def test_fixed_signed_startup_checks_gic_capacity_and_boot_identity(self):
        smp = (RESIDENT.parent.parent / "smp.rs").read_text()
        startup = function(smp, "fn bring_up_production(")
        start = startup.index("let controller = unsafe { Gic::new(resource)")
        end = startup.index("// SAFETY: CPU0 owns these pre-SMP writes", start)
        gic = (ROOT / "crates/driver-gicv2/src/lib.rs").read_text()
        signed = RESIDENT.with_name("signed_business.rs").read_text()
        harness = r'''
#![allow(dead_code)]
use std::sync::atomic::{AtomicU64, Ordering};
const VARIABLE_RESIDENT_CPUS: bool = false;
struct Gic { dist: u32 }
impl Gic {
    unsafe fn new(resource: u32) -> Option<Self> { Some(Self { dist: resource }) }
    unsafe fn read(&self, register: u32, offset: usize) -> u32 {
        assert_eq!(offset, 4);
        register
    }
    // ACTUAL_COUNT
}
fn report(label: &str, count: u64, available: u64, _: u64) {
    assert_eq!((label, count, available), ("SMP_REJECT_GIC_CAPACITY", 4, 3));
}
fn bring_up(resource: u32) {
    let count = 4usize;
    // ACTUAL_CHECK
}
#[test]
fn fixed_profile_checks_the_controller_before_sharing_it() {
    // GICD_TYPER.CPUNumber is interfaces minus one. Line count is independent.
    let typer = |interfaces: u32| ((interfaces - 1) << 5) | 31;
    let failure = std::panic::catch_unwind(|| bring_up(typer(3))).unwrap_err();
    assert_eq!(failure.downcast_ref::<&str>(), Some(&"DTB CPUs exceed GIC CPU interfaces"));
    bring_up(typer(4));
    bring_up(typer(8));
}
const REQUIRED_ONLINE: u64 = 15;
const BUSINESS_MASK: u64 = 14;
const CLOSED: u64 = u64::MAX;
#[path = "ACTUAL_SLOTS"] mod unified_slots;
static AFFINITIES: [AtomicU64; 8] = [const { AtomicU64::new(u64::MAX) }; 8];
static ONLINE: AtomicU64 = AtomicU64::new(0);
static PREPARED: AtomicU64 = AtomicU64::new(15);
static STAGED_EPOCH: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static MPIDR: AtomicU64 = AtomicU64::new(7);
mod cpu {
    pub fn registered_slot() -> Option<usize> { Some(0) }
    pub fn affinity() -> u64 { super::MPIDR.load(super::Ordering::Acquire) }
}
#[derive(Debug, Eq, PartialEq)] enum Error { Denied }
struct ConfirmedBootPolicy<'a>(&'a u64);
impl ConfirmedBootPolicy<'_> { fn boot_epoch(&self) -> u64 { *self.0 } }
// ACTUAL_IDENTITY
// ACTUAL_SEAL
#[test]
fn seal_requires_all_homes_and_distinct_registered_affinities() {
    let count = 4;
    let affinities = [0x81_0000_0007, 7, 0x302, 0];
    // ACTUAL_HANDOFF
    let policy = ConfirmedBootPolicy(&41);
    ONLINE.store(REQUIRED_ONLINE, Ordering::Release);
    assert_eq!(seal_prepared(&policy), Err(Error::Denied), "same Aff0, different Aff3");
    MPIDR.store(affinities[0], Ordering::Release);
    for mask in [1, 3, 7, 31, 0x10f] {
        ONLINE.store(mask, Ordering::Release);
        assert_eq!(seal_prepared(&policy), Err(Error::Denied));
    }
    assert_eq!(STAGED_EPOCH.load(Ordering::Acquire), 0);
    ONLINE.store(31, Ordering::Release);
    AFFINITIES[4].store(affinities[0], Ordering::Release);
    assert_eq!(seal_prepared(&policy), Err(Error::Denied));
    AFFINITIES[4].store(0x1004, Ordering::Release);
    assert!(staging_inventory_valid());
    assert_eq!(unified_slots::record_of(4), None);
    ONLINE.store(REQUIRED_ONLINE, Ordering::Release);
    assert_eq!(seal_prepared(&policy), Ok(()));
    assert_eq!(STAGED_EPOCH.load(Ordering::Acquire), 41);
}
'''
        harness = harness.replace("// ACTUAL_CHECK", startup[start:end])
        harness = harness.replace("// ACTUAL_COUNT", function(gic, "pub fn cpu_interface_count("))
        harness = harness.replace("// ACTUAL_HANDOFF", function(startup, "for (slot, &affinity) in affinities"))
        harness = harness.replace("ACTUAL_SLOTS", str(RESIDENT.parent / "signed_business/unified_slots.rs"))
        harness = harness.replace("// ACTUAL_IDENTITY", function(signed, "fn on_signed_cpu(")
                                  + function(signed, "fn staging_inventory_valid("))
        harness = harness.replace("// ACTUAL_SEAL", function(signed, "fn seal_prepared("))
        with tempfile.TemporaryDirectory(prefix="cyx-signed-gic-") as work:
            source, binary = Path(work) / "gic.rs", Path(work) / "gic"
            source.write_text(harness)
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            str(source), "-o", str(binary)], check=True, timeout=60)
            subprocess.run([str(binary)], check=True, timeout=30)

    def test_startup_reports_use_actual_call_sites_and_preserve_profile_delivery(self):
        resident = RESIDENT.read_text()
        smp = (ROOT / "kernel/src/arch/aarch64/smp.rs").read_text()
        console = (ROOT / "kernel/src/arch/aarch64/console.rs").read_text()
        output = (ROOT / "crates/kernel-core/src/console.rs").read_text()
        output = output[output.index("pub struct OutputQueue"):output.index("#[cfg(test)]")]
        reports = resident[resident.index("type RecoveryReport ="):resident.index("enum TaskAction")]
        marker = resident.index('        "V0303_KERNEL_METADATA_CHARGE",')
        call_start = resident.rfind("\n    ", 0, marker) + 5
        call = resident[call_start:resident.index("    );", marker) + 6].strip()
        early = function(resident, "match budget.settle(early_grant, early_start, 0)")
        early_call = early.split("Ok(used) => ", 1)[1].rsplit("Err(fault)", 1)[0].strip().removesuffix(",")
        pool = (ROOT / "crates/kernel-core/src/control_plane/control_pool_v0199.rs").read_text()
        pool = pool[:pool.index("#[cfg(test)]")]
        transport = (ROOT / "crates/contracts/src/transport.rs").read_text()
        transport = "\n".join(line for line in transport.splitlines() if not line.startswith("//!"))
        harness = r'''
#![allow(dead_code, unused_imports)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
#[derive(Debug, PartialEq, Eq)] enum ContractError { Invalid }
#[derive(Debug, PartialEq, Eq)] enum PlatformError { Invalid, Again }
#[derive(Debug, PartialEq, Eq)] enum Error { Denied, Exhausted }
trait ConsoleOps { fn try_write(&mut self, bytes: &[u8]) -> Result<usize, PlatformError>; }
mod security { pub mod file_media_unified_v1 { pub const SNAP_MGMT_CONTROL_KIB: u16 = 0; } }
mod cyxia_contracts { pub mod transport { // TRANSPORT
} }
mod pool { // POOL
}
// OUTPUT
mod cyxia_kernel_core { pub mod console { pub use crate::OutputQueue; } }
mod native {
    use super::*;
    use pool::Row;
    const LOAD_EVIDENCE: bool = cfg!(host_load_evidence);
    const RECOVERY_NS: u64 = 8_000_000;
    static DIRECT_WRITES: AtomicU64 = AtomicU64::new(0);
    static DIRECT_PAYLOADS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
    static LOG_SEQUENCE: AtomicU64 = AtomicU64::new(1);
    mod cpu { pub fn slot() -> usize { 0 } }
    mod signed_business { pub const OWNER_CONTEXT_METADATA_BYTES: usize = super::Row::KernelMetadata.limit_bytes(); }
    fn report(label: &str, a: u64, b: u64, c: u64) {
        DIRECT_WRITES.fetch_add(1, Ordering::Relaxed);
        let mut text = [0; 192];
        DIRECT_PAYLOADS.lock().unwrap().push(report_payload(&mut text, label, a, b, c).to_vec());
    }
    // PAYLOAD
    // ENQUEUE
    // REPORTS
    fn emit_metadata() {
        let kernel_metadata_bytes = Row::KernelMetadata.limit_bytes();
        // METADATA_CALL
    }
    fn emit_recovery0(used: u64) {
        // EARLY_RECOVERY_CALL
    }
    fn reset() {
        DIRECT_WRITES.store(0, Ordering::Relaxed); LOG_SEQUENCE.store(1, Ordering::Relaxed);
        DIRECT_PAYLOADS.lock().unwrap().clear();
        with_recovery_reports(|r| { r.rows = [None; 32]; r.head = 0; r.len = 0; r.dropped = 0; });
    }
    struct Sink { bytes: Vec<u8>, blocked: bool }
    impl ConsoleOps for Sink {
        fn try_write(&mut self, bytes: &[u8]) -> Result<usize, PlatformError> {
            if self.blocked { self.blocked = false; return Err(PlatformError::Again); }
            let n = bytes.len().min(17); self.bytes.extend_from_slice(&bytes[..n]); Ok(n)
        }
    }
    #[test]
    fn recovery0_keeps_exact_values_and_the_existing_profile_contract() {
        reset();
        emit_recovery0(7_496_242);
        let expected = b"V020_SIGNED_RESIDENT_RECOVERY a=0 b=7496242 c=8000000\n";
        if cfg!(feature = "v0303-native-owner-trial") && !LOAD_EVIDENCE {
            assert_eq!(DIRECT_WRITES.load(Ordering::Relaxed), 0,
                "native Recovery0 synchronously wrote UART inside the startup coordination gap");
            with_recovery_reports(|r| assert_eq!((r.len, r.dropped), (1, 0)));
            let mut pending = OutputQueue::<128>::new();
            assert_eq!(queue_recovery_report(&mut pending), Ok(true));
            assert_eq!(pending.pending(), expected.len() + 28);
            let mut sink = Sink { bytes: Vec::new(), blocked: true };
            assert_eq!(pending.drain(&mut sink, 64), Ok(0));
            assert_eq!(pending.pending(), expected.len() + 28,
                "Again must retain the complete optional diagnostic");
            while pending.pending() != 0 { assert!(pending.drain(&mut sink, 64).unwrap() <= 64); }
            assert_eq!(&sink.bytes[24..24 + expected.len()], expected);
            let end = sink.bytes.len() - 4;
            assert_eq!(u32::from_le_bytes(sink.bytes[end..].try_into().unwrap()),
                cyxia_contracts::transport::crc32(&sink.bytes[..end]));
            assert_eq!(DIRECT_WRITES.load(Ordering::Relaxed), 0);
            assert_eq!(queue_recovery_report(&mut pending), Ok(false));
        } else {
            assert_eq!(DIRECT_WRITES.load(Ordering::Relaxed), 1,
                "legacy signed and explicit load evidence retain their synchronous wire contract");
            assert_eq!(DIRECT_PAYLOADS.lock().unwrap().as_slice(), &[expected.to_vec()]);
            with_recovery_reports(|r| assert_eq!((r.len, r.dropped), (0, 0)));
        }
    }
    #[cfg(not(host_load_evidence))]
    #[test]
    fn metadata_is_queued_without_uart_and_fits_one_retained_frame() {
        reset(); emit_metadata();
        assert_eq!(DIRECT_WRITES.load(Ordering::Relaxed), 0, "startup metadata synchronously wrote UART");
        with_recovery_reports(|r| assert_eq!((r.len, r.dropped), (1, 0)));
        let mut pending = OutputQueue::<128>::new();
        assert_eq!(queue_recovery_report(&mut pending), Ok(true));
        assert_eq!(pending.pending(), 84, "maximum admitted metadata must fit the 128-byte queue");
        let mut sink = Sink { bytes: Vec::new(), blocked: true };
        assert_eq!(pending.drain(&mut sink, 64), Ok(0));
        assert_eq!(pending.pending(), 84, "Again must retain the whole unsent frame");
        while pending.pending() != 0 { assert!(pending.drain(&mut sink, 64).unwrap() <= 64); }
        assert_eq!(&sink.bytes[24..80], b"V0303_KERNEL_METADATA_CHARGE a=589824 b=589824 c=589824\n");
        assert_eq!(u32::from_le_bytes(sink.bytes[80..84].try_into().unwrap()), cyxia_contracts::transport::crc32(&sink.bytes[..80]));
        assert_eq!(pool::check_charges(&[(Row::KernelMetadata, 589824)]), Ok(()));
        assert_eq!(pool::check_charges(&[(Row::KernelMetadata, 589825)]), Err(Error::Exhausted));
    }
    #[cfg(not(host_load_evidence))]
    #[test]
    fn full_report_queue_stays_bounded_and_keeps_visible_loss() {
        reset();
        for _ in 0..33 { emit_metadata(); }
        assert_eq!(DIRECT_WRITES.load(Ordering::Relaxed), 0);
        with_recovery_reports(|r| assert_eq!((r.len, r.dropped), (32, 1)));
        let mut pending = OutputQueue::<128>::new();
        let mut sink = Sink { bytes: Vec::new(), blocked: false };
        for _ in 0..33 {
            assert_eq!(queue_recovery_report(&mut pending), Ok(true));
            while pending.pending() != 0 { pending.drain(&mut sink, 64).unwrap(); }
        }
        with_recovery_reports(|r| assert_eq!((r.len, r.dropped), (0, 0)));
        assert_eq!(queue_recovery_report(&mut pending), Ok(false));
        assert!(sink.bytes.windows(b"V020_SIGNED_RECOVERY_REPORT_LOSS a=1".len())
            .any(|w| w == b"V020_SIGNED_RECOVERY_REPORT_LOSS a=1"));
    }
}
'''
        replacements = {
            "// TRANSPORT": transport, "// POOL": pool, "// OUTPUT": output,
            "// PAYLOAD": function(smp, "fn report_payload<'a>"),
            "// ENQUEUE": function(console, "pub(crate) fn enqueue_resident_frame("),
            "// REPORTS": reports, "// METADATA_CALL": call,
            "// EARLY_RECOVERY_CALL": early_call,
        }
        for marker, source in replacements.items():
            harness = harness.replace(marker, source)
        with tempfile.TemporaryDirectory(prefix="cyx-startup-metadata-") as temporary:
            source, binary = Path(temporary) / "metadata.rs", Path(temporary) / "metadata"
            source.write_text(harness)
            for name, options, passed in (
                ("legacy-signed", [], 3),
                ("native-owner", ["--cfg", 'feature="v0303-native-owner-trial"'], 3),
                ("native-owner-load", ["--cfg", 'feature="v0303-native-owner-trial"',
                                       "--cfg", "host_load_evidence"], 1),
            ):
                with self.subTest(profile=name):
                    compiled = subprocess.run(
                        [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--cfg", "cyxia_startup_catalog",
                         *options, "--test", str(source), "-o", str(binary)],
                        capture_output=True, text=True, timeout=60,
                    )
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    ran = subprocess.run([str(binary), "--test-threads=1"], capture_output=True, text=True, timeout=30)
                    print(name, ran.stdout)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn(f"{passed} passed; 0 failed", ran.stdout)

    def test_actual_wait_keeps_runtime_and_sgi_delivery_while_avoiding_boot_timer_irq(self):
        wait, call = wait_source()
        harness = HARNESS.replace("// ACTUAL_WAIT", wait).replace("// ACTUAL_CALL", call)
        harness = harness.replace("// ACTUAL_SECONDARY", secondary_source())
        harness = harness.replace(
            "// ACTUAL_UNIFIED_SLOTS",
            '#[path = "'
            + str(ROOT / "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs")
            + '"]\n    mod unified_slots;\n'
            "    fn business_record(slot: usize) -> usize {\n"
            "        unified_slots::record_of(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT))\n"
            "    }",
        )
        with tempfile.TemporaryDirectory(prefix="cyx-startup-wait-") as temporary:
            source = Path(temporary) / "wait.rs"
            binary = Path(temporary) / "wait"
            source.write_text(harness)
            compiled = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--cfg", "cyxia_startup_catalog",
                 "--cfg", "cyxia_business_realtime", "--test", str(source), "-o", str(binary)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("17 passed; 0 failed", ran.stdout)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()

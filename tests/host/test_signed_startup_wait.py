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


def wait_source():
    source = RESIDENT.read_text()
    start = source.index("fn wait_until(")
    body = source.index("{", start)
    depth = 1
    end = body + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    wait = source[start:end]
    masked = r'core::arch::asm!\(\s*"msr daifset, #2",\s*"isb",\s*options\(nomem, nostack, preserves_flags\),?\s*\);'
    wait, count = re.subn(masked, "host::mask_irqs();", wait)
    if count != 1:
        raise AssertionError("the actual wait must restore one IRQ mask")
    # Execute the pre-fix implementation too, so its failure is behavioral
    # (an unnecessary timer IRQ), rather than an incompatible test signature.
    call = "wait_until(deadline, quiescent, &mut probe)" if "quiescent_boot: bool" in wait else "wait_until(deadline, &mut probe)"
    return wait, call


HARNESS = r'''
#![allow(dead_code, unused_unsafe, unused_variables)]
use std::sync::atomic::{AtomicU64, Ordering};
static IRQS: [AtomicU64; 1] = [AtomicU64::new(0)];
mod host {
    use std::cell::RefCell;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Wake { Timer, Sgi, TimerAndSgi, Spurious, SoftwareTimer }
    #[derive(Debug)]
    pub struct State {
        pub now: u64, pub deadline: u64, pub armed: bool, pub masked: bool,
        pub level: bool, pub sgi: bool, pub software_timer: bool,
        pub timer_irqs: u64, pub sgi_irqs: u64, pub waits: u64,
        pub wake: Wake, pub events: Vec<&'static str>,
    }
    impl State {
        fn new(wake: Wake) -> Self {
            Self { now: 10, deadline: 0, armed: false, masked: true,
                level: false, sgi: false, software_timer: false,
                timer_irqs: 0, sgi_irqs: 0, waits: 0, wake, events: Vec::new() }
        }
        fn deliver(&mut self) {
            if self.masked { return; }
            if self.sgi {
                self.events.push("sgi"); self.sgi = false; self.sgi_irqs += 1;
            }
            if self.level || self.software_timer {
                self.events.push("timer_irq"); self.timer_irqs += 1;
                self.level = false; self.software_timer = false;
                // The actual CPU0 handler rearms a periodic EL1 tick.
                self.armed = true; self.deadline = self.now + 1;
                super::IRQS[0].fetch_add(1, super::Ordering::Relaxed);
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
                Wake::TimerAndSgi => { s.now = s.deadline; s.level = true; s.sgi = true; }
                Wake::Spurious => { s.now += 1; }
                Wake::SoftwareTimer => { s.now = s.deadline; s.level = true; s.software_timer = true; }
            }
            s.deliver();
        });
    }
    pub fn enable_irqs() { with(|s| { s.events.push("enable"); s.masked = false; s.deliver(); }); }
}
mod production {
    use super::{IRQS, Ordering, host};
    #[derive(Debug, PartialEq, Eq)] enum Error { Clock }
    mod timer {
        use super::host;
        pub fn frequency() -> u64 { 1_000_000_000 }
        pub fn ticks() -> u64 { host::with(|s| s.now) }
        pub fn cpu_ticks() -> u64 { 0 }
        pub unsafe fn arm(deadline: u64) {
            host::with(|s| { assert!(s.masked); s.events.push("arm"); s.armed = true; s.deadline = deadline; });
        }
        pub unsafe fn enable_irqs() { host::enable_irqs(); }
        pub fn idle() { host::idle(); }
    }
    mod cpu {
        use super::host;
        pub unsafe fn disable_timer() {
            host::with(|s| { assert!(s.masked); s.events.push("disable"); s.armed = false; s.level = false; });
        }
    }
    mod budget_trace {
        pub struct WaitProbe;
        impl WaitProbe { pub fn phase(&mut self, _: usize, _: u64, _: u64, _: u64) {} }
    }
    fn now_ns() -> u64 { timer::ticks() }
    // ACTUAL_WAIT
    fn run(deadline: u64, quiescent: bool) -> Result<bool, Error> {
        let mut probe = budget_trace::WaitProbe;
        // ACTUAL_CALL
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
            assert_eq!(s.events, ["arm", "enable", "wfi", "timer_irq", "mask", "disable"]);
        });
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
}
'''


class SignedStartupWait(unittest.TestCase):
    def test_actual_wait_keeps_runtime_and_sgi_delivery_while_avoiding_boot_timer_irq(self):
        wait, call = wait_source()
        harness = HARNESS.replace("// ACTUAL_WAIT", wait).replace("// ACTUAL_CALL", call)
        with tempfile.TemporaryDirectory(prefix="cyx-startup-wait-") as temporary:
            source = Path(temporary) / "wait.rs"
            binary = Path(temporary) / "wait"
            source.write_text(harness)
            compiled = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--cfg", "cyxia_startup_catalog",
                 "--test", str(source), "-o", str(binary)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("6 passed; 0 failed", ran.stdout)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()

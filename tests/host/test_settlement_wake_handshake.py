"""Ordering model for the settlement reliable-wake handshake (S1).

The real producer notification, the bounded IRQ receive side, the waiter
arm/check state and the actual wait_until run against a deterministic
timer/IRQ model. This is a host ordering proof, NOT a native timing PASS:
the native WFI/SGI/deadline evidence remains with the guest verifier lanes.

Negative controls remove the notification, the final check, or arm the
waiter flag early; each must make the consumed-before-WFI race fail.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import ROOT, RESIDENT, function, model_mask
from tests.host.test_chromium_native_vm import block, declaration

BUSINESS = RESIDENT.with_name("signed_business.rs")
SETTLEMENT = BUSINESS.with_suffix("") / "settlement.rs"
SMP = RESIDENT.parent.parent / "smp.rs"
DRIVER = ROOT / "crates/driver-gicv2/src/lib.rs"
MAILBOX = SETTLEMENT.with_suffix("") / "mailbox.rs"


def item(source, signature):
    start = source.index(signature)
    body = source.index("{", start)
    depth, end = 1, body + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def handshake_source():
    business = BUSINESS.read_text()
    resident = RESIDENT.read_text()
    driver = DRIVER.read_text()
    wake = "\n".join((
        declaration(business, "SETTLEMENT_WAKE_IRQ"),
        declaration(business, "WAKE_TARGETS", "static"),
        *(declaration(business, name, "static") for name in (
            "SETTLEMENT_NOTIFY_SEQ", "SETTLEMENT_WAKE_OBSERVED", "SETTLEMENT_WAKE_COUNT",
            "SETTLEMENT_WAIT_ARMED", "SETTLEMENT_WAIT_SEQ")),
        *(block(business, signature) for signature in (
            "pub(super) fn settlement_wake_established(",
            "pub(in super::super) fn observe_settlement_wake(",
            "pub(super) fn settlement_wake_observed(",
            "pub(super) fn settlement_wake_count(",
            "pub(super) fn settlement_wait_arm(",
            "pub(super) fn settlement_wait_check(",
            "fn notify_settlement(")),
        "pub fn setup_targets() {",
        "    WAKE_TARGETS.register(0, 1).unwrap();",
        "    WAKE_TARGETS.register(1, 2).unwrap();",
        "    WAKE_TARGETS.register(2, 4).unwrap();",
        "    WAKE_TARGETS.register(3, 8).unwrap();",
        "}",
        "pub fn settlement_pending() -> bool { super::super::SLOT.pending() }",
        "pub fn notify() { notify_settlement() }",
    ))
    targets = "\n".join((
        driver[driver.index("pub struct CpuTargets("):driver.index(";", driver.index("pub struct CpuTargets(")) + 1],
        item(driver, "impl Default for CpuTargets {"),
        item(driver, "impl CpuTargets {"),
    ))
    wait = model_mask(function(resident, "fn wait_until("))
    macro = item(resident, "macro_rules! wait_attribution_phase {")
    # The PC capture is AArch64-only; the host model substitutes a stub PC.
    # The real paired-sample/PC behavior is checked by the settlement suite
    # and the native guest evidence lanes.
    macro, count = re.subn(
        r'core::arch::asm!\(\s*"adr \{pc\}, \.",\s*pc = out\(reg\) pc,\s*'
        r'options\(nomem, nostack, preserves_flags\),?\s*\);',
        "pc = 0;", macro)
    assert count == 1, "the attribution macro must capture one PC"
    return (HARNESS.replace("// TARGETS", targets)
            .replace("// WAKE", wake)
            .replace("// MACRO", macro)
            .replace("// WAIT", wait)
            .replace("// MAILBOX_PATH", str(MAILBOX)))


HARNESS = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_unsafe)]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
static IRQS: [AtomicU64; 1] = [AtomicU64::new(0)];
static CLOSED: AtomicBool = AtomicBool::new(false);
const WINDOW_NS: u64 = 100_000_000;
const BUSINESS_FAULT: u64 = 1;
fn fatal(code: u64) -> ! { panic!("fault {code}") }
#[path = "// MAILBOX_PATH"] mod mailbox;
static SLOT: mailbox::Mailbox<u64, u64> = mailbox::Mailbox::new();
mod cyxia_driver_gicv2 {
    #[derive(Debug)] pub enum PlatformError { Invalid, Unsupported, Again }
    // TARGETS
}
struct FakeGic;
impl FakeGic {
    fn send_sgi(&self, _id: u8, _target: u8) -> Result<(), cyxia_driver_gicv2::PlatformError> {
        host::sgi();
        Ok(())
    }
}
fn gic() -> &'static FakeGic { &FakeGic }
mod host {
    use std::cell::RefCell;
    pub struct State {
        pub now: u64, pub deadline: u64, pub armed: bool, pub masked: bool,
        pub level: bool, pub sgi: bool, pub sgi_irqs: u64, pub timer_irqs: u64,
        pub waits: u64, pub events: Vec<&'static str>,
    }
    impl State {
        fn new() -> Self {
            Self { now: 10, deadline: 0, armed: false, masked: true, level: false,
                   sgi: false, sgi_irqs: 0, timer_irqs: 0, waits: 0, events: Vec::new() }
        }
        fn deliver(&mut self) {
            if self.masked { return; }
            if self.sgi {
                self.events.push("sgi"); self.sgi = false; self.sgi_irqs += 1;
                // The bounded receive side: the real observe, nothing else.
                super::production::signed_business::observe_settlement_wake();
            }
            if self.level {
                self.events.push("timer_irq"); self.timer_irqs += 1; self.level = false;
            }
        }
    }
    thread_local! { static STATE: RefCell<State> = RefCell::new(State::new()); }
    pub fn with<R>(f: impl FnOnce(&mut State) -> R) -> R { STATE.with(|s| f(&mut s.borrow_mut())) }
    pub fn reset() { with(|s| *s = State::new()); super::IRQS[0].store(0, super::Ordering::Relaxed); }
    pub fn mask_irqs() { with(|s| { s.events.push("mask"); s.masked = true; }); }
    pub fn sgi() { with(|s| { s.sgi = true; s.deliver(); }); }
    pub fn idle() {
        with(|s| {
            assert!(s.armed, "WFI requires an armed timer");
            s.events.push("wfi"); s.waits += 1;
            if !s.sgi && !s.level { s.now = s.deadline; s.level = true; }
            s.deliver();
        });
    }
    pub fn enable_irqs() { with(|s| { s.events.push("enable"); s.masked = false; s.deliver(); }); }
}
// MACRO
mod production {
    use super::{IRQS, Ordering, WINDOW_NS, host};
    const BUSINESS_CORES: usize = 3;
    #[derive(Debug, PartialEq, Eq)] pub enum Error { Clock }
    mod timer {
        use super::host;
        pub fn frequency() -> u64 { 1_000_000_000 }
        pub fn ticks() -> u64 { host::with(|s| s.now) }
        pub fn cpu_ticks() -> u64 { host::with(|s| s.now) }
        pub unsafe fn arm(deadline: u64) {
            host::with(|s| { assert!(s.masked); s.events.push("arm"); s.armed = true; s.deadline = deadline; });
        }
        pub unsafe fn enable_irqs() { host::enable_irqs(); }
        pub fn idle() { host::idle(); }
    }
    mod cpu {
        use super::host;
        pub fn slot() -> usize { 0 }
        pub fn registered_slot() -> Option<usize> { Some(0) }
        pub fn exception_admission_closed() -> bool { super::super::CLOSED.load(super::Ordering::Acquire) }
        pub unsafe fn disable_timer() {
            host::with(|s| { assert!(s.masked); s.events.push("disable"); s.armed = false; s.level = false; });
        }
    }
    mod budget_trace {
        pub struct WaitProbe;
        impl WaitProbe { pub fn phase(&mut self, _: usize, _: u64, _: u64, _: u64) {} }
    }
    fn now_ns() -> u64 { timer::ticks() }
    pub mod signed_business {
        use super::super::*;
        use super::cpu;
        // WAKE
        // The attribution probe is a bounded observation seam here; its real
        // latest/max record behavior is checked by the settlement suite.
        pub struct WaitAttribution;
        impl WaitAttribution {
            pub fn new(_: u64, _: u64, _: u64, _: u64, _: u64, _: u64) -> Self { Self }
            pub fn phase(&mut self, _: usize, _: u64, _: u64, _: u64, _: u64, _: u64) {}
            pub fn finish(self, _: u64, _: u64, _: u64, _: u64, _: bool, _: u64) {}
        }
    }
    // WAIT
    pub fn arm() { signed_business::settlement_wait_arm() }
    pub fn pending() -> bool { signed_business::settlement_pending() }
    pub fn observed() -> u64 { signed_business::settlement_wake_observed() }
    pub fn wake_count() -> u64 { signed_business::settlement_wake_count() }
    pub fn established() -> bool { signed_business::settlement_wake_established() }
    pub fn notify() { signed_business::notify() }
    pub fn run_wait(deadline: u64, quiescent: bool) -> Result<bool, Error> {
        run_wait_observed(deadline, quiescent).0
    }
    pub fn run_wait_observed(deadline: u64, quiescent: bool)
        -> (Result<bool, Error>, Vec<(usize, u64, u64)>)
    {
        let mut probe = budget_trace::WaitProbe;
        let mut edges = Vec::new();
        let result = wait_until(deadline, quiescent, &mut probe, |i, wall, tick| {
            host::with(|s| {
                assert!(s.masked && s.armed, "sample must precede unmask");
                assert_eq!(s.events.last(), Some(if i == 0 { &"arm" } else { &"wfi" }));
                assert_eq!(s.now, wall);
            });
            edges.push((i, wall, tick));
        });
        (result, edges)
    }
}

fn publish_and_notify(sequence: u64) {
    SLOT.publish(mailbox::Key { generation: 7, sequence }, sequence).unwrap();
    production::notify(); // PRODUCER_WAKE
}
fn consume() {
    let claim = SLOT.claim().unwrap();
    let value = claim.request();
    claim.applied(value).complete().unwrap();
    assert_eq!(SLOT.take(), Some(value));
}
#[test]
fn publication_before_the_final_check_cannot_sleep_past_the_notification() {
    host::reset();
    production::signed_business::setup_targets();
    production::arm();
    publish_and_notify(1);
    // SGI still pending under the mask: WFI must wake immediately instead
    // of sleeping to the far deadline.
    let result = production::run_wait(WINDOW_NS, false);
    assert_eq!(result, Ok(true));
    host::with(|s| {
        assert!(s.now < WINDOW_NS, "masked WFI slept past a pending notification");
        assert_eq!(s.sgi_irqs, 1);
        assert!(!s.sgi && s.masked && !s.armed);
    });
    assert!(production::observed() >= 1);
    assert!(production::pending());
    consume();
}
#[test]
fn notification_consumed_before_wfi_aborts_the_stale_far_deadline() {
    host::reset();
    production::signed_business::setup_targets();
    production::arm();
    publish_and_notify(2);
    // The notification is consumed (EOI'd) during an unmasked paid turn
    // before wait_until is entered. The final check must catch it.
    host::enable_irqs();
    host::mask_irqs();
    assert!(production::observed() >= 1);
    let result = production::run_wait(WINDOW_NS, false);
    assert_eq!(result, Ok(false), "the stale far deadline must be re-decided");
    host::with(|s| {
        assert_eq!(s.now, 10, "an aborted check must not sleep or arm");
        assert!(!s.armed);
        assert_eq!(s.waits, 0);
    });
    // Re-loop: the bounded policy now sees the pending record; after it is
    // applied the next empty wait may use the far deadline again.
    consume();
    production::arm();
    assert_eq!(production::run_wait(WINDOW_NS, false), Ok(true));
    host::with(|s| assert_eq!(s.now, WINDOW_NS));
}
#[test]
fn empty_established_mailbox_sleeps_to_the_far_deadline() {
    host::reset();
    production::signed_business::setup_targets();
    assert!(production::established());
    production::arm();
    assert_eq!(production::run_wait(WINDOW_NS, false), Ok(true));
    host::with(|s| {
        assert_eq!(s.now, WINDOW_NS);
        assert_eq!(s.sgi_irqs, 0);
        assert_eq!(s.timer_irqs, 1);
        assert!(s.masked && !s.armed);
    });
}
#[test]
fn unfunded_pending_record_never_busy_loops_the_resident() {
    host::reset();
    production::signed_business::setup_targets();
    publish_and_notify(3);
    // First iteration: the consumed notification aborts the stale decision.
    production::arm();
    host::enable_irqs();
    host::mask_irqs();
    assert_eq!(production::run_wait(WINDOW_NS, false), Ok(false));
    // Second iteration: still pending and unfunded, but the one-shot armed
    // flag is consumed; the resident must sleep, not spin.
    production::arm();
    assert_eq!(production::run_wait(WINDOW_NS, false), Ok(true));
    host::with(|s| assert_eq!(s.now, WINDOW_NS));
    assert!(production::pending());
    consume();
}
#[test]
fn quiescent_wait_keeps_the_masked_timer_wake_without_an_irq() {
    host::reset();
    production::signed_business::setup_targets();
    production::arm();
    assert_eq!(production::run_wait(100, true), Ok(true));
    host::with(|s| {
        assert_eq!(s.timer_irqs, 0);
        assert_eq!(s.waits, 1);
        assert_eq!(s.events, ["arm", "wfi", "disable", "enable", "mask", "disable"]);
    });
}
#[test]
fn crossing_runtime_wait_samples_both_masked_edges_without_extra_irqs() {
    let qualified = cfg!(any(
        cyxia_business_realtime,
        feature = "v0303-dynamic-runtime-trial"
    ));
    for deadline in [100, WINDOW_NS] {
        host::reset();
        production::signed_business::setup_targets();
        production::arm();
        let (result, edges) = production::run_wait_observed(deadline, false);
        assert_eq!(result, Ok(true));
        if qualified && deadline == WINDOW_NS {
            assert_eq!(edges, [(0, 10, 10), (1, WINDOW_NS, WINDOW_NS)]);
        } else {
            assert!(edges.is_empty());
        }
        host::with(|s| {
            assert_eq!((s.waits, s.timer_irqs, s.sgi_irqs), (1, 1, 0));
            assert_eq!(s.events, ["arm", "wfi", "enable", "timer_irq", "mask", "disable"]);
            assert!(s.masked && !s.armed);
        });
    }
}
#[test]
fn early_sgi_does_not_fabricate_a_boundary_observation() {
    host::reset();
    production::signed_business::setup_targets();
    production::arm();
    publish_and_notify(4);
    let (result, edges) = production::run_wait_observed(WINDOW_NS, false);
    assert_eq!(result, Ok(true));
    if cfg!(any(cyxia_business_realtime, feature = "v0303-dynamic-runtime-trial")) {
        // The actual early WFI return is in the old window, not the deadline.
        assert_eq!(edges, [(0, 10, 10), (1, 10, 10)]);
    } else {
        assert!(edges.is_empty());
    }
    host::with(|s| {
        assert_eq!((s.now, s.waits, s.sgi_irqs, s.timer_irqs), (10, 1, 1, 0));
        assert!(s.masked && !s.armed && !s.sgi);
    });
    consume();
}
#[test]
fn closed_admission_is_not_an_established_route() {
    host::reset();
    production::signed_business::setup_targets();
    assert!(production::established());
    CLOSED.store(true, Ordering::Release);
    assert!(!production::established());
    CLOSED.store(false, Ordering::Release);
}
'''


# Compile the exact production Sample methods against the actual kernel-core
# ledger. The fixed PMU/wall values are host vectors, not calibrated timings.
def idle_accounting_source():
    resident = RESIDENT.read_text()
    sample = "#[derive(Clone, Copy)]\n" + function(resident, "pub(super) struct Sample {")
    methods = "\n".join(function(resident, signature) for signature in (
        "fn bracket(", "fn now()", "fn cpu_since(", "fn wait_edge(",
        "fn account_idle(",
    ))
    return IDLE_ACCOUNTING_HARNESS.replace("// ACTUAL_SAMPLE", sample + "\nimpl Sample {\n" + methods + "\n}")


IDLE_ACCOUNTING_HARNESS = r'''
mod actual {
    use cyxia_kernel_core::control_plane::Error;
    use cyxia_kernel_core::control_plane::role_budget_v0199::{
        Class, Cpu0BudgetLedger, Settlement, WINDOW_NS,
    };

    mod timer {
        use std::cell::Cell;
        thread_local! { static END: Cell<(u64, u64)> = const { Cell::new((0, 0)) }; }
        pub fn set(wall: u64, cpu: u64) { END.with(|p| p.set((wall, cpu))); }
        pub fn frequency() -> u64 { 1_000_000_000 }
        pub fn ticks() -> u64 { END.with(|p| p.get().0) }
        pub fn cpu_ticks() -> u64 { END.with(|p| p.get().1) }
        pub fn wall_ns_from_ticks(ticks: u64, frequency: u64) -> Option<u64> {
            assert_eq!(frequency, 1_000_000_000);
            Some(ticks)
        }
        pub fn cpu_ns(ticks: u64) -> u64 { ticks }
    }
    mod cpu { pub fn slot() -> usize { 0 } }
    fn now_ns() -> u64 { timer::ticks() }

    // ACTUAL_SAMPLE
    const START: u64 = WINDOW_NS - 2_000_000;
    const END: u64 = WINDOW_NS + 300_000;
    fn fixture(prior: u64) -> (Cpu0BudgetLedger, Sample) {
        let mut ledger = Cpu0BudgetLedger::new();
        let origin = WINDOW_NS - 10_000_000;
        ledger.start_continuous(0, origin, || Ok(())).unwrap();
        ledger.account_coordination_gap(0, origin, START, prior).unwrap();
        let start = Sample::bracket(START - 1, 0, START - 1, 1).unwrap();
        timer::set(END, 300_000);
        (ledger, start)
    }
    fn edges() -> [Option<Sample>; 2] {
        timer::set(START + 100_000, 50_000);
        let arm = Sample::wait_edge(START + 100_000, 50_000);
        timer::set(WINDOW_NS + 1_000, 80_000);
        let wake = Sample::wait_edge(WINDOW_NS + 1_000, 80_000);
        timer::set(END, 300_000);
        [arm, wake]
    }

    #[test]
    fn measured_edges_bound_both_windows_without_double_debit() {
        let (mut ledger, mut cursor) = fixture(1_800_000);
        let mut rows = Vec::new();
        let receipt = cursor.account_idle(&mut ledger, edges(), |s| rows.push(s.cpu_tick)).unwrap();
        assert!(receipt.crossed_window && !receipt.overrun);
        assert_eq!(receipt.actual_ns, 300_000);
        assert_eq!(rows, [50_000, 80_000, 300_000]);
        assert_eq!(cursor.wall, END + 1);
        assert_eq!(ledger.lifetime_spent(Class::Coordination), 2_100_000);
        assert_eq!(ledger.kernel_coordination_spent(), 250_000);
        assert_eq!(ledger.max_window_upper_ns(), 1_880_000);
        assert!(!ledger.ordinary_closed());
    }

    #[test]
    fn missing_early_or_nonmonotonic_edges_keep_the_conservative_fence() {
        let [arm, wake] = edges();
        let early = Sample::bracket(WINDOW_NS - 100, 80_000, WINDOW_NS - 100, 1);
        let reversed = Sample::bracket(WINDOW_NS + 1_000, 40_000, WINDOW_NS + 1_000, 1);
        timer::set(WINDOW_NS, 80_000);
        let straddled = Sample::wait_edge(WINDOW_NS - 1, 80_000);
        assert!(straddled.is_none());
        for pair in [[None, wake], [arm, early], [arm, reversed], [arm, straddled]] {
            let (mut ledger, mut cursor) = fixture(1_800_000);
            let mut rows = Vec::new();
            let receipt = cursor.account_idle(&mut ledger, pair, |s| rows.push(s.cpu_tick)).unwrap();
            assert!(receipt.crossed_window && receipt.overrun);
            assert_eq!(receipt.actual_ns, 300_000);
            assert_eq!(rows, [300_000]);
            assert_eq!(ledger.lifetime_spent(Class::Coordination), 2_100_000);
            assert_eq!(ledger.kernel_coordination_spent(), 300_000);
            assert_eq!(ledger.max_window_upper_ns(), 2_100_000);
            assert!(ledger.ordinary_closed());
        }
    }

    #[test]
    fn valid_edges_cannot_hide_an_old_window_overrun() {
        let (mut ledger, mut cursor) = fixture(1_950_000);
        let mut rows = Vec::new();
        let receipt = cursor.account_idle(&mut ledger, edges(), |s| rows.push(s.cpu_tick)).unwrap();
        assert!(receipt.crossed_window && receipt.overrun);
        assert_eq!(receipt.actual_ns, 300_000);
        assert_eq!(rows, [50_000, 80_000, 300_000]);
        assert_eq!(ledger.lifetime_spent(Class::Coordination), 2_250_000);
        assert_eq!(ledger.kernel_coordination_spent(), 250_000);
        assert_eq!(ledger.max_window_upper_ns(), 2_030_000);
        assert!(ledger.ordinary_closed());
    }
}
'''


class SettlementWakeHandshake(unittest.TestCase):
    def run_program(self, program, case, flags=()):
        with tempfile.TemporaryDirectory(prefix="cyx-settlement-wake-") as temporary:
            folder = Path(temporary)
            source, binary = folder / "wake.rs", folder / "wake"
            source.write_text(program)
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                 "--cfg", "cyxia_business_package", "--cfg", "cyxia_startup_catalog", *flags,
                 str(source), "-o", str(binary)],
                text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            return subprocess.run([str(binary), "--exact", case, "--nocapture"],
                                  text=True, capture_output=True, timeout=10)

    def test_ordering_model_general_and_rt(self):
        program = handshake_source()
        cases = (
            "publication_before_the_final_check_cannot_sleep_past_the_notification",
            "notification_consumed_before_wfi_aborts_the_stale_far_deadline",
            "empty_established_mailbox_sleeps_to_the_far_deadline",
            "unfunded_pending_record_never_busy_loops_the_resident",
            "quiescent_wait_keeps_the_masked_timer_wake_without_an_irq",
            "closed_admission_is_not_an_established_route",
        )
        for flags in ((), ("--cfg", "cyxia_business_realtime")):
            for case in cases:
                with self.subTest(flags=flags, case=case):
                    ran = self.run_program(program, case, flags)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn("1 passed; 0 failed", ran.stdout)

    def test_crossing_runtime_wait_brackets_general_and_rt(self):
        program = handshake_source()
        cases = (
            "crossing_runtime_wait_samples_both_masked_edges_without_extra_irqs",
            "early_sgi_does_not_fabricate_a_boundary_observation",
        )
        for flags in ((), ("--cfg", 'feature="v0303-dynamic-runtime-trial"'),
                      ("--cfg", "cyxia_business_realtime")):
            for case in cases:
                with self.subTest(flags=flags, case=case):
                    ran = self.run_program(program, case, flags)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    self.assertIn("1 passed; 0 failed", ran.stdout)


    def test_actual_idle_accounting_reuses_the_measured_ledger(self):
        source = idle_accounting_source()
        with tempfile.TemporaryDirectory(prefix="cyx-idle-accounting-") as temporary:
            folder = Path(temporary)
            (folder / "harness.rs").write_text(source)
            (folder / "Cargo.toml").write_text(
                '[package]\nname="idle-accounting"\nversion="0.1.0"\nedition="2024"\n'
                '[lib]\npath="harness.rs"\n[dependencies]\ncyxia-kernel-core={path='
                + json.dumps(str(ROOT / "crates/kernel-core")) + '}\n[workspace]\n')
            ran = subprocess.run(
                [os.environ.get("CARGO", "cargo"), "test", "--offline", "--lib",
                 "--manifest-path", str(folder / "Cargo.toml"),
                 "--target-dir", str(ROOT / "target/host-idle-accounting"),
                 "--", "--test-threads=1"],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("3 passed; 0 failed", ran.stdout)

    def test_negative_controls_remove_notification_check_or_early_flag(self):
        base = handshake_source()
        race = "notification_consumed_before_wfi_aborts_the_stale_far_deadline"
        mutations = (
            ("removed-notification",
             base.replace("production::notify(); // PRODUCER_WAKE", "")),
            ("removed-final-check",
             base.replace(
                 "signed_business::settlement_wait_check(signed_business::settlement_pending())",
                 "false")),
            ("early-cleared-waiter-flag",
             base.replace("SETTLEMENT_WAIT_ARMED.store(1, Ordering::Release);",
                          "SETTLEMENT_WAIT_ARMED.store(0, Ordering::Release);")),
        )
        for name, mutated in mutations:
            with self.subTest(control=name):
                self.assertNotEqual(mutated, base)
                ran = self.run_program(mutated, race)
                self.assertEqual(ran.returncode, 101,
                                 f"{name} must fail the race:\n{ran.stdout}\n{ran.stderr}")
                self.assertIn("FAILED", ran.stdout)

    def test_source_ordering_and_bounded_receive_side(self):
        resident = RESIDENT.read_text()
        business = BUSINESS.read_text()
        smp = SMP.read_text()
        settlement = SETTLEMENT.read_text()
        wait = function(resident, "fn wait_until(")
        # check -> arm -> masked WFI -> unmask, with one IRQ mask restore.
        self.assertLess(wait.index("settlement_wait_check("), wait.index("timer::arm("))
        runtime = wait[wait.index("if !quiescent_boot {"):]
        self.assertLess(runtime.index("timer::idle()"), runtime.index("timer::enable_irqs()"))
        self.assertNotIn("timer::idle()", runtime[runtime.index("timer::enable_irqs()"):])
        self.assertEqual(len(re.findall(r'msr daifset, #2', wait)), 1)
        # The producer bumps the sequence before SGIR, after the publication.
        notify = block(business, "fn notify_settlement(")
        self.assertLess(notify.index("SETTLEMENT_NOTIFY_SEQ.fetch_add"), notify.index("send_sgi"))
        submit = block(settlement, "pub(super) fn submit(")
        self.assertLess(submit.index(".publish("), submit.index("notify_settlement();"))
        self.assertEqual(submit.count("notify_settlement();"), 1)
        # The bounded IRQ receive side only observes and acknowledges.
        arm = block(smp, "if id == production::signed_business::SETTLEMENT_WAKE_IRQ")
        self.assertLess(arm.index("observe_settlement_wake()"), arm.index("gic.end(ack)"))
        for forbidden in ("try_claim", "access_scheduler", "recover(", ".applied(",
                          ".complete(", "reserve_kernel", "settle_pending", "signal_scheduler_event"):
            self.assertNotIn(forbidden, arm)


if __name__ == "__main__":
    unittest.main()
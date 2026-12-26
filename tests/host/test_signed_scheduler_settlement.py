"""Bounded native settlement over the actual mailbox, adapter and Scheduler.

Only architectural CPU identity, clocks, wake hints and terminal entry are host
seams. The paid-recovery harness checks the actual resident handoff order using
a ledger-effect seam; the native run remains the authority for IRQ/time bounds.
Each Rust case gets a fresh process: retained terminal custody is never reset.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source
from tests.host.test_signed_recovery_admission import (
    ledger_source,
    source_program as admission_source,
)

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SETTLEMENT = BUSINESS.with_suffix("") / "settlement.rs"
RESIDENT = BUSINESS.parent / "signed_resident.rs"
TEMPLATE = Path(__file__).with_name("native_scheduler_settlement_harness.rs.in")


def source_program(*, admission_negative=False):
    business = BUSINESS.read_text()
    gate = "\n".join((
        *(declaration(business, name) for name in ("BUSINESS_FAULT", "SCHEDULER_HELD")),
        declaration(business, "SCHEDULER_GATE", "static"),
        "static mut SCHEDULER: Scheduler = Scheduler::new();",
        *(block(business, signature) for signature in (
            "fn try_claim_settlement_scheduler(", "fn try_claim_scheduler(",
            "pub(super) fn try_scheduler<T>", "fn access_scheduler<T>",
            "fn release_scheduler(", "fn scheduler_terminal_check(",
            "pub(super) fn settlement_pending(", "pub(super) fn settlement_recovery_step(",
            "pub(super) fn settlement_recovery_complete(")),
        '#[cfg(feature = "unified-cpu-pool")]\n'
        + block(business, "pub(super) fn settlement_recovery_admitted("),
    ))
    # Only the host harness pauses ordinary admission between its empty scan
    # and its CAS. Exercise the extracted production function, not a rewrite.
    if admission_negative:
        gate = gate.replace(
            block(gate, "fn try_claim_scheduler("),
            "fn try_claim_scheduler() -> bool { "
            "!settlement::occupied() && try_claim_settlement_scheduler() }",
            1,
        )
    marker = "!settlement::occupied()"
    if gate.count(marker) != 1:
        raise AssertionError("ordinary admission seam drifted")
    gate = gate.replace(marker, marker + " && admission_race_probe()", 1)
    begin = business.index("        let mut request = settlement::Request::new(dispatch, next, entered);")
    end = business.index("if let Some(receipt) = settlement::submit(request)", begin)
    stopped = business[begin:end] + "\nrequest\n"
    resident = RESIDENT.read_text()
    paid = "\n".join((*(declaration(resident, name) for name in
                          ("SETTLEMENT_CPU_NS", "SETTLEMENT_WALL_NS")),
                       block(resident, "fn settle_pending_business(")))
    return (TEMPLATE.read_text().replace("// ACTUAL_SCHEDULER", scheduler_source())
            .replace("// ACTUAL_GATE", gate)
            .replace("ACTUAL_COMPLETION_SUPPLY_PATH", str(SETTLEMENT.with_name("completion_supply.rs")))
            .replace("ACTUAL_SETTLEMENT_PATH", str(SETTLEMENT))
            .replace("ACTUAL_UNIFIED_SLOTS_PATH", str(BUSINESS.with_suffix("") / "unified_slots.rs"))
            .replace("ACTUAL_MAILBOX_PATH", str(SETTLEMENT.with_suffix("") / "mailbox.rs"))
            .replace("ACTUAL_PERMIT_PATH", str(ROOT / "crates/kernel-core/src/control_plane/dispatch.rs"))
            .replace("// ACTUAL_STOPPED_REQUEST", stopped)
            .replace("// ACTUAL_PAID_RECOVERY", paid)
            .replace("// ACTUAL_OWNER_WAKE", block((BUSINESS.with_suffix("") / "file_owner.rs").read_text(),
                                                  "pub(super) fn wake(")))


def poll_program():
    # Reuse the real continuous ledger and synthetic wall/CPU clock. Replace
    # only the aggregate mailbox observation with a single production slot.
    resident, business = RESIDENT.read_text(), BUSINESS.read_text()
    ledger = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    return "\n".join((
        admission_source().split("#[test]", 1)[0],
        "impl Cpu0BudgetLedger {" + block(ledger, "pub fn kernel_coordination_spent(") + "}",
        declaration(resident, "SETTLEMENT_WALL_NS"),
        declaration(resident, "SETTLEMENT_CPU_NS"),
        '#[path = "' + str(SETTLEMENT.with_suffix("") / "mailbox.rs") + '"] mod mailbox;',
        declaration(business, "CLOSED"),
        declaration(business, "EPOCH", "static"),
        "mod signed_business { use super::*;",
        block(business, "pub(super) fn settlement_poll_needed("),
        block(business, "pub(super) fn settlement_pending("),
        "pub fn settlement_wake_established() -> bool { super::WAKE_READY.load(Ordering::Acquire) }",
        "}",
        POLL_CASES.replace("// ACTUAL_POLL", block(resident, "if signed_business::settlement_poll_needed()")),
    ))


SUPPLY_CASES = r'''
#[test]
fn real_ledger_turn_produces_supply_and_tiny_or_wrong_class_does_not() {
    let mut ledger = Cpu0BudgetLedger::new();
    let turn = ledger
        .reserve_kernel_with_wall(0, Class::Recovery, 100_000, 2_000_000, 1)
        .expect("real Recovery reservation");
    let supply = ServiceSupply::from_grant(turn).expect("real paid Recovery turn");
    assert_eq!(supply.turn(), turn);
    assert_eq!(supply.class(), ServiceClass::Recovery);
    assert_eq!(supply.cpu(), 0);
    assert_eq!(supply.reserved_ns(), turn.reserved_ns());
    assert_eq!(supply.deadline_ns(), turn.deadline_ns());
    assert!(supply.is_current(0, 1));
    assert!(!supply.is_current(1, 1), "another executing CPU cannot spend it");
    assert!(!supply.is_current(0, turn.deadline_ns()), "an expired turn is stale");

    let mut small = Cpu0BudgetLedger::new();
    let tiny = small
        .reserve_kernel_with_wall(0, Class::Recovery, 1, 2_000_000, 1)
        .expect("the real ledger accepts a 1ns reservation");
    assert_eq!(tiny.reserved_ns(), 1);
    assert!(ServiceSupply::from_grant(tiny).is_none(),
        "a 1ns grant is not a paid Recovery service turn");

    let mut coordination = Cpu0BudgetLedger::new();
    let wrong_class = coordination
        .reserve_kernel_with_wall(0, Class::Coordination, 100_000, 2_000_000, 1)
        .expect("the real ledger issues a Coordination turn");
    assert!(ServiceSupply::from_grant(wrong_class).is_none(),
        "a Coordination grant cannot impersonate Recovery");
}
'''


def supply_program():
    """Real Cpu0BudgetLedger Turn -> ServiceSupply proof, no host Turn shim."""
    settlement = SETTLEMENT.read_text()
    items = "\n".join((
        block(settlement, "pub(in super::super) enum ServiceClass {", attributes=True),
        declaration(settlement, "MIN_RECOVERY_RESERVED_NS"),
        block(settlement, "impl ServiceClass {", attributes=True),
        block(settlement, "pub(super) struct ServiceSupply {", attributes=True),
        block(settlement, "impl ServiceSupply {", attributes=True),
    ))
    ledger = ledger_source().replace(
        "#![allow(dead_code)]\n",
        "#![allow(dead_code)]\nextern crate self as cyxia_contracts;\npub const CPU_CAPACITY: usize = 8;\n",
        1,
    )
    return "\n".join((
        ledger,
        "mod production { pub mod candidate {",
        "use crate::{Class, Cpu0BudgetLedger, Turn};",
        "mod cpu { pub fn registered_slot() -> Option<usize> { Some(0) } }",
        declaration(settlement, "CPUS"),
        items,
        SUPPLY_CASES,
        "} }",
    ))


POLL_CASES = r'''
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
static SLOT: mailbox::Mailbox<u64, u64> = mailbox::Mailbox::new();
static WAKE_READY: AtomicBool = AtomicBool::new(false);
mod settlement {
    pub fn occupied() -> bool { super::SLOT.occupied() }
    pub fn pending() -> bool { super::SLOT.pending() }
}

fn retry(budget: &Budget, mut wake: u64) -> Result<u64, Error> {
    let now_ns = || budget.now;
    let window = now_ns() / WINDOW_NS;
    // ACTUAL_POLL
    Ok(wake)
}

#[test]
fn epoll_wait_still_fences_if_the_original_overrun_is_replayed() {
    // GitHub 49963795942, artifact 17075357015, rows 4079/4080.
    let mut b = Budget::seeded(Class::Coordination, 1_958_864, true);
    b.gap_costs.extend([0, 44_111]);
    assert_eq!(b.idle_until(WINDOW_NS + 104_064), Err(Fault::Coordination(44_111)));
    assert!(b.ledger.ordinary_closed());
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination), 2_002_975);
}

#[test]
fn empty_general_without_a_route_keeps_the_measured_backoff_thresholds() {
    // Negative control for removing the reliable notification: without an
    // established wake route the original finite GENERAL retry stays exact.
    WAKE_READY.store(false, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    for (spent, delay) in [
        (999_999, 2_000_000), (1_000_000, 8_000_000), (1_499_999, 8_000_000),
        (1_500_000, 16_000_000), (1_749_999, 16_000_000),
        (1_750_000, WINDOW_NS), (2_000_000, WINDOW_NS),
    ] {
        let b = Budget::seeded(Class::Coordination, spent, true);
        assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS.min(b.now + delay)));
        assert_eq!(retry(&b, b.now + 1), Ok(b.now + 1));
        assert_eq!(b.ledger.kernel_coordination_spent(), spent);
        assert_eq!(b.ledger.attempts, 0);
    }
}

#[test]
fn empty_mailbox_with_an_established_route_needs_no_timer_probe() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    for spent in [0, 999_999, 1_000_000, 1_750_000, 2_000_000] {
        let b = Budget::seeded(Class::Coordination, spent, true);
        assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
        assert_eq!(retry(&b, b.now + 1), Ok(b.now + 1));
        assert_eq!(b.ledger.kernel_coordination_spent(), spent);
        assert_eq!(b.ledger.attempts, 0);
    }
}

#[test]
fn late_pending_record_retains_custody_and_backs_off_when_coordination_is_low() {
    WAKE_READY.store(true, Ordering::Release);
    let b = Budget::seeded(Class::Coordination, 1_900_000, true);
    EPOCH.store(0, Ordering::Release);
    assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
    EPOCH.store(7, Ordering::Release);
    // Empty with an established route: the boundary wake needs no probe.
    assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
    SLOT.publish(mailbox::Key { generation: 7, sequence: 1 }, 42).unwrap();
    for epoch in [7, CLOSED] {
        EPOCH.store(epoch, Ordering::Release);
        // Only 100us of coordination remains: hold the pending record for the
        // next aligned window instead of spending a full-rate timer retry.
        assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
        assert_eq!(retry(&b, b.now + 1), Ok(b.now + 1));
        assert!(SLOT.pending());
    }
    let claim = SLOT.claim().unwrap();
    assert_eq!(claim.request(), 42);
    claim.applied(84).complete().unwrap();
    assert_eq!(SLOT.take(), Some(84));
    assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
}

#[test]
fn pending_retry_follows_the_measured_coordination_backoff() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    SLOT.publish(mailbox::Key { generation: 7, sequence: 3 }, 43).unwrap();
    for (spent, delay) in [
        (999_999, 2_000_000), (1_000_000, 8_000_000), (1_499_999, 8_000_000),
        (1_500_000, 16_000_000), (1_749_999, 16_000_000), (1_750_000, WINDOW_NS),
    ] {
        let b = Budget::seeded(Class::Coordination, spent, true);
        assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS.min(b.now + delay)));
        assert_eq!(retry(&b, b.now + 1), Ok(b.now + 1));
        assert!(SLOT.pending());
        assert_eq!(b.ledger.kernel_coordination_spent(), spent);
    }
}

#[test]
fn insufficient_recovery_credit_preserves_pending_work_without_futile_timer_wakes() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    SLOT.publish(mailbox::Key { generation: 7, sequence: 2 }, 41).unwrap();
    for spent in [RECOVERY_NS - SETTLEMENT_CPU_NS + 1, RECOVERY_NS] {
        let mut b = Budget::seeded(Class::Recovery, spent, true);
        for epoch in [7, CLOSED] {
            EPOCH.store(epoch, Ordering::Release);
            assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
            assert_eq!(retry(&b, b.now + 5_000_000), Ok(b.now + 5_000_000));
            assert!(SLOT.pending());
        }
        b.idle_until(WINDOW_NS).unwrap();
        // A stale sample cannot suppress a funded turn in a new window.
        assert_eq!(retry(&b, 2 * WINDOW_NS), Ok(WINDOW_NS + SETTLEMENT_WALL_NS));
        assert_eq!(b.ledger.attempts, 0);
        assert_eq!(b.ledger.lifetime_spent(Class::Recovery), spent);
    }
    let b = Budget::seeded(Class::Recovery, RECOVERY_NS - SETTLEMENT_CPU_NS, true);
    assert_eq!(retry(&b, WINDOW_NS), Ok(b.now + SETTLEMENT_WALL_NS));
    let claim = SLOT.claim().unwrap();
    assert_eq!(claim.request(), 41);
    claim.applied(82).complete().unwrap();
    assert_eq!(SLOT.take(), Some(82));
    assert_eq!(SLOT.take(), None);
}

#[test]
fn empty_mailbox_with_no_recovery_supply_adds_no_deadline() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    let b = Budget::seeded(Class::Recovery, RECOVERY_NS, true);
    assert_eq!(retry(&b, WINDOW_NS), Ok(WINDOW_NS));
    assert_eq!(retry(&b, b.now + 1), Ok(b.now + 1));
    assert!(!SLOT.occupied());
}

#[test]
fn previous_window_credit_does_not_throttle_and_real_overruns_remain_fatal() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    let mut b = Budget::seeded(Class::Coordination, 1_900_000, true);
    b.idle_until(WINDOW_NS).unwrap();
    assert_eq!(b.ledger.aligned_window(), Some(0));
    assert_eq!(retry(&b, WINDOW_NS * 2), Ok(WINDOW_NS * 2));
    b.gap_costs.push_back(2_000_001);
    assert_eq!(b.sample_gap(), Err(Fault::Coordination(2_000_001)));
    assert!(b.ledger.ordinary_closed());
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination), 3_900_001);
}

#[test]
fn repeated_empty_probes_do_not_exhaust_the_window_in_a_metered_counterexample() {
    WAKE_READY.store(false, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    let mut b = Budget::seeded(Class::Coordination, 1_000_000, true);
    // Synthetic entry and return charges, not native timing measurements.
    for _ in 0..50 {
        let wake = retry(&b, WINDOW_NS).unwrap();
        assert!(wake > b.now && wake <= WINDOW_NS);
        b.gap_costs.extend([50_000, 50_000]);
        b.idle_until(wake).unwrap();
        if wake == WINDOW_NS { break; }
    }
    assert_eq!(b.waits.last(), Some(&WINDOW_NS));
    assert_eq!(b.now, WINDOW_NS + 50_000); // paid return sample follows the timer
    assert!(!b.ledger.ordinary_closed());
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination),
               1_000_000 + 100_000 * b.waits.len() as u64);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery), 0);
}

#[test]
fn established_route_adds_no_empty_wakes_to_the_metered_loop() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    let mut b = Budget::seeded(Class::Coordination, 1_000_000, true);
    // Only the loop's own entry/return samples are charged. The settlement
    // policy contributes no additional wake before the window boundary.
    for _ in 0..50 {
        let wake = retry(&b, WINDOW_NS).unwrap();
        assert_eq!(wake, WINDOW_NS);
        b.gap_costs.extend([50_000, 50_000]);
        b.idle_until(wake).unwrap();
        if wake == WINDOW_NS { break; }
    }
    assert_eq!(b.waits, vec![WINDOW_NS]);
    assert_eq!(b.ledger.lifetime_spent(Class::Coordination), 1_100_000);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery), 0);
}
'''


TEST_PUBLISH_HELPER = r'''
#[cfg(feature = "unified-cpu-pool")]
pub(super) fn test_publish_with_key(
    slot: usize,
    generation: u64,
    sequence: u64,
    request: Request,
) -> bool {
    MAILBOXES.get(slot).is_some_and(|mailbox| {
        mailbox
            .publish(mailbox::Key { generation, sequence }, request)
            .is_ok()
    })
}
'''

# Injected into the derived host program only (never into the kernel source).
MISMATCH_CASES = r'''
#[cfg(feature = "unified-cpu-pool")]
#[test] fn unified_candidate_rejects_substituted_claim_key_without_accounting() {
    let dispatch = grant(2);
    let request = request(dispatch, 70_000);
    assert!(settlement::test_publish_with_key(
        2,
        dispatch.core_generation,
        dispatch.sequence.wrapping_add(1),
        request,
    ));
    assert!(settlement::pending());
    let active_before = inspect(|s| s.active(2));
    let spent_before = inspect(|s| s.cpu_spent_ns(2));
    assert!(matches!(
        recover_admitted(1, true, 100_000),
        Err(SvcError::Unauthorized)
    ));
    // CLAIMED custody is retained: the record cannot be replayed or delivered
    // and the substituted key never reaches apply/settle.
    assert!(settlement::occupied());
    assert!(!settlement::pending());
    assert_eq!(inspect(|s| s.active(2)), active_before);
    assert_eq!(inspect(|s| s.cpu_spent_ns(2)), spent_before);
    // The scheduler gate was released on the fail-closed branch.
    assert!(try_claim_settlement_scheduler());
    release_scheduler();
    assert!(recover_admitted(1, true, 100_000).unwrap().is_none());
}

#[cfg(feature = "unified-cpu-pool")]
#[test] fn unified_candidate_rejects_substituted_generation_without_accounting() {
    let dispatch = grant(2);
    let request = request(dispatch, 70_000);
    assert!(settlement::test_publish_with_key(
        2,
        dispatch.core_generation.wrapping_add(1),
        dispatch.sequence,
        request,
    ));
    let active_before = inspect(|s| s.active(2));
    let spent_before = inspect(|s| s.cpu_spent_ns(2));
    assert!(matches!(
        recover_admitted(1, true, 100_000),
        Err(SvcError::Unauthorized)
    ));
    assert!(settlement::occupied());
    assert!(!settlement::pending());
    assert_eq!(inspect(|s| s.active(2)), active_before);
    assert_eq!(inspect(|s| s.cpu_spent_ns(2)), spent_before);
    assert!(try_claim_settlement_scheduler());
    release_scheduler();
}

#[cfg(feature = "unified-cpu-pool")]
#[test] fn unified_candidate_rejects_a_record_misrouted_to_another_mailbox() {
    let dispatch = grant(1);
    let request = request(dispatch, 70_000);
    // The request names CPU/slot 1, but the pending record is in mailbox 2.
    assert!(settlement::test_publish_with_key(
        2,
        dispatch.core_generation,
        dispatch.sequence,
        request,
    ));
    let active_before = inspect(|s| s.active(1));
    let spent_before = inspect(|s| s.cpu_spent_ns(1));
    assert!(matches!(
        recover_admitted(1, true, 100_000),
        Err(SvcError::Unauthorized)
    ));
    assert!(settlement::occupied());
    assert!(!settlement::pending());
    assert_eq!(inspect(|s| s.active(1)), active_before);
    assert_eq!(inspect(|s| s.cpu_spent_ns(1)), spent_before);
    assert!(try_claim_settlement_scheduler());
    release_scheduler();
}
'''


class SignedSchedulerSettlementTests(unittest.TestCase):
    def test_dynamic_dispatch_preserves_wait_headroom_without_delaying_receipts(self):
        resident = RESIDENT.read_text()
        worker = block(BUSINESS.read_text(), "pub(crate) fn worker(")
        guard = block(worker, "if super::signed_resident::dynamic_dispatch_deferred(")
        self.assertLess(worker.index("if pending_permit.is_some()"), worker.index("dynamic_dispatch_deferred("))
        self.assertLess(worker.index("dynamic_dispatch_deferred("), worker.index("let dispatched = try_scheduler"))
        loop = block(resident, "fn run_tasks(")
        self.assertLess(loop.index("pace_dynamic_dispatch("), loop.index("settle_pending_business("))
        program = "\n".join((
            poll_program(),
            declaration(resident, "DYNAMIC_DISPATCH_RESUME_NS", "static"),
            # Replay legacy, cold OFF and full fixed rosters against the
            # extracted local ledger. Keep remote accounting in its crate.
            "const COLD_OFF: bool = !cfg!(full_roster);",
            "const LOAD_EVIDENCE: bool = false;",
            declaration(resident, "FIXED_HANDOFF_ROSTER").replace(
                'feature = "v040-role-handoff"', 'handoff_pacing'),
            block(resident, "fn pace_dynamic_dispatch(").replace(
                'feature = "v040-role-handoff"', 'handoff_pacing'),
            block(resident, "pub(super) fn dynamic_dispatch_deferred(").replace("pub(super) ", ""),
            r'''
// Exercise the actual worker branch. A mutable borrow stands in for the
// dispatch permit so sleeping with the permit held fails immediately.
fn reaches_scheduler(now: u64) -> bool {
    let gate = std::cell::RefCell::new(());
    let now_ns = || now;
    let mut waits = 0;
    let mut poll_later = || {
        assert!(gate.try_borrow_mut().is_ok());
        waits += 1;
    };
    for _ in 0..1 {
        let permit = gate.borrow_mut();
        // ACTUAL_DISPATCH_GUARD
        return true;
    }
    assert_eq!(waits, 1);
    false
}

#[test]
fn only_fresh_general_dispatches_wait_for_refill() {
    WAKE_READY.store(true, Ordering::Release);
    EPOCH.store(7, Ordering::Release);
    assert_eq!(FIXED_HANDOFF_ROSTER, cfg!(full_roster));
    let limit = if cfg!(full_roster) {
        KERNEL_COORDINATION_LIMIT_NS * 3 / 8
    } else if cfg!(handoff_pacing) {
        KERNEL_COORDINATION_LIMIT_NS / 2
    } else {
        KERNEL_COORDINATION_LIMIT_NS * 2 / 3
    };
    let mut b = Budget::seeded(Class::Coordination, limit - 1, true);
    pace_dynamic_dispatch(&b.ledger, b.now).unwrap();
    assert!(reaches_scheduler(b.now));
    b.gap_costs.push_back(1);
    b.sample_gap().unwrap();
    pace_dynamic_dispatch(&b.ledger, b.now).unwrap();
    assert!(!reaches_scheduler(b.now));
    assert!(!reaches_scheduler(WINDOW_NS - 1));
    SLOT.publish(mailbox::Key { generation: 7, sequence: 1 }, 42).unwrap();
    // Full-roster backpressure starts before the half-window retry gate.
    let delay = if cfg!(full_roster) { 1 } else { 4 };
    assert_eq!(retry(&b, WINDOW_NS), Ok(b.now + delay * SETTLEMENT_WALL_NS));
    let claim = SLOT.claim().unwrap();
    assert_eq!(claim.request(), 42);
    claim.applied(84).complete().unwrap();
    assert_eq!(SLOT.take(), Some(84));
    assert_eq!(SLOT.take(), None);
    // The previous window's ledger cannot close the new one.
    pace_dynamic_dispatch(&b.ledger, WINDOW_NS).unwrap();
    assert!(reaches_scheduler(WINDOW_NS));
    assert_eq!(b.ledger.kernel_coordination_spent(), limit);
    assert!(!b.ledger.ordinary_closed());
}
'''.replace("// ACTUAL_DISPATCH_GUARD", guard.replace("super::signed_resident::", ""))))
        self.run_cases(program, 8)
        self.run_cases(program, 8, ("--cfg", "handoff_pacing"))
        self.run_cases(program, 8, ("--cfg", "handoff_pacing", "--cfg", "cyxia_startup_catalog",
                                    "--cfg", "full_roster"))

    def test_actual_stopped_dispatch_custody_and_paid_completion(self):
        self.run_cases(source_program(), 15)
        self.run_cases(source_program(), 16, ("--cfg", 'feature="v0303-dynamic-runtime-trial"'))

    def test_paired_original_cpu_and_mailbox_recovery(self):
        self.run_cases(source_program(), 23, ("--cfg", "cyxia_completion_supply"))

    def test_ordinary_admission_mutation_is_rejected(self):
        program = source_program(admission_negative=True)
        with tempfile.TemporaryDirectory(prefix="cyx-admission-negative-") as temporary:
            folder = Path(temporary)
            source, binary = folder / "settlement.rs", folder / "settlement"
            source.write_text(program)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    str(source), "-o", str(binary)], text=True,
                                   capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            case = "native::mailbox_publication_between_scan_and_cas_blocks_ordinary_admission"
            ran = subprocess.run([str(binary), "--exact", case, "--nocapture"],
                                 text=True, capture_output=True, timeout=10)
            self.assertEqual(ran.returncode, 101, ran.stdout + ran.stderr)
            self.assertIn("mailbox publication must block new ordinary admission",
                          ran.stdout + ran.stderr)

    def test_unified_cpu_pool_candidate_admitted_recovery_model(self):
        self.run_cases(source_program(), 33,
                       ("--cfg", 'feature="unified-cpu-pool"'))

    def test_service_supply_requires_real_paid_ledger_turn(self):
        self.run_cases(supply_program(), 1,
                       ("--cfg", 'feature="unified-cpu-pool"'))

    def test_unified_cpu_pool_candidate_claim_key_mismatch_is_rejected(self):
        base = source_program()
        injected = base[: base.rfind("}")] + MISMATCH_CASES + "\n}\n"
        settlement = SETTLEMENT.read_text(encoding="utf-8")
        mailbox = SETTLEMENT.with_suffix("") / "mailbox.rs"
        settlement = settlement.replace(
            '#[path = "settlement/mailbox.rs"]',
            f'#[path = "{mailbox}"]',
        )
        self.assertNotIn('#[path = "settlement/mailbox.rs"]', settlement)
        with tempfile.TemporaryDirectory(
            prefix="cyx-settlement-mismatch-"
        ) as directory:
            copy = Path(directory) / "settlement.rs"
            # The production file and kernel build are untouched: the
            # cfg(test)-style publish seam exists only in this derived copy.
            copy.write_text(settlement + TEST_PUBLISH_HELPER, encoding="utf-8")
            program = injected.replace(str(SETTLEMENT), str(copy))
            self.assertIn(str(copy), program)
            self.run_cases(
                program, 31, ("--cfg", 'feature="unified-cpu-pool"')
            )

    def test_unified_cpu_pool_candidate_is_default_off_and_keeps_cpu0_only_recover(self):
        cargo = (ROOT / "kernel/Cargo.toml").read_text()
        self.assertIn("\nunified-cpu-pool = [\"cyxia-kernel-core/unified-cpu-pool\"]\n", cargo)
        default = next(line for line in cargo.splitlines() if line.startswith("default ="))
        self.assertNotIn("unified-cpu-pool", default)
        settlement = SETTLEMENT.read_text()
        recover = block(settlement, "pub(super) fn recover(")
        self.assertIn("cpu::registered_slot() != Some(0)", recover)
        self.assertIn("Err(SvcError::Unauthorized)", recover)
        self.assertIn('#[cfg(feature = "unified-cpu-pool")]\npub(super) fn recover_admitted(',
                      settlement)
        admitted = block(settlement, "pub(super) fn recover_admitted(")
        for guard in ("!supply.is_current(executing, now_ns())", "!admitted(executing)"):
            self.assertIn(guard, admitted)
        self.assertNotIn("paid_ns", admitted)
        self.assertNotIn("ServiceClass::Completion", settlement)
        self.assertNotIn("ServiceSupply::new", settlement)
        self.assertNotIn("paid_ns", settlement)
        supply = block(settlement, "impl ServiceSupply {")
        self.assertIn("pub(super) fn from_grant(turn: Turn) -> Option<Self>", supply)
        self.assertIn("cpu::registered_slot()?", supply)
        self.assertIn("turn.accounting_scope()", supply)
        self.assertIn("ServiceClass::from_ledger(ledger_class)?", supply)
        self.assertIn("reserved_ns < class.minimum_reserved_ns()", supply)
        self.assertIn("deadline_ns == 0", supply)
        self.assertIn("now < self.deadline_ns", supply)
        self.assertNotIn("pub(super) const fn new(", supply)
        self.assertIn("if !admitted(executing) {\n        return Ok(None);", admitted)
        self.assertIn("return Err(SvcError::Unauthorized);", admitted)
        current = block(settlement, "fn recover_current(")
        for identity in ("request.dispatch.cpu", "request.dispatch.core_generation",
                         "request.dispatch.sequence", "claim.key()"):
            self.assertIn(identity, current)
        # submit/take keep their original-CPU binding; only the recovery
        # consumer is admitted under the default-off candidate feature.
        for signature in ("pub(super) fn submit(", "pub(super) fn take("):
            self.assertIn("cpu::registered_slot() != Some(slot)",
                          block(settlement, signature))
        finish = (BUSINESS.with_suffix("") / "settlement_finish.rs").read_text()
        self.assertIn(
            '    let Some(index) = settlement::settlement_record_index(slot) else {',
            finish)
        index_fn = block(settlement, "pub(super) const fn settlement_record_index(")
        self.assertIn("slot: usize) -> Option<usize>", index_fn)
        self.assertIn("super::unified_slots::record_of(slot)", index_fn)
        self.assertIn("retire_cpu0(", finish)
        # W06: the default path has no candidate call. The feature-gated seam
        # sits at the existing settlement boundary, and the wrapper derives
        # both the executing CPU and its paid supply from the actual context.
        business = BUSINESS.read_text()
        resident = RESIDENT.read_text()
        self.assertNotIn("recover_admitted",
                         block(business, "pub(super) fn settlement_recovery_step("))
        wrapper = block(business, "pub(super) fn settlement_recovery_admitted(")
        self.assertIn(
            "grant: cyxia_kernel_core::control_plane::role_budget_v0199::Turn", wrapper)
        self.assertIn("let Some(supply) = settlement::ServiceSupply::from_grant(grant) else {",
                      wrapper)
        self.assertNotIn("paid_ns", wrapper)
        self.assertNotIn("request.dispatch.cpu", wrapper)
        self.assertNotIn("fn settlement_candidate_admitted(", resident)
        paid = block(resident, "fn settle_pending_business(")
        self.assertIn('#[cfg(feature = "unified-cpu-pool")]\n    let result =', paid)
        self.assertIn("signed_business::settlement_recovery_step(&mut checkpoint)", paid)
        self.assertNotIn("grant.reserved_ns()", paid)
        self.assertIn("slot == 0 && cpu::registered_slot() == Some(slot)", paid)
        self.assertLess(paid.index("Some(_) => return Ok(())"), paid.index("budget.sample_gap()"))
        self.assertLess(paid.index("reserve_kernel_with_wall("),
                        paid.index("settlement_recovery_admitted("))
        self.assertIn(
            "        0, Class::Recovery, SETTLEMENT_CPU_NS, SETTLEMENT_WALL_NS, start.wall,",
            paid,
        )

    def test_host_ledger_matches_the_production_cpu0_only_contract(self):
        harness = TEMPLATE.read_text()
        ledger = block(harness, "fn reserve_kernel_with_wall(")
        self.assertIn("if cpu != 0 { return Err(Error::Denied); }", ledger)
        self.assertNotIn("assert!(cpu < 4", ledger)
        self.assertIn("worker_cannot_borrow_the_resident_ledger", harness)

    def test_unified_prepaid_stopped_worker(self):
        self.run_cases(source_program(), 41, ("--cfg", 'feature="unified-cpu-pool"',
                                             "--cfg", "cyxia_completion_supply"))

    def test_idle_poll_debits_and_signed_realtime_fallback(self):
        source = poll_program()
        for flags, minimum in (((), 6), (("--cfg", "cyxia_business_realtime"), 6)):
            with self.subTest(flags=flags):
                self.run_cases(source, minimum, flags)

    def run_cases(self, program, minimum, flags=()):
        with tempfile.TemporaryDirectory(prefix="cyx-bounded-settlement-") as temporary:
            folder = Path(temporary)
            source, binary = folder / "settlement.rs", folder / "settlement"
            source.write_text(program)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", *flags,
                                    str(source), "-o", str(binary)], text=True,
                                   capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            listing = subprocess.check_output([str(binary), "--list"], text=True)
            cases = [line.removesuffix(": test") for line in listing.splitlines() if line.endswith(": test")]
            self.assertGreaterEqual(len(cases), minimum)
            for case in cases:
                with self.subTest(case=case):
                    ran = subprocess.run([str(binary), "--exact", case, "--nocapture"],
                                         text=True, capture_output=True, timeout=10)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    print(ran.stdout, end="")

    def test_settlement_finish_record_guard_resolves_cpu0_and_rejects_unknown(self):
        finish = (BUSINESS.with_suffix("") / "settlement_finish.rs").read_text()
        start = finish.index(
            "    let Some(index) = settlement::settlement_record_index(slot) else {"
        )
        end_marker = "    };"
        end = finish.index(end_marker, start) + len(end_marker)
        guard = finish[start:end].replace(
            "settlement::settlement_record_index(",
            "settlement_record_index(",
        )
        program = "\n".join((
            "#![allow(dead_code, unused_variables)]",
            "const BUSINESS_FAULT: u64 = 7;",
            'fn fatal(reason: u64) -> ! { panic!("fatal {reason}") }',
            '#[path = "ACTUAL_SLOTS"]',
            "mod unified_slots;",
            "fn settlement_record_index(slot: usize) -> Option<usize> {",
            "    unified_slots::record_of(slot)",
            "}",
            "fn slot_index(slot: usize) -> usize {",
            guard,
            "    index",
            "}",
            r'''
#[test]
fn cpu0_resolves_to_record_three_and_unknown_slots_fail_closed() {
    assert_eq!(slot_index(0), 3);
    assert_eq!(slot_index(1), 0);
    assert_eq!(slot_index(2), 1);
    assert_eq!(slot_index(3), 2);
    assert!(std::panic::catch_unwind(|| slot_index(4)).is_err());
    assert!(std::panic::catch_unwind(|| slot_index(usize::MAX)).is_err());
}
''',
        )).replace(
            "ACTUAL_SLOTS",
            str(BUSINESS.with_suffix("") / "unified_slots.rs"),
        )
        self.run_cases(
            program,
            1,
            ("-C", "overflow-checks=off"),
        )

    def test_worker_yields_without_a_masked_wait_and_keeps_its_permit(self):
        business = BUSINESS.read_text()
        settlement = SETTLEMENT.read_text()
        for removed in ("fn settle_scheduler", "fn claim_settlement", "wait_scheduler_event",
                        "pause_contended_settlement", "SCHEDULER_WAITING"):
            self.assertNotIn(removed, business)
        worker = block(business, "pub(crate) fn worker(")
        retained = block(worker, "if pending_permit.is_some() {")
        self.assertIn("settlement::take(slot)", retained)
        self.assertLess(retained.index("settlement::take(slot)"), retained.index("drop(pending_permit.take())"))
        self.assertIn("poll_later();", retained)
        self.assertIn("continue;", retained)
        self.assertEqual(worker.count("settlement::submit(request)"), 3)
        self.assertEqual(worker.count("pending_permit = Some(permit)"), 3)
        submit = block(settlement, "pub(super) fn submit(")
        self.assertLess(submit.index(".publish("), submit.index("notify_settlement();"))
        self.assertEqual(submit.count("notify_settlement();"), 1)
        self.assertNotIn("timer::cpu_elapsed_ns", settlement)
        self.assertNotIn("loop {", settlement)
        self.assertIn("const CPUS: usize = cyxia_contracts::CPU_CAPACITY;", settlement)
        resident = RESIDENT.read_text()
        paid = block(resident, "fn settle_pending_business(")
        self.assertLess(paid.index("budget.settle(grant, start, 0)?"),
                        paid.index("signed_business::settlement_recovery_complete(completion)"))
        self.assertIn("signed_business::SETTLEMENT_METADATA_BYTES", resident)
        self.assertIn("settle_pending_business(budget)?;", resident)

    def test_recovered_completion_wakes_only_the_original_realtime_worker(self):
        settlement = SETTLEMENT.read_text()
        self.assertIn(
            "pub(in super::super) struct Completion(Applied<'static, Request, Receipt>, usize, bool);",
            settlement,
        )
        self.assertIn(
            "Ok(Some(Completion(claim.applied(receipt), slot, realtime)))", settlement
        )
        recover = block(settlement, "fn recover_current(")
        self.assertIn("scheduler\n            .active_is_realtime(&request.dispatch)\n            .unwrap_or(false);",
                      recover)
        self.assertLess(
            recover.index("active_is_realtime(&request.dispatch)"),
            recover.index("(apply(scheduler, request), realtime)"),
        )
        complete = block(settlement, "pub(super) fn complete(completion: Completion)")
        self.assertIn("let (slot, realtime) = (completion.1, completion.2);", complete)
        self.assertIn("if realtime {", complete)
        self.assertEqual(complete.count("wake_completed_worker(slot)"), 1)
        self.assertLess(
            complete.index(".complete()"),
            complete.index("super::wake_completed_worker(slot)"),
        )
        self.assertLess(complete.index("if realtime {"), complete.index("wake_completed_worker(slot)"))
        business = BUSINESS.read_text()
        wake = block(business, "pub(super) fn wake_completed_worker(slot: usize)")
        self.assertIn("cpu::registered_slot() != Some(0)", wake)
        self.assertIn("unified_slots::remote(slot)", wake)
        self.assertIn("WAKE_TARGETS.target(0).is_none()", wake)
        self.assertIn("let Some(target) = WAKE_TARGETS.target(slot)", wake)
        self.assertIn("send_sgi(REALTIME_WAKE_IRQ as u8, target)", wake)
        self.assertEqual(wake.count("send_sgi("), 1)
        self.assertNotIn("settlement::", wake)
        self.assertNotIn("loop", wake)
        self.assertNotIn("send_sgi(", complete)


if __name__ == "__main__":
    unittest.main()

"""Measured headroom for the CPU0 settlement Recovery grant.

The runtime-arena trial failed with ``V020_SIGNED_RESIDENT_OVERRUN a=0
b=119381 c=100000`` (cc8 attempt 1) and ``a=0 b=111724 c=100000`` (e8 attempt
1) while ``settle_pending_business`` served pending work under the old
100_000 ns Recovery grant.  This suite pins the raised 500_000 ns grant and
executes the actual ``settle_pending_business`` and ``Cpu0BudgetLedger``
against a deterministic clock seam:

* the two measured actuals (111_724 / 119_381 ns) are admitted;
* the exact 500_000 ns grant is admitted and a further nanosecond still faults closed;
* the old 100_000 ns grant still rejects both measured actuals;
* the half-grant checkpoint and the 2 ms wall margin keep their boundaries.

Only the clock, the settlement service work and the completion sink are host
seams.  The ledger settlement, actual charge, overrun/deadline faults and
receipt ordering are production source.  No native timing claim is made.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_recovery_admission import ledger_source
from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
RESIDENT = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"


def production_constant(source, name):
    match = re.search(r"const " + name + r":\s*u64\s*=\s*([0-9_]+);", source)
    if match is None:
        raise AssertionError("missing production constant " + name)
    return int(match.group(1).replace("_", ""))


def harness_source():
    resident = RESIDENT.read_text()
    constants = "\n".join(
        re.search(r"const " + name + r":\s*u64\s*=\s*[0-9_]+;", resident)[0]
        for name in ("SETTLEMENT_CPU_NS", "SETTLEMENT_WALL_NS"))
    return "\n".join((
        ledger_source(),
        TEMPLATE
        .replace("// ACTUAL_CONSTANTS", constants)
        .replace("// ACTUAL_SETTLEMENT", function(resident, "fn settle_pending_business("))
        .replace("// ACTUAL_BOUNDARY", function(resident, "fn next_boundary(")),
    ))


TEMPLATE = r'''
// ACTUAL_CONSTANTS

// Test seam for the production settle_pending_business path.  The actual
// resident function and Cpu0BudgetLedger are compiled unchanged; only the
// clock, settlement service body and completion sink are deterministic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sample { wall: u64, cpu_tick: u64 }
#[derive(Debug, PartialEq, Eq)]
enum Fault {
    Operation(Error),
    Budget { actor: u64, used: u64, prepaid: u64 },
    Deadline { actor: u64, ended: u64, deadline: u64 },
}
impl From<Error> for Fault { fn from(error: Error) -> Self { Self::Operation(error) } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SvcError { Unauthorized, Busy, Unknown }

const WALL_START: u64 = 1_000_000;
const MEASURED: [u64; 2] = [111_724, 119_381];
const OLD_SETTLEMENT_CPU_NS: u64 = 100_000;

#[derive(Clone, Copy)]
struct Clock { wall: u64, cpu_tick: u64 }
#[derive(Clone, Copy)]
struct Service {
    pending: bool,
    used: u64,
    wall_advance: u64,
    checkpoint_after: bool,
    completions: u64,
}
thread_local! {
    static CLOCK: core::cell::Cell<Clock> = const {
        core::cell::Cell::new(Clock { wall: WALL_START, cpu_tick: 0 })
    };
    static SERVICE: core::cell::Cell<Service> = const {
        core::cell::Cell::new(Service {
            pending: false, used: 0, wall_advance: 0, checkpoint_after: false, completions: 0,
        })
    };
}
fn clock() -> Clock { CLOCK.with(|c| c.get()) }
fn now_ns() -> u64 { clock().wall }
fn reset_service(used: u64, checkpoint_after: bool, wall_advance: u64) {
    CLOCK.with(|c| c.set(Clock { wall: WALL_START, cpu_tick: 0 }));
    SERVICE.with(|s| s.set(Service {
        pending: true, used, wall_advance, checkpoint_after, completions: 0,
    }));
}
fn reset_clock(wall: u64) { CLOCK.with(|c| c.set(Clock { wall, cpu_tick: 0 })); }
fn completions() -> u64 { SERVICE.with(|s| s.get().completions) }
fn service_pending() -> bool { SERVICE.with(|s| s.get().pending) }

mod timer {
    pub fn cpu_ticks() -> u64 { super::clock().cpu_tick }
    pub fn cpu_ns(ticks: u64) -> u64 { ticks }
}

mod signed_business {
    use super::*;
    pub fn settlement_pending() -> bool { SERVICE.with(|s| s.get().pending) }
    // Mirrors Settlement::recover: a checkpoint is taken before the work and,
    // when enabled here, again after a bounded step before claim/apply.  CPU
    // is spent only while the service actually runs.
    pub fn settlement_recovery_step(
        checkpoint: &mut impl FnMut() -> Result<(), SvcError>,
    ) -> Result<Option<()>, SvcError> {
        checkpoint()?;
        SERVICE.with(|cell| {
            let mut service = cell.get();
            let mut clock = super::clock();
            clock.cpu_tick += service.used;
            clock.wall += service.wall_advance;
            super::CLOCK.with(|c| c.set(clock));
            if service.checkpoint_after { checkpoint()?; }
            cell.set(service);
            Ok(Some(()))
        })
    }
    pub fn settlement_recovery_complete(_: ()) {
        SERVICE.with(|cell| {
            let mut service = cell.get();
            service.completions += 1;
            service.pending = false;
            cell.set(service);
        });
    }
}

struct Budget {
    ledger: Cpu0BudgetLedger,
    // (reserved, actual, overrun, crossed_window, deadline)
    settlements: Vec<(u64, u64, bool, bool, u64)>,
}
impl Budget {
    fn new() -> Self { Self { ledger: Cpu0BudgetLedger::new(), settlements: Vec::new() } }
    fn sample_gap(&mut self) -> Result<Sample, Fault> {
        let c = clock();
        Ok(Sample { wall: c.wall, cpu_tick: c.cpu_tick })
    }
    // Production Budget::settle_observing order: charge the real ledger,
    // report actual > reserved as Fault::Budget before Fault::Deadline, and
    // never clip or forgive the measured actual.  The Python test pins the
    // exact production branches before compiling this harness.
    fn settle(&mut self, grant: Turn, start: Sample, _returned: u64) -> Result<u64, Fault> {
        let end = clock();
        let actual = end.cpu_tick.checked_sub(start.cpu_tick).ok_or(Fault::Operation(Error::Clock))?;
        let receipt = self.ledger.settle(0, grant, actual, end.wall)?;
        self.settlements.push((
            grant.reserved_ns(), actual, receipt.overrun, receipt.crossed_window, grant.deadline_ns(),
        ));
        let actor = grant.accounting_scope().1.map_or(0, |(_, actor)| actor.id);
        if receipt.actual_ns > grant.reserved_ns() {
            return Err(Fault::Budget { actor, used: receipt.actual_ns, prepaid: grant.reserved_ns() });
        }
        if receipt.overrun || receipt.crossed_window {
            return Err(Fault::Deadline { actor, ended: end.wall, deadline: grant.deadline_ns() });
        }
        Ok(receipt.actual_ns)
    }
}

// ACTUAL_SETTLEMENT
// ACTUAL_BOUNDARY

#[test]
fn measured_runtime_arena_settlements_are_admitted_by_the_500us_grant() {
    assert_eq!(SETTLEMENT_CPU_NS, 500_000);
    assert_eq!(SETTLEMENT_WALL_NS, 2_000_000);
    assert_eq!(SETTLEMENT_CPU_NS / 2, 250_000);
    assert_eq!(CLASS_LIMITS[Class::Recovery.index()], 8_000_000);
    // 500 us is 6.25% of the Recovery class and the half-grant checkpoint is
    // still above the measured maximum.
    assert!(SETTLEMENT_CPU_NS * 16 <= CLASS_LIMITS[Class::Recovery.index()]);
    assert!(SETTLEMENT_CPU_NS / 2 > *MEASURED.iter().max().unwrap());
    for used in MEASURED {
        reset_service(used, false, 0);
        let mut budget = Budget::new();
        assert_eq!(settle_pending_business(&mut budget), Ok(()), "used {used}");
        assert_eq!(completions(), 1, "used {used}");
        assert!(!service_pending());
        assert_eq!(
            budget.settlements,
            vec![(SETTLEMENT_CPU_NS, used, false, false, WALL_START + SETTLEMENT_WALL_NS)],
            "used {used}",
        );
        assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), used);
        assert_eq!(budget.ledger.spent(Class::Recovery), used);
        assert!(!budget.ledger.ordinary_closed(), "admitted actual must not fence");
    }
}

#[test]
fn exact_grant_boundary_is_admitted_and_one_nanosecond_past_is_fail_closed() {
    reset_service(SETTLEMENT_CPU_NS, false, 0);
    let mut budget = Budget::new();
    assert_eq!(settle_pending_business(&mut budget), Ok(()));
    assert_eq!(completions(), 1);
    assert_eq!(
        budget.settlements,
        vec![(SETTLEMENT_CPU_NS, SETTLEMENT_CPU_NS, false, false, WALL_START + SETTLEMENT_WALL_NS)],
    );
    assert!(!budget.ledger.ordinary_closed());
    assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), SETTLEMENT_CPU_NS);

    reset_service(SETTLEMENT_CPU_NS + 1, false, 0);
    let mut budget = Budget::new();
    assert_eq!(
        settle_pending_business(&mut budget),
        Err(Fault::Budget {
            actor: 0, used: SETTLEMENT_CPU_NS + 1, prepaid: SETTLEMENT_CPU_NS,
        }),
    );
    assert_eq!(completions(), 0, "an overrun must not publish completion");
    assert!(service_pending(), "custody remains pending");
    assert_eq!(budget.settlements.len(), 1);
    assert!(budget.settlements[0].2, "ledger must retain the real overrun");
    assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), SETTLEMENT_CPU_NS + 1);
    assert!(budget.ledger.ordinary_closed());
    assert_eq!(
        budget.ledger.reserve_kernel_with_wall(0, Class::Coordination, 1, 1, WALL_START),
        Err(Error::Denied),
    );
}

#[test]
fn old_100us_grant_still_rejects_every_measured_actual() {
    for used in MEASURED {
        reset_clock(WALL_START);
        let mut budget = Budget::new();
        let start = Sample { wall: WALL_START, cpu_tick: 0 };
        let grant = budget.ledger
            .reserve_kernel_with_wall(0, Class::Recovery, OLD_SETTLEMENT_CPU_NS, SETTLEMENT_WALL_NS, WALL_START)
            .unwrap();
        CLOCK.with(|c| c.set(Clock { wall: WALL_START, cpu_tick: used }));
        assert_eq!(
            budget.settle(grant, start, 0),
            Err(Fault::Budget { actor: 0, used, prepaid: OLD_SETTLEMENT_CPU_NS }),
            "the old 100_000 ns grant must still reject the captured actual",
        );
        assert!(budget.settlements[0].2, "old failure remains an overrun");
        assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), used);
        assert!(budget.ledger.ordinary_closed());
        assert!(used > OLD_SETTLEMENT_CPU_NS, "captured actual remains above the old grant");
    }
}

#[test]
fn half_grant_checkpoint_still_bounds_recovery_before_completion() {
    let half = SETTLEMENT_CPU_NS / 2;
    for used in [111_724, 119_381, half - 1] {
        reset_service(used, true, 0);
        let mut budget = Budget::new();
        assert_eq!(settle_pending_business(&mut budget), Ok(()), "used {used}");
        assert_eq!(completions(), 1, "used {used}");
        assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), used);
        assert!(!budget.ledger.ordinary_closed());
    }
    for used in [half, half + 1] {
        reset_service(used, true, 0);
        let mut budget = Budget::new();
        assert_eq!(settle_pending_business(&mut budget), Ok(()), "used {used}");
        assert_eq!(completions(), 0, "half-grant checkpoint aborts completion for used {used}");
        assert!(service_pending());
        assert_eq!(budget.settlements.len(), 1);
        assert_eq!(budget.settlements[0].1, used);
        assert!(!budget.settlements[0].2 && !budget.settlements[0].3);
        assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), used);
        assert!(!budget.ledger.ordinary_closed());
    }
}

#[test]
fn wall_deadline_still_faults_closed_without_completion() {
    reset_service(100, true, SETTLEMENT_WALL_NS + 1);
    let deadline = WALL_START + SETTLEMENT_WALL_NS;
    let mut budget = Budget::new();
    assert_eq!(
        settle_pending_business(&mut budget),
        Err(Fault::Deadline { actor: 0, ended: deadline + 1, deadline }),
    );
    assert_eq!(completions(), 0);
    assert!(service_pending());
    assert!(budget.settlements[0].2);
    assert!(!budget.settlements[0].3);
    assert!(budget.ledger.ordinary_closed());
    assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), 100);
}

#[test]
fn wall_margin_guard_and_single_grant_per_turn_are_unchanged() {
    // The unchanged 2 ms wall margin still defers a grant with too little
    // room left in the accounting window.
    reset_service(5_000, false, 0);
    CLOCK.with(|c| c.set(Clock { wall: WINDOW_NS - SETTLEMENT_WALL_NS + 1, cpu_tick: 0 }));
    let mut budget = Budget::new();
    assert_eq!(settle_pending_business(&mut budget), Ok(()));
    assert_eq!(budget.settlements.len(), 0, "insufficient wall margin must not reserve");
    assert_eq!(completions(), 0);
    assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), 0);

    reset_service(5_000, false, 0);
    CLOCK.with(|c| c.set(Clock { wall: WINDOW_NS - SETTLEMENT_WALL_NS, cpu_tick: 0 }));
    let mut budget = Budget::new();
    assert_eq!(settle_pending_business(&mut budget), Ok(()));
    assert_eq!(budget.settlements, vec![(SETTLEMENT_CPU_NS, 5_000, false, false, WINDOW_NS)]);
    assert_eq!(completions(), 1);
    assert_eq!(budget.ledger.lifetime_spent(Class::Recovery), 5_000);
    assert!(!budget.ledger.ordinary_closed());
}
'''


class SettlementHeadroomTests(unittest.TestCase):
    def test_production_grant_is_500us_with_measured_rationale(self):
        resident = RESIDENT.read_text()
        self.assertEqual(production_constant(resident, "SETTLEMENT_CPU_NS"), 500_000)
        self.assertEqual(production_constant(resident, "SETTLEMENT_WALL_NS"), 2_000_000)
        # cc8 attempt 1: 119_381 > 100_000; e8 attempt 1: 111_724 > 100_000.
        self.assertGreater(119_381, 100_000)
        self.assertGreater(111_724, 100_000)
        self.assertGreaterEqual(500_000 / 119_381, 4.18)
        self.assertGreater(500_000 // 2, 119_381)
        before = resident[
            resident.rindex("// One stopped dispatch per turn", 0,
                            resident.index("const SETTLEMENT_CPU_NS")):resident.index("const SETTLEMENT_CPU_NS")]
        self.assertIn("b=119381", before)
        self.assertIn("b=111724", before)
        self.assertIn("119_381", before)
        self.assertIn("100_000", before)
        self.assertIn("250_000", before)
        self.assertIn("500_000", before)
        self.assertIn("b=330896", before)
        self.assertIn("2.09x", before)
        self.assertIn("half-grant checkpoint", before)
        self.assertNotIn("const SETTLEMENT_CPU_NS: u64 = 100_000;", resident)

    def test_fail_closed_settlement_checkpoint_and_wall_margin_remain(self):
        resident = RESIDENT.read_text()
        paid = function(resident, "fn settle_pending_business(")
        self.assertIn(
            "if now_ns() >= grant.deadline_ns() || used >= SETTLEMENT_CPU_NS / 2 {",
            paid,
        )
        self.assertIn("return Err(SvcError::Busy);", paid)
        # Both builds prepay once. The unified branch rechecks the
        # registered CPU and gives this same grant to the admitted path.
        reserve = "budget.ledger.reserve_kernel_with_wall("
        legacy = "signed_business::settlement_recovery_step(&mut checkpoint)"
        admitted = "signed_business::settlement_recovery_admitted("
        for call in (reserve, legacy, admitted):
            self.assertEqual(paid.count(call), 1)
        self.assertIn('#[cfg(not(feature = "unified-cpu-pool"))]\n    let result = ' + legacy, paid)
        self.assertIn('#[cfg(feature = "unified-cpu-pool")]\n    let result = ' + admitted, paid)
        self.assertLess(paid.index("match cpu::registered_slot()"), paid.index(reserve))
        self.assertIn("Some(_) => return Ok(())", paid[:paid.index(reserve)])
        self.assertLess(paid.index(reserve), paid.index(legacy))
        self.assertLess(paid.index(reserve), paid.index(admitted))
        self.assertIn("slot == 0 && cpu::registered_slot() == Some(slot), grant, &mut checkpoint,",
                      " ".join(paid[paid.index(admitted):].split()))
        self.assertLess(paid.index(admitted), paid.index("budget.settle(grant, start, 0)?"))
        self.assertLess(
            paid.index("budget.settle(grant, start, 0)?"),
            paid.index("signed_business::settlement_recovery_complete(completion)"),
        )
        self.assertNotIn("saturating_sub", paid)
        self.assertNotIn("min(grant", paid)
        observing = function(resident, "fn settle_observing(")
        self.assertIn("let receipt = end.settle(&mut self.ledger, grant)?;", observing)
        self.assertIn("if receipt.actual_ns > grant.reserved_ns() {", observing)
        self.assertIn("Fault::Budget {", observing)
        self.assertIn("if receipt.overrun || receipt.crossed_window {", observing)
        self.assertIn("Fault::Deadline {", observing)
        self.assertNotIn("grant.reserved_ns()).min", observing)

    def test_measured_admission_and_fail_closed_boundaries_execute_production(self):
        with tempfile.TemporaryDirectory(prefix="cyx-settlement-headroom-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "settlement_headroom.rs", directory / "settlement_headroom"
            source.write_text(harness_source())
            built = subprocess.run(
                [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                 str(source), "-o", str(binary)],
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--nocapture"],
                text=True, capture_output=True, timeout=20,
            )
            print(ran.stdout + ran.stderr)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("6 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

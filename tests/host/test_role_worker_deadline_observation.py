"""Host guard and extracted native role-worker deadline diagnostic test.

The test executes the actual recorder and settle function with a fault-injectable
scheduler/clock boundary. It does not qualify a native worker, timer or grant.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "kernel/src/arch/aarch64/production/signed_business/role_worker.rs"
PARENT_SOURCE = SOURCE.parent.parent / "signed_business.rs"


def function(source, name):
    start = source.index("fn " + name + "(")
    brace = source.index("{", start)
    depth = 1
    end = brace + 1
    while depth:
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
        end += 1
    return source[start:end]


HARNESS = r"""
use std::sync::atomic::{AtomicU64, Ordering};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
const BUSINESS_RECORDS: usize = 4;
// WALL_NS_ACTUAL
mod smp { pub mod cpu_inventory {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BootCpu { pub topology: u64, pub generation: u64 }
}}
use smp::cpu_inventory::BootCpu;
#[derive(Clone, Copy)]
struct ControlCredit { cpu: u16, sequence: u64, core_generation: u64, window: u64,
    started_ns: u64, reserved_ns: u64 }
thread_local! {
    static ACTUAL: Cell<u64> = Cell::new(0);
    static END: Cell<u64> = Cell::new(0);
    static SLOT: Cell<usize> = Cell::new(1);
    static ACCEPT: Cell<bool> = Cell::new(true);
    static CLAIM: Cell<bool> = Cell::new(true);
    static FAILED_CLAIMS: Cell<u64> = Cell::new(0);
    static MISSED_CLAIM: Cell<bool> = Cell::new(false);
    static FAILED_WALL: Cell<u64> = Cell::new(101);
    static SCRIPTED: Cell<bool> = Cell::new(false);
    static MISSED_WALLS: RefCell<VecDeque<u64>> = RefCell::new(VecDeque::new());
    static SLEEPS: RefCell<Vec<(u64,bool)>> = RefCell::new(Vec::new());
    static CALLS: Cell<u64> = Cell::new(0);
    static CLOCK_READS: Cell<u64> = Cell::new(0);
}
mod timer {
    pub fn cpu_elapsed_ns(_: u64) -> u64 {
        super::CLOCK_READS.set(super::CLOCK_READS.get()+1);
        super::ACTUAL.get()
    }
}
mod cpu { pub fn registered_slot() -> Option<usize> { Some(super::SLOT.get()) } }
fn now_ns() -> u64 {
    CLOCK_READS.set(CLOCK_READS.get()+1);
    if MISSED_CLAIM.replace(false) {
        if SCRIPTED.get() {
            MISSED_WALLS.with(|samples| samples.borrow_mut().pop_front().expect("missing failed-claim wall sample"))
        } else {
            let wall = FAILED_WALL.get(); FAILED_WALL.set(wall+1); wall
        }
    } else { END.get() }
}
fn sleep_until(target: u64, before_publication: bool) {
    assert!(SCRIPTED.get(), "unexpected wait in this fixture");
    SLEEPS.with(|sleeps| sleeps.borrow_mut().push((target,before_publication)));
}
fn try_claim_settlement_scheduler() -> bool {
    if !CLAIM.get() { return false; }
    let count=FAILED_CLAIMS.get();
    if count == 0 { true }
    else { FAILED_CLAIMS.set(count-1); MISSED_CLAIM.set(true); false }
}
struct Scheduler;
impl Scheduler {
    fn complete_control(&mut self, credit: ControlCredit, actual: u64, end: u64) -> Result<(), ()> {
        assert_eq!((credit.cpu,actual,end),(SLOT.get() as u16,ACTUAL.get(),END.get()));
        CALLS.set(CALLS.get()+1); ACCEPT.get().then_some(()).ok_or(())
    }
}
fn access_scheduler<T>(f: impl FnOnce(&mut Scheduler) -> T) -> T { f(&mut Scheduler) }
// ACTUAL
fn reset() {
    for word in FAILURE.iter().chain(DEADLINE_DETAIL.iter()).chain(DEADLINE_GATE.iter()) { word.store(0, Ordering::Relaxed); }
    FAILED_CLAIMS.set(0); MISSED_CLAIM.set(false); FAILED_WALL.set(101);
    SCRIPTED.set(false);
    MISSED_WALLS.with(|samples| samples.borrow_mut().clear());
    SLEEPS.with(|sleeps| sleeps.borrow_mut().clear());
    SLOT.set(1); CLAIM.set(true); ACCEPT.set(true); CALLS.set(0); CLOCK_READS.set(0);
    ACTUAL.set(7); END.set(110);
}
fn credit(slot: u16) -> ControlCredit {
    ControlCredit { cpu: slot, sequence: 77, core_generation: 9, window: 1,
        started_ns: 100, reserved_ns: 20 }
}
fn instance() -> BootCpu { BootCpu { topology: 4, generation: 12 } }
fn observed() -> [u64; 14] {
    core::array::from_fn(|i| DEADLINE_DETAIL[i].load(Ordering::Acquire))
}
fn gate_observed() -> [u64; 5] {
    core::array::from_fn(|i| DEADLINE_GATE[i].load(Ordering::Acquire))
}
#[test]
fn accepted_late_settlement_publishes_exact_first_detail() {
    reset();
    assert_eq!(settle(credit(1), 3, 105, instance(), || true), None);
    assert_eq!(CALLS.get(),1);
    assert_eq!(CLOCK_READS.get(),2);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),4);
    let first=observed();
    assert_eq!(first,[2, DEADLINE_DETAIL_MAGIC, 1, 1, 4, 12, 77, 9, 1, 100, 105, 110, 20, 7]);
    SLOT.set(2); END.set(120); ACTUAL.set(8);
    assert_eq!(settle(credit(2), 5, 106, BootCpu { topology: 6, generation: 13 }, || true), None);
    assert_eq!(CALLS.get(),2);
    assert_eq!(FAILURE[2].load(Ordering::Acquire),4);
    assert_eq!(observed(),first);
    assert_eq!(gate_observed(),[DEADLINE_GATE_MAGIC,1,0,0,0]);
}
#[test]
fn timely_success_and_other_failure_paths_never_publish_deadline_detail() {
    reset();
    assert_eq!(settle(credit(1), 3, 110, instance(), || true),Some((100,110,7)));
    assert_eq!(CALLS.get(),1);
    assert_eq!(CLOCK_READS.get(),2);
    assert_eq!(observed(),[0;14]);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),0);

    reset();
    assert_eq!(settle(credit(1), 3, 105, instance(), || false),None);
    assert_eq!(CALLS.get(),0);
    assert_eq!(CLOCK_READS.get(),0);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),1);
    assert_eq!(observed(),[0;14]);

    reset();ACTUAL.set(0);
    assert_eq!(settle(credit(1), 3, 105, instance(), || true),None);
    assert_eq!(CALLS.get(),0);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),2);
    assert_eq!(observed(),[0;14]);

    reset();ACCEPT.set(false);
    assert_eq!(settle(credit(1), 3, 105, instance(), || true),None);
    assert_eq!(CALLS.get(),1);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),3);
    assert_eq!(observed(),[0;14]);

    reset();CLAIM.set(false);
    assert_eq!(settle(credit(1), 3, 105, instance(), || true),None);
    assert_eq!(CALLS.get(),0);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),5);
    assert_eq!(observed(),[0;14]);
}
#[test]
fn late_and_timely_settlement_after_two_failed_claims() {
    reset();
    FAILED_CLAIMS.set(2);
    assert_eq!(settle(credit(1),3,105,instance(),||true),None);
    assert_eq!(CALLS.get(),1);
    assert_eq!(CLOCK_READS.get(),6);
    assert_eq!(gate_observed(),[DEADLINE_GATE_MAGIC,1,2,101,102]);
    assert_eq!(observed()[0],2);
    let first=gate_observed();
    assert_eq!(settle(credit(1),3,105,instance(),||true),None);
    assert_eq!(gate_observed(),first);

    reset();
    FAILED_CLAIMS.set(2);
    assert_eq!(settle(credit(1),3,110,instance(),||true),Some((100,110,7)));
    assert_eq!(CALLS.get(),1);
    assert_eq!(CLOCK_READS.get(),6);
    assert_eq!(observed(),[0;14]);
    assert_eq!(gate_observed(),[0;5]);
}
// Script only the clock and gate outcomes. Intermediate wall samples below
// are synthetic; the first/last and terminal samples in the ten-miss case
// mirror the actual retained vfork trace. No wall/CPU qualification is claimed.
fn script_misses(samples: &[u64], failures: u64) {
    SCRIPTED.set(true);
    FAILED_CLAIMS.set(failures);
    MISSED_WALLS.with(|queue| queue.borrow_mut().extend(samples.iter().copied()));
}
fn observed_sleeps() -> Vec<(u64,bool)> {
    SLEEPS.with(|sleeps| sleeps.borrow().clone())
}
#[test]
fn ten_failed_claims_use_two_bounded_sleeps_then_accept_late_debit() {
    reset();
    let grant=ControlCredit {
        cpu:1, sequence:3, core_generation:9, window:535,
        started_ns:53_505_867_472, reserved_ns:2_000_000
    };
    let deadline=53_510_867_472;
    ACTUAL.set(522_831); END.set(53_511_023_728);
    script_misses(&[
        53_508_407_776,53_508_507_776,53_508_607_776,53_508_707_776,
        53_508_807_776,53_508_907_776,53_509_007_776,53_509_107_776,
        53_510_700_000,53_510_755_296
    ],10);
    assert_eq!(settle(grant,3,deadline,instance(),||true),None);
    assert_eq!(CALLS.get(),1);
    assert_eq!(CLOCK_READS.get(),22);
    assert_eq!(FAILED_CLAIMS.get(),0);
    assert!(MISSED_WALLS.with(|samples| samples.borrow().is_empty()));
    assert_eq!(observed_sleeps(),vec![(53_510_750_000,false),(53_510_805_296,false)]);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),4);
    assert_eq!(observed(),[2,DEADLINE_DETAIL_MAGIC,1,1,4,12,3,9,535,
        53_505_867_472,53_510_867_472,53_511_023_728,2_000_000,522_831]);
    assert_eq!(gate_observed(),[DEADLINE_GATE_MAGIC,1,10,53_508_407_776,53_510_755_296]);
}
#[test]
fn missed_gate_stops_at_deadline_and_never_fabricates_paid_deadline() {
    reset();
    let grant=ControlCredit {
        cpu:1, sequence:3, core_generation:9, window:535,
        started_ns:53_505_867_472, reserved_ns:2_000_000
    };
    let deadline=53_510_867_472;
    ACTUAL.set(522_831); END.set(deadline);
    script_misses(&[
        53_508_407_776,53_508_507_776,53_508_607_776,53_508_707_776,
        53_508_807_776,53_508_907_776,53_509_007_776,53_509_107_776,
        53_510_827_472,53_510_867_472
    ],20);
    assert_eq!(settle(grant,3,deadline,instance(),||true),None);
    assert_eq!(CALLS.get(),0);
    assert_eq!(CLOCK_READS.get(),19);
    assert_eq!(FAILED_CLAIMS.get(),10);
    assert!(MISSED_WALLS.with(|samples| samples.borrow().is_empty()));
    assert_eq!(observed_sleeps(),vec![(deadline,false)]);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),5);
    assert_eq!(observed(),[0;14]);
    assert_eq!(gate_observed(),[0;5]);
}
#[test]
fn interrupted_publication_is_not_overwritten() {
    reset(); DEADLINE_DETAIL[0].store(1,Ordering::Release);
    assert_eq!(settle(credit(1),3,105,instance(),||true),None);
    assert_eq!(observed()[0],1);
    assert!(observed()[1..].iter().all(|&v|v==0));
    assert_eq!(gate_observed(),[0;5]);
    assert_eq!(FAILURE[1].load(Ordering::Acquire),4);
}
"""


class RoleWorkerDeadlineObservation(unittest.TestCase):
    def test_source_only_failure_after_original_paid_settlement(self):
        source = SOURCE.read_text()
        settle = function(source, "settle")
        record = function(source, "record_deadline_failure")
        self.assertIn("const DEADLINE_DETAIL_WORDS: usize = 14;", source)
        self.assertIn("core::mem::size_of_val(&DEADLINE_DETAIL)", source)
        self.assertIn("core::mem::size_of_val(&DEADLINE_GATE)", source)
        self.assertIn("const DEADLINE_GATE_WORDS: usize = 5;", source)
        self.assertEqual(settle.count("now_ns()"), 2)
        self.assertEqual(settle.count("timer::cpu_elapsed_ns(started)"), 2)
        self.assertRegex(settle, r"let now = now_ns\(\);\s*"
                                 r"if attempt == 0 \{\s*first_failed_ns = now;\s*\}\s*"
                                 r"last_failed_ns = now;\s*if attempt == POLLS")
        self.assertIn("const QUICK: u64 = 8;", settle)
        self.assertIn("const RETRY_NS: u64 = 50_000;", settle)
        self.assertRegex(settle, r"if attempt < QUICK \{\s*core::hint::spin_loop\(\);\s*"
                                 r"\} else \{\s*sleep_until\(now\.saturating_add\(RETRY_NS\)"
                                 r"\.min\(deadline_ns\), false\);")
        self.assertEqual(settle.count("record_deadline_failure("), 1)
        self.assertLess(settle.index("scheduler.complete_control(credit, actual, end).is_err()"),
                        settle.index("if end > deadline_ns"))
        self.assertRegex(settle, r"if end > deadline_ns \{\s*"
                                 r"record_deadline_failure\(\s*credit,\s*instance,\s*deadline_ns,\s*end,\s*actual,\s*"
                                 r"\(attempt, first_failed_ns, last_failed_ns\),\s*\);\s*"
                                 r"return failed\(slot, Failure::Deadline\);\s*\}")
        self.assertNotIn("timer::", record)
        self.assertNotIn("now_ns()", record)
        self.assertLess(record.index(".compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)"),
                        record.index("field.store(value, Ordering::Relaxed)"))
        self.assertLess(record.rindex("field.store(value, Ordering::Relaxed)"),
                        record.index("DEADLINE_DETAIL[0].store(2, Ordering::Release)"))
        self.assertLess(record.index("DEADLINE_GATE.iter().zip("),
                        record.index("DEADLINE_DETAIL[0].store(2, Ordering::Release)"))

    def test_actual_recorder_and_settlement_paths(self):
        source = SOURCE.read_text()
        start = source.index("const DEADLINE_DETAIL_MAGIC")
        end = source.index("pub(super) fn split(", start)
        # Keep the actual statics, failure enum, recorder, and failed() helper.
        prelude = source[start:end]
        wall = re.search(r"^const HEADROOM_NS: u64 = ([0-9_]+);$",
                         PARENT_SOURCE.read_text(), re.MULTILINE)
        self.assertIsNotNone(wall)
        self.assertIn("const WALL_NS: u64 = HEADROOM_NS;", source)
        program = HARNESS.replace("// WALL_NS_ACTUAL",
                                  f"const WALL_NS: u64 = {wall.group(1)};").replace("// ACTUAL", "#[used]\nstatic FAILURE: [AtomicU64; BUSINESS_RECORDS] = "
                                  "[const { AtomicU64::new(0) }; BUSINESS_RECORDS];\n"
                                  "static LOAD: [AtomicU64; BUSINESS_RECORDS] = "
                                  "[const { AtomicU64::new(0) }; BUSINESS_RECORDS];\n"
                                  + prelude.replace("pub(in super::super)", "") + "\n" + function(source, "settle"))
        with tempfile.TemporaryDirectory(prefix="role-worker-deadline-") as tmp:
            path = Path(tmp) / "fixture.rs"
            binary = path.with_suffix("")
            path.write_text(program)
            subprocess.run(["rustc", "--edition=2024", "--test", str(path), "-o", str(binary)],
                           check=True, timeout=60)
            run = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("6 passed", run.stdout)


if __name__ == "__main__":
    unittest.main()

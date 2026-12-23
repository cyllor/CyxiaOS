"""Execute native Recovery admission with the production ledger and a clock seam.

The seam supplies elapsed CPU/wall time and models the existing idle boundary;
it is not a native timing oracle. Both reservation and every gap debit execute
the actual ledger source, including its unchanged cumulative class limits.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_startup_wait import function


ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))


def ledger_source():
    ledger = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    contracts = (ROOT / "crates/contracts/src/resource.rs").read_text()
    manifest = (ROOT / "crates/kernel-core/src/control_plane/role_manifest_v0199.rs").read_text()
    control = (ROOT / "crates/kernel-core/src/control_plane/mod.rs").read_text()
    resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    constants = []
    for name in ("LIMIT_NS", "DECISION_DOMAIN_LIMIT_NS", "STARTUP_DECISION_DOMAIN_LIMIT_NS",
                 "KERNEL_COORDINATION_LIMIT_NS", "CLASS_LIMITS"):
        constants.append(re.search(r"pub const " + name + r":[^=]*=.*?;", ledger, re.S)[0])
    for name in ("CONTROL_CPU", "ROLE_COUNT"):
        constants.append(re.search(r"pub const " + name + r":.*?;", manifest, re.S)[0])
    constants.append(re.search(r"pub const CPU_ACCOUNTING_WINDOW_NS:.*?;", contracts, re.S)[0])
    constants.append("const WINDOW_NS:u64=CPU_ACCOUNTING_WINDOW_NS;")
    for name in ("RECOVERY_NS", "MAX_WALL_NS"):
        constants.append(re.search(r"const " + name + r":.*?;", resident, re.S)[0])
    definitions = []
    for text, signature in ((control, "pub enum Error {"), (control, "pub struct Identity {"),
                            (ledger, "pub enum Class {"), (ledger, "pub struct Turn {"),
                            (ledger, "pub struct Settlement {")):
        definitions.append("#[derive(Clone,Copy,Debug,PartialEq,Eq)]\n" + function(text, signature))
    definitions.extend(function(ledger, signature) for signature in
                       ("impl Class {", "impl Turn {", "pub struct Cpu0BudgetLedger {"))
    methods = ["pub const fn new(", "pub fn start_continuous(", "fn bind_continuous_origin(",
               "pub fn spent(", "pub fn aligned_window(", "pub fn decision_limit_ns(",
               "pub fn startup_decision_headroom(", "pub fn set_startup_decision_headroom(",
               "pub fn decision_credit(",
               "pub fn ordinary_closed(", "pub fn total_spent(", "pub fn lifetime_spent(",
               "pub fn account_coordination_gap(", "fn time(", "fn enter_window(",
               "pub fn reserve_kernel_with_wall(", "fn reserve(", "pub fn settle("]
    definitions.append("impl Cpu0BudgetLedger {" + "\n".join(function(ledger, s) for s in methods) + "}")
    return "#![allow(dead_code)]\n" + "\n".join(constants + definitions)


def source_program():
    resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    native = function(resident, "fn reserve_recovery(")
    boundary = function(resident, "fn next_boundary(") + function(resident, "fn align_realtime_publication(")
    return ledger_source() + SEAM.replace("// NATIVE_RESERVE", native).replace("// NATIVE_BOUNDARY", boundary) + CASES


SEAM = r'''
#[derive(Clone,Copy,Debug,PartialEq,Eq)] struct Sample { wall:u64 }
#[derive(Debug,PartialEq,Eq)] enum Fault { Operation(Error), Coordination(u64) }
impl From<Error> for Fault { fn from(e:Error)->Self { Self::Operation(e) } }
mod cpu { pub fn slot()->usize {0} }
struct CountedLedger { inner:Cpu0BudgetLedger, attempts:usize }
impl core::ops::Deref for CountedLedger {
    type Target=Cpu0BudgetLedger;
    fn deref(&self)->&Self::Target {&self.inner}
}
impl CountedLedger {
    fn reserve_kernel_with_wall(&mut self,cpu:usize,class:Class,amount:u64,wall:u64,now:u64)->Result<Turn,Error> {
        self.attempts+=1;
        self.inner.reserve_kernel_with_wall(cpu,class,amount,wall,now)
    }
}
struct Budget {
    ledger:CountedLedger, continuous:Option<()>, now:u64, cursor:u64,
    gap_costs:std::collections::VecDeque<u64>, idle_entries:usize, waits:Vec<u64>,
}
impl Budget {
    fn seeded(class:Class,spent:u64,continuous:bool)->Self {
        let mut inner=Cpu0BudgetLedger::new();let mut now=1;
        if continuous {inner.start_continuous(0,now,||Ok(())).unwrap();}
        if spent!=0 {
            let quota=if class==Class::Recovery {RECOVERY_NS} else {KERNEL_COORDINATION_LIMIT_NS};
            let grant=inner.reserve_kernel_with_wall(0,class,quota,MAX_WALL_NS,now).unwrap();
            now+=spent;
            let settled=inner.settle(0,grant,spent,now).unwrap();assert!(!settled.overrun);
        }
        Self{ledger:CountedLedger{inner,attempts:0},continuous:continuous.then_some(()),now,cursor:now,
             gap_costs:Default::default(),idle_entries:0,waits:Vec::new()}
    }
    fn sample_gap(&mut self)->Result<Sample,Fault> {
        let cpu=self.gap_costs.pop_front().unwrap_or(0);self.now+=cpu;
        if self.continuous.is_some() {
            let receipt=self.ledger.inner.account_coordination_gap(0,self.cursor,self.now,cpu)?;
            self.cursor=self.now;
            if receipt.overrun {return Err(Fault::Coordination(receipt.actual_ns));}
        }
        Ok(Sample{wall:self.now})
    }
    fn idle_until(&mut self,deadline:u64)->Result<(),Fault> {
        self.idle_entries+=1;
        self.sample_gap()?;
        self.waits.push(deadline);self.now=deadline;
        self.sample_gap()?;
        Ok(())
    }
    // NATIVE_RESERVE
}
// NATIVE_BOUNDARY
'''

CASES = r'''
#[test] fn align_only_before_the_first_release_with_startup_debt_and_no_live_control() {
    for (spent,control,now,wait) in [
        (521_588,false,4_911_000,true),
        (521_588,true,4_911_000,false),
        (0,false,4_911_000,false),
        (521_588,false,WINDOW_NS,false),
    ] {
        let mut b=Budget::seeded(Class::Recovery,spent,true);
        b.now=now;
        b.gap_costs.push_back(116_749);
        align_realtime_publication(&mut b,control,now).unwrap();
        assert_eq!(b.idle_entries,usize::from(wait));
        assert_eq!(b.ledger.attempts,0);
        if wait {
            assert_eq!(b.waits,vec![WINDOW_NS]);
            assert_eq!(b.ledger.lifetime_spent(Class::Recovery),spent);
            assert_eq!(b.ledger.lifetime_spent(Class::Coordination),116_749);
            // The interval ending exactly at the edge belongs to window 0.
            assert_eq!(b.ledger.aligned_window(),Some(0));
            b.now+=1;
            b.sample_gap().unwrap();
            assert_eq!(b.ledger.aligned_window(),Some(1));
        }
    }
}
#[test] fn positive_recovery_debit_waits_without_a_futile_full_quota_request() {
    for spent in [1,4_507_114,RECOVERY_NS] {
        let mut b=Budget::seeded(Class::Recovery,spent,true);
        let (start,grant)=b.reserve_recovery().unwrap();
        assert_eq!(b.ledger.attempts,1,"a nonzero Recovery debit makes another full quota impossible in the same window");
        assert_eq!(b.waits,vec![WINDOW_NS]);assert_eq!(start.wall,WINDOW_NS);
        assert_eq!(grant.reserved_ns(),8_000_000);assert_eq!(grant.deadline_ns(),WINDOW_NS+MAX_WALL_NS);
        assert_eq!(b.ledger.lifetime_spent(Class::Recovery),spent);
        assert_eq!(b.ledger.spent(Class::Recovery),0);
    }
}
#[test] fn empty_recovery_class_and_other_class_debits_still_take_real_admission() {
    for spent in [0,1,100_000] {
        let mut b=Budget::seeded(Class::Coordination,spent,true);
        let (start,grant)=b.reserve_recovery().unwrap();
        assert_eq!(b.ledger.attempts,1);assert!(b.waits.is_empty());
        assert_eq!(start.wall,spent+1);assert_eq!(grant.reserved_ns(),RECOVERY_NS);
    }
}
#[test] fn previous_window_recovery_cannot_cause_an_extra_wait() {
    let mut b=Budget::seeded(Class::Recovery,4_507_114,true);b.now=WINDOW_NS+100;
    let (start,grant)=b.reserve_recovery().unwrap();
    assert_eq!(b.ledger.attempts,1);assert!(b.waits.is_empty());
    assert_eq!(start.wall,WINDOW_NS+100);assert_eq!(grant.reserved_ns(),RECOVERY_NS);
}
#[test] fn missing_continuous_validation_keeps_the_original_ledger_path() {
    let mut b=Budget::seeded(Class::Recovery,4_507_114,false);
    b.reserve_recovery().unwrap();
    assert_eq!(b.ledger.attempts,2);assert_eq!(b.waits,vec![WINDOW_NS]);
}
#[test] fn original_wall_margin_still_waits_before_admission() {
    let mut b=Budget::seeded(Class::Recovery,0,true);b.now=WINDOW_NS-40_000_000;
    let (start,_)=b.reserve_recovery().unwrap();
    assert_eq!(b.ledger.attempts,1);assert_eq!(b.waits,vec![WINDOW_NS]);assert_eq!(start.wall,WINDOW_NS);
}
#[test] fn idle_entry_coordination_overrun_still_charges_and_refuses() {
    let mut b=Budget::seeded(Class::Recovery,4_507_114,true);
    b.gap_costs.extend([0,2_082_767]);
    assert_eq!(b.reserve_recovery(),Err(Fault::Coordination(2_082_767)));
    assert_eq!(b.ledger.attempts,0);assert_eq!(b.idle_entries,1);assert!(b.waits.is_empty());
    assert!(b.ledger.ordinary_closed());
    assert_eq!(b.ledger.spent(Class::Coordination),2_082_767);
    assert_eq!(b.ledger.lifetime_spent(Class::Recovery),4_507_114);
}
#[test] fn splitting_coordination_samples_does_not_refill_the_same_window() {
    let mut b=Budget::seeded(Class::Recovery,4_507_114,true);
    b.gap_costs.extend([1_100_000,982_767]);
    assert_eq!(b.reserve_recovery(),Err(Fault::Coordination(982_767)));
    assert_eq!(b.ledger.spent(Class::Coordination),2_082_767);
    assert_eq!(b.ledger.attempts,0);assert!(b.waits.is_empty());assert!(b.ledger.ordinary_closed());
}
'''


class SignedRecoveryAdmissionTests(unittest.TestCase):
    def test_measured_wait_segments_keep_original_limits_and_exact_total(self):
        # Compile the native Sample methods and actual ledger, including the
        # old unsplit fallback, without a scheduler or wall-time interpolator.
        code = ledger_source()
        resident = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
        code += "#[derive(Clone,Copy,Debug,PartialEq,Eq)]\n" + function(resident, "pub(super) struct Sample {").replace("pub(super) ", "")
        code += "\nimpl Sample {\n" + function(resident, "fn cpu_since(")
        code += function(resident, "pub(super) fn account_gap(").replace("pub(super) ", "")
        code += function(resident, "fn bracket(")
        code += function(resident, "fn wait_edge(")
        code += function(resident, "fn account_idle(")
        code += r"""
    fn now()->Result<Self,Error>{Ok(END)}
}
mod cpu { pub fn slot()->usize {0} }
mod timer { pub fn cpu_ns(t:u64)->u64{t} pub fn frequency()->u64{1_000_000_000} }
fn now_ns()->u64 { WINDOW_NS-1 }
#[test]
fn bracket_includes_the_last_clock_quantum(){
    assert_eq!(Sample::bracket(41,17,40,16),None);
    assert_eq!(Sample::bracket(u64::MAX-1,17,u64::MAX-1,16),None);
    assert_eq!(Sample::wait_edge(WINDOW_NS-2,17),None);
    assert_eq!(Sample::wait_edge(WINDOW_NS,17),None);
}
const fn s(wall:u64,cpu_tick:u64)->Sample { Sample{wall,cpu_tick,before:wall-16} }
// Reproduce the measured counter deltas of the periodic-off startup wait.
// Bracket endpoints below are test inputs, not reconstructed native evidence.
const START:Sample=s(846_913_648,25_470_452);
const ARM:Sample=s(847_248_784,25_804_740);
const WAKE:Sample=s(915_835_696,26_263_931);
const END:Sample=s(916_962_352,26_740_748);
const PAIR:[Option<Sample>;2]=[Some(ARM),Some(WAKE)];
fn run(prior:u64,edges:[Option<Sample>;2])->(Settlement,Vec<Sample>,Cpu0BudgetLedger) {
    let mut l=Cpu0BudgetLedger::new();
    l.start_continuous(0,810_000_000,||Ok(())).unwrap();
    assert!(!l.account_coordination_gap(0,810_000_000,START.wall,prior).unwrap().overrun);
    let mut cursor=START;
    let mut rows=Vec::new();
    let receipt=cursor.account_idle(&mut l,edges,|row|rows.push(row)).unwrap();
    assert_eq!(cursor,END);
    assert_eq!(receipt.actual_ns,1_270_296);
    assert!(receipt.crossed_window);
    assert_eq!(l.lifetime_spent(Class::Coordination),prior+receipt.actual_ns);
    assert_eq!(l.ordinary_closed(),receipt.overrun);
    (receipt,rows,l)
}
#[test]
fn charge_the_measured_tail_only_to_its_real_window(){
    let (receipt,rows,l)=run(840_338,PAIR);
    assert!(!receipt.overrun);
    assert_eq!(rows,[ARM,WAKE,END]);
    assert_eq!(l.spent(Class::Coordination),END.cpu_tick-ARM.cpu_tick);
}
#[test]
fn an_actual_endpoint_overrun_still_fences_and_charges_the_tail(){
    let exact=KERNEL_COORDINATION_LIMIT_NS-(WAKE.cpu_tick-START.cpu_tick);
    assert!(!run(exact,PAIR).0.overrun);
    assert!(run(exact+1,PAIR).0.overrun);
    assert!(run(1_900_000,PAIR).0.overrun);
    let late=s(WAKE.wall,ARM.cpu_tick+1);
    let arm=s(ARM.wall,START.cpu_tick+1);
    let (r,_,mut ledger)=run(0,[Some(arm),Some(late)]);
    assert!(!r.overrun);
    let left=KERNEL_COORDINATION_LIMIT_NS-ledger.spent(Class::Coordination);
    assert!(ledger.account_coordination_gap(0,END.wall,END.wall+left+1,left+1).unwrap().overrun);
}
#[test]
fn uncertain_measurements_retain_the_original_whole_gap_bound(){
    for edges in [[None,None],[Some(ARM),None],[None,Some(WAKE)],
                  [Some(WAKE),Some(ARM)],
                  [Some(ARM),Some(Sample{before:899_999_999,..WAKE})],
                  [Some(ARM),Some(Sample{cpu_tick:ARM.cpu_tick-1,..WAKE})],
                  [Some(ARM),Some(Sample{cpu_tick:END.cpu_tick+1,..WAKE})]] {
        let (receipt,rows,_)=run(840_338,edges);
        assert!(receipt.overrun);
        assert_eq!(rows,[END]);
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cyx-idle-debit-") as temporary:
            source = Path(temporary) / "idle.rs"
            source.write_text(code)
            binary = source.with_suffix("")
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    str(source), "-o", str(binary)], text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], text=True, capture_output=True, timeout=20)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("4 passed", ran.stdout)

    def test_native_control_flow_and_actual_ledger_quotas(self):
        with tempfile.TemporaryDirectory(prefix="cyx-recovery-admit-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "recovery.rs", directory / "recovery"
            source.write_text(source_program())
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "-O",
                                    "--test", str(source), "-o", str(binary)],
                                   text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--nocapture"], text=True, capture_output=True, timeout=20)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()

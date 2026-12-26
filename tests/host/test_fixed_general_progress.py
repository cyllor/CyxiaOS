"""Exercise the real post-console CPU0 dispatch branch under UART backlog."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.host.test_signed_recovery_admission import ROOT, ledger_source
from tests.host.test_signed_startup_wait import function


def program():
    src = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    ledger = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    branch = function(src, "if cpu0_pending.is_none() &&")
    return "\n".join((
        ledger_source(),
        "impl Cpu0BudgetLedger {" + function(ledger, "pub fn kernel_coordination_spent(") + "}",
        function(src, "fn local_turn_ready("),
        function(src, "fn fixed_general_opportunity("),
        re.search(r"const SETTLEMENT_WALL_NS:.*?;", src)[0],
        HARNESS.replace("// POST_CONSOLE", branch),
    ))


HARNESS = r"""
use std::cell::Cell;
thread_local! {
    static CLOCK:Cell<u64> = const { Cell::new(1) };
    static TURNS:Cell<u64> = const { Cell::new(0) };
    static SLEEP:Cell<Option<u64>> = const { Cell::new(None) };
    static BLOCKED:Cell<bool> = const { Cell::new(false) };
    static RETIRED:Cell<bool> = const { Cell::new(false) };
}
fn now_ns()->u64 { CLOCK.get() }
fn cpu0_general_quiescent()->bool { !BLOCKED.get() }
mod signed_business {
    pub fn local_demand(_:u64)->bool { false }
    pub fn cpu0_general_retired()->bool { super::RETIRED.get() }
    pub fn cpu0_sleep_deadline(_:u64)->Option<u64> { super::SLEEP.get() }
    pub enum Cpu0Turn { Idle, Settled(u64), Pending((),u64) }
    pub fn cpu0_general_turn(_:u64,_:())->Result<Cpu0Turn,super::Error> {
        super::TURNS.set(super::TURNS.get()+1);
        Ok(Cpu0Turn::Settled(10))
    }
}
struct Budget { ledger:Cpu0BudgetLedger }
impl Budget {
    fn sample_gap(&mut self)->Result<(),Error> { Ok(()) }
    fn finish_cpu0_turn(&mut self, n:u64)->Result<(),Error> { assert_eq!(n,10); Ok(()) }
}
struct Queue;
impl Queue { fn pending(&self)->u32 { 1 } }
fn console_reports_pending()->bool { true }
enum EvidenceFrame { Roles, Cpu }
mod signed_control { pub fn native_pending()->bool {true} }
fn step(budget:&mut Budget, attempts:&mut u8, control_open:bool, mut wake:u64)->Result<u64,Error> {
    let mut cpu0_pending:Option<()>=None;
    let mut local_attempts=*attempts;
    let next_window=1;
    let roster_reported=!cfg!(waiting_for_roster);
    let ready_record=(!roster_reported).then_some(1usize);
    let pending=Queue;
    let next_evidence=EvidenceFrame::Cpu;
    let boot_epoch=7;
    let execution=&();
    // POST_CONSOLE
    *attempts=local_attempts;
    Ok(wake)
}
fn main(){
    let mut budget=Budget{ledger:Cpu0BudgetLedger::new()};
    budget.ledger.start_continuous(0,1,||Ok(())).unwrap();
    budget.ledger.account_coordination_gap(0,1,1,0).unwrap();
    let mut attempts=0;
    assert_eq!(step(&mut budget,&mut attempts,true,WINDOW_NS).unwrap(),WINDOW_NS);
    SLEEP.set(Some(10_000_000));
    assert_eq!(step(&mut budget,&mut attempts,false,WINDOW_NS).unwrap(),WINDOW_NS);
    SLEEP.set(None);
    RETIRED.set(true);
    assert_eq!(step(&mut budget,&mut attempts,false,WINDOW_NS).unwrap(),WINDOW_NS);
    RETIRED.set(false);
    assert_eq!(TURNS.get(),0);
    let wake=step(&mut budget,&mut attempts,false,WINDOW_NS).unwrap();
    if cfg!(any(cyxia_business_realtime,cyxia_mobile_roots))
        || cfg!(all(waiting_for_roster,not(cyxia_control_plane_disabled))) {
        assert_eq!((wake,TURNS.get()),(WINDOW_NS,0));
        return;
    }
    assert_eq!(TURNS.get(),1,"diagnostic backlog must not starve the fixed GENERAL root");
    assert_eq!(wake,1+SETTLEMENT_WALL_NS);
    CLOCK.set(wake);
    BLOCKED.set(true);
    assert_eq!(step(&mut budget,&mut attempts,false,wake+1).unwrap(),wake+1);
    assert_eq!(TURNS.get(),1);
    BLOCKED.set(false);
    for _ in 0..10 { step(&mut budget,&mut attempts,false,WINDOW_NS).unwrap(); }
    assert_eq!(TURNS.get(),3,"one denied attempt and three turns consume the four probes");
    assert_eq!(step(&mut budget,&mut attempts,false,WINDOW_NS).unwrap(),WINDOW_NS);
    attempts=0;
    CLOCK.set(3_000_000);
    let debit=KERNEL_COORDINATION_LIMIT_NS / 2;
    budget.ledger.account_coordination_gap(0,1,now_ns(),debit).unwrap();
    assert_eq!(step(&mut budget,&mut attempts,false,WINDOW_NS).unwrap(),WINDOW_NS);
    assert_eq!(TURNS.get(),3);
    CLOCK.set(WINDOW_NS+1);
    budget.ledger.account_coordination_gap(0,3_000_000,now_ns(),0).unwrap();
    // A rollover cannot grant extra opportunities ahead of fresh role work.
    assert_eq!(step(&mut budget,&mut attempts,false,2*WINDOW_NS).unwrap(),2*WINDOW_NS);
    assert_eq!(TURNS.get(),3);
}
"""


class FixedGeneralProgress(unittest.TestCase):
    def test_bounded_progress_under_console_backlog(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "progress.rs"
            source.write_text(program())
            for profile in ((), ("cyxia_business_realtime",), ("cyxia_mobile_roots",),
                            ("waiting_for_roster",),
                            ("waiting_for_roster", "cyxia_control_plane_disabled"),
                            ("waiting_for_roster", "cyxia_control_plane_disabled", "cyxia_business_realtime"),
                            ("waiting_for_roster", "cyxia_control_plane_disabled", "cyxia_mobile_roots")):
                with self.subTest(profile=profile):
                    flags = [item for cfg in profile for item in ("--cfg", cfg)]
                    binary = source.with_suffix("")
                    subprocess.run(["rustc", "--edition=2024", *flags, str(source),
                                    "-o", str(binary)], check=True)
                    subprocess.run([str(binary)], check=True)

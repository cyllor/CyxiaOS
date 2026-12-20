"""Drive the signed resident PMU seam and the production continuous ledger."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.host.test_signed_recovery_admission import ROOT, ledger_source
from tests.host.test_signed_startup_wait import function


def harness():
    src = (ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs").read_text()
    ledger = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    return "\n".join([
        ledger_source(),
        "impl Cpu0BudgetLedger {" + function(ledger, "pub fn lifetime_total(")
        + function(ledger, "pub fn kernel_coordination_spent(") + "}",
        *(re.search(r"const " + name + r":.*?;", src)[0] for name in
          ("CONSOLE_TURN_NS", "CONSOLE_GAP_HEADROOM_NS", "MIN_CONSOLE_TURN_NS")),
        function(src, "fn console_turn_quota("),
        r"""
        use std::sync::atomic::{AtomicU64, Ordering};
        static WALL:AtomicU64=AtomicU64::new(0);
        static TICK:AtomicU64=AtomicU64::new(0);
        fn set(w:u64,t:u64){WALL.store(w,Ordering::Relaxed);TICK.store(t,Ordering::Relaxed);}
        mod cpu {pub fn slot()->usize{0}}
        mod timer {pub fn cpu_ns(t:u64)->u64{t}}
        mod budget_trace {
            #[derive(Default)]
            pub struct Trace(pub Vec<u64>);
            impl Trace {
                pub fn record(&mut self,_:super::sample::Sample,_:Option<Turn>,_:u64){
                    self.0.push(0);
                }
                pub fn record_general(&mut self,_:super::sample::Sample,cost:u64){
                    self.0.push(cost);
                }
            }
            use super::Turn;
        }
        #[derive(Debug)]
        enum Fault{Operation(Error),Coordination{used:u64,ended:u64,crossed:bool}}
        """,
        function(src, "impl From<Error> for Fault"),
        "mod sample {use super::*; #[derive(Clone,Copy,Debug)]",
        function(src, "pub(super) struct Sample {"),
        """impl Sample {
            fn now()->Result<Self,Error>{
                let wall=WALL.load(Ordering::Relaxed);
                Ok(Self{wall,cpu_tick:TICK.load(Ordering::Relaxed),before:wall-1})
            }""",
        function(src, "fn cpu_since("), function(src, "pub(super) fn account_gap("), "}",
        function(src, "struct Continuous {"), function(src, "struct Budget {"),
        "impl Budget {", *(function(src, "fn " + name + "(") for name in (
            "sample_gap", "finish_cpu0_turn", "note_gap", "evidence_debit",
            "finish_realtime_publication")), "}",
        r"""
        fn start() -> Budget {
            let mut ledger=Cpu0BudgetLedger::new();
            set(100,0);
            ledger.start_continuous(0,100,||Ok(())).unwrap();
            Budget {ledger,continuous:Some(Continuous {
                cursor:Sample::now().unwrap(),initial_tick:0,initial_spent:0,
                scheduler_ns:0,idle_ns:0,trace:budget_trace::Trace::default()
            }),quiescent_boot:false,gap_window:0,gap_window_ns:0,gap_high_water_ns:0}
        }
        pub(super) fn verify() {
            // PR 397, periodic-on, window 319. A one-time publication burst
            // followed by ordinary control work must leave room for the UART.
            let mut b=start();
            set(2_000_000,1_711_931);
            b.finish_realtime_publication().unwrap();
            assert_eq!(b.ledger.kernel_coordination_spent(),1_711_931);
            assert_eq!(b.evidence_debit(),Ok(1_711_931));
            assert_eq!(console_turn_quota(&b.ledger,2_000_000,b.gap_high_water_ns),None);
            set(WINDOW_NS+1,1_711_931);
            b.sample_gap().unwrap();
            set(WINDOW_NS+500_000,1_911_931);
            b.sample_gap().unwrap();
            assert_eq!(console_turn_quota(&b.ledger,WINDOW_NS+500_000,1_711_931),None);
            assert_eq!(console_turn_quota(&b.ledger,WINDOW_NS+500_000,b.gap_high_water_ns),
                       Some(300_000));
            assert_eq!(b.ledger.lifetime_total(),Ok(1_911_931));
            set(2*WINDOW_NS+1,1_911_931);
            b.sample_gap().unwrap();
            assert_eq!(b.gap_high_water_ns,200_000);
            let mut b=start();
            set(3_000_000,KERNEL_COORDINATION_LIMIT_NS+1);
            assert!(matches!(b.finish_realtime_publication(),Err(Fault::Coordination{..})));
            assert!(b.ledger.ordinary_closed());
            for (end,delta,cost) in [(110,0,0),(111,0,0),(120,2,0),(120,2,2),
                                     (120,5,2),(WINDOW_NS+30,7,4)] {
                let mut b=start();
                set(110,5);
                b.sample_gap().unwrap();
                set(end,5+delta);
                b.finish_cpu0_turn(cost).unwrap();
                assert_eq!(b.evidence_debit(),Ok(5+delta));
                // Receipt polling and delayed take must never repeat the exclusion.
                for n in 1..=3 {
                    set(end+n*10,5+delta+n);
                    b.sample_gap().unwrap();
                }
                assert_eq!(b.evidence_debit(),Ok(8+delta));
                assert_eq!(b.ledger.lifetime_total(),Ok(8+delta-cost));
                assert_eq!(b.continuous.as_ref().unwrap().trace.0,[0,cost,0,0,0]);
                assert!(!b.ledger.ordinary_closed());
            }
            let mut b=start();
            set(110,5);
            assert!(matches!(b.finish_cpu0_turn(6),Err(Fault::Operation(Error::Clock))));
            assert_eq!(b.ledger.lifetime_total(),Ok(0));
            b.sample_gap().unwrap();
            set(111,4);
            assert!(matches!(b.finish_cpu0_turn(0),Err(Fault::Operation(Error::Clock))));
            b.continuous.as_mut().unwrap().cursor.wall+=1;
            set(120,10);
            assert!(matches!(b.finish_cpu0_turn(2),Err(Fault::Operation(Error::Clock))));
            assert!(b.ledger.ordinary_closed());
            let mut b=start();
            set(WINDOW_NS+30,KERNEL_COORDINATION_LIMIT_NS+2);
            assert!(matches!(b.finish_cpu0_turn(1),Err(Fault::Coordination{crossed:true,..})));
            assert!(b.ledger.ordinary_closed());
            let mut b=start();
            b.continuous.as_mut().unwrap().scheduler_ns=u64::MAX;
            set(120,2);
            assert!(b.finish_cpu0_turn(1).is_err());
            assert_eq!(b.ledger.lifetime_total(),Ok(0));
            assert_eq!(b.evidence_debit(),Err(Error::Clock));
        }
        }
        fn main(){sample::verify();}
        """
    ])


class SignedHandoff(unittest.TestCase):
    def test_idle_settled_and_delayed_turn_preserve_continuity(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "handoff.rs"
            source.write_text(harness())
            binary = source.with_suffix("")
            subprocess.run(["rustc", "--edition=2024", str(source), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

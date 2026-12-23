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
        function(src, "fn local_turn_ready("),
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
            // A pending RT_RELEASE/RT_SETTLE is just diagnostic data.
            // Waiting for UART drain here prevented the next Sleep, causing
            // a deadline stop after only 227586 ns of a 30 ms job.
            assert!(local_turn_ready(false,false,true));
            assert!(local_turn_ready(false,true,false));
            assert!(!local_turn_ready(false,false,false));
            for console in [true,false] {
                for timed in [true,false] {
                    assert!(!local_turn_ready(true,console,timed));
                }
            }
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

    def test_trace_uses_the_current_owner_without_changing_legacy_layouts(self):
        production = ROOT / "kernel/src/arch/aarch64/production"
        ledger = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
        program = "\n".join([
            ledger_source(),
            "impl Cpu0BudgetLedger {" + function(ledger, "pub fn max_window_upper_ns(") + "}",
            r"""
            extern crate self as cyxia_kernel_core;
            pub mod control_plane { pub mod role_budget_v0199 {
                pub use crate::{Class, Cpu0BudgetLedger, Turn};
            }}
            extern crate self as cyxia_arch_aarch64;
            pub mod user { pub struct Context {
                pub kind:u64, pub esr:u64, pub pc:u64, pub regs:[u64;31],
            }}
            #[derive(Clone,Copy)] struct Sample { wall:u64, cpu_tick:u64, before:u64 }
            #[cfg(cyxia_business_package)]
            mod signed_business {
                pub fn cpu0_trace_owner()->(u64,bool) {
                    if cfg!(cyxia_business_realtime) { (0x104, true) } else { (0x102, false) }
                }
            }
            mod budget_trace {
            """,
            (production / "signed_budget_trace.rs").read_text(),
            r"""
                pub(super) fn verify(version:u64) {
                    let sample = |wall,cpu_tick| Sample { wall, cpu_tick, before:wall-1 };
                    let mut trace=Trace::new(sample(10,1), 9, 0, 0);
                    let raw=&V020_SIGNED_CPU_BUDGET_TRACE;
                    let field=|index:usize| raw.header[index].load(Ordering::Acquire);
                    assert_eq!(field(1), if version>=6 {version} else {0});
                    assert_eq!(field(2), 0);
                    trace.first_role_window=Some(0);
                    let end=sample(10*WINDOW_NS+50, 40);
                    #[cfg(cyxia_business_package)]
                    {
                        trace.record_general(end, 35);
                        let (scope, tid)=if cfg!(cyxia_business_realtime) {(0x81,0x104)} else {(0x80,0x102)};
                        assert_eq!(raw.rows[0].each_ref().map(|x|x.load(Ordering::Relaxed)),
                                   [end.wall,40,35,0,scope,end.before,tid,9]);
                    }
                    #[cfg(not(cyxia_business_package))]
                    trace.record(end,None,0);
                    assert_eq!(trace.seal(end,&Cpu0BudgetLedger::new(),39,0),Some(1));
                    assert_eq!((field(0),field(1),field(2)),(MAGIC,version,1));
                }
            }
            fn main(){budget_trace::verify(std::env::args().nth(1).unwrap().parse().unwrap());}
            """,
        ])
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "trace.rs"
            source.write_text(program)
            binary = source.with_suffix("")
            for version in (1, 2, 3, 6, 7):
                flags = ["--cfg", "cyxia_startup_catalog"] if version > 1 else []
                if version in (3, 7):
                    flags.extend(["--cfg", 'feature="prototype-memory"'])
                if version in (6, 7):
                    flags.extend(["--cfg", "cyxia_business_package"])
                if version == 7:
                    flags.extend(["--cfg", "cyxia_business_realtime"])
                with self.subTest(version=version):
                    subprocess.run(["rustc", "--edition=2024", *flags, str(source), "-o", str(binary)], check=True)
                    subprocess.run([str(binary), str(version)], check=True)

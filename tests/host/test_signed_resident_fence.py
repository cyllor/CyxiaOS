"""Exercise actual CPU0 fence/degraded entries and the optional first record.

Containment calls, resident handoff, CPU identity and the retained budget
cursor have host seams. Production Fault, queue, observer and metadata charge
are used. These tests do not infer native timing or a trial's fault cause.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_arena_recovery import scheduler_source
from tests.host.test_process_vm_owner import activity_storage

RESIDENT = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"
OBSERVER = RESIDENT.with_suffix("") / "fence_observation.rs"


def source(historical=False):
    resident = RESIDENT.read_text()
    control = (ROOT / "crates/kernel-core/src/control_plane/mod.rs").read_text()
    console = (ROOT / "crates/kernel-core/src/console.rs").read_text()
    denial = (ROOT / "crates/kernel-core/src/security/audit_denials_v2.rs").read_text()
    role_budget = (ROOT / "crates/kernel-core/src/control_plane/role_budget_v0199.rs").read_text()
    # The legacy fence/handoff harness never settles a ledger. Preserve the
    # production supplemental observer unmodified, compile its exact imported
    # enum/receipt/constants with explicit non-callable ledger owner seams.
    limits_at = role_budget.index("pub const CLASS_LIMITS:")
    class_limits = role_budget[limits_at:role_budget.index("];", limits_at) + 2]
    coordination_types = "\n".join((
        declaration(role_budget, "LIMIT_NS"),
        class_limits,
        declaration(role_budget, "KERNEL_COORDINATION_LIMIT_NS"),
        block(role_budget, "pub enum Class {", True),
        block(role_budget, "pub struct Settlement {", True),
        "pub use cyxia_contracts::CPU_ACCOUNTING_WINDOW_NS as WINDOW_NS;",
    ))
    entries = block(resident, "fn fence(") + "\n" + block(resident, "fn degraded(")
    if historical:
        entries = re.sub(r'\s*#\[cfg\(feature = "v0303-dynamic-runtime-trial"\)\]\s*'
                         r'fence_observation::record_(?:fence|degraded)\([\s\S]*?\);', '', entries)
    reasons = "\n".join(declaration(resident, name) for name in (
        "NO_MEDIA", "FENCED", "UNQUALIFIED_PACKAGES", "NETWORK_POLICY_REJECTED",
        "ROLE_SERVICES_REJECTED", "SNAPSHOT_AUTHORITY_REJECTED", "UNQUALIFIED_BUSINESS"))
    kaslr = re.search(r'b"V020_STARTUP[^"\n]*kaslr_unavailable[^"\n]*"', resident).group()
    reasons += "\nconst KASLR_UNAVAILABLE:&[u8]=" + kaslr + ";"
    types = "\n".join((
        activity_storage(),
        block(control, "pub enum Error {", True), block(control, "pub struct Identity {", True),
        block(resident, "enum RoleStop {", True), block(resident, "enum Fault {"),
        block(resident, "struct DecisionTotals {", True),
        declaration(denial, "DENY_REASON_COUNT"), declaration(denial, "GROUP_SLOTS"),
        block(denial, "pub struct DenialRow {", True), block(denial, "pub struct DenialCounters {", True),
        block(console, "pub struct OutputQueue<const N: usize> {"),
        block(console, "impl<const N: usize> OutputQueue<N> {"),
    ))
    return (HARNESS.replace("// ACTUAL_TYPES", types).replace("// ACTUAL_REASONS", reasons)
            .replace("// ACTUAL_SCHEDULER", scheduler_source())
            .replace("// ACTUAL_COORDINATION_TYPES", coordination_types)
            .replace("// ACTUAL_ENTRIES", entries)
            .replace("// ACTUAL_METADATA", block(resident, "const fn kernel_metadata_charge("))
            .replace("// ACTUAL_OBSERVER", OBSERVER.read_text()))


def execute(*, historical=False, dynamic=True, selected=()):
    with tempfile.TemporaryDirectory(prefix="cyx-resident-fence-") as temporary:
        directory = Path(temporary)
        code, binary = directory / "resident.rs", directory / "resident"
        code.write_text(source(historical))
        args = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(code), "-o", str(binary),
                "--cfg", "cyxia_business_package", "--cfg", "cyxia_startup_catalog", "--cfg", "cyxia_resident_net",
                "--cfg", 'feature="v020-el1-kaslr"']
        if dynamic:
            args += ["--cfg", 'feature="v0303-dynamic-runtime-trial"']
        built = subprocess.run(args, text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        result = subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
                                text=True, capture_output=True, timeout=30)
        if not dynamic:
            symbols = subprocess.run(["nm", str(binary)], text=True, capture_output=True, timeout=30)
            if (symbols.returncode or "V0303_RESIDENT_FENCE_OBSERVATION" in symbols.stdout
                    or "V040_CPU0_COORDINATION_OVERRUN" in symbols.stdout):
                raise AssertionError("disabled observer left a report symbol: " + symbols.stderr)
        return result


class SignedResidentFenceTests(unittest.TestCase):
    def test_production_entries_freeze_before_containment_and_preserve_handoff(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_disabled_trial_retains_original_entries_and_has_no_report(self):
        result = execute(dynamic=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_historical_callsite_control(self):
        result = execute(historical=True, selected=("actual_fence_preserves_fault_before_first_close",))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("containment preceded first resident observation", result.stdout + result.stderr)
        print("historical RED: actual fence reached close before preserving the Fault")


HARNESS = r'''
#![allow(dead_code,unused_imports)]
// ACTUAL_SCHEDULER
use core::sync::atomic::{AtomicU64,Ordering};
use std::cell::RefCell;
// ACTUAL_TYPES
// ACTUAL_REASONS
#[cfg(feature="v0303-dynamic-runtime-trial")]
extern crate self as cyxia_kernel_core;
#[cfg(feature="v0303-dynamic-runtime-trial")]
pub mod control_plane{
 pub mod role_budget_v0199{
  // ACTUAL_COORDINATION_TYPES
  // This harness has no ledger authority; the new recorder has its own
  // source-extracted behavior suite. A call here is a test error, not a value.
  pub struct Cpu0BudgetLedger;
  impl Cpu0BudgetLedger{
   pub fn ordinary_closed(&self)->bool{panic!("unexpected coordination ledger access")}
   pub fn aligned_window(&self)->Option<u64>{panic!("unexpected coordination ledger access")}
   pub fn total_spent(&self)->Result<u64,crate::Error>{panic!("unexpected coordination ledger access")}
   pub fn spent(&self,_:Class)->u64{panic!("unexpected coordination ledger access")}
   pub fn kernel_coordination_spent(&self)->u64{panic!("unexpected coordination ledger access")}
  }
 }
}
#[derive(Debug)]enum PlatformError{Again,Invalid}
trait ConsoleOps{fn try_write(&mut self,bytes:&[u8])->Result<usize,PlatformError>;}
struct Sink(Vec<u8>);impl ConsoleOps for Sink{fn try_write(&mut self,b:&[u8])->Result<usize,PlatformError>{self.0.extend_from_slice(b);Ok(b.len())}}
struct BootInfo;
#[derive(Clone,Copy)]struct Sample{wall:u64}
struct Continuous{cursor:Sample}
struct Budget{ledger:u64,continuous:Option<Continuous>}
const IRQ_TIMING_BYTES:usize=1536;
mod budget_trace{pub const WAIT_TRACE_BYTES:usize=328;}
thread_local!{static EFFECTS:RefCell<Vec<&'static str>>=const{RefCell::new(Vec::new())};}
mod cpu{
 use super::*;pub static SLOT:AtomicU64=AtomicU64::new(0);
 pub fn registered_slot()->Option<usize>{match SLOT.load(Ordering::Acquire){u64::MAX=>None,n=>Some(n as usize)}}
}
fn effect(name:&'static str){
 #[cfg(feature="v0303-dynamic-runtime-trial")]
 assert_eq!(fence_observation::snapshot()[0],2,"containment preceded first resident observation");
 EFFECTS.with(|effects|effects.borrow_mut().push(name));
}
mod network_worker{pub fn close(){super::effect("network-close")}}
struct Signer;impl Signer{fn discard_deployment_input(){effect("discard")}}
mod signed_business{
 // Independent metadata input seam. The mailbox suite checks its real type sizes.
 pub const SETTLEMENT_METADATA_BYTES:usize=1024;
 pub const DYNAMIC_WORKER_OBSERVATION_BYTES:usize=128;
 pub const FILE_WORKER_OBSERVATION_BYTES:usize=592;
 pub fn close(){super::effect("business-close")}
}
#[derive(Debug)]struct Handoff{banner:Option<&'static[u8]>,ledger:u64,suffix:Vec<u8>,witness:Option<(&'static str,[u64;3])>,cursor:Option<u64>}
mod resident{
 use super::*;
 pub fn serve_with_queue(_: &BootInfo,banner:Option<&'static[u8]>,ledger:u64,mut pending:OutputQueue<128>,witness:Option<(&'static str,[u64;3])>,cursor:Option<Sample>)->!{
  effect("resident");let mut out=Sink(Vec::new());pending.drain(&mut out,128).unwrap();
  std::panic::panic_any(Handoff{banner,ledger,suffix:out.0,witness,cursor:cursor.map(|sample|sample.wall)});
 }
}
// ACTUAL_METADATA
// ACTUAL_ENTRIES
#[cfg(feature="v0303-dynamic-runtime-trial")]
mod fence_observation{
// ACTUAL_OBSERVER
 pub fn reset(){for word in REPORT.iter().chain(COORD_REPORT.iter()){word.store(0,Ordering::Release)}}
 pub fn snapshot()->[u64;10]{core::array::from_fn(|i|REPORT[i].load(Ordering::Acquire))}
 pub fn start_partial(){REPORT[0].store(1,Ordering::Release)}
 pub fn actual_v1_static_bytes()->usize{core::mem::size_of_val(&REPORT)}
 pub fn actual_coordination_static_bytes()->usize{core::mem::size_of_val(&COORD_REPORT)}
 pub fn actual_static_bytes()->usize{actual_v1_static_bytes()+actual_coordination_static_bytes()}
 pub fn coordination_unrecorded()->bool{COORD_REPORT.iter().all(|word|word.load(Ordering::Acquire)==0)}
}
fn fixture(){
 cpu::SLOT.store(0,Ordering::Release);EFFECTS.with(|effects|effects.borrow_mut().clear());
 #[cfg(feature="v0303-dynamic-runtime-trial")]fence_observation::reset();
}
fn budget()->Budget{Budget{ledger:0x1234,continuous:Some(Continuous{cursor:Sample{wall:99}})}}
fn invoke(operation:impl FnOnce())->Handoff{
 let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation));
 match result{Err(payload)=>match payload.downcast::<Handoff>(){Ok(handoff)=>*handoff,Err(payload)=>std::panic::resume_unwind(payload)},Ok(())=>panic!("containment returned")}
}
#[test]fn actual_fence_preserves_fault_before_first_close(){
 fixture();let mut pending=OutputQueue::new();pending.enqueue(&[0x77,0x41]).unwrap();
 let handoff=invoke(||fence(&BootInfo,budget(),pending,Fault::Coordination{used:123,ended:456,crossed:true}));
 assert_eq!(handoff.banner,Some(FENCED));assert_eq!(handoff.ledger,0x1234);assert_eq!(handoff.suffix,[0x77,0x41]);
 assert_eq!(handoff.witness,Some(("V020_SIGNED_RESIDENT_COORD_OVERRUN",[123,456,1])));assert_eq!(handoff.cursor,Some(99));
 assert_eq!(EFFECTS.with(|effects|effects.borrow().clone()),["network-close","discard","business-close","resident"]);
 #[cfg(feature="v0303-dynamic-runtime-trial")]
 {
  assert_eq!(fence_observation::snapshot(),[2,0x43595852464e4331,1,1,4,123,456,1,0,99]);
  assert!(fence_observation::coordination_unrecorded());
 }
}
#[test]fn actual_degraded_preserves_its_separate_reason_and_original_handoff(){
 fixture();let handoff=invoke(||degraded(&BootInfo,budget(),Some(SNAPSHOT_AUTHORITY_REJECTED)));
 assert_eq!(handoff.banner,Some(SNAPSHOT_AUTHORITY_REJECTED));assert_eq!(handoff.ledger,0x1234);assert!(handoff.suffix.is_empty());
 assert_eq!(handoff.witness,None);assert_eq!(handoff.cursor,Some(99));
 #[cfg(feature="v0303-dynamic-runtime-trial")]
 {
  assert_eq!(fence_observation::snapshot(),[2,0x43595852464e4331,1,2,6,0,0,0,0,99]);
  assert!(fence_observation::coordination_unrecorded());
 }
}
#[test]fn metadata_charges_all_and_only_enabled_observer_storage(){
 let mut expected=core::mem::size_of::<DenialCounters>()+IRQ_TIMING_BYTES+budget_trace::WAIT_TRACE_BYTES
  +core::mem::size_of_val(&activity::REPORT)
  +core::mem::size_of::<AtomicU64>() // CPU0 scratch read pause in every startup catalog
 +core::mem::size_of::<cyxia_prototype::domains::tasks::Scheduler>()+signed_business::SETTLEMENT_METADATA_BYTES
 +core::mem::size_of::<[DecisionTotals;2]>()+core::mem::size_of::<[[u64;5];3]>()+core::mem::size_of::<AtomicU64>();
 #[cfg(all(cyxia_startup_catalog, not(cyxia_business_realtime)))]
 { expected+=core::mem::size_of::<AtomicU64>(); } // GENERAL dispatch resume deadline
 #[cfg(feature="v0303-dynamic-runtime-trial")]{
  assert_eq!(fence_observation::actual_v1_static_bytes(),80);
  assert_eq!(fence_observation::actual_coordination_static_bytes(),144);
  assert_eq!(fence_observation::METADATA_BYTES,80+144);
  assert_eq!(fence_observation::METADATA_BYTES,fence_observation::actual_static_bytes());
  expected+=signed_business::DYNAMIC_WORKER_OBSERVATION_BYTES+signed_business::FILE_WORKER_OBSERVATION_BYTES+fence_observation::METADATA_BYTES;
 }
 assert_eq!(kernel_metadata_charge(),expected);
}
#[cfg(feature="v0303-dynamic-runtime-trial")]
mod enabled_tests{
 use super::*;
 #[test]fn every_fault_retains_its_original_scalar_domain_and_full_role_fault(){
  for (fault,expected) in [
   (Fault::Operation(Error::Invalid),[1,0,0,0,0]),
   (Fault::Operation(Error::Clock),[1,7,0,0,0]),
   (Fault::Budget{actor:0,used:8000001,prepaid:8000000},[2,0,8000001,8000000,0]),
   (Fault::Deadline{actor:12,ended:101,deadline:100},[3,12,101,100,0]),
   (Fault::Coordination{used:20,ended:300,crossed:false},[4,20,300,0,0]),
   (Fault::RoleStopped{actor:Identity{id:12,generation:9},stop:RoleStop::Exited(-125)},[5,12,9,(-125i64)as u64,0]),
   (Fault::RoleStopped{actor:Identity{id:12,generation:9},stop:RoleStop::Fault{esr:0x96000044,far:0x12345000}},[6,12,9,0x96000044,0x12345000]),
  ]{
   fixture();fence_observation::record_fence(&fault,None);let words=fence_observation::snapshot();
   assert_eq!(words[3],1);assert_eq!(words[4..9],expected);assert_eq!(words[9],u64::MAX);
  }
 }
 #[test]fn each_degraded_reason_has_a_separate_kind_without_fabricating_fault(){
  for (reason,kind) in [(None,0),(Some(NO_MEDIA),1),(Some(FENCED),2),(Some(UNQUALIFIED_PACKAGES),3),
   (Some(NETWORK_POLICY_REJECTED),4),(Some(ROLE_SERVICES_REJECTED),5),(Some(SNAPSHOT_AUTHORITY_REJECTED),6),
   (Some(UNQUALIFIED_BUSINESS),7),(Some(KASLR_UNAVAILABLE),8),(Some(b"another static reason" as &[u8]),9)]{
   fixture();fence_observation::record_degraded(reason,None);let words=fence_observation::snapshot();
   assert_eq!(words[3..9],[2,kind,0,0,0,0]);assert_eq!(words[9],u64::MAX);
  }
 }
 #[test]fn the_first_origin_and_fault_survive_later_containment_calls(){
  fixture();fence_observation::record_fence(&Fault::Operation(Error::Exhausted),Some(7));let first=fence_observation::snapshot();
  fence_observation::record_degraded(Some(NO_MEDIA),Some(8));fence_observation::record_fence(&Fault::Operation(Error::Clock),Some(9));
  assert_eq!(fence_observation::snapshot(),first);
  fixture();fence_observation::record_degraded(None,None);let first=fence_observation::snapshot();
  fence_observation::record_fence(&Fault::Operation(Error::Clock),Some(9));assert_eq!(fence_observation::snapshot(),first);
 }
 #[test]fn wrong_cpu_unregistered_cpu_and_partial_claim_cannot_replace_first_record(){
  fixture();for cpu in [1,2,3,u64::MAX]{cpu::SLOT.store(cpu,Ordering::Release);fence_observation::record_fence(&Fault::Operation(Error::Clock),Some(9));assert_eq!(fence_observation::snapshot(),[0;10]);}
  cpu::SLOT.store(0,Ordering::Release);fence_observation::start_partial();
  fence_observation::record_degraded(Some(FENCED),None);assert_eq!(fence_observation::snapshot(),[1,0,0,0,0,0,0,0,0,0]);
 }
 #[test]fn absent_continuous_cursor_is_preserved_without_new_clock_or_budget_calls(){
  fixture();let handoff=invoke(||fence(&BootInfo,Budget{ledger:17,continuous:None},OutputQueue::new(),Fault::Operation(Error::Clock)));
  assert_eq!(handoff.ledger,17);assert_eq!(handoff.cursor,None);assert_eq!(fence_observation::snapshot()[9],u64::MAX);
 }
}
'''


if __name__ == "__main__":
    unittest.main()

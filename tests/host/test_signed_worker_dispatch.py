"""Run the actual worker refusal branch, Scheduler and optional observer.

Only native permit/retire/idle effects and supplied timestamps are host seams.
The remote Service receipt reproduces a legal generic Busy; this does not
assert that the bounded dynamic Guest used dispatch_service or returned Busy.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
OBSERVER = BUSINESS.with_suffix("") / "worker_observation.rs"
FILE_OBSERVER = BUSINESS.with_suffix("") / "file_worker_observation.rs"
SETTLEMENT = BUSINESS.with_suffix("") / "settlement.rs"
FINISH = BUSINESS.with_suffix("") / "settlement_finish.rs"


def settlement_adapter_source():
    actual = SETTLEMENT.read_text()
    records = "\n".join(block(actual, marker, True) for marker in (
        "pub(super) enum Origin {", "pub(super) struct Request {",
        "impl Request {", "pub(super) struct Receipt {"))
    apply = block(actual, "fn apply(").replace("fn apply(", "pub(super) fn apply(", 1)
    return ("mod settlement_adapter { use super::*; use domains::Error as ScheduleError;\n"
            "fn layout(_:u64)->CpuLayout { super::placement() }\n" + records + "\n" + apply + "\n}\n")


def settlement_closure(business, finish=None):
    """Actual stop samples, settlement adapter and original-CPU failure record.

    The host delivers the receipt immediately on the original CPU. Deferred
    delivery and independent grant failure are exercised by the mailbox suite.
    """
    finish = FINISH.read_text() if finish is None else finish
    begin = business.index("        let mut request = settlement::Request::new(dispatch, next, entered);")
    end = business.index("if let Some(receipt) = settlement::submit(request)", begin)
    request = business[begin:end].replace("settlement::", "settlement_adapter::")
    observer = finish.index("worker_observation::record_snapshot(")
    failure = block(finish[finish.rfind("if let Err(error) = settled {", 0, observer):],
                    "if let Err(error) = settled {")
    return ("|scheduler| {\n" + request + "\n"
            "let receipt = settlement_adapter::apply(scheduler, request);\n"
            "let settled=receipt.result; let cost=receipt.request.cost_ns; let finished_ns=receipt.finished_ns;\n"
            + failure + "\n(settled,cost,finished_ns)\n}")


def source(historical=False):
    business = BUSINESS.read_text()
    tasks = (ROOT / "crates/prototype/src/domains/tasks.rs").read_text()
    types = (ROOT / "crates/prototype/src/domains/types.rs").read_text()
    scheduler = (ROOT / "crates/prototype/src/domains/tasks/scheduler.rs").read_text()
    # Count secondary scheduler reservations in the actual worker closure.
    signature = ("pub fn resize_dispatch(&mut self, d: Dispatch, reserved_ns: u64) "
                 "-> Result<Dispatch, Error> {")
    assert scheduler.count(signature) == 1
    scheduler = scheduler.replace(
        signature, signature + "crate::RESIZES.fetch_add(1,core::sync::atomic::Ordering::Relaxed);", 1)
    # Optional validated scheduler profile; historical trees do not have it.
    profile = ROOT / "crates/prototype/src/domains/tasks/scheduler/profile.rs"
    if profile.is_file():
        scheduler = scheduler.replace("mod profile;", '#[path = "'
            + str(profile) + '"] mod profile;', 1)
    scheduler = scheduler.replace("mod completion_supply;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/completion_supply.rs")
        + '"] mod completion_supply;', 1)
    scheduler = scheduler.replace("mod realtime;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/realtime.rs")
        + '"] mod realtime;', 1)
    scheduler = scheduler.replace("mod observation;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/observation.rs")
        + '"] mod observation;', 1)
    scheduler = scheduler.replace("mod telemetry;", '#[path = "'
        + str(ROOT / "crates/prototype/src/domains/tasks/scheduler/telemetry.rs")
        + '"] mod telemetry;', 1)
    window = declaration((ROOT / "crates/contracts/src/resource.rs").read_text(),
                         "CPU_ACCOUNTING_WINDOW_NS")
    support = "\n".join(declaration(tasks, name) for name in
                        ("MAX_GROUPS", "MAX_THREADS", "UNSET", "EMPTY_KEY"))
    support += "\n" + block(tasks, "fn valid_key(")
    route = block(business, "let Some(Ok(Some(dispatch))) = dispatched else {") + ";"
    if historical:
        route = route.replace("Some(Err(error)) if error != cyxia_prototype::domains::Error::Busy",
                              "Some(Err(_))")
    code = ("#![allow(dead_code,unreachable_code,unused_imports)]\n"
            "extern crate self as cyxia_contracts;extern crate self as cyxia_prototype;\n" + window
            + '\n#[path = "' + str(ROOT / "crates/contracts/src/realtime.rs") + '"] pub mod realtime;\n'
            + "\nmod domains {\n" + types
            + "\npub mod tasks {use super::{Error,ObjectKey,PolicyStamp};\n" + support
            + "\nmod scheduler {\n" + scheduler + "\n}\npub use scheduler::*;\n}\n}\n")
    code += ('#[cfg(feature="v0303-realtime")]\n#[path = "'
             + str(BUSINESS.with_suffix("") / "native_turn.rs") + '"] mod native_turn;\n')
    observer = OBSERVER.read_text()
    dispatch = block(business[business.index("let dispatched = try_scheduler"):], "|scheduler| {")
    settlement = settlement_closure(business)
    # Inner module documentation precedes its unchanged production items.
    code += (HARNESS.replace("// ACTUAL_ROUTE", route).replace("// ACTUAL_OBSERVER", observer)
             .replace("// ACTUAL_FILE_OBSERVER", FILE_OBSERVER.read_text())
             .replace("// ACTUAL_DISPATCH", dispatch.replace("|scheduler|", "|scheduler: &mut Scheduler|", 1))
             .replace("// ACTUAL_SETTLEMENT", settlement.replace("|scheduler|", "|scheduler: &mut Scheduler|", 1)))
    return code + settlement_adapter_source()


def execute(historical=False, selected=(), *, image=False, default_realtime=False, services=False):
    with tempfile.TemporaryDirectory(prefix="cyx-worker-dispatch-") as temporary:
        directory = Path(temporary)
        code, binary = directory / "worker.rs", directory / "worker"
        code.write_text(source(historical))
        features = ["--cfg", 'feature="v0303-realtime"'] if default_realtime else []
        built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", *features,
                                "--cfg", 'feature="v0303-dynamic-runtime-trial"',
                                *(["--cfg", 'feature="v0303-browser-image-trial"'] if image else []),
                                *(["--cfg", "cyxia_business_task_services"] if image or services else []),
                                str(code), "-o", str(binary)], text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        return subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
                              text=True, capture_output=True, timeout=30)


class SignedWorkerDispatchTests(unittest.TestCase):
    def test_default_native_root_without_manifest_reserves_stop_and_stays_general(self):
        result = execute(selected=("default_native_root_without_manifest",), default_realtime=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed", result.stdout)

    def test_actual_refusal_custody_and_first_observation(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_large_image_requires_a_complete_slice_only_for_the_owner(self):
        for image, services in ((False, False), (False, True), (True, True)):
            result = execute(selected=("residual_dispatch",), image=image, services=services)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("1 passed", result.stdout)

    def test_historical_busy_retirement_control(self):
        result = execute(historical=True, selected=("busy_keeps_receipt_then_legally_dispatches",))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("pre-dispatch Busy retired the worker", result.stdout + result.stderr)
        print("historical RED: actual worker retired the Scheduler's recoverable Busy")


HARNESS = r'''
use domains::{Error,ObjectKey,tasks::{CpuLayout,Dispatch,RunState,Scheduler,ThreadSpec}};
use core::sync::atomic::{AtomicU64,Ordering};
const GROUP_CPU:usize=2;
const MAX_SLICE_NS:u64=2_000_000;const HEADROOM_NS:u64=5_000_000;
const TASK_SERVICE_STOP_RESERVE_NS:u64=750_000;
static RESIZES:AtomicU64=AtomicU64::new(0);
static EPOCH:AtomicU64=AtomicU64::new(7);
static WALL_NS:AtomicU64=AtomicU64::new(1);static NEXT_WALL_NS:AtomicU64=AtomicU64::new(1);
static CPU_NS:AtomicU64=AtomicU64::new(0);
static TURNS:[AtomicU64;3]=[const{AtomicU64::new(0)};3];
struct Context{esr:u64,far:u64,pc:u64}
mod file_owner {pub const CPU:usize=3;}
fn now_ns()->u64{WALL_NS.swap(NEXT_WALL_NS.load(Ordering::Acquire),Ordering::AcqRel)}
mod timer{pub fn cpu_elapsed_ns(start:u64)->u64{super::CPU_NS.load(super::Ordering::Acquire)-start}}
use observer as worker_observation;
mod cpu {
 use super::*;pub static SLOT:AtomicU64=AtomicU64::new(2);
 pub fn registered_slot()->Option<usize>{Some(SLOT.load(Ordering::Acquire)as usize)}
}
fn key(id:u64)->ObjectKey{ObjectKey{id,generation:7}}
fn placement()->CpuLayout{CpuLayout{business_mask:14,healthy_mask:15,generation:7}}
fn native_dispatch(scheduler:&mut Scheduler,now:u64,next_now:u64,exit_margin:u64)->Result<Option<Dispatch>,Error>{
 let slot=2;let epoch=7;let thread=key(258);let placement=placement();
 let index=slot-1;let context=&Context{esr:0x15000000,far:0,pc:0x80000};
 WALL_NS.store(now,Ordering::Release);NEXT_WALL_NS.store(next_now,Ordering::Release);
 let operation=// ACTUAL_DISPATCH
 ;operation(scheduler)
}
fn native_settle(scheduler:&mut Scheduler,dispatch:Dispatch,cost:u64,finished:u64)->(Result<(),Error>,u64,u64){
 let slot=2;let epoch=7;let thread=key(258);let placement=placement();let started=0;
 let index=slot-1;let context=&Context{esr:0x15000000,far:0,pc:0x80000};
 let next=RunState::Runnable;let entered=true;let failed=false;
 // CPU2 never publishes this CPU1/CPU3 timing seam; the real closure keeps its guard.
 let owner_turn=dispatch.thread!=thread;let linux_continued=false;let child_exit=0;
 let linux_setup_ns=100;let linux_before_settle_ns=200;
 let turn_path=file_worker_observation::TurnPath::Timer;let wall=1_499_900;let exit_margin=500_000;
 CPU_NS.store(cost,Ordering::Release);WALL_NS.store(finished,Ordering::Release);NEXT_WALL_NS.store(finished,Ordering::Release);
 let operation=// ACTUAL_SETTLEMENT
 ;operation(scheduler)
}
#[cfg(feature="v0303-realtime")]
#[test]
fn default_native_root_without_manifest() {
 let mut s=Scheduler::new();
 let group=key(0x2000);
 let root=key(258);
 s.register_group(group).unwrap();
 s.admit(ThreadSpec{key:root,group,cpu:2,allowed_mask:4,minimum_ns:0,budget_ns:6_000_000},placement(),1).unwrap();
 let grant=native_dispatch(&mut s,1,1,100_000).unwrap().unwrap();
 assert_eq!(grant.reserved_ns,4_000_000);
 assert_eq!(RESIZES.load(Ordering::Relaxed),0,"plain root stop must be prepaid by the initial dispatch");
 assert_eq!(s.realtime_status(root),Ok(None));
 assert_eq!(native_settle(&mut s,grant,3_000_000,3_000_001).0,Ok(()));
 assert_eq!(s.quarantine_mask(),0);
 assert_eq!(s.cpu_spent_ns(2),Ok(3_000_000));
 // A short remaining window cannot fund another entry. It is returned
 // unspent, the thread stays GENERAL and runs again on replenishment.
 assert_eq!(native_dispatch(&mut s,3_000_002,3_000_002,100_000),Ok(None));
 assert_eq!(s.cpu_spent_ns(2),Ok(3_000_000));
 let next=CPU_ACCOUNTING_WINDOW_NS+1;
 assert_eq!(native_dispatch(&mut s,next,next,100_000).unwrap().unwrap().reserved_ns,4_000_000);
 assert_eq!(s.realtime_status(root),Ok(None));
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum Route{Retry,Retire,Granted(Dispatch)}
static DROPPED:AtomicU64=AtomicU64::new(0);
struct Permit;impl Drop for Permit{fn drop(&mut self){DROPPED.fetch_add(1,Ordering::AcqRel);}}
fn retire(_:usize,_:ObjectKey,_:*mut (),_:&mut (),#[cfg(cyxia_business_task_services)] _:&mut ())->!{
 assert_eq!(DROPPED.load(Ordering::Acquire),1);std::panic::panic_any(Route::Retire)
}
fn poll_later()->!{assert_eq!(DROPPED.load(Ordering::Acquire),1);std::panic::panic_any(Route::Retry)}
fn route(dispatched:Option<Result<Option<Dispatch>,Error>>)->Route{
 DROPPED.store(0,Ordering::Release);
 let result=std::panic::catch_unwind(||{
  let slot=2;let thread=key(258);let storage=core::ptr::null_mut();let context=&mut ();let permit=Permit;
  loop{
   #[cfg(cyxia_business_task_services)] let mut group=();
  // ACTUAL_ROUTE
   drop(permit);return Route::Granted(dispatch);
  }
 });
 match result{Ok(result)=>result,Err(payload)=>*payload.downcast::<Route>().unwrap()}
}
fn busy_fixture()->(Scheduler,Dispatch,ObjectKey,Result<Option<Dispatch>,Error>){
 let mut s=Scheduler::new();let group=key(0x2000);let caller=key(0x201);let peer=key(0x202);
 s.register_group(group).unwrap();
 for task in [caller,peer]{s.admit(ThreadSpec{key:task,group,cpu:2,allowed_mask:1<<2,
  minimum_ns:0,budget_ns:20_000_000},placement(),1).unwrap();}
 s.set_runnable(caller,false,2).unwrap();
 let held=s.dispatch_service(caller,3,placement(),CPU_ACCOUNTING_WINDOW_NS-2_000_000,1_000_000).unwrap().unwrap();
 let count=s.stats().dispatches;let c2=s.cpu_spent_ns(2).unwrap();let c3=s.cpu_spent_ns(3).unwrap();
 let refused=s.dispatch_with_window_headroom(2,placement(),CPU_ACCOUNTING_WINDOW_NS+1,2_000_000,5_000_000);
 assert_eq!(refused,Err(Error::Busy));assert!(s.active(2).is_none());assert_eq!(s.active(3),Some(held));
 assert_eq!(s.stats().dispatches,count);assert_eq!(s.cpu_spent_ns(2),Ok(c2));assert_eq!(s.cpu_spent_ns(3),Ok(c3));
 (s,held,peer,refused)
}
mod file_worker_observation {
// ACTUAL_FILE_OBSERVER
#[cfg(test)]pub(crate) fn test_reset(slot:usize){
 for word in REPORT.iter().chain(&CPU1_REPORT){word.store(0,Ordering::Release);}
 cpu::SLOT.store(slot as u64,Ordering::Release);
}
#[cfg(test)]pub(crate) fn test_snapshot()->[u64;37]{
 core::array::from_fn(|i|REPORT[i].load(Ordering::Acquire))
}
#[cfg(test)]pub(crate) fn test_cpu1_snapshot()->[u64;37]{
 core::array::from_fn(|i|CPU1_REPORT[i].load(Ordering::Acquire))
}
#[cfg(test)]pub(crate) fn test_claim_without_publish(){REPORT[0].store(1,Ordering::Release);}
}
#[test]fn busy_keeps_receipt_then_legally_dispatches(){
 let(mut s,held,peer,refused)=busy_fixture();
 assert_eq!(route(Some(refused)),Route::Retry,"pre-dispatch Busy retired the worker");
 assert_eq!(s.active(3),Some(held));assert!(s.active(2).is_none());assert_eq!(s.stats().dispatches,1);
 s.settle_dispatch(held,100_000,RunState::Blocked,CPU_ACCOUNTING_WINDOW_NS+2,true).unwrap();
 let next=s.dispatch_with_window_headroom(2,placement(),CPU_ACCOUNTING_WINDOW_NS+3,2_000_000,5_000_000).unwrap().unwrap();
 assert_eq!(next.thread,peer);assert_eq!(next.window,1);assert_eq!(next.reserved_ns,2_000_000);
 assert_eq!(route(Some(Ok(Some(next)))),Route::Granted(next));assert_eq!(s.active(2),Some(next));
 s.settle_dispatch(next,80_000,RunState::Runnable,CPU_ACCOUNTING_WINDOW_NS+100_003,true).unwrap();
 assert_eq!(s.stats().dispatches,2);assert_eq!(s.stats().overruns,0);assert_eq!(s.stats().actual_ns,180_000);
}
#[test]fn residual_dispatch_retains_the_original_account_and_resumes_next_window(){
 for actor in [258,259] {
  let mut s=Scheduler::new();let group=key(0x2000);s.register_group(group).unwrap();
  let thread=key(actor);
  s.admit(ThreadSpec{key:thread,group,cpu:2,allowed_mask:4,minimum_ns:0,
      budget_ns:MAX_SLICE_NS+702_948},placement(),1).unwrap();
  let first=native_dispatch(&mut s,100,101,500_000).unwrap().unwrap();
  s.settle_dispatch(first,MAX_SLICE_NS,RunState::Runnable,MAX_SLICE_NS+100,true).unwrap();
  let tail=native_dispatch(&mut s,MAX_SLICE_NS+101,MAX_SLICE_NS+102,500_000).unwrap();
  if cfg!(cyxia_business_task_services) && actor==258 {
   assert_eq!(tail,None);
   assert_eq!(s.active(2),None);
   assert_eq!(s.cpu_spent_ns(2),Ok(MAX_SLICE_NS));
  }else{
   let grant=tail.unwrap();assert_eq!(grant.reserved_ns,702_948);
   s.cancel_unstarted(grant,MAX_SLICE_NS+103).unwrap();
  }
  let next=native_dispatch(&mut s,CPU_ACCOUNTING_WINDOW_NS+1,CPU_ACCOUNTING_WINDOW_NS+2,500_000).unwrap().unwrap();
  // With the task-service stop reserve the 2.75 ms maximum exceeds this
  // thread's 2,702,948 ns budget, so the next window grants the budget.
  let expected_reserved=if cfg!(cyxia_business_task_services){MAX_SLICE_NS+702_948}else{MAX_SLICE_NS};
  assert_eq!((next.thread,next.reserved_ns),(thread,expected_reserved));
  assert_eq!(s.stats().overruns,0);
 }
}
#[test]fn every_other_error_still_retires_after_dropping_permit(){
 for error in [Error::Format,Error::Auth,Error::Schema,Error::Stale,Error::Capacity,Error::Budget,
  Error::Conflict,Error::Expired,Error::Unsupported,Error::Again,Error::NotFound,Error::Exists,
  Error::NotDirectory,Error::IsDirectory,Error::NotEmpty,Error::Range,Error::Io,Error::Overflow,
  Error::NotReady,Error::ReadOnly]{assert_eq!(route(Some(Err(error))),Route::Retire,"{error:?}");}
 assert_eq!(route(None),Route::Retry);assert_eq!(route(Some(Ok(None))),Route::Retry);
}
mod observer {
// ACTUAL_OBSERVER
#[cfg(test)]mod tests{use super::*;use crate::{key,placement,busy_fixture,RunState,CPU_ACCOUNTING_WINDOW_NS};
 fn reset(){for word in &REPORT{word.store(0,Ordering::Release);}cpu::SLOT.store(2,Ordering::Release);}
 fn snapshot()->[u64;16]{core::array::from_fn(|i|REPORT[i].load(Ordering::Acquire))}
 #[test]fn epoch_first_record_is_frozen_without_scheduler_claim(){
  reset();record(2,Origin::AfterTakeEpoch,None,7,u64::MAX,99,key(258),0,placement(),None);
  let first=snapshot();assert_eq!(first,[2,MAGIC,1,1,u64::MAX,7,u64::MAX,99,258,7,0,
   u64::MAX,u64::MAX,u64::MAX,u64::MAX,15]);
  record(2,Origin::LoopEpoch,None,7,8,100,key(258),0,placement(),None);assert_eq!(snapshot(),first);
 }
 #[test]fn non_owner_and_partial_publication_never_steal_first_record(){
  reset();record(1,Origin::LoopEpoch,None,7,8,99,key(257),0,placement(),None);assert_eq!(snapshot(),[0;16]);
  cpu::SLOT.store(3,Ordering::Release);record(2,Origin::LoopEpoch,None,7,8,99,key(258),0,placement(),None);
  assert_eq!(snapshot(),[0;16]);cpu::SLOT.store(2,Ordering::Release);
  REPORT[0].store(1,Ordering::Release);record(2,Origin::LoopEpoch,None,7,8,99,key(258),0,placement(),None);
  assert_eq!(snapshot()[0],1);assert!(snapshot()[1..].iter().all(|word|*word==0));
 }
 #[test]fn scheduler_snapshot_is_read_only_and_format_is_not_success(){
  reset();let(s,held,_,_)=busy_fixture();let count=s.stats().dispatches;
  record(2,Origin::DispatchRejected,Some(Error::Format),7,7,CPU_ACCOUNTING_WINDOW_NS+1,key(258),0,placement(),Some(&s));
  let report=snapshot();assert_eq!(report[3..5],[4,0]);assert_eq!(report[10..15],[0,8,CPU_ACCOUNTING_WINDOW_NS+1,0,0]);
  assert_eq!(s.active(3),Some(held));assert_eq!(s.stats().dispatches,count);assert!(s.active(2).is_none());
 }
 #[test]fn settlement_failure_records_real_quarantine_without_refund(){
  reset();let(mut s,held,_,_)=busy_fixture();
  s.settle_dispatch(held,100_000,RunState::Blocked,CPU_ACCOUNTING_WINDOW_NS+2,true).unwrap();
  let grant=s.dispatch_with_window_headroom(2,placement(),CPU_ACCOUNTING_WINDOW_NS+3,2_000_000,5_000_000).unwrap().unwrap();
  let actual=grant.reserved_ns+1;let finished=CPU_ACCOUNTING_WINDOW_NS+3_000_003;
  let(settled,cost,time)=crate::native_settle(&mut s,grant,actual,finished);
  assert_eq!((settled,cost,time),(Err(Error::Budget),actual,finished));
  let report=snapshot();assert_eq!(report[3..5],[5,Error::Budget as u64]);assert_eq!(report[10],grant.sequence);
  assert_eq!(report[11..15],[0,finished,4,0]);assert!(s.active(2).is_none());
  assert_eq!(s.cpu_spent_ns(2),Ok(actual));assert_eq!(s.stats().actual_ns,100_000+actual);
 }
 #[test]fn actual_dispatch_busy_does_not_freeze_a_retirement_record(){
  reset();let(mut s,held,_,_)=busy_fixture();let now=CPU_ACCOUNTING_WINDOW_NS+1;
  let refused=crate::native_dispatch(&mut s,now,now,500_000);assert_eq!(refused,Err(Error::Busy));
  assert_eq!(snapshot(),[0;16]);assert_eq!(s.active(3),Some(held));assert_eq!(crate::route(Some(refused)),crate::Route::Retry);
 }
 #[test]fn stale_time_and_recovery_floor_have_distinct_real_observations(){
  reset();let mut s=Scheduler::new();assert!(s.dispatch_with_window_headroom(2,placement(),200,2_000_000,5_000_000).unwrap().is_none());
  assert_eq!(crate::native_dispatch(&mut s,100,100,500_000),Err(Error::Stale));
  let clock=snapshot();assert_eq!((clock[3],clock[4],clock[7],clock[12],clock[14]),(4,Error::Stale as u64,100,200,0));
  assert_eq!(s.last_now_ns(),200);assert_eq!(s.recovery_generation_floor(64),None);
  reset();let(mut s,held,_,_)=busy_fixture();s.settle_dispatch(held,100_000,RunState::Blocked,CPU_ACCOUNTING_WINDOW_NS+2,true).unwrap();
  let grant=s.dispatch_with_window_headroom(2,placement(),CPU_ACCOUNTING_WINDOW_NS+3,2_000_000,5_000_000).unwrap().unwrap();
  assert_eq!(s.settle_dispatch(grant,2_000_001,RunState::Runnable,CPU_ACCOUNTING_WINDOW_NS+3_000_003,true),Err(Error::Budget));
  s.recover_cpu(2,CpuLayout{generation:8,..placement()},2*CPU_ACCOUNTING_WINDOW_NS).unwrap();
  let now=2*CPU_ACCOUNTING_WINDOW_NS+1;assert_eq!(crate::native_dispatch(&mut s,now,now,500_000),Err(Error::Stale));
  let floor=snapshot();assert_eq!((floor[3],floor[4],floor[7],floor[12],floor[14]),(4,Error::Stale as u64,now,now,8));
  assert_eq!(s.quarantine_mask(),0);assert_eq!(s.recovery_generation_floor(2),Some(8));
 }
 #[test]fn unstarted_cancel_failure_keeps_its_actual_grant_and_input_time(){
  reset();let mut s=Scheduler::new();let group=key(0x2000);let thread=key(258);s.register_group(group).unwrap();
  s.admit(crate::ThreadSpec{key:thread,group,cpu:2,allowed_mask:4,minimum_ns:0,budget_ns:300_000},placement(),1).unwrap();
  assert_eq!(crate::native_dispatch(&mut s,100,99,500_000),Err(Error::Stale));let retained=s.active(2).unwrap();
  let report=snapshot();assert_eq!(report[3..5],[6,Error::Stale as u64]);assert_eq!(report[7],99);
  assert_eq!(report[10],retained.sequence);assert_eq!(report[11..15],[4,100,0,0]);
  assert_eq!(s.cpu_spent_ns(2),Ok(retained.reserved_ns));assert_eq!(s.stats().dispatches,1);
 }
 #[test]fn all_static_observer_storage_is_charged(){assert_eq!(METADATA_BYTES,core::mem::size_of_val(&REPORT));assert_eq!(METADATA_BYTES,128);}
}}
'''


if __name__ == "__main__":
    unittest.main()

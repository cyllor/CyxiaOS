"""Execute the actual runtime_admit method at a busy scheduler boundary.

The scheduler deliberately does not invoke its closure. D02 and scheduling
stubs panic if reached, making the no-new-effect premise observable. Existing
request, completion and receipt custody must survive that exact boundary.
This is a host rejection test, never a native scheduling claim.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"

HARNESS = r'''
#![allow(dead_code)]
use std::ptr::addr_of_mut;
use std::sync::atomic::{AtomicU64,AtomicUsize,Ordering};
const GROUP_CPU:usize=2;
const BUSINESS_FAULT:u32=1;
static SCHEDULER_ATTEMPTS:AtomicUsize=AtomicUsize::new(0);
// ACTUAL_DIAGNOSTIC
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RuntimeError{Rejected(i64),Retained}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Error{Denied,Stale}
fn now_ns()->u64{7}
fn is_live_epoch(_:u64)->bool{true}
fn fatal(_:u32)->!{panic!("unexpected fatal")}
fn layout(_:u64){}
mod recovery{pub fn audit_degraded()->bool{false}}
#[derive(Clone,Copy)]
struct GroupSpec{id:u64}
struct Grant{package_id:u64,child_budget_ns:u64}
impl Grant{fn group(&self,_:u64)->GroupSpec{GroupSpec{id:0x2000}}}
struct ThreadSpec{key:u64,group:GroupSpec,cpu:u16,allowed_mask:u64,minimum_ns:u64,budget_ns:u64}
type ObjectKey = Identity;
struct Scheduler;
impl Scheduler{
    fn thread_affinity(&self,_:impl Copy)->Result<u64,Error>{panic!("busy scheduler must not be entered")}
    fn thread_count(&self)->usize{panic!("busy scheduler must not be entered")}
    fn prepare_admission(&mut self,_:ThreadSpec,_:(),_:u64)->Result<Option<()>,Error>{panic!("busy scheduler must not be entered")}
    fn set_runnable(&mut self,_:u64,_:bool,_:u64)->Result<(),Error>{panic!("busy scheduler must not be entered")}
}
fn try_scheduler<T>(_:impl FnOnce(&mut Scheduler)->T)->Option<T>{
    SCHEDULER_ATTEMPTS.fetch_add(1,Ordering::Relaxed);None
}
mod d02{
    use super::*;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct Request{pub caller:Identity,pub request_id:u64,pub package:Identity,pub group:Identity,pub digest:[u8;32]}
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub struct Started{pub request:Request}
    #[derive(Clone,Copy,Debug,Eq,PartialEq)]
    pub enum Outcome{Created(Identity),NoEffect,Unknown}
    pub struct Completion{pub outcome:Outcome,pub completed_ns:u64}
    pub enum State{Created(Identity),Rejected,Queued,Unknown,Other}
    pub struct Owner;
    impl Owner{
        pub fn submit(&mut self,_:Request,_:u64,_:impl Fn(&Request)->Result<(),Error>)->Result<State,Error>{panic!("D02 must not be entered")}
        pub fn start_one_with_registry(&mut self,_:u64,_:usize,_:impl Fn(Identity)->bool,_:impl Fn(&Request)->Result<(),Error>)->Result<Option<Started>,Error>{panic!("D02 must not be entered")}
        pub fn complete_started(&mut self,_:Started,_:Completion,_:u64,_:impl Fn(&Started,&Completion)->Result<(),Error>)->Result<State,Error>{panic!("D02 must not be entered")}
    }
}
static mut D02:d02::Owner=d02::Owner;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Admission{started:d02::Started,outcome:d02::Outcome,completed_ns:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct ChildReceipt{request_id:u64,digest:[u8;32],terminal:Option<(i32,u64)>}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Child{actor:Identity,request:u64,digest:[u8;32],released:bool}
struct Space{actor:Identity}
struct Pipes{closed:usize}
struct Descriptors{fail_close:bool}
impl Descriptors{
    fn close_all(&mut self,pipes:&mut Pipes)->Result<(),RuntimeError>{
        if self.fail_close{return Err(RuntimeError::Retained);}
        pipes.closed+=1;Ok(())
    }
}
struct ProcessRuntime{descriptors:Option<Descriptors>}
struct State{admission:Option<Admission>,processes:[ProcessRuntime;2],child:Option<Child>,pipes:Pipes}
struct Group{owner:Space,child:Space,grant:Grant,pending:Option<d02::Request>,receipt:Option<ChildReceipt>,runtime:State}
impl Group{
    fn runtime_acknowledge_rejected_thread(&mut self, _: d02::Request, _: &mut d02::Owner, _: &Scheduler) {
        panic!("unexpected thread rejection in this fixture");
    }
    fn child_key(&self)->u64{self.child.actor.id}
    // ACTUAL_METHOD
}
fn setup()->(Group,d02::Request){
    let owner=Identity{id:0x102,generation:7};let child=Identity{id:0x120,generation:7};
    let req=d02::Request{caller:owner,request_id:9,package:Identity{id:31,generation:7},
        group:Identity{id:0x2000,generation:7},digest:[0x42;32]};
    (Group{owner:Space{actor:owner},child:Space{actor:child},
        grant:Grant{package_id:31,child_budget_ns:2_000_000},pending:None,receipt:None,
        runtime:State{admission:None,processes:[ProcessRuntime{descriptors:None},ProcessRuntime{descriptors:Some(Descriptors{fail_close:false})}],
            child:Some(Child{actor:child,request:req.request_id,digest:req.digest,released:false}),pipes:Pipes{closed:0}}},req)
}
#[test]
fn busy_turn_without_private_or_d02_custody_is_eagain(){
    let(mut g,req)=setup();g.runtime.child=None;
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Rejected(-11)));
    assert!(g.pending.is_none()&&g.runtime.admission.is_none()&&g.receipt.is_none());
    assert!(g.runtime.child.is_none()&&g.runtime.processes[1].descriptors.is_none());
    assert_eq!(g.runtime.pipes.closed,1);
}
#[test]
fn queued_request_keeps_exact_key_across_busy_turns(){
    let(mut g,req)=setup();g.pending=Some(req);let child=g.runtime.child;
    for _ in 0..3{
        assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
        assert_eq!(g.pending,Some(req));assert_eq!(g.runtime.child,child);
        assert!(g.runtime.processes[1].descriptors.is_some());assert_eq!(g.runtime.pipes.closed,0);
    }
}
#[test]
fn unknown_created_or_noeffect_completion_cannot_be_relabelled_rejected(){
    for created in [false,true]{
        let(mut g,req)=setup();
        let ticket=Admission{started:d02::Started{request:req},
            outcome:if created{d02::Outcome::Created(g.child.actor)}else{d02::Outcome::NoEffect},completed_ns:71};
        g.runtime.admission=Some(ticket);
        assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
        assert_eq!(g.runtime.admission,Some(ticket));assert!(g.runtime.child.is_some());
        assert_eq!(g.runtime.pipes.closed,0);
    }
}
#[test]
fn different_request_does_not_replace_pending_or_receipt(){
    let(mut g,req)=setup();
    let receipt=ChildReceipt{request_id:req.request_id,digest:req.digest,terminal:None};
    g.receipt=Some(receipt);
    assert_eq!(g.runtime_admit(req.request_id+1,[0x55;32]),Err(RuntimeError::Retained));
    assert_eq!(g.receipt,Some(receipt));assert!(g.runtime.child.is_some());
    g.receipt=None;g.pending=Some(req);
    assert_eq!(g.runtime_admit(req.request_id+1,[0x55;32]),Err(RuntimeError::Retained));
    assert_eq!(g.pending,Some(req));assert_eq!(g.runtime.pipes.closed,0);
}
#[test]
fn exact_completed_receipt_remains_idempotent_without_scheduler_access(){
    let(mut g,req)=setup();
    let receipt=ChildReceipt{request_id:req.request_id,digest:req.digest,terminal:None};g.receipt=Some(receipt);
    let calls=SCHEDULER_ATTEMPTS.load(Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Ok(()));
    assert_eq!(SCHEDULER_ATTEMPTS.load(Ordering::Relaxed),calls);
    assert_eq!(g.receipt,Some(receipt));assert_eq!(g.runtime.pipes.closed,0);
}
#[test]
fn unaccepted_cleanup_failure_keeps_private_resources_owned(){
    let(mut g,req)=setup();g.runtime.child=None;
    g.runtime.processes[1].descriptors.as_mut().unwrap().fail_close=true;
    let child=g.runtime.child;
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    assert_eq!(g.runtime.child,child);assert!(g.runtime.processes[1].descriptors.is_some());
    assert_eq!(g.runtime.pipes.closed,0);
}
'''


class NativeAdmissionTests(unittest.TestCase):
    def test_actual_admission_busy_custody(self):
        raw = RUNTIME.read_text()
        method = "\n".join(block(raw, item) for item in ("fn runtime_admission_diagnostic(", "fn runtime_admit("))
        diagnostic = raw[raw.index("const ADMISSION_DIAGNOSTIC_MAGIC:"):raw.index("\nfn report(")]
        with tempfile.TemporaryDirectory(prefix="cyx-native-admission-") as directory:
            source, binary = Path(directory) / "admission.rs", Path(directory) / "admission"
            source.write_text(HARNESS.replace("// ACTUAL_METHOD", method).replace("// ACTUAL_DIAGNOSTIC", diagnostic))
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       str(source), "-o", str(binary)], text=True,
                                      capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("6 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

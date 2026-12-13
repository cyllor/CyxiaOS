"""Production admission/drain methods with the actual D02 and CPU scheduler.

The host seams are the scheduler lock, monotonic clock, static authorization
and private descriptors. D02 tickets, typed reservation, physical-window
accounting and thread readiness come from the current Rust crates. This is
an executable state-machine regression, not native execution evidence.
"""
import json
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
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
use cyxia_kernel_core::control_plane::{Error,Identity,d02_owner_v0199 as d02};
use cyxia_prototype::domains::{Error as SchedulerError,ObjectKey,WINDOW_NS,
    tasks::{Scheduler,ThreadSpec,CpuLayout,RunState,CPU_BUDGET_NS}};
const GROUP_CPU:usize=2;
const BUSINESS_FAULT:u32=1;
static NOW:AtomicU64=AtomicU64::new(7);
static LOCK_AVAILABLE:AtomicBool=AtomicBool::new(true);
static LIVE:AtomicBool=AtomicBool::new(true);
static AUTH_CALLS:AtomicU64=AtomicU64::new(0);
static DENY_AFTER:AtomicU64=AtomicU64::new(u64::MAX);
static mut SCHEDULER:Scheduler=Scheduler::new();
static mut D02:d02::Owner=d02::Owner::empty();
// ACTUAL_DIAGNOSTIC
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RuntimeError{Rejected(i64),Retained}
fn now_ns()->u64{NOW.load(Ordering::Relaxed)}
fn is_live_epoch(_:u64)->bool{
    LIVE.load(Ordering::Relaxed) && AUTH_CALLS.fetch_add(1,Ordering::Relaxed)<DENY_AFTER.load(Ordering::Relaxed)
}
fn fatal(_:u32)->!{panic!("unexpected fatal")}
fn poll_later(){panic!("unexpected unresolved drain")}
fn layout(generation:u64)->CpuLayout{CpuLayout{business_mask:4,healthy_mask:15,generation}}
fn key(id:u64)->ObjectKey{ObjectKey{id,generation:7}}
fn actor(id:u64)->Identity{Identity{id,generation:7}}
mod recovery{pub fn audit_degraded()->bool{false}}
struct Grant{package_id:u64,child_budget_ns:u64}
impl Grant{fn group(&self,_:u64)->ObjectKey{key(0x2000)}}
fn try_scheduler<T>(f:impl FnOnce(&mut Scheduler)->T)->Option<T>{
    if LOCK_AVAILABLE.load(Ordering::Relaxed){Some(f(unsafe{&mut *addr_of_mut!(SCHEDULER)}))}else{None}
}
#[derive(Debug,Eq,PartialEq)]
// ACTUAL_ADMISSION
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct ChildReceipt{request_id:u64,digest:[u8;32],terminal:Option<(i32,u64)>}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Child{request:u64,digest:[u8;32],released:bool}
struct Space{actor:Identity}
struct Pipes{closed:usize}
struct Descriptors;
impl Descriptors{
    fn close_all(&mut self,pipes:&mut Pipes)->Result<(),RuntimeError>{pipes.closed+=1;Ok(())}
}
struct ProcessRuntime{descriptors:Option<Descriptors>}
struct State{admission:Option<Admission>,processes:[ProcessRuntime;2],child:Option<Child>,pipes:Pipes}
struct Group{owner:Space,child:Space,grant:Grant,pending:Option<d02::Request>,receipt:Option<ChildReceipt>,runtime:State}
impl Group{
    fn child_key(&self)->ObjectKey{key(self.child.actor.id)}
    // ACTUAL_METHODS
}
fn scheduler()->&'static mut Scheduler{unsafe{&mut *addr_of_mut!(SCHEDULER)}}
fn d02()->&'static mut d02::Owner{unsafe{&mut *addr_of_mut!(D02)}}
fn diagnostic()->[u64;9]{std::array::from_fn(|i|ADMISSION_DIAGNOSTIC[i].load(Ordering::Acquire))}
fn spec(id:u64,budget_ns:u64)->ThreadSpec{
    ThreadSpec{key:key(id),group:key(0x2000),cpu:GROUP_CPU as u16,allowed_mask:4,minimum_ns:0,budget_ns}
}
fn setup()->(Group,d02::Request){
    NOW.store(7,Ordering::Relaxed);LOCK_AVAILABLE.store(true,Ordering::Relaxed);LIVE.store(true,Ordering::Relaxed);
    AUTH_CALLS.store(0,Ordering::Relaxed);DENY_AFTER.store(u64::MAX,Ordering::Relaxed);
    for word in &ADMISSION_DIAGNOSTIC{word.store(0,Ordering::Relaxed);}
    unsafe{*addr_of_mut!(SCHEDULER)=Scheduler::new();*addr_of_mut!(D02)=d02::Owner::empty();}
    scheduler().register_group(key(0x2000)).unwrap();
    d02().bind(1,1,||Ok(())).unwrap();d02().register_group(actor(0x2000),||Ok(())).unwrap();
    let req=d02::Request{caller:actor(0x102),request_id:9,package:actor(31),group:actor(0x2000),digest:[0x42;32]};
    (Group{owner:Space{actor:req.caller},child:Space{actor:actor(0x120)},
        grant:Grant{package_id:31,child_budget_ns:20_000_000},pending:None,receipt:None,
        runtime:State{admission:None,processes:[ProcessRuntime{descriptors:None},ProcessRuntime{descriptors:Some(Descriptors)}],
            child:Some(Child{request:req.request_id,digest:req.digest,released:false}),pipes:Pipes{closed:0}}},req)
}
fn spent_old_child()->(Group,d02::Request){
    let(g,req)=setup();
    scheduler().admit(spec(0x102,70_000_000),layout(7),7).unwrap();
    scheduler().set_runnable(key(0x102),false,7).unwrap();
    scheduler().admit(spec(0x11f,20_000_000),layout(7),7).unwrap();
    let grant=scheduler().dispatch(GROUP_CPU,layout(7),10,1_000).unwrap().unwrap();
    assert_eq!(grant.thread,key(0x11f));
    scheduler().complete(grant,1_000,RunState::Exited,1_010).unwrap();
    scheduler().remove(key(0x11f)).unwrap();NOW.store(2_000,Ordering::Relaxed);
    assert_eq!(scheduler().cpu_spent_ns(GROUP_CPU),Ok(1_000));
    assert_eq!(scheduler().committed_ns(GROUP_CPU),70_000_000);
    (g,req)
}
#[test]
fn deferred_budget_keeps_one_started_ticket_until_a_real_next_window(){
    let(mut g,req)=spent_old_child();
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    let ticket=g.runtime.admission.unwrap();
    assert_eq!(ticket.started.request,req);assert_eq!(ticket.outcome,d02::Outcome::Unknown);
    assert_eq!(ticket.completed_ns,0);
    for at in [2_001,4_000,50_000_000]{
        NOW.store(at,Ordering::Relaxed);
        assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
        assert_eq!(g.runtime.admission,Some(ticket));assert_eq!(g.pending,Some(req));
        assert!(g.receipt.is_none());assert_eq!(g.runtime.pipes.closed,0);
        assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Unknown));
        assert_eq!(d02().counts(),(0,0,1));
        assert_eq!(scheduler().thread_count(),1);
        assert_eq!(scheduler().thread_affinity(g.child_key()),Err(SchedulerError::Stale));
        assert_eq!(scheduler().cpu_spent_ns(GROUP_CPU),Ok(1_000));
        assert_eq!(scheduler().committed_ns(GROUP_CPU),70_000_000);
    }
    let last=diagnostic();
    assert_eq!(last,[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,5,0,0,11,50_000_000]);
    NOW.store(WINDOW_NS+7,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Ok(()));
    assert!(g.pending.is_none()&&g.runtime.admission.is_none());
    assert_eq!(g.receipt,Some(ChildReceipt{request_id:req.request_id,digest:req.digest,terminal:None}));
    assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Created(g.child.actor)));
    assert_eq!(d02().counts(),(0,1,0));assert_eq!(scheduler().thread_count(),2);
    assert_eq!(scheduler().committed_ns(GROUP_CPU),CPU_BUDGET_NS);
    assert_eq!(scheduler().cpu_spent_ns(GROUP_CPU),Ok(0));
    assert_eq!(scheduler().dispatch(GROUP_CPU,layout(7),now_ns(),2_000_000),Ok(None),
        "Created receipt must not make the child runnable before release");
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Ok(()));
    assert_eq!(d02().counts(),(0,1,0));assert_eq!(scheduler().thread_count(),2);
    assert_eq!(diagnostic(),last,"successful admission must not erase an earlier observation");
}
#[test]
fn another_key_cannot_replace_a_started_deferred_request(){
    let(mut g,req)=spent_old_child();
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    let ticket=g.runtime.admission;
    assert_eq!(g.runtime_admit(req.request_id+1,[0x55;32]),Err(RuntimeError::Retained));
    assert_eq!(g.pending,Some(req));assert_eq!(g.runtime.admission,ticket);
    assert_eq!(d02().query(req.caller,req.request_id+1),Err(Error::Stale));
    assert_eq!(d02().counts(),(0,0,1));assert_eq!(g.runtime.pipes.closed,0);
}
#[test]
fn revocation_drains_deferred_noeffect_without_admitting_a_child(){
    let(mut g,req)=spent_old_child();
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    LIVE.store(false,Ordering::Relaxed);
    g.runtime_drain_creation();
    assert!(g.pending.is_none()&&g.runtime.admission.is_none()&&g.receipt.is_none());
    assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Rejected));
    assert_eq!(d02().counts(),(0,0,0));assert_eq!(scheduler().thread_count(),1);
    assert_eq!(scheduler().cpu_spent_ns(GROUP_CPU),Ok(1_000));
}
#[test]
fn first_lock_miss_retains_the_private_construction_until_the_real_lock_is_available(){
    let(mut g,req)=setup();LOCK_AVAILABLE.store(false,Ordering::Relaxed);
    let private=g.runtime.child;
    for at in [7,8,2_000]{
        NOW.store(at,Ordering::Relaxed);
        assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
        assert!(g.pending.is_none()&&g.runtime.admission.is_none()&&g.receipt.is_none());
        assert_eq!(g.runtime.child,private);assert!(g.runtime.processes[1].descriptors.is_some());
        assert_eq!(g.runtime.pipes.closed,0);
        assert_eq!(d02().query(req.caller,req.request_id),Err(Error::Stale));
        assert_eq!(d02().counts(),(0,0,0));assert_eq!(scheduler().thread_count(),0);
        assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,1,0,0,8,at]);
    }
    let last=diagnostic();
    LOCK_AVAILABLE.store(true,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Ok(()));
    assert_eq!(g.runtime.child,private);assert_eq!(g.runtime.pipes.closed,0);
    assert_eq!(d02().counts(),(0,1,0));assert_eq!(scheduler().thread_count(),1);
    assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Created(g.child.actor)));
    assert_eq!(scheduler().dispatch(GROUP_CPU,layout(7),now_ns(),2_000_000),Ok(None),
        "private construction and Created receipt cannot run before explicit release");
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Ok(()));
    assert_eq!(d02().counts(),(0,1,0));assert_eq!(scheduler().thread_count(),1);
    assert_eq!(diagnostic(),last);
    assert_eq!(std::mem::size_of_val(&ADMISSION_DIAGNOSTIC),72);
}
#[test]
fn lock_miss_without_owned_construction_has_noeffect_eagain(){
    let(mut g,req)=setup();g.runtime.child=None;g.runtime.processes[1].descriptors=None;
    LOCK_AVAILABLE.store(false,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Rejected(-11)));
    assert!(g.pending.is_none()&&g.runtime.admission.is_none()&&g.receipt.is_none());
    assert!(g.runtime.child.is_none());assert_eq!(g.runtime.pipes.closed,0);
    assert_eq!(d02().counts(),(0,0,0));assert_eq!(scheduler().thread_count(),0);
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,1,0,0,0,7]);
}
#[test]
fn retained_private_construction_does_not_bypass_later_revocation(){
    let(mut g,req)=setup();LOCK_AVAILABLE.store(false,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    LOCK_AVAILABLE.store(true,Ordering::Relaxed);LIVE.store(false,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Rejected(-11)));
    assert!(g.pending.is_none()&&g.runtime.admission.is_none()&&g.receipt.is_none());
    assert!(g.runtime.child.is_none());assert_eq!(g.runtime.pipes.closed,1);
    assert_eq!(d02().counts(),(0,0,0));assert_eq!(scheduler().thread_count(),0);
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,2,1,Error::Denied as u64,8,7]);
}
#[test]
fn actual_d02_invalid_zero_discriminant_is_preserved(){
    let(mut g,req)=setup();
    assert_eq!(g.runtime_admit(0,req.digest),Err(RuntimeError::Rejected(-11)));
    assert_eq!(Error::Invalid as u64,0);
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,0,req.caller.id,7,2,1,Error::Invalid as u64,8,7]);
    assert_eq!(d02().counts(),(0,0,0));assert_eq!(g.runtime.pipes.closed,1);
}
#[test]
fn actual_d02_start_error_keeps_pending_and_raw_denied(){
    let(mut g,req)=setup();DENY_AFTER.store(1,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    assert_eq!(g.pending,Some(req));assert!(g.runtime.admission.is_none());
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,4,1,Error::Denied as u64,9,7]);
    assert_eq!(g.runtime.pipes.closed,0);assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Rejected));
    DENY_AFTER.store(u64::MAX,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Rejected(-11)));
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,3,0,0,9,7]);
    assert!(g.pending.is_none());assert_eq!(g.runtime.pipes.closed,1);
}
#[test]
fn actual_spawn_rate_defer_has_no_fabricated_native_errno(){
    let(mut g,req)=setup();
    for request_id in [1,2]{
        let old=d02::Request{request_id,..req};
        assert_eq!(d02().submit(old,now_ns(),|_|Ok(())),Ok(d02::State::Queued));
        let started=d02().start_one(now_ns(),0,|_|Ok(())).unwrap().unwrap();
        d02().complete_started(started,d02::Completion{outcome:d02::Outcome::NoEffect,completed_ns:now_ns()},
            now_ns(),|_,_|Ok(())).unwrap();
    }
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    assert_eq!(g.pending,Some(req));assert!(g.runtime.admission.is_none());
    assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Queued));
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,4,0,0,9,7]);
    assert_eq!(scheduler().thread_count(),0);assert_eq!(g.runtime.pipes.closed,0);
}
#[test]
fn permanent_scheduler_error_is_completed_noeffect_with_original_budget_discriminant(){
    let(mut g,req)=setup();g.grant.child_budget_ns=CPU_BUDGET_NS+1;
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Rejected(-11)));
    assert_eq!(diagnostic(),[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,5,2,SchedulerError::Budget as u64,11,7]);
    assert!(g.pending.is_none()&&g.runtime.admission.is_none()&&g.receipt.is_none());
    assert_eq!(d02().query(req.caller,req.request_id),Ok(d02::State::Rejected));
    assert_eq!(d02().counts(),(0,0,0));assert_eq!(scheduler().thread_count(),0);
    assert_eq!(g.runtime.pipes.closed,1);
}
#[test]
fn completion_error_preserves_original_native_error_and_exact_created_ticket(){
    let(mut g,req)=spent_old_child();
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    NOW.store(WINDOW_NS+7,Ordering::Relaxed);
    assert!(scheduler().prepare_admission(spec(g.child.actor.id,20_000_000),layout(7),now_ns()).unwrap().is_some());
    scheduler().set_runnable(g.child_key(),false,now_ns()).unwrap();
    let mut ticket=g.runtime.admission.unwrap();ticket.outcome=d02::Outcome::Created(g.child.actor);ticket.completed_ns=now_ns()+1;
    g.runtime.admission=Some(ticket);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Err(RuntimeError::Retained));
    assert_eq!(g.runtime.admission,Some(ticket));assert_eq!(g.pending,Some(req));assert!(g.receipt.is_none());
    assert_eq!(d02().counts(),(0,0,1));assert_eq!(scheduler().thread_count(),2);
    let last=diagnostic();
    assert_eq!(last,[ADMISSION_DIAGNOSTIC_MAGIC,req.request_id,req.caller.id,7,6,1,Error::Clock as u64,11,now_ns()]);
    NOW.store(ticket.completed_ns,Ordering::Relaxed);
    assert_eq!(g.runtime_admit(req.request_id,req.digest),Ok(()));
    assert_eq!(diagnostic(),last);assert_eq!(d02().counts(),(0,1,0));assert_eq!(scheduler().thread_count(),2);
    assert_eq!(scheduler().dispatch(GROUP_CPU,layout(7),now_ns(),2_000_000),Ok(None));
}
'''


class NativeAdmissionStateTests(unittest.TestCase):
    def test_actual_scheduler_deferred_state(self):
        rustc = os.environ.get("RUSTC", "rustc")
        version = subprocess.run([rustc, "-vV"], check=True, text=True, capture_output=True)
        host = next(line.split(": ", 1)[1] for line in version.stdout.splitlines() if line.startswith("host: "))
        cargo = subprocess.run([os.environ.get("CARGO", "cargo"), "test", "--no-run", "--test",
                                "v0301_d02_owner", "--locked", "--offline", "-p", "cyxia-kernel-core",
                                "--features", "v0303-native-owner-trial", "--target", host,
                                "--message-format=json"], cwd=ROOT, text=True,
                               capture_output=True, timeout=180)
        self.assertEqual(cargo.returncode, 0, cargo.stdout + cargo.stderr)
        libraries, dependencies = {}, set()
        for line in cargo.stdout.splitlines():
            record = json.loads(line)
            name = record.get("target", {}).get("name")
            if record.get("reason") == "compiler-artifact":
                for filename in record.get("filenames", []):
                    path = Path(filename)
                    if path.suffix == ".rlib" and name in {"cyxia_kernel_core", "cyxia_prototype"}:
                        libraries[name] = path
                    if path.suffix in {".rlib", ".rmeta", ".so", ".dylib", ".dll"}:
                        dependencies.add(path.parent)
                        dependencies.add(path.parent / "deps")
        self.assertEqual(set(libraries), {"cyxia_kernel_core", "cyxia_prototype"})
        raw = RUNTIME.read_text()
        methods = "\n".join(block(raw, item) for item in ("fn runtime_admission_diagnostic(", "fn runtime_admit(", "fn runtime_drain_creation_step(", "fn runtime_drain_creation("))
        source = HARNESS.replace("// ACTUAL_METHODS", methods).replace("// ACTUAL_ADMISSION", block(raw, "struct Admission {", True))
        source = source.replace("// ACTUAL_DIAGNOSTIC", raw[raw.index("const ADMISSION_DIAGNOSTIC_MAGIC:"):raw.index("\nfn report(")])
        with tempfile.TemporaryDirectory(prefix="cyx-native-admission-state-") as directory:
            source_path, binary = Path(directory) / "state.rs", Path(directory) / "state"
            source_path.write_text(source)
            command = [rustc, "--edition=2024", "--test", str(source_path), "-o", str(binary)]
            for name, path in sorted(libraries.items()):
                command += ["--extern", f"{name}={path}"]
            for path in sorted(dependencies):
                command += ["-L", f"dependency={path}"]
            compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("11 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

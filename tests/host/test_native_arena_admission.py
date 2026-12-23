"""Actual boot capacity arithmetic and arena admission with real D02/scheduler.

The verified profile accessor, clock and scheduler lock are explicit host
seams. Boot budget expressions and constructor admission bodies are extracted
unchanged; the current Rust crates own the real tickets and CPU accounting.
This establishes admission/liveness semantics, not native execution evidence.
"""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block
from v020_task_vm_fixture import TASK_GRANT


HARNESS = r'''
#![allow(dead_code,unused_imports)]
use std::ptr::addr_of_mut;
use std::sync::atomic::{AtomicU64,Ordering};
use cyxia_kernel_core::control_plane::{Error,Identity,d02_owner_v0199 as d02};
use cyxia_prototype::domains::{Error as SchedulerError,ObjectKey,WINDOW_NS,
    tasks::{Scheduler,ThreadSpec,CpuLayout,RunState,CPU_BUDGET_NS,IRQ_MAINTENANCE_RESERVE_NS}};
const SIGNED_PROFILE: cyxia_prototype::domains::tasks::SchedulingProfile=cyxia_prototype::domains::tasks::SchedulingProfile::REFERENCE;
const GROUP_CPU:usize=2;
const BUSINESS_FAULT:u32=1;
const CHILD_BUDGET_NS:u64=ACTUAL_CHILD_BUDGET;
static NOW:AtomicU64=AtomicU64::new(7);
static mut SCHEDULER:Scheduler=Scheduler::new();
static mut D02:d02::Owner=d02::Owner::empty();
#[derive(Clone,Copy,Debug,Eq,PartialEq)] enum RuntimeError{Rejected(i64),Retained}
fn now_ns()->u64{NOW.load(Ordering::Relaxed)}
fn is_live_epoch(epoch:u64)->bool{epoch==7}
fn fatal(_:u32)->!{panic!("unexpected fatal")}
fn layout(generation:u64)->CpuLayout{CpuLayout{business_mask:14,healthy_mask:15,generation}}
fn key(id:u64)->ObjectKey{ObjectKey{id,generation:7}}
fn actor(id:u64)->Identity{Identity{id,generation:7}}
mod recovery{pub fn audit_degraded()->bool{false}}
#[derive(Clone,Copy)] struct Profile{contexts:u16}
impl Profile{fn max_contexts(self)->u16{self.contexts}}
struct Grant{package_id:u64,child_budget_ns:u64,contexts:u16}
impl Grant{
    fn group(&self,_:u64)->ObjectKey{key(0x2000)}
    fn native_owner_profile(&self)->Profile{Profile{contexts:self.contexts}}
}
struct Package{grant:Grant}
fn boot_worker_budget(slot:usize,child_budget_ns:u64,contexts:u16)->Result<u64,Error>{
    let package=Package{grant:Grant{package_id:31,child_budget_ns,contexts}};
    // ACTUAL_BOOT_BUDGET
    Ok(budget_ns)
}
fn try_scheduler<T>(f:impl FnOnce(&mut Scheduler)->T)->Option<T>{
    Some(f(unsafe{&mut *addr_of_mut!(SCHEDULER)}))
}
#[derive(Debug,Eq,PartialEq)]
// ACTUAL_ADMISSION
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct ChildReceipt{request_id:u64,digest:[u8;32],terminal:Option<(i32,u64)>}
#[derive(Clone,Copy)] struct ProcessKey{slot:usize}
impl ProcessKey{fn slot(self)->usize{self.slot}}
struct Record{actor:Identity}
impl Record{fn actor(&self)->Identity{self.actor}}
struct Process{record:Record}
struct Runtime{processes:[Process;3]}
struct Construction{actor:Identity,parent:ProcessKey,request:u64,digest:[u8;32],
    pending:Option<d02::Request>,admission:Option<Admission>,receipt:Option<ChildReceipt>}
struct Group{grant:Grant,runtime:Runtime}
impl Group{
    // ACTUAL_ARENA_ADMIT
}
fn scheduler()->&'static mut Scheduler{unsafe{&mut *addr_of_mut!(SCHEDULER)}}
fn owner()->&'static mut d02::Owner{unsafe{&mut *addr_of_mut!(D02)}}
fn spec(id:u64,cpu:u16,budget_ns:u64)->ThreadSpec{
    ThreadSpec{key:key(id),group:key(0x2000),cpu,allowed_mask:1<<cpu,minimum_ns:0,budget_ns}
}
fn setup()->Group{
    NOW.store(7,Ordering::Relaxed);
    unsafe{*addr_of_mut!(SCHEDULER)=Scheduler::new();*addr_of_mut!(D02)=d02::Owner::empty();}
    scheduler().register_group(key(0x2000)).unwrap();
    owner().bind(1,1,||Ok(())).unwrap();owner().register_group(actor(0x2000),||Ok(())).unwrap();
    for (id,cpu) in [(258,2),(259,3)]{
        let budget=boot_worker_budget(cpu,CHILD_BUDGET_NS,3).unwrap();
        scheduler().admit(spec(id,cpu as u16,budget),layout(7),now_ns()).unwrap();
        scheduler().set_runnable(key(id),false,now_ns()).unwrap();
    }
    Group{grant:Grant{package_id:31,child_budget_ns:CHILD_BUDGET_NS,contexts:3},
        runtime:Runtime{processes:std::array::from_fn(|i|Process{record:Record{actor:actor([258,288,289][i])}})}}
}
fn transaction(parent:usize,id:u64)->Construction{
    Construction{actor:actor(id),parent:ProcessKey{slot:parent},request:3,digest:[id as u8;32],
        pending:None,admission:None,receipt:None}
}
fn request(group:&Group,txn:&Construction)->d02::Request{
    d02::Request{caller:group.runtime.processes[txn.parent.slot()].record.actor(),request_id:txn.request,
        package:actor(group.grant.package_id),group:actor(0x2000),digest:txn.digest}
}

#[test]
fn original_cpu_ceiling_and_other_placements_are_preserved(){
    assert_eq!(CPU_BUDGET_NS,90_000_000);assert_eq!(IRQ_MAINTENANCE_RESERVE_NS,10_000_000);
    assert_eq!(CHILD_BUDGET_NS,20_000_000);
    assert_eq!(boot_worker_budget(1,CHILD_BUDGET_NS,3),Ok(CPU_BUDGET_NS));
    assert_eq!(boot_worker_budget(2,CHILD_BUDGET_NS,3),Ok(CPU_BUDGET_NS-CHILD_BUDGET_NS));
    let peer_children=if cfg!(feature="v0303-group-arena-trial"){2}
        else if cfg!(feature="v0303-group-parallel-trial"){1}else{0};
    assert_eq!(boot_worker_budget(3,CHILD_BUDGET_NS,3),Ok(CPU_BUDGET_NS-peer_children*CHILD_BUDGET_NS));
    if cfg!(feature="v0303-group-parallel-trial"){
        assert_eq!(boot_worker_budget(3,CHILD_BUDGET_NS,2),Ok(CPU_BUDGET_NS-CHILD_BUDGET_NS));
    }
}

#[cfg(feature="v0303-group-arena-trial")]
#[test]
fn browser_and_live_zygote_can_admit_renderer_without_releasing_any_owner(){
    let mut group=setup();let mut zygote=transaction(0,288);let mut renderer=transaction(1,289);
    assert_eq!(group.runtime_construction_admit(&mut zygote),Ok(()));
    assert_eq!(owner().query(actor(258),3),Ok(d02::State::Created(actor(288))));
    scheduler().set_runnable(key(288),true,10).unwrap();NOW.store(10,Ordering::Relaxed);
    let active=scheduler().dispatch(3,layout(7),10,2_000_000).unwrap().unwrap();
    assert_eq!(active.thread,key(288));
    let result=group.runtime_construction_admit(&mut renderer);
    assert_eq!(result,Ok(()),"Renderer admission after Zygote: committed={} d02={:?}",
        scheduler().committed_ns(3),owner().query(actor(288),3));
    assert_eq!(scheduler().active(3),Some(active),"admission must not settle the parent's live credit");
    assert_eq!(scheduler().thread_count(),4);assert_eq!(scheduler().committed_ns(3),CPU_BUDGET_NS);
    assert_eq!(scheduler().committed_ns(2),CPU_BUDGET_NS-CHILD_BUDGET_NS);
    assert_eq!(owner().counts(),(0,2,0));
    assert_eq!(owner().query(actor(288),3),Ok(d02::State::Created(actor(289))));
    assert_eq!(renderer.receipt,Some(ChildReceipt{request_id:3,digest:renderer.digest,terminal:None}));
    assert!(renderer.pending.is_none()&&renderer.admission.is_none());
    assert_eq!(scheduler().prepare_admission(spec(290,3,CHILD_BUDGET_NS),layout(7),10),Ok(None),
        "the same physical CPU ceiling must still reject an additional promise");
    scheduler().complete(active,1_000,RunState::Blocked,1_010).unwrap();NOW.store(1_010,Ordering::Relaxed);
    assert_eq!(scheduler().dispatch(3,layout(7),now_ns(),2_000_000),Ok(None),
        "Created cannot make Renderer runnable before explicit publication/release");
    assert_eq!(group.runtime_construction_admit(&mut renderer),Ok(()));
    assert_eq!(owner().counts(),(0,2,0));assert_eq!(scheduler().thread_count(),4);
}

#[cfg(feature="v0303-group-arena-trial")]
#[test]
fn real_pressure_retains_one_exact_ticket_until_actual_capacity_is_released(){
    let mut group=setup();
    scheduler().admit(spec(300,3,CHILD_BUDGET_NS),layout(7),now_ns()).unwrap();
    let mut zygote=transaction(0,288);let mut renderer=transaction(1,289);
    assert_eq!(group.runtime_construction_admit(&mut zygote),Ok(()));
    assert_eq!(group.runtime_construction_admit(&mut renderer),Err(RuntimeError::Retained));
    let original=request(&group,&renderer);let ticket=renderer.admission;
    assert_eq!(ticket.unwrap().started.request,original);
    for at in [8,WINDOW_NS+7,3*WINDOW_NS+7]{
        NOW.store(at,Ordering::Relaxed);
        assert_eq!(group.runtime_construction_admit(&mut renderer),Err(RuntimeError::Retained));
        assert_eq!(renderer.pending,Some(original));assert_eq!(renderer.admission,ticket);assert!(renderer.receipt.is_none());
        assert_eq!(scheduler().committed_ns(3),CPU_BUDGET_NS);assert_eq!(owner().counts(),(0,1,1));
    }
    scheduler().remove(key(300)).unwrap();
    assert_eq!(group.runtime_construction_admit(&mut renderer),Ok(()));
    assert_eq!(owner().query(original.caller,original.request_id),Ok(d02::State::Created(renderer.actor)));
    assert_eq!(owner().counts(),(0,2,0));assert_eq!(scheduler().committed_ns(3),CPU_BUDGET_NS);
}

#[cfg(feature="v0303-group-arena-trial")]
#[test]
fn arena_keeps_original_blocked_reservation_on_unconfirmed_d02_effect(){
    let mut group=setup();let mut txn=transaction(0,288);
    let req=request(&group,&txn);
    // Fault injection: native selection still names a retired process.
    let old=d02::Request{request_id:1,digest:[0x55;32],..req};
    owner().submit(old,7,|_|Ok(())).unwrap();
    let started=owner().start_one(7,2,|_|Ok(())).unwrap().unwrap();
    let effect=d02::Outcome::Created(txn.actor);
    let state=owner().complete_started(started,d02::Completion{outcome:effect,completed_ns:7},7,|_,_|Ok(())).unwrap();
    assert_eq!(state,d02::State::Created(txn.actor));
    owner().exited(txn.actor,7,||Ok(())).unwrap();
    owner().retire_acknowledged(old,state,7,|_,_|Ok(())).unwrap();
    let mut retained=None;
    for now in [8,9,WINDOW_NS+7] {
        NOW.store(now,Ordering::Relaxed);
        let result=group.runtime_construction_admit(&mut txn);
        assert_eq!(owner().query(req.caller,req.request_id),Ok(d02::State::Unknown));
        assert_eq!(result,Err(RuntimeError::Retained));
        assert_eq!(txn.pending,Some(req));assert!(txn.receipt.is_none());
        let ticket=txn.admission.unwrap();
        assert_eq!(ticket.started.request,req);
        assert_eq!(ticket.outcome,effect);assert_eq!(ticket.completed_ns,8);
        assert_eq!(retained.get_or_insert(ticket),&ticket);
        assert_eq!(scheduler().thread_count(),3);
        assert_eq!(scheduler().dispatch(3,layout(7),now,2_000_000),Ok(None));
    }
}
#[cfg(feature="v0303-group-arena-trial")]
#[test]
fn an_impossible_finite_profile_is_rejected_before_boot_admission(){
    assert_eq!(boot_worker_budget(3,46_000_000,3),Err(Error::Exhausted));
    assert_eq!(boot_worker_budget(3,u64::MAX,3),Err(Error::Exhausted));
    assert!(boot_worker_budget(3,CHILD_BUDGET_NS,0).is_err());
}
'''


class NativeArenaAdmissionTests(unittest.TestCase):
    def test_actual_boot_capacity_and_constructor_admission(self):
        rustc = os.environ.get("RUSTC", "rustc")
        version = subprocess.run([rustc, "-vV"], check=True, text=True, capture_output=True)
        host = next(line.split(": ", 1)[1] for line in version.stdout.splitlines() if line.startswith("host: "))
        built = subprocess.run([os.environ.get("CARGO", "cargo"), "test", "--no-run", "--test",
            "v0301_d02_owner", "--locked", "--offline", "-p", "cyxia-kernel-core",
            "--features", "v0303-native-owner-trial", "--target", host, "--message-format=json"],
            cwd=ROOT, text=True, capture_output=True, timeout=180)
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        libraries, dependencies = {}, set()
        for line in built.stdout.splitlines():
            record = json.loads(line)
            if record.get("reason") != "compiler-artifact":
                continue
            name = record.get("target", {}).get("name")
            for filename in record.get("filenames", []):
                path = Path(filename)
                if path.suffix == ".rlib" and name in {"cyxia_kernel_core", "cyxia_prototype"}:
                    libraries[name] = path
                if path.suffix in {".rlib", ".rmeta", ".so", ".dylib", ".dll"}:
                    dependencies.update((path.parent, path.parent / "deps"))
        self.assertEqual(set(libraries), {"cyxia_kernel_core", "cyxia_prototype"})
        directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
        business = directory.with_suffix(".rs").read_text()
        start = business.index("    let budget_ns = SIGNED_PROFILE.business_budget_ns();")
        end = business.index('    #[cfg(cyxia_file_owner_package)]\n    let budget_ns', start)
        runtime = (directory / "task_services/native_runtime.rs").read_text()
        arena = (directory / "task_services/native_runtime/arena.rs").read_text()
        source = HARNESS.replace("ACTUAL_CHILD_BUDGET", str(struct.unpack_from("<Q", TASK_GRANT, 16)[0]))
        source = source.replace("// ACTUAL_BOOT_BUDGET", business[start:end])
        source = source.replace("// ACTUAL_ADMISSION", block(runtime, "struct Admission {", True))
        source = source.replace("// ACTUAL_ARENA_ADMIT", block(arena, "fn runtime_construction_admit("))
        profiles = (("arena", ("v0303-group-parallel-trial", "v0303-group-arena-trial"), 5),
                    ("parallel", ("v0303-group-parallel-trial",), 1), ("legacy", (), 1))
        for name, features, count in profiles:
            with self.subTest(profile=name), tempfile.TemporaryDirectory(prefix="cyx-arena-admission-") as folder:
                path, binary = Path(folder) / "admission.rs", Path(folder) / "admission"
                path.write_text(source)
                command = [rustc, "--edition=2024", "--test", str(path), "-o", str(binary),
                           "--cfg", "cyxia_business_task_services"]
                for feature in features:
                    command += ["--cfg", f'feature="{feature}"']
                for crate, library in sorted(libraries.items()):
                    command += ["--extern", f"{crate}={library}"]
                for dependency in sorted(dependencies):
                    command += ["-L", f"dependency={dependency}"]
                compiled = subprocess.run(command, text=True, capture_output=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"], text=True,
                                     capture_output=True, timeout=30)
                print(f"profile={name}\n{ran.stdout}{ran.stderr}", flush=True)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn(f"{count} passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

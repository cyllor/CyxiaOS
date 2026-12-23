"""Execute actual dynamic wake, mailbox query and Scheduler source.

Clock/CPU/boot registration and the wait-record payloads are explicit host
fixtures. No FILE reply is consumed, completed or authorized by this harness;
it verifies wake admission and retained progress, not Guest execution.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration
from test_native_owner_runtime_lifecycle import wake_source

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business"


def source(historical=False):
    dynamic = (BUSINESS / "task_services/dynamic_runtime.rs").read_text()
    bridge = (BUSINESS / "file_owner/execution_bridge.rs").read_text()
    pager = (ROOT / "crates/posix/src/executable/paged.rs").read_text()
    readiness = "pub(super) fn dynamic_wake_ready(" in dynamic
    result = wake_source()
    # Extend only the harness's owner and continuation fixtures. Production
    # wake, scheduler, caller and phase-query method bodies remain unchanged.
    result = result.replace("struct Space{actor:Identity}",
        "struct Space{actor:Identity,root_value:u64,asid:u8}\n"
        "impl Space{fn root(self)->u64{self.root_value}}")
    result = result.replace("owner:Space,child:Space,native_owner:",
        "owner:Space,child:Space,dynamic:DynamicState,native_owner:")
    result = result.replace("owner:Space{actor:Identity{id:thread(2,7).id,generation:7}},",
        "owner:Space{actor:Identity{id:thread(2,7).id,generation:7},root_value:0x44000000,asid:21},")
    result = result.replace("child:Space{actor:Identity{id:0x120,generation:7}},native_owner:",
        "child:Space{actor:Identity{id:0x120,generation:7},root_value:0x45000000,asid:22},"
        "dynamic:DynamicState{stage:7,page:None,pending:None},native_owner:")
    result = result.replace("fn setup()->Group{", "fn setup()->Group{file::reset_fixture();")
    methods = block(dynamic, "pub(super) fn dynamic_pending(")
    if readiness:
        methods += "\n" + block(dynamic, "pub(super) fn dynamic_wake_ready(")
        methods += "\n" + block(dynamic, "pub(super) fn dynamic_wake_key(")
    result = result.replace("impl Group{", "impl Group{\n" + methods.replace("pub(super)", "pub"), 1)
    if historical:
        # Exact former call site, with the same actual Scheduler and retained
        # state. This must fail because QUEUED is a CPU3-owned continuation.
        result = result.replace("if !self.dynamic_wake_ready() {", "if !self.dynamic_pending() {", 1)
    prepared = block(block(pager, "impl OwnedPageRead {"), "pub fn prepared_bytes(")
    extra = HARNESS.replace("// ACTUAL_WORK", block(dynamic, "enum Work {", True))
    extra = extra.replace("// ACTUAL_PENDING", block(dynamic, "struct Pending {"))
    extra = extra.replace("// ACTUAL_PREPARED", prepared)
    items = "\n".join(block(bridge, marker, True) for marker in ("struct Caller {", "struct Registration {"))
    items += "\n" + "\n".join(declaration(bridge, name) for name in ("EMPTY", "QUEUED", "READY"))
    items += "\n" + block(bridge, "fn registration(") + "\n" + block(bridge, "fn caller(")
    if readiness:
        items += "\n" + block(bridge, "pub(in super::super::super) fn execution_continuation_ready(")
    extra = extra.replace("// ACTUAL_BRIDGE", items.replace("pub(in super::super::super)", "pub"))
    return result + extra + (READY_TESTS if readiness else "")


def execute(historical=False, selected=()):
    with tempfile.TemporaryDirectory(prefix="cyx-dynamic-wake-") as temporary:
        directory = Path(temporary)
        code, binary = directory / "wake.rs", directory / "wake"
        code.write_text(source(historical))
        command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(code), "-o", str(binary)]
        command += ["--cfg", "cyxia_linux_process"]
        for feature in ("v0303-native-owner-trial", "v0303-linux-process-trial", "v0303-dynamic-runtime-trial"):
            command += ["--cfg", f'feature="{feature}"']
        built = subprocess.run(command, text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        return subprocess.run([str(binary), "--test-threads=1", "--nocapture", *selected],
            text=True, capture_output=True, timeout=30)


class NativeDynamicWakeTests(unittest.TestCase):
    def test_actual_dynamic_file_wait_and_other_retained_work(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_historical_pending_only_wake_is_red(self):
        result = execute(True, ("--exact", "queued_file_wait_does_not_create_dispatch"))
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertIn("CPU3 still owns the queued FILE continuation", result.stderr)
        print("historical unconditional dynamic_pending wake RED: QUEUED created a D01 dispatch")


HARNESS = r'''
// Wait payload fixtures expose only the fields read by the actual wake path.
// Page readiness uses the actual OwnedPageRead prepared_bytes method.
const PAGE_SIZE:u64=4096;
struct OwnedPageRead{complete:bool,staging:[u8;PAGE_SIZE as usize]}
impl OwnedPageRead{// ACTUAL_PREPARED
}
mod linux_vm {#[derive(Clone,Copy)]pub enum Call{Mprotect}}
// ACTUAL_WORK
// ACTUAL_PENDING
struct DynamicState{stage:u8,page:Option<OwnedPageRead>,pending:Option<Pending>}
static LIVE_EPOCH:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(7);
fn is_live_epoch(epoch:u64)->bool{epoch!=0&&LIVE_EPOCH.load(std::sync::atomic::Ordering::Acquire)==epoch}
mod owner {
    pub mod cpu {
        use std::sync::atomic::{AtomicUsize,Ordering};
        pub static SLOT:AtomicUsize=AtomicUsize::new(2);
        pub fn registered_slot()->Option<usize>{Some(SLOT.load(Ordering::Acquire))}
    }
    pub mod client {
        pub mod bridge {
            use super::super::super::*;
            use core::{mem::MaybeUninit,ptr::addr_of_mut,sync::atomic::{AtomicBool,AtomicU8,Ordering}};
            const E_STALE:i64=-4;const E_AUTH:i64=-1;const E_CONFLICT:i64=-5;
            static REGISTERED:AtomicBool=AtomicBool::new(false);
            static PHASE:AtomicU8=AtomicU8::new(0);
            static CANCEL:AtomicBool=AtomicBool::new(false);
            static mut REGISTRATION:MaybeUninit<Registration>=MaybeUninit::uninit();
            // Deliberately no MAILBOX or ReadState is available: readiness
            // must not borrow the CPU3-owned payload or mint a completion.
            // ACTUAL_BRIDGE
            pub fn reset_fixture(){ reset_fixture_for_slot(GROUP_CPU); }
            pub fn reset_fixture_for_slot(slot:usize){
                REGISTERED.store(false,Ordering::Release);
                let value=Registration{runtime_slot:slot,caller:Caller{epoch:7,actor:Identity{id:thread(slot,7).id,generation:7},
                    root:0x44000000,asid:21},cap:0xf211,manifest:[11;32]};
                unsafe{(*addr_of_mut!(REGISTRATION)).write(value);}
                PHASE.store(EMPTY,Ordering::Release);CANCEL.store(false,Ordering::Release);
                super::super::cpu::SLOT.store(slot,Ordering::Release);
                LIVE_EPOCH.store(7,Ordering::Release);REGISTERED.store(true,Ordering::Release);
            }
            pub fn phase(value:u8){PHASE.store(value,Ordering::Release);}
            pub fn phase_value()->u8{PHASE.load(Ordering::Acquire)}
            pub fn registration_present(value:bool){REGISTERED.store(value,Ordering::Release);}
            pub fn cancel(value:bool){CANCEL.store(value,Ordering::Release);}
            pub fn cancelled()->bool{CANCEL.load(Ordering::Acquire)}
        }
    }
}
use owner::client::bridge as file;
fn file_wait(stage:u8)->Group{let mut g=setup();g.dynamic.stage=stage;file::phase(1);g}
fn page(complete:bool)->OwnedPageRead{OwnedPageRead{complete,staging:[0x5a;PAGE_SIZE as usize]}}
fn work(work:Work)->Pending{let mut context=user::Context::empty();context.pc=0x200201b280;
    context.sp=0x4000;context.regs[0]=0x12345678;Pending{actor:Identity{id:thread(2,7).id,generation:7},context,work}}
fn read_work()->Work{Work::Read{object:2,fd:3,offset:256,address:0x8000,bytes:728,cursor:256,advance:true}}
fn map_work(anonymous:bool,prepared:bool)->Work{Work::Map{object:2,address:0x2003000000,length:4096,
    offset:0,write:anonymous,execute:!anonymous,anonymous,replace:true,request:8,prepared,cursor:0}}

#[test]
fn queued_file_wait_does_not_create_dispatch(){
    let mut g=file_wait(1);
    for _ in 0..20{g.wake();}
    assert!(dispatch(0).is_none(),"CPU3 still owns the queued FILE continuation");
    assert_eq!(CALLS.get(),0,"a no-progress FILE wait must not repeatedly acquire the scheduler");
    assert_eq!(g.dynamic.stage,1);assert_eq!(file::phase_value(),1);
}
'''

READY_TESTS = r'''
fn ready(g:&Group)->Result<bool,i64>{let s=g.owner;
    file::execution_continuation_ready(s.actor.generation,s.actor,s.root(),s.asid)}

#[test]
fn query_checks_exact_cpu_epoch_actor_root_and_asid(){
    use std::sync::atomic::Ordering;
    let g=setup();assert_eq!(ready(&g),Ok(true));
    owner::cpu::SLOT.store(3,Ordering::Release);assert_eq!(ready(&g),Err(-1));
    owner::cpu::SLOT.store(2,Ordering::Release);LIVE_EPOCH.store(8,Ordering::Release);assert_eq!(ready(&g),Err(-1));
    LIVE_EPOCH.store(7,Ordering::Release);let s=g.owner;
    for (epoch,actor,root,asid) in [
        (8,s.actor,s.root(),s.asid),
        (7,Identity{id:s.actor.id+1,generation:7},s.root(),s.asid),
        (7,Identity{id:s.actor.id,generation:8},s.root(),s.asid),
        (7,s.actor,s.root()+4096,s.asid),(7,s.actor,s.root(),s.asid+1)]{
        assert_eq!(file::execution_continuation_ready(epoch,actor,root,asid),Err(-1));
    }
    file::registration_present(false);assert_eq!(ready(&g),Err(-4));
}

#[test]
fn alternate_registered_worker_rejects_the_previous_slot_and_identity(){
    use std::sync::atomic::Ordering;
    let mut g=setup();
    file::reset_fixture_for_slot(1);
    assert_eq!(ready(&g),Err(-1));
    g.owner.actor.id=thread(1,7).id;
    assert_eq!(ready(&g),Ok(true));
    owner::cpu::SLOT.store(2,Ordering::Release);
    assert_eq!(ready(&g),Err(-1));
}

#[test]
fn queued_ready_and_empty_are_hints_without_custody_transfer(){
    let g=setup();
    for (phase,expected) in [(0,Ok(true)),(1,Ok(false)),(2,Ok(true)),(3,Err(-5))]{
        file::phase(phase);file::cancel(true);
        for _ in 0..5{assert_eq!(ready(&g),expected);assert_eq!(file::phase_value(),phase);assert!(file::cancelled());}
    }
}

#[test]
fn all_boot_file_waits_sleep_but_local_preparation_still_runs(){
    for stage in [1,2,3,5]{let mut g=file_wait(stage);g.dynamic.page=Some(page(false));
        g.wake();assert!(dispatch(0).is_none(),"stage {stage}");
        for phase in [2,0]{file::phase(phase);g.wake();let d=dispatch(0).unwrap();
            assert_eq!(d.thread,thread(2,7));settle(d,RunState::Blocked);}
    }
    for stage in [0,4,5,6,8]{let mut g=file_wait(stage);
        // No in-flight page in stage 5: local construction must get a turn.
        g.wake();assert!(dispatch(0).is_some(),"stage {stage}");
    }
    let mut g=file_wait(5);g.dynamic.page=Some(page(true));g.wake();assert!(dispatch(0).is_some());
}

#[test]
fn only_file_dependent_syscalls_wait_for_the_mailbox(){
    for which in 0..5{let mut g=file_wait(7);let (pending,ready_page,may_wake)=match which{
        0=>(read_work(),false,false),
        1=>(map_work(false,true),false,false),
        2=>(map_work(true,true),false,true),
        3=>(map_work(false,false),false,true),
        _=>(map_work(false,true),true,true)};
        g.dynamic.pending=Some(work(pending));g.dynamic.page=Some(page(ready_page));
        g.wake();assert_eq!(dispatch(0).is_some(),may_wake,"case {which}");
        let held=g.dynamic.pending.as_ref().unwrap();assert_eq!(held.context.pc,0x200201b280);
        assert_eq!(held.context.regs[0],0x12345678);assert_eq!(file::phase_value(),1);
    }
    let mut g=file_wait(7);g.dynamic.pending=Some(work(Work::Vm{request:19,call:linux_vm::Call::Mprotect,brk:None,reply:None}));
    g.wake();assert!(dispatch(0).is_some());
}

#[test]
fn exits_cancellation_and_existing_linux_vm_work_are_not_suppressed(){
    for stage in [8,9]{let mut g=file_wait(stage);file::cancel(true);g.runtime.contexts[0].exit_pending=true;
        g.wake();assert!(dispatch(0).is_some());assert!(g.runtime.contexts[0].exit_pending);assert!(file::cancelled());}
    let mut g=file_wait(1);g.linux.pending=Some(pending_vm());g.wake();assert!(dispatch(0).is_some());
    assert_eq!(g.linux.pending,Some(pending_vm()));
    let mut g=file_wait(1);g.runtime.contexts[0].signals.ready=true;g.wake();assert!(dispatch(0).is_some());
}

#[test]
fn ready_race_and_scheduler_busy_keep_the_original_continuation(){
    let mut g=file_wait(7);g.dynamic.pending=Some(work(read_work()));
    g.wake();assert!(dispatch(0).is_none());
    // CPU3 publishes after the first wake snapshot; the original wait survives.
    file::phase(2);LOCK.set(false);g.wake();assert!(dispatch(0).is_none());assert_eq!(file::phase_value(),2);
    LOCK.set(true);let active=start(0);g.wake();assert_active(active);assert_eq!(file::phase_value(),2);
    settle(active,RunState::Blocked);g.wake();let next=dispatch(0).unwrap();assert_eq!(next.thread,active.thread);
    assert_eq!(file::phase_value(),2);let held=g.dynamic.pending.as_ref().unwrap();
    assert_eq!(held.context.pc,0x200201b280);assert!(matches!(held.work,Work::Read{cursor:256,..}));
}

#[test]
fn broken_binding_or_phase_wakes_for_the_real_failure_path(){
    for malformed in 0..2{let mut g=file_wait(1);if malformed==0{file::registration_present(false);}else{file::phase(99);}
        assert!(ready(&g).is_err());g.wake();assert!(dispatch(0).is_some());assert_eq!(g.dynamic.stage,1);}
}

#[test]
fn completed_dynamic_state_has_no_new_wake_intent(){
    for stage in [7,9]{let mut g=setup();g.dynamic.stage=stage;file::phase(2);g.wake();
        assert!(dispatch(0).is_none());assert_eq!(CALLS.get(),0);assert_eq!(file::phase_value(),2);}
}
'''

READY_TESTS += r"""
#[test]
fn worker_file_completion_wakes_only_original_generation_and_scheduler_key(){
 let mut g=file_wait(7);let mut pending=work(read_work());pending.actor=g.child.actor;g.dynamic.pending=Some(pending);
 g.wake();assert!(dispatch(0).is_none()&&dispatch(1).is_none());
 file::phase(2);g.wake();assert!(dispatch(0).is_none());let returned=dispatch(1).unwrap();
 assert_eq!(returned.thread,g.child_key());settle(returned,RunState::Blocked);
 g.dynamic.pending.as_mut().unwrap().actor.generation+=1;
 assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||g.wake())).is_err());
 assert!(g.dynamic.pending.is_some());assert!(dispatch(0).is_none()&&dispatch(1).is_none());
}
"""


if __name__ == "__main__":
    unittest.main()

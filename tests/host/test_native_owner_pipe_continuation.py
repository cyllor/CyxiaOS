"""Actual kernel pipe continuations and their POSIX lease/signal integration.

One harness controls memory/backend faults; another links the actual POSIX
descriptors, leases, pipes and signals around production continuation/exit
methods. CPU, memory and final Linux VM effects are explicit host seams.
Neither suite claims guest execution.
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


def source():
    source = RUNTIME.read_text()
    records = "\n".join(block(source, item, True) for item in
                        ("enum PipePhase {", "struct PipeOperation {"))
    methods = "\n".join(block(source, item) for item in
                        ("fn runtime_pipe_io(", "fn runtime_cancel_wait("))
    return HARNESS.replace("// ACTUAL_RECORDS", records).replace("// ACTUAL_METHODS", methods)


HARNESS = r'''
#![allow(dead_code)]
use std::{cell::RefCell,rc::Rc,marker::PhantomData};
const PAGE:usize=4096;
mod cyxia_posix{pub const O_NONBLOCK:u32=0x800;}
fn count(_:usize,_:u64){}
fn continuation_count(_:usize){}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RuntimeError{Rejected(i64),Retained}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
#[repr(i32)]
enum PosixError{Badf=9,Again=11,Fault=14}
impl From<PosixError> for RuntimeError{
    fn from(e:PosixError)->Self{Self::Rejected(-(e as i32 as i64))}
}
#[derive(Default)]
struct Backend{
    bytes:Vec<u8>,written:Vec<u8>,blocked_write:bool,flags:u32,
    refs:usize,reads:usize,writes:usize,releases:usize,fail_finish:bool,
}
struct Pipes;
struct PipeLease<'a>{backend:Rc<RefCell<Backend>>,held:bool,phantom:PhantomData<&'a ()>}
impl PipeLease<'_>{
    fn flags(&self)->Result<u32,PosixError>{Ok(self.backend.borrow().flags)}
    fn read(&self,_:&mut Pipes,bytes:&mut[u8])->Result<usize,PosixError>{
        let mut b=self.backend.borrow_mut();
        if b.bytes.is_empty()&&!bytes.is_empty(){return Err(PosixError::Again);}
        let n=bytes.len().min(b.bytes.len());
        bytes[..n].copy_from_slice(&b.bytes[..n]);b.bytes.drain(..n);b.reads+=1;Ok(n)
    }
    fn write(&self,_:&mut Pipes,bytes:&[u8],_:usize)->Result<usize,PosixError>{
        let mut b=self.backend.borrow_mut();
        if b.blocked_write{return Err(PosixError::Again);}
        b.written.extend_from_slice(bytes);b.writes+=1;Ok(bytes.len())
    }
    fn finish(&mut self,_:&mut Pipes)->Result<(),PosixError>{
        let mut b=self.backend.borrow_mut();
        if b.fail_finish{return Err(PosixError::Again);}
        if self.held{b.refs-=1;b.releases+=1;self.held=false;}
        Ok(())
    }
}
struct Descriptors{backend:Rc<RefCell<Backend>>}
impl Descriptors{
    fn lease_pipe(&self,fd:i32,_:bool)->Result<PipeLease<'static>,PosixError>{
        if fd!=0{return Err(PosixError::Badf);}
        self.backend.borrow_mut().refs+=1;
        Ok(PipeLease{backend:self.backend.clone(),held:true,phantom:PhantomData})
    }
}
#[derive(Clone,Copy)]
enum Wait{Pipe}
// ACTUAL_RECORDS
struct State{
    current:usize,pipe_operations:[Option<PipeOperation>;2],pipes:Pipes,
    descriptors:[Option<Descriptors>;2],waits:[Option<Wait>;2],
    wake_result:[Option<i64>;2],retained:[bool;2],
}
#[derive(Clone,Copy)]
struct Space;
struct Group{runtime:State,memory:[u8;PAGE],copy_out_error:Option<i64>}
impl Group{
    fn runtime_current_actor(&self)->Identity{Identity{id:0x102,generation:7}}
    fn runtime_current_space(&self)->Space{Space}
    fn runtime_table(&self)->usize{0}
    fn runtime_user_read(&self,_:Space,address:u64,out:&mut[u8])->Result<(),RuntimeError>{
        let start=address as usize;let end=start.checked_add(out.len()).ok_or(RuntimeError::Rejected(-14))?;
        let input=self.memory.get(start..end).ok_or(RuntimeError::Rejected(-14))?;out.copy_from_slice(input);Ok(())
    }
    fn runtime_validate_write(&self,_:Space,address:u64,count:usize)->Result<(),RuntimeError>{
        if (address as usize).checked_add(count).is_none_or(|end|end>PAGE){return Err(RuntimeError::Rejected(-14));}Ok(())
    }
    fn runtime_user_write(&mut self,_:Space,address:u64,input:&[u8])->Result<(),RuntimeError>{
        if let Some(error)=self.copy_out_error{return Err(RuntimeError::Rejected(error));}
        self.memory[address as usize..address as usize+input.len()].copy_from_slice(input);Ok(())
    }
    // ACTUAL_METHODS
}
fn setup()->(Group,Rc<RefCell<Backend>>){
    let backend=Rc::new(RefCell::new(Backend::default()));
    let g=Group{runtime:State{current:0,pipe_operations:[None,None],pipes:Pipes,
        descriptors:[Some(Descriptors{backend:backend.clone()}),None],waits:[None,None],
        wake_result:[None,None],retained:[false;2]},memory:[0;PAGE],copy_out_error:None};
    (g,backend)
}
fn regs(length:usize)->[u64;31]{let mut out=[0;31];out[1]=32;out[2]=length as u64;out}
#[test]
fn original_read_binding_survives_fd_replacement(){
    let(mut g,old)=setup();let r=regs(1);
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(None));
    assert_eq!(old.borrow().refs,1);
    let fresh=Rc::new(RefCell::new(Backend{bytes:b"n".to_vec(),..Backend::default()}));
    g.runtime.descriptors[0]=Some(Descriptors{backend:fresh.clone()});
    old.borrow_mut().bytes=b"o".to_vec();g.runtime.waits[0]=None;
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(1)));
    assert_eq!(g.memory[32],b'o');assert_eq!(fresh.borrow().bytes,b"n");
    assert_eq!((old.borrow().refs,old.borrow().reads,old.borrow().releases),(0,1,1));
}
#[test]
fn blocked_write_uses_the_original_input_snapshot(){
    let(mut g,b)=setup();let r=regs(3);b.borrow_mut().blocked_write=true;
    g.memory[32..35].copy_from_slice(b"old");
    assert_eq!(g.runtime_pipe_io(&r,true),Ok(None));
    g.memory[32..35].copy_from_slice(b"new");b.borrow_mut().blocked_write=false;
    g.runtime.waits[0]=None;
    assert_eq!(g.runtime_pipe_io(&r,true),Ok(Some(3)));
    assert_eq!(b.borrow().written,b"old");assert_eq!(b.borrow().writes,1);
    assert_eq!(b.borrow().refs,0);
}
#[test]
fn failed_copy_out_retries_frozen_bytes_without_repeating_read(){
    let(mut g,b)=setup();let r=regs(1);b.borrow_mut().bytes=b"ab".to_vec();
    g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&r,false),Err(RuntimeError::Retained));
    assert!(g.runtime.retained[0]);assert_eq!(b.borrow().bytes,b"b");
    assert_eq!((b.borrow().refs,b.borrow().reads),(1,1));
    g.copy_out_error=None;
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(1)));
    assert_eq!(g.memory[32],b'a');assert_eq!(b.borrow().bytes,b"b");
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,1,1));
}
#[test]
fn revoked_copy_out_completes_efault_after_the_exact_read(){
    let(mut g,b)=setup();let r=regs(1);b.borrow_mut().bytes=b"ab".to_vec();
    g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&r,false),Err(RuntimeError::Retained));
    g.copy_out_error=Some(-14);
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(-14)));
    assert!(!g.runtime.retained[0]);assert!(g.runtime.pipe_operations[0].is_none());
    assert_eq!(g.memory[32],0);assert_eq!(b.borrow().bytes,b"b");
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,1,1));
}
#[test]
fn permanent_copy_error_survives_release_retry_without_copying_or_reading_again(){
    let(mut g,b)=setup();let r=regs(1);b.borrow_mut().bytes=b"ab".to_vec();
    b.borrow_mut().fail_finish=true;g.copy_out_error=Some(-14);
    assert_eq!(g.runtime_pipe_io(&r,false),Err(RuntimeError::Retained));
    assert!(matches!(g.runtime.pipe_operations[0].as_ref().unwrap().phase,PipePhase::Release(-14)));
    assert!(!g.runtime_cancel_wait(0,-4));
    b.borrow_mut().fail_finish=false;g.copy_out_error=None;
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(-14)));
    assert_eq!(g.memory[32],0);assert_eq!(b.borrow().bytes,b"b");
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,1,1));
}
#[test]
fn cancelling_a_wait_releases_the_lease_without_backend_effect(){
    let(mut g,b)=setup();let r=regs(1);
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(None));
    assert!(g.runtime_cancel_wait(0,-4));
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(-4)));
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,0,1));
}
#[test]
fn backend_release_retry_does_not_repeat_committed_write(){
    let(mut g,b)=setup();let r=regs(1);g.memory[32]=b'x';b.borrow_mut().fail_finish=true;
    assert_eq!(g.runtime_pipe_io(&r,true),Err(RuntimeError::Retained));
    assert!(!g.runtime_cancel_wait(0,-4));
    b.borrow_mut().fail_finish=false;
    assert_eq!(g.runtime_pipe_io(&r,true),Ok(Some(1)));
    assert_eq!(b.borrow().written,b"x");assert_eq!(b.borrow().writes,1);
    assert_eq!((b.borrow().refs,b.borrow().releases),(0,1));
}
'''


# These memory, CPU and final Linux VM seams surround the actual production
# continuation/exit methods and actual POSIX descriptors, leases, pipes/signals.
REAL_BACKEND_HARNESS = r'''
#![allow(dead_code)]
use cyxia_posix::{Errno as PosixError,OpenDescriptions};
use cyxia_posix::native_process::{Descriptors,PipeLease};
use cyxia_posix::pipe::Pipes;
use cyxia_posix::signal::{self,Signals,Actions,AltStack};
const PAGE:usize=4096;
fn count(_:usize,_:u64){}
fn continuation_count(_:usize){}
fn now_ns()->u64{1}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RuntimeError{Rejected(i64),Retained}
impl From<PosixError> for RuntimeError{fn from(e:PosixError)->Self{Self::Rejected(-(e as i32 as i64))}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RunState{Runnable,Blocked,Exited}
#[derive(Clone,Copy)]
enum Wait{Pipe}
// RECORDS
#[derive(Clone,Copy)]
struct Space{actor:Identity,asid:u8}
impl Space{fn root(self)->u64{0x1000}}
#[derive(Clone,Copy,Eq,PartialEq)]
enum Mode{Thread,Fork}
struct Child{mode:Mode,released:bool}
struct Exec{caller:usize}
#[derive(Clone,Copy)]
struct Receipt{terminal:Option<(i32,u64)>}
mod user{
    pub struct Context{pub regs:[u64;31],pub sp:u64,pub pc:u64,pub status:u64,
        pub far:u64,pub esr:u64,pub simd:[[u64;2];32],pub fpsr:u64,pub fpcr:u64}
}
struct State{
    current:usize,pipe_operations:[Option<PipeOperation>;2],pipes:Pipes,
    descriptors:[Option<Descriptors<'static>>;2],waits:[Option<Wait>;2],
    wake_result:[Option<i64>;2],retained:[bool;2],exit_pending:[bool;2],
    exec_in_progress:Option<usize>,exec:Option<Exec>,parent_exited:bool,exit_code:u8,
    child:Option<Child>,terminate_group:bool,robust_list:[u64;2],clear_tid:[u64;2],
    signals:[Signals;2],actions:[Actions;2],altstack:[AltStack;2],
    signal_resume:[bool;2],signal_stopped:[bool;2],
}
struct Linux{exit_calls:usize}
impl Linux{
    fn syscall(&mut self,_:Space,_:u64,_:&mut user::Context,_:&mut u8,_:u64)->RunState{self.exit_calls+=1;RunState::Exited}
}
struct Group{
    runtime:State,memory:[u8;PAGE],copy_out_error:Option<i64>,owner:Space,child:Space,
    vm:u8,linux:Linux,receipt:Option<Receipt>,objects:&'static OpenDescriptions,
}
impl Group{
    fn runtime_current_actor(&self)->Identity{if self.runtime.current==0{self.owner.actor}else{self.child.actor}}
    fn runtime_current_space(&self)->Space{self.owner}
    fn runtime_space_for(&self,_:usize)->Space{self.owner}
    fn runtime_table(&self)->usize{0}
    fn runtime_resume_exec(&mut self,_:&mut user::Context)->Option<RunState>{None}
    fn runtime_clone(&mut self,_:&user::Context)->Result<u64,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_syscall(&mut self,_:&mut user::Context,_:u64,_:u64)->Option<RunState>{None}
    fn has_child(&self)->bool{self.receipt.is_some_and(|r|r.terminal.is_none())}
    fn runtime_read_u64(&self,_:Space,_:u64)->Result<u64,RuntimeError>{Err(RuntimeError::Rejected(-14))}
    fn runtime_owner_died(&mut self,_:usize,_:Space,_:u64)->bool{true}
    fn runtime_exit_store(&mut self,_:Space,_:u64,_:u32,_:u64)->Result<bool,()>{Ok(true)}
    fn runtime_user_read(&self,_:Space,address:u64,out:&mut[u8])->Result<(),RuntimeError>{
        let start=address as usize;let end=start.checked_add(out.len()).ok_or(RuntimeError::Rejected(-14))?;
        let input=self.memory.get(start..end).ok_or(RuntimeError::Rejected(-14))?;out.copy_from_slice(input);Ok(())
    }
    fn runtime_validate_write(&self,_:Space,address:u64,count:usize)->Result<(),RuntimeError>{
        if (address as usize).checked_add(count).is_none_or(|end|end>PAGE){return Err(RuntimeError::Rejected(-14));}Ok(())
    }
    fn runtime_user_write(&mut self,_:Space,address:u64,input:&[u8])->Result<(),RuntimeError>{
        if let Some(error)=self.copy_out_error{return Err(RuntimeError::Rejected(error));}
        self.memory[address as usize..address as usize+input.len()].copy_from_slice(input);Ok(())
    }
    // METHODS
}
fn setup()->(Group,user::Context){
    let objects=Box::leak(Box::new(OpenDescriptions::new()));
    let mut pipes=Pipes::new();
    let mut descriptors=Descriptors::empty(objects,7);
    let [read,write]=descriptors.pipe2(&mut pipes,0).unwrap();
    descriptors.write(&mut pipes,write,b"ab",2).unwrap();
    let actor=Identity{id:0x102,generation:7};
    let g=Group{
        runtime:State{current:0,pipe_operations:[None,None],pipes,
            descriptors:[Some(descriptors),None],waits:[None,None],wake_result:[None,None],
            retained:[false;2],exit_pending:[false;2],exec_in_progress:None,exec:None,
            parent_exited:false,exit_code:0,child:None,terminate_group:false,
            robust_list:[0;2],clear_tid:[0;2],signals:[const{Signals::new()};2],
            actions:[const{Actions::new()};2],altstack:[AltStack::DISABLED;2],
            signal_resume:[false;2],signal_stopped:[false;2]},
        memory:[0;PAGE],copy_out_error:None,owner:Space{actor,asid:1},
        child:Space{actor:Identity{id:0x120,generation:7},asid:2},
        vm:0,linux:Linux{exit_calls:0},receipt:None,objects,
    };
    let mut context=user::Context{regs:[0;31],sp:2048,pc:4096,status:0,far:0,esr:0x5600_0000,simd:[[0;2];32],fpsr:0,fpcr:0};
    context.regs[0]=read as u64;context.regs[1]=32;context.regs[2]=1;context.regs[8]=63;
    (g,context)
}
#[test]
fn termination_must_not_be_starved_by_failed_pipe_copyout(){
    let(mut g,mut c)=setup();
    // Actual backend read succeeds; the first memory window is temporarily busy.
    g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
    assert_eq!(g.objects.snapshot().inflight_references,1);
    // A same-root peer can revoke the original buffer before the next turn.
    g.copy_out_error=Some(-14);
    g.runtime.signals[0].raise(&g.runtime.actions[0],15,signal::Info::EMPTY,false).unwrap();
    assert!(matches!(g.runtime.signals[0].next(&g.runtime.actions[0]),Some(signal::Delivery::Terminate(15))));
    let mut exited=false;
    for _ in 0..4{
        // Exact order from both Group::resume_linux and runtime_drive_child_context.
        let state=g.runtime_resume_wait(&mut c,1).or_else(||g.runtime_deliver_signal(&mut c));
        if state==Some(RunState::Exited){exited=true;break;}
    }
    assert!(exited,"pending default-terminate signal never reaches exit; pipe lease remains held");
    assert_eq!(g.objects.snapshot().inflight_references,0);
    let mut remaining=[0;2];
    assert_eq!(g.runtime.descriptors[0].as_ref().unwrap().read(&mut g.runtime.pipes,0,&mut remaining),Ok(1));
    assert_eq!(remaining[0],b'b',"termination must not repeat the committed read");
}
#[test]
fn actual_exit_can_finish_a_retained_pipe_lease_once(){
    let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
    c.regs[8]=94;
    assert_eq!(g.runtime_finish_exit(&mut c,1),RunState::Exited);
    assert_eq!(g.objects.snapshot().inflight_references,0);
    assert!(g.runtime.pipe_operations[0].is_none());
    assert!(g.runtime_thread_exit(0));
    assert_eq!(g.objects.snapshot().inflight_references,0);
}


#[test]
fn fatal_signal_settles_lease_even_while_copyout_stays_busy(){
    for number in [9,15]{
        let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
        assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
        g.runtime.signals[0].raise(&g.runtime.actions[0],number,signal::Info::EMPTY,false).unwrap();
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Exited));
        assert_eq!(c.regs[0],u64::from(128+number));assert_eq!(g.linux.exit_calls,1);
        assert_eq!(g.objects.snapshot().inflight_references,0);
        assert!(g.runtime.pipe_operations[0].is_none());
        let mut remaining=[0;2];
        assert_eq!(g.runtime.descriptors[0].as_ref().unwrap().read(&mut g.runtime.pipes,0,&mut remaining),Ok(1));
        assert_eq!(remaining[0],b'b');
    }
}
#[test]
fn wrong_actor_cannot_consume_retained_pipe_via_fatal_signal(){
    let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
    g.runtime.signals[0].raise(&g.runtime.actions[0],9,signal::Info::EMPTY,false).unwrap();
    let original=g.owner.actor;g.owner.actor.id+=1;
    assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Blocked));
    assert_eq!(g.objects.snapshot().inflight_references,1);
    assert_eq!(g.runtime.pipe_operations[0].as_ref().unwrap().actor,original);
    assert_eq!(g.linux.exit_calls,0);
    g.owner.actor=original;
    assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Exited));
    assert_eq!(g.objects.snapshot().inflight_references,0);
}
#[test]
fn blocked_terminate_and_handler_do_not_discard_committed_bytes(){
    for handler in [false,true]{
        let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
        assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
        let number=if handler{
            g.runtime.actions[0].set_action(10,signal::Action{handler:0x1000,flags:signal::SA_RESTORER,restorer:0x2000,mask:0}).unwrap();
            10
        }else{
            g.runtime.signals[0].set_mask(1<<14);
            15
        };
        g.runtime.signals[0].raise(&g.runtime.actions[0],number,signal::Info::EMPTY,false).unwrap();
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Blocked));
        assert_eq!(g.objects.snapshot().inflight_references,1);
        assert_eq!(g.linux.exit_calls,0);
        assert!(matches!(g.runtime.pipe_operations[0].as_ref().unwrap().phase,PipePhase::Deliver(1)));
        g.copy_out_error=None;
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Runnable));
        assert_eq!(g.memory[32],b'a');
        assert_eq!(g.objects.snapshot().inflight_references,0);
        let mut remaining=[0;2];
        assert_eq!(g.runtime.descriptors[0].as_ref().unwrap().read(&mut g.runtime.pipes,0,&mut remaining),Ok(1));
        assert_eq!(remaining[0],b'b');
    }
}

'''

class NativePipeContinuationTests(unittest.TestCase):
    def test_actual_pipe_continuations(self):
        with tempfile.TemporaryDirectory(prefix="cyx-native-pipe-") as directory:
            path = Path(directory) / "pipe.rs"
            binary = Path(directory) / "pipe"
            path.write_text(source())
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       str(path), "-o", str(binary)], text=True,
                                      capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("7 passed", ran.stdout)

    def test_actual_posix_signal_and_lease_retirement(self):
        rustc = os.environ.get("RUSTC", "rustc")
        version = subprocess.run([rustc, "-vV"], text=True, capture_output=True, timeout=15)
        self.assertEqual(version.returncode, 0, version.stdout + version.stderr)
        hosts = [line[6:] for line in version.stdout.splitlines() if line.startswith("host: ")]
        self.assertEqual(len(hosts), 1)
        # Select the exact artifact produced by Cargo's current compilation.
        # A glob could accidentally choose a stale or differently featured rlib.
        built = subprocess.run([os.environ.get("CARGO", "cargo"), "test", "--no-run",
                                "--test", "native_process", "--locked", "--offline",
                                "-p", "cyxia-posix", "--features", "native-owner-trial",
                                "--target", hosts[0], "--message-format=json"],
                               cwd=ROOT, text=True, capture_output=True, timeout=120)
        self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        records = [json.loads(line) for line in built.stdout.splitlines()]
        artifacts = [row for row in records if row.get("reason") == "compiler-artifact"
                     and row.get("target", {}).get("name") == "cyxia_posix"]
        self.assertEqual(len(artifacts), 1)
        self.assertIn("native-owner-trial", artifacts[0]["features"])
        libraries = [Path(name) for name in artifacts[0]["filenames"] if name.endswith(".rlib")]
        self.assertEqual(len(libraries), 1)
        metadata = [Path(name) for name in artifacts[0]["filenames"] if name.endswith(".rmeta")]
        self.assertEqual(len(metadata), 1)
        text = RUNTIME.read_text()
        records = "\n".join(block(text, item, True) for item in
                            ("enum PipePhase {", "struct PipeOperation {"))
        methods = "\n".join(block(text, item) for item in
                            ("fn runtime_pipe_io(", "fn runtime_cancel_wait(",
                             "pub(super) fn runtime_resume_wait(", "pub(super) fn runtime_deliver_signal(",
                             "fn runtime_finish_exit(", "fn runtime_thread_exit("))
        harness = REAL_BACKEND_HARNESS.replace("// RECORDS", records).replace(
            "// METHODS", methods.replace("pub(super)", "pub"))
        with tempfile.TemporaryDirectory(prefix="cyx-native-pipe-posix-") as directory:
            path, binary = Path(directory) / "pipe.rs", Path(directory) / "pipe"
            path.write_text(harness)
            compiled = subprocess.run([rustc, "--edition=2024", "--test", str(path),
                                       "-L", "dependency=" + str(metadata[0].parent),
                                       "--extern", "cyxia_posix=" + str(libraries[0]), "-o", str(binary)],
                                      text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("5 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

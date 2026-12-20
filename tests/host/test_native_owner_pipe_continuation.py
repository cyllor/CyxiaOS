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
                        ("fn runtime_pipe_io(", "fn runtime_cancel_wait(", "fn runtime_publish_wait("))
    ipc = RUNTIME.with_suffix("").joinpath("ipc.rs").read_text()
    methods += "\n" + block(ipc, "pub(super) fn runtime_cancel_ipc_wait(").replace("pub(super)", "pub")
    return HARNESS.replace("// ACTUAL_RECORDS", records).replace("// ACTUAL_METHODS", methods)


HARNESS = r'''
#![allow(dead_code)]
use std::{cell::RefCell,rc::Rc,marker::PhantomData};
const PAGE:usize=4096;
mod cyxia_posix{pub const O_NONBLOCK:u32=0x800;}
fn count(_:usize,_:u64){}
fn continuation_count(_:usize){}
fn epoll_terminal(_:u64,_:usize,_:bool,_:i64){}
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
enum Wait{Pipe,Poll}
// ACTUAL_RECORDS
struct ProcessRuntime{descriptors:Option<Descriptors>}
#[derive(Clone,Copy)]
struct Input{nr:u64}
struct ContextRuntime{ipc_input:Option<Input>,poll:Option<u64>,pipe_operation:Option<PipeOperation>,wait:Option<Wait>,wake_result:Option<i64>,retained:bool}
struct State{
    current:usize,contexts:[ContextRuntime;2],pipes:Pipes,processes:[ProcessRuntime;2],
}
#[derive(Clone,Copy)]
struct Space;
struct Group{runtime:State,memory:[u8;PAGE],copy_out_error:Option<i64>,preflight_error:Option<i64>}
impl Group{
    // This pipe harness passes no temporary mask; actual mask handling and
    // signal-frame restoration run in test_native_wait_signal_mask.
    fn runtime_finish_wait_mask(&mut self,_:usize,_:i64){}
    // This pipe-only fixture represents poll state by a token and owns no
    // epoll operation reference. Actual retained-OFD cleanup and failures run
    // against the production helper in test_native_epoll_close.
    fn runtime_finish_ipc_wait(&mut self,index:usize)->bool{
        self.runtime.contexts[index].poll=None;true
    }
    fn runtime_epoll_threaded(&self)->bool{false}
    fn runtime_current_actor(&self)->Identity{Identity{id:0x102,generation:7}}
    fn runtime_current_space(&self)->Space{Space}
    fn runtime_table(&self)->usize{0}
    fn runtime_user_read(&self,_:Space,address:u64,out:&mut[u8])->Result<(),RuntimeError>{
        if let Some(error)=self.preflight_error{return Err(RuntimeError::Rejected(error));}
        let start=address as usize;let end=start.checked_add(out.len()).ok_or(RuntimeError::Rejected(-14))?;
        let input=self.memory.get(start..end).ok_or(RuntimeError::Rejected(-14))?;out.copy_from_slice(input);Ok(())
    }
    fn runtime_validate_write(&self,_:Space,address:u64,count:usize)->Result<(),RuntimeError>{
        if let Some(error)=self.preflight_error{return Err(RuntimeError::Rejected(error));}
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
    let g=Group{runtime:State{current:0,contexts:std::array::from_fn(|_|ContextRuntime{ipc_input:None,poll:None,pipe_operation:None,wait:None,wake_result:None,retained:false}),pipes:Pipes,
        processes:[ProcessRuntime{descriptors:Some(Descriptors{backend:backend.clone()})},ProcessRuntime{descriptors:None}]},memory:[0;PAGE],copy_out_error:None,preflight_error:None};
    (g,backend)
}
fn regs(length:usize)->[u64;31]{let mut out=[0;31];out[1]=32;out[2]=length as u64;out}
#[cfg(feature="v0303-native-ipc-trial")]
#[test]
fn interrupted_poll_discards_both_saved_input_and_deadline(){
    let(mut g,_)=setup();
    g.runtime.contexts[0].wait=Some(Wait::Poll);
    g.runtime.contexts[0].ipc_input=Some(Input{nr:73});
    g.runtime.contexts[0].poll=Some(11);
    assert!(g.runtime_cancel_wait(0,-4));
    let c=&g.runtime.contexts[0];
    assert!(c.wait.is_none() && c.ipc_input.is_none() && c.poll.is_none());
    assert_eq!(c.wake_result, Some(-4));
}

#[test]
fn cancellation_without_an_enrolled_wait_does_not_invent_a_reply(){
    let(mut g,_)=setup();
    assert!(!g.runtime_cancel_wait(0,-4));
    assert_eq!(g.runtime.contexts[0].wake_result,None);
}

#[cfg(feature="v0303-native-ipc-trial")]
#[test]
fn cancelled_poll_preserves_the_first_terminal_until_delivery(){
    let(mut g,_)=setup();
    g.runtime.contexts[0].wait=Some(Wait::Poll);
    g.runtime.contexts[0].ipc_input=Some(Input{nr:73});
    g.runtime.contexts[0].poll=Some(11);
    assert!(g.runtime_cancel_wait(0,-4));
    for later in [-110,-9,0]{
        assert!(!g.runtime_cancel_wait(0,later));
        assert_eq!(g.runtime.contexts[0].wake_result,Some(-4));
    }
    assert!(g.runtime.contexts[0].ipc_input.is_none());
    assert!(g.runtime.contexts[0].poll.is_none());
}

#[test]
fn a_published_pipe_wake_is_not_replaced_by_late_cancellation(){
    let(mut g,b)=setup();let r=regs(1);
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(None));
    // The owner resolved readiness while the original lease was still held.
    // Context delivery and the backend read happen in a later D01 dispatch.
    g.runtime.contexts[0].wait=None;
    g.runtime.contexts[0].wake_result=Some(i64::MIN);
    b.borrow_mut().bytes=b"x".to_vec();
    assert!(!g.runtime_cancel_wait(0,-4));
    assert_eq!(g.runtime.contexts[0].wake_result,Some(i64::MIN));
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(1,0,0));
    g.runtime.contexts[0].wake_result=None;
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(1)));
    assert_eq!(g.memory[32],b'x');
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,1,1));
}

#[test]
fn busy_first_copy_keeps_the_original_read_or_write_lease(){
    for write in [false,true]{
        let(mut g,old)=setup();let mut r=regs(1);
        old.borrow_mut().bytes=b"a".to_vec();g.memory[32]=b'x';
        g.preflight_error=Some(-11);
        assert_eq!(g.runtime_pipe_io(&r,write),Err(RuntimeError::Retained));
        assert!(g.runtime.contexts[0].retained);
        let fresh=Rc::new(RefCell::new(Backend::default()));
        g.runtime.processes[0].descriptors=Some(Descriptors{backend:fresh.clone()});
        r[1]=128;r[2]=2;
        assert_eq!(g.runtime_pipe_io(&r,write),Err(RuntimeError::Retained));
        assert_eq!((old.borrow().refs,old.borrow().reads,old.borrow().writes),(1,0,0));
        g.preflight_error=None;
        assert_eq!(g.runtime_pipe_io(&r,write),Ok(Some(1)));
        if write{assert_eq!(old.borrow().written,b"x");}else{assert_eq!(g.memory[32],b'a');}
        assert!(!g.runtime.contexts[0].retained);
        assert_eq!((old.borrow().refs,old.borrow().releases),(0,1));
        assert_eq!((fresh.borrow().refs,fresh.borrow().reads,fresh.borrow().writes),(0,0,0));
    }
}
#[test]
fn cancelled_or_revoked_first_copy_has_no_pipe_effect(){
    for cancel in [false,true]{
        let(mut g,b)=setup();let r=regs(1);
        g.preflight_error=Some(-11);
        assert_eq!(g.runtime_pipe_io(&r,true),Err(RuntimeError::Retained));
        if cancel{assert!(g.runtime_cancel_wait(0,-4));}
        g.preflight_error=Some(-14);
        assert_eq!(g.runtime_pipe_io(&r,true),Ok(Some(if cancel{-4}else{-14})));
        assert_eq!((b.borrow().refs,b.borrow().writes,b.borrow().releases),(0,0,1));
    }
}
#[test]
fn real_nonblocking_empty_read_still_returns_again(){
    let(mut g,b)=setup();let r=regs(1);
    b.borrow_mut().flags=cyxia_posix::O_NONBLOCK;
    g.preflight_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&r,false),Err(RuntimeError::Retained));
    g.preflight_error=None;
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(Some(-11)));
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,0,1));
}
#[test]
fn original_read_binding_survives_fd_replacement(){
    let(mut g,old)=setup();let r=regs(1);
    assert_eq!(g.runtime_pipe_io(&r,false),Ok(None));
    assert_eq!(old.borrow().refs,1);
    let fresh=Rc::new(RefCell::new(Backend{bytes:b"n".to_vec(),..Backend::default()}));
    g.runtime.processes[0].descriptors=Some(Descriptors{backend:fresh.clone()});
    old.borrow_mut().bytes=b"o".to_vec();g.runtime.contexts[0].wait=None;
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
    g.runtime.contexts[0].wait=None;
    assert_eq!(g.runtime_pipe_io(&r,true),Ok(Some(3)));
    assert_eq!(b.borrow().written,b"old");assert_eq!(b.borrow().writes,1);
    assert_eq!(b.borrow().refs,0);
}
#[test]
fn failed_copy_out_retries_frozen_bytes_without_repeating_read(){
    let(mut g,b)=setup();let r=regs(1);b.borrow_mut().bytes=b"ab".to_vec();
    g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&r,false),Err(RuntimeError::Retained));
    assert!(g.runtime.contexts[0].retained);assert_eq!(b.borrow().bytes,b"b");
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
    assert!(!g.runtime.contexts[0].retained);assert!(g.runtime.contexts[0].pipe_operation.is_none());
    assert_eq!(g.memory[32],0);assert_eq!(b.borrow().bytes,b"b");
    assert_eq!((b.borrow().refs,b.borrow().reads,b.borrow().releases),(0,1,1));
}
#[test]
fn permanent_copy_error_survives_release_retry_without_copying_or_reading_again(){
    let(mut g,b)=setup();let r=regs(1);b.borrow_mut().bytes=b"ab".to_vec();
    b.borrow_mut().fail_finish=true;g.copy_out_error=Some(-14);
    assert_eq!(g.runtime_pipe_io(&r,false),Err(RuntimeError::Retained));
    assert!(matches!(g.runtime.contexts[0].pipe_operation.as_ref().unwrap().phase,PipePhase::Release(-14)));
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
mod cpu{pub fn registered_slot()->Option<usize>{Some(3)}}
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
impl Space{fn root(self)->u64{0x1000}
    fn sigreturn_vdso(self)->Result<signal::vdso_trampoline::SigreturnVdso,RuntimeError>{
        signal::vdso_image::at(0x10000).map_err(Into::into)
    }
}
#[derive(Clone,Copy,Eq,PartialEq)]
enum Mode{Thread,Fork,Vfork}
struct Child{mode:Mode,released:bool}
struct Exec{caller:usize}
#[derive(Clone,Copy)]
struct Receipt{terminal:Option<(i32,u64)>}
mod user{
    pub struct Context{pub regs:[u64;31],pub sp:u64,pub pc:u64,pub status:u64,
        pub far:u64,pub esr:u64,pub kind:u64,pub simd:[[u64;2];32],pub fpsr:u64,pub fpcr:u64}
}
mod signed_exec_trap{
    pub enum Return{Syscall,TerminateTask,FailStop,Preempt}
}
mod parallel{
    pub struct Turn{pub state:super::RunState,pub code:i32,pub entered:bool,pub continued:bool}
    // CHILD_FAILURE_OBSERVATION
}
struct ProcessRuntime{descriptors:Option<Descriptors<'static>>,actions:Actions,exit_signal:Option<u32>}
struct ContextRuntime{
    pipe_operation:Option<PipeOperation>,wait:Option<Wait>,wake_result:Option<i64>,interrupted_syscall:Option<InterruptedSyscall>,retained:bool,exit_pending:bool,
    robust_list:u64,clear_tid:u64,signals:Signals,altstack:AltStack,signal_resume:bool,signal_stopped:bool,
}
impl ContextRuntime{
    const fn empty()->Self{Self{pipe_operation:None,wait:None,wake_result:None,interrupted_syscall:None,retained:false,exit_pending:false,
        robust_list:0,clear_tid:0,signals:Signals::new(),altstack:AltStack::DISABLED,signal_resume:false,signal_stopped:false}}
}
struct State{
    current:usize,contexts:[ContextRuntime;2],pipes:Pipes,processes:[ProcessRuntime;2],
    exec_in_progress:Option<usize>,exec:Option<Exec>,parent_exited:bool,exit_code:u8,
    child:Option<Child>,terminate_group:bool,child_failure:Option<i32>,
}
#[derive(Clone,Copy,Debug)]
enum Errno{Again}
const BUSINESS_FAULT:u64=1;
fn fatal(_:u64)->!{panic!("unexpected fatal")}
struct Vm{batches:usize,calls:usize,parent_calls:usize,child_calls:usize}
impl Vm{
    fn step(&mut self)->Result<(),Errno>{
        self.calls+=1;
        if self.batches!=0{self.batches-=1;Err(Errno::Again)}else{Ok(())}
    }
    fn fork_retire(&mut self)->Result<(),Errno>{self.child_calls+=1;self.step()}
    fn try_retire(&mut self)->Result<(),Errno>{self.parent_calls+=1;self.step()}
    fn jit_allows_entry(&self,_:Identity)->bool{true}
}
struct Linux{exit_calls:usize}
impl Linux{
    fn syscall(&mut self,_:Space,_:u64,_:&mut user::Context,_:&mut Vm,_:u64)->RunState{self.exit_calls+=1;RunState::Exited}
    fn observe_native_runtime(&self,_:u64,_:u64){}
    fn pending(&self)->bool{false}
}
struct Sandbox;
impl Sandbox{fn allows(&self,_:u64)->bool{true}}
struct Group{
    runtime:State,memory:[u8;PAGE],copy_out_error:Option<i64>,owner:Space,child:Space,
    vm:Vm,linux:Linux,receipt:Option<Receipt>,objects:&'static OpenDescriptions,authenticated:bool,
}
impl Group{
    fn runtime_current_actor(&self)->Identity{if self.runtime.current==0{self.owner.actor}else{self.child.actor}}
    fn runtime_current_space(&self)->Space{self.owner}
    fn runtime_space_for(&self,_:usize)->Space{self.owner}
    fn runtime_table(&self)->usize{0}
    fn runtime_resume_exec(&mut self,_:&mut user::Context)->Option<RunState>{None}
    fn resume_native_owner(&mut self,_:&mut user::Context,_:u64)->Option<RunState>{None}
    fn native_owner_call(&mut self,_:&mut user::Context,_:u64,_:u64)->Option<RunState>{None}
    fn parallel_fault(&mut self,_:&mut user::Context,_:u64)->bool{false}
    fn runtime_clone(&mut self,_:&user::Context)->Result<u64,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_linux_fork(&mut self,_:&user::Context,_:bool)->Result<u64,RuntimeError>{panic!("unexpected process creation")}
    fn runtime_authenticate(&self,_:u64)->bool{self.authenticated}
    fn runtime_sandbox(&self)->Sandbox{Sandbox}
    fn runtime_linux(&self)->&Linux{&self.linux}
    fn runtime_linux_syscall(&mut self,context:&mut user::Context,root:u64,deadline:u64)->RunState{
        self.linux.syscall(self.owner,root,context,&mut self.vm,deadline)
    }
    fn runtime_parent_pid(&self)->i64{self.owner.actor.id as i64}
    fn runtime_is_ordinary_arena(&self)->bool{false}
    fn runtime_jit_allows_entry(&mut self,_:Space,actor:Identity)->bool{self.vm.jit_allows_entry(actor)}
    fn runtime_vm_retire_step(&mut self,space:Space)->Result<(),Errno>{
        if space.actor==self.owner.actor{self.vm.try_retire()}else{self.vm.fork_retire()}
    }
    fn runtime_process_identity(&self)->Identity{self.owner.actor}
    fn runtime_futex(&mut self,_:&[u64;31])->Result<Option<i64>,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_exec(&mut self,_:&mut user::Context)->Result<i64,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_signal_state(&mut self,_:&mut user::Context)->Result<i64,RuntimeError>{Err(RuntimeError::Rejected(-14))}
    fn runtime_send_signal(&mut self,_:&[u64;31])->Result<i64,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_pipe2(&mut self,_:u64,_:u64)->Result<i64,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_fcntl(&mut self,_:&[u64;31])->Result<i64,RuntimeError>{Err(RuntimeError::Rejected(-38))}
    fn runtime_wait4(&mut self,_:&[u64;31])->Result<Option<i64>,RuntimeError>{Err(RuntimeError::Rejected(-38))}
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
        runtime:State{current:0,contexts:[const{ContextRuntime::empty()};2],pipes,
            processes:[ProcessRuntime{descriptors:Some(descriptors),actions:Actions::new(),exit_signal:None},ProcessRuntime{descriptors:None,actions:Actions::new(),exit_signal:None}],
            exec_in_progress:None,exec:None,parent_exited:false,exit_code:0,child:None,terminate_group:false,child_failure:None},
        memory:[0;PAGE],copy_out_error:None,owner:Space{actor,asid:1},
        child:Space{actor:Identity{id:0x120,generation:7},asid:2},
        vm:Vm{batches:0,calls:0,parent_calls:0,child_calls:0},linux:Linux{exit_calls:0},receipt:None,objects,authenticated:true,
    };
    let mut context=user::Context{regs:[0;31],sp:2048,pc:4096,status:0,far:0,esr:0x5600_0000,kind:0,simd:[[0;2];32],fpsr:0,fpcr:0};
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
    g.runtime.contexts[0].signals.raise(&g.runtime.processes[0].actions,15,signal::Info::EMPTY,false).unwrap();
    assert!(matches!(g.runtime.contexts[0].signals.next(&g.runtime.processes[0].actions),Some(signal::Delivery::Terminate(15))));
    let mut exited=false;
    for _ in 0..4{
        // Exact order from both Group::resume_linux and runtime_drive_child_context.
        let state=g.runtime_resume_wait(&mut c,1).or_else(||g.runtime_deliver_signal(&mut c));
        if state==Some(RunState::Exited){exited=true;break;}
    }
    assert!(exited,"pending default-terminate signal never reaches exit; pipe lease remains held");
    assert_eq!(g.objects.snapshot().inflight_references,0);
    let mut remaining=[0;2];
    assert_eq!(g.runtime.processes[0].descriptors.as_ref().unwrap().read(&mut g.runtime.pipes,0,&mut remaining),Ok(1));
    assert_eq!(remaining[0],b'b',"termination must not repeat the committed read");
}
#[test]
fn actual_exit_can_finish_a_retained_pipe_lease_once(){
    let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
    c.regs[8]=94;
    assert_eq!(g.runtime_finish_exit(&mut c,1),RunState::Exited);
    assert_eq!(g.objects.snapshot().inflight_references,0);
    assert!(g.runtime.contexts[0].pipe_operation.is_none());
    assert!(g.runtime_thread_exit(0));
    assert_eq!(g.objects.snapshot().inflight_references,0);
}


#[test]
fn fatal_signal_settles_lease_even_while_copyout_stays_busy(){
    for number in [9,15]{
        let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
        assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
        g.runtime.contexts[0].signals.raise(&g.runtime.processes[0].actions,number,signal::Info::EMPTY,false).unwrap();
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Exited));
        assert_eq!(c.regs[0],u64::from(128+number));assert_eq!(g.linux.exit_calls,1);
        assert_eq!(g.runtime.processes[0].exit_signal,Some(number));
        assert_eq!(g.objects.snapshot().inflight_references,0);
        assert!(g.runtime.contexts[0].pipe_operation.is_none());
        let mut remaining=[0;2];
        assert_eq!(g.runtime.processes[0].descriptors.as_ref().unwrap().read(&mut g.runtime.pipes,0,&mut remaining),Ok(1));
        assert_eq!(remaining[0],b'b');
    }
}
#[test]
fn wrong_actor_cannot_consume_retained_pipe_via_fatal_signal(){
    let(mut g,mut c)=setup();g.copy_out_error=Some(-11);
    assert_eq!(g.runtime_pipe_io(&c.regs,false),Err(RuntimeError::Retained));
    g.runtime.contexts[0].signals.raise(&g.runtime.processes[0].actions,9,signal::Info::EMPTY,false).unwrap();
    let original=g.owner.actor;g.owner.actor.id+=1;
    assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Blocked));
    assert_eq!(g.objects.snapshot().inflight_references,1);
    assert_eq!(g.runtime.contexts[0].pipe_operation.as_ref().unwrap().actor,original);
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
            g.runtime.processes[0].actions.set_action(10,signal::Action{handler:0x1000,flags:signal::SA_RESTORER,restorer:0x2000,mask:0}).unwrap();
            10
        }else{
            g.runtime.contexts[0].signals.set_mask(1<<14);
            15
        };
        g.runtime.contexts[0].signals.raise(&g.runtime.processes[0].actions,number,signal::Info::EMPTY,false).unwrap();
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Blocked));
        assert_eq!(g.objects.snapshot().inflight_references,1);
        assert_eq!(g.linux.exit_calls,0);
        assert!(matches!(g.runtime.contexts[0].pipe_operation.as_ref().unwrap().phase,PipePhase::Deliver(1)));
        g.copy_out_error=None;
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Runnable));
        assert_eq!(g.memory[32],b'a');
        assert_eq!(g.objects.snapshot().inflight_references,0);
        let mut remaining=[0;2];
        assert_eq!(g.runtime.processes[0].descriptors.as_ref().unwrap().read(&mut g.runtime.pipes,0,&mut remaining),Ok(1));
        assert_eq!(remaining[0],b'b');
    }
}

#[cfg(feature="v0303-native-fork-vm-trial")]
#[test]
fn failed_child_signal_or_return_keeps_exit_until_each_charged_vm_batch(){
    for path in 0..3{
        let(mut g,mut c)=setup();
        g.runtime.current=1;g.runtime.child=Some(Child{mode:Mode::Fork,released:true});
        g.vm.batches=2;
        let result=match path{
            0=>{
                // Real signal encoder rejects an invalid frame stack before copyout.
                g.runtime.processes[0].actions.set_action(10,signal::Action{handler:0x1000,flags:signal::SA_RESTORER,restorer:0x2000,mask:0}).unwrap();
                g.runtime.contexts[1].signals.raise(&g.runtime.processes[0].actions,10,signal::Info::EMPTY,false).unwrap();
                c.sp=0;g.runtime_deliver_signal(&mut c)
            },
            1=>{c.regs[8]=139;g.runtime_syscall(&mut c,0x1000,1)},
            _=>{g.authenticated=false;g.runtime_syscall(&mut c,0x1000,1)},
        };
        assert_eq!(result,Some(RunState::Blocked),"failed child must retain its original exit custody");
        assert_eq!(g.vm.calls,0);
        assert!(g.runtime.contexts[1].exit_pending);
        assert_eq!(g.runtime_resume_wait(&mut c,1),Some(RunState::Blocked));
        assert_eq!(g.vm.calls,1);
        assert_eq!(g.runtime_resume_wait(&mut c,2),Some(RunState::Blocked));
        assert_eq!(g.vm.calls,2);
        assert_eq!(g.runtime_resume_wait(&mut c,3),Some(RunState::Exited));
        assert_eq!(g.vm.calls,3);
        assert!(!g.runtime.contexts[1].exit_pending);
        assert_eq!(c.regs[0],if path==2{125}else{139});
        assert_eq!(g.linux.exit_calls,0);
    }
}

#[cfg(feature="v0303-browser-capacity-trial")]
#[test]
fn parent_exit_waits_for_one_vm_retirement_batch_per_charged_turn(){
    for parent_already_exited in [false,true]{
        let(mut g,mut c)=setup();g.vm.batches=2;c.regs[8]=93;c.regs[0]=7;
        g.runtime.parent_exited=parent_already_exited;g.runtime.exit_code=7;
        let first=if parent_already_exited{g.runtime_resume_wait(&mut c,1).unwrap()}
            else{g.runtime_finish_exit(&mut c,1)};
        assert_eq!(first,RunState::Blocked);
        assert_eq!((g.vm.calls,g.linux.exit_calls),(1,0));
        assert!(g.runtime.contexts[0].exit_pending);
        assert_eq!(g.runtime_resume_wait(&mut c,2),Some(RunState::Blocked));
        assert_eq!((g.vm.calls,g.linux.exit_calls),(2,0));
        assert_eq!(g.runtime_resume_wait(&mut c,3),Some(RunState::Exited));
        assert_eq!((g.vm.calls,g.linux.exit_calls),(3,1));
        assert!(!g.runtime.contexts[0].exit_pending);assert_eq!(c.regs[0],7);
    }
}

#[cfg(feature="v0303-browser-capacity-trial")]
#[test]
fn parent_group_exit_preserves_request_until_native_child_receipt_and_vm_retirement(){
    for (nr,mode,actual_return) in [(94,Mode::Fork,false),(94,Mode::Fork,true),
                                  (93,Mode::Fork,false),(94,Mode::Thread,true)]{
        let(mut g,mut parent)=setup();let(_,mut child)=setup();
        g.runtime.child=Some(Child{mode,released:true});
        g.receipt=Some(Receipt{terminal:None});
        parent.regs[0]=37;parent.regs[1]=0x12345678;parent.regs[8]=nr;
        let parent_request=parent.regs;let peer_before=child.regs;
        assert_eq!(g.runtime_syscall(&mut parent,0x1000,1),Some(RunState::Blocked));
        assert!(g.runtime.terminate_group && g.runtime.contexts[0].exit_pending && g.runtime.contexts[1].exit_pending);
        assert_eq!(g.runtime.exit_code,37);
        assert_eq!(child.regs,peer_before,"parent must not edit an executing peer context");
        for deadline in 2..5{
            assert_eq!(g.runtime_resume_wait(&mut parent,deadline),Some(RunState::Blocked));
            assert_eq!(parent.regs,parent_request);
            assert_eq!((g.vm.calls,g.linux.exit_calls),(0,0));
        }
        g.runtime.current=1;g.vm.batches=if mode==Mode::Fork{2}else{0};
        let first=if actual_return{
            let turn=g.runtime_complete_child(&mut child,signed_exec_trap::Return::Preempt,0x1000,5);
            assert!(turn.entered);assert_eq!(turn.code,37);turn.state
        }else{g.runtime_prepare_child(&mut child,5).unwrap()};
        assert_eq!(child.regs[8],93);assert_eq!(child.regs[0],37);
        if mode==Mode::Fork{
            assert_eq!(first,RunState::Blocked);assert_eq!(g.vm.child_calls,1);
            assert_eq!(g.runtime_prepare_child(&mut child,6),Some(RunState::Blocked));
            assert_eq!(g.vm.child_calls,2);
            assert_eq!(g.runtime_prepare_child(&mut child,7),Some(RunState::Exited));
            assert_eq!(g.vm.child_calls,3);
        }else{assert_eq!(first,RunState::Exited);assert_eq!(g.vm.child_calls,0);}
        // A child syscall return is not the native D02/root retirement receipt.
        g.runtime.current=0;
        assert_eq!(g.runtime_resume_wait(&mut parent,8),Some(RunState::Blocked));
        assert_eq!(g.linux.exit_calls,0);assert_eq!(g.vm.parent_calls,0);
        assert_eq!(parent.regs,parent_request);
        assert!(!g.runtime.contexts[1].exit_pending,"repeated parent polls must not requeue a finished child exit");
        g.receipt.as_mut().unwrap().terminal=Some((37,8));
        g.runtime.child.as_mut().unwrap().released=false;
        g.vm.batches=2;
        assert_eq!(g.runtime_resume_wait(&mut parent,9),Some(RunState::Blocked));
        assert_eq!((g.vm.parent_calls,g.linux.exit_calls),(1,0));
        assert_eq!(g.runtime_resume_wait(&mut parent,10),Some(RunState::Blocked));
        assert_eq!((g.vm.parent_calls,g.linux.exit_calls),(2,0));
        assert_eq!(g.runtime_resume_wait(&mut parent,11),Some(RunState::Exited));
        assert_eq!((g.vm.parent_calls,g.linux.exit_calls),(3,1));
        assert_eq!(parent.regs,parent_request);
    }
}

#[cfg(feature="v0303-browser-capacity-trial")]
#[test]
fn parent_thread_exit_and_unrequested_peer_return_do_not_terminate_live_peer(){
    let(mut g,mut parent)=setup();let(_,mut child)=setup();
    g.runtime.child=Some(Child{mode:Mode::Thread,released:true});
    g.receipt=Some(Receipt{terminal:None});parent.regs[8]=93;parent.regs[0]=19;
    assert_eq!(g.runtime_syscall(&mut parent,0x1000,1),Some(RunState::Blocked));
    assert!(g.runtime.parent_exited);assert!(!g.runtime.terminate_group);
    assert!(!g.runtime.contexts[1].exit_pending);
    let peer_before=child.regs;
    g.runtime.current=1;
    assert_eq!(g.runtime_prepare_child(&mut child,2),None);
    let turn=g.runtime_complete_child(&mut child,signed_exec_trap::Return::Preempt,0x1000,3);
    assert_eq!(turn.state,RunState::Runnable);assert_eq!(child.regs,peer_before);
    assert_eq!((g.vm.calls,g.linux.exit_calls),(0,0));
    g.runtime.current=0;
    assert_eq!(g.runtime_resume_wait(&mut parent,4),Some(RunState::Blocked));
    assert!(!g.runtime.contexts[1].exit_pending);assert_eq!(g.linux.exit_calls,0);
}

'''

class NativePipeContinuationTests(unittest.TestCase):
    def test_actual_pipe_continuations(self):
        self.run_continuations([], 12)

    def test_ipc_first_copy_continuations(self):
        self.run_continuations(["--cfg", 'feature="v0303-native-ipc-trial"'], 14)

    def run_continuations(self, features, count):
        with tempfile.TemporaryDirectory(prefix="cyx-native-pipe-") as directory:
            path = Path(directory) / "pipe.rs"
            binary = Path(directory) / "pipe"
            path.write_text(source())
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       *features, str(path), "-o", str(binary)], text=True,
                                      capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn(f"{count} passed", ran.stdout)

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
        records += "\n" + block(text, "mod wait_diagnostic {")
        records += "\n#[path = \"" + str(RUNTIME.with_suffix("") / "signal_restart.rs") + "\"] mod signal_restart;\nuse signal_restart::InterruptedSyscall;\n"
        methods = "\n".join(block(text, item) for item in
                            ("fn runtime_pipe_io(", "fn runtime_cancel_wait(", "fn runtime_publish_wait(", "fn runtime_complete_wait(",
                             "pub(super) fn runtime_resume_wait(", "pub(super) fn runtime_deliver_signal(",
                             "fn runtime_finish_exit(", "fn runtime_thread_exit(",
                             "pub(super) fn runtime_queue_child_exit(", "pub(super) fn runtime_syscall(",
                             "pub(super) fn runtime_child_shared(", "pub(super) fn runtime_prepare_child(",
                             "pub(super) fn runtime_complete_child("))
        harness = REAL_BACKEND_HARNESS.replace("// RECORDS", records).replace(
            "// METHODS", methods.replace("pub(super)", "pub"))
        parallel = RUNTIME.with_name("parallel.rs").read_text()
        failure = RUNTIME.parent.joinpath("parallel/child_failure.rs").read_text()
        observation = "use super::{Identity,user,cpu,now_ns};\nmod child_failure{\n" + failure + "\n}\n"
        observation += block(parallel, "fn child_failure_context(") + "\n" + block(
            parallel, "pub(super) fn observe_child_auth_failure(")
        harness = harness.replace("// CHILD_FAILURE_OBSERVATION", observation)
        with tempfile.TemporaryDirectory(prefix="cyx-native-pipe-posix-") as directory:
            path, binary = Path(directory) / "pipe.rs", Path(directory) / "pipe"
            path.write_text(harness)
            for feature in (None, "v0303-native-fork-vm-trial"):
                flags = [] if feature is None else ["--cfg", 'feature="' + feature + '"',
                    "--cfg", 'feature="v0303-browser-capacity-trial"']
                compiled = subprocess.run([rustc, "--edition=2024", "--test", str(path), *flags,
                                       "-L", "dependency=" + str(metadata[0].parent),
                                       "--extern", "cyxia_posix=" + str(libraries[0]), "-o", str(binary)],
                                      text=True, capture_output=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn("5 passed" if feature is None else "9 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

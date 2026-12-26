"""Actual wait4/wake methods retain temporary copy and futex lookup failures.

The existing wake harness includes the real Scheduler and native wake methods.
Memory probes below are explicit error/result seams; no Guest fault, physical
allocation or causal claim about a particular Actions failure is made here.
"""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block
from test_native_owner_runtime_lifecycle import RUNTIME, wake_source
from tests.host.test_native_wait_signal_mask import library


def source(runtime=None):
    runtime = RUNTIME.read_text() if runtime is None else runtime
    base = wake_source()
    if "pub enum RuntimeError {" not in base:
        base += "\n" + block(runtime, "pub(super) enum RuntimeError {", True).replace("pub(super)", "pub")
    base = base.replace(block(base, "pub fn runtime_wake("),
                        block(runtime, "pub(super) fn runtime_wake(").replace("pub(super)", "pub"))
    base = base.replace("struct Runtime{", "struct Runtime{current:usize,", 1)
    base = base.replace("runtime:Runtime{contexts:", "runtime:Runtime{current:0,contexts:", 1)
    methods = block(runtime, "fn runtime_wait4(") + "\n" + block(
        runtime, "pub(super) fn runtime_current_actor(").replace("pub(super)", "pub") + r'''
    fn runtime_validate_write(&self, _:Space, address:u64, count:usize)->Result<(),RuntimeError>{
        VALIDATIONS.with(|v|v.borrow_mut().push((address,count)));
        VALIDATE_RESULT.get()
    }
'''
    base = base.replace("impl Group{", "impl Group{\n" + methods, 1)
    base = base.replace(block(base, "fn runtime_user_write("), r'''
    fn runtime_user_write(&self, _:Space, address:u64, bytes:&[u8])->Result<(),RuntimeError>{
        COPY_ATTEMPTS.set(COPY_ATTEMPTS.get()+1);
        COPY_RESULT.get()?;
        COPIES.with(|v|v.borrow_mut().push((address,bytes.to_vec())));
        Ok(())
    }
''')
    base = base.replace(block(base, "fn runtime_futex_key("), r'''
    fn runtime_futex_key(&self, _:Space, address:u64, private:bool)->Result<FutexKey,RuntimeError>{
        LOOKUPS.with(|v|v.borrow_mut().push((address,private)));
        KEY_RESULT.get()
    }
''')
    return base + TESTS


def diagnostic_source():
    """Actual wait/retirement/delivery bodies; VM/D02 teardown is a named seam."""
    runtime = RUNTIME.read_text()
    services = RUNTIME.parent.parent.joinpath("task_services.rs").read_text()
    base = source().replace("static WORDS:[AtomicU64;32]", "pub(super) static WORDS:[AtomicU64;32]", 1)
    # Only signal disposition lookup and cleanup are seams here. Match the
    # actual process/context split so retained wait custody stays per context.
    base = base.replace("struct ContextRuntime{", "struct ContextRuntime{retained:bool,interrupted_syscall:Option<InterruptedSyscall>,", 1)
    base = base.replace("ContextRuntime{wait:", "ContextRuntime{retained:false,interrupted_syscall:None,wait:", 1)
    base = base.replace("struct Runtime{current:usize,", "struct Runtime{current:usize,exec_in_progress:Option<usize>,exit_code:u8,", 1)
    base = base.replace("runtime:Runtime{current:0,", "runtime:Runtime{current:0,exec_in_progress:None,exit_code:0,", 1)
    base = base.replace("struct Space{actor:Identity}", "struct Space{actor:Identity,asid:u16}\nimpl Space{fn root(&self)->u64{0}}", 1)
    base = base.replace("Space{actor:", "Space{asid:0,actor:")
    base = base.replace("struct Space{asid:0,actor:", "struct Space{actor:", 1)
    base = base.replace("struct Operation{lease:Lease}", "struct Operation{actor:Identity,lease:Lease}", 1)
    base = base.replace("Operation{lease:", "Operation{actor:Identity{id:0,generation:0},lease:")
    base = base.replace("impl Signals{", "impl Signals{fn next(&self,_:&())->Option<signal::Delivery>{None}", 1)
    methods = "\n".join(block(runtime, item) for item in (
        "pub(super) fn runtime_current_space(", "fn runtime_table(", "pub(super) fn runtime_resume_wait(", "fn runtime_complete_wait("))
    methods += "\n" + block(services, "pub(super) fn retire_child(")
    methods += r'''
    fn runtime_resume_exec(&mut self,_:&mut user::Context)->Option<RunState>{None}
    fn runtime_finish_exit(&mut self,_:&mut user::Context,_:u64)->RunState{panic!("unselected exit seam")}
    fn runtime_pipe_io(&mut self,_:&[u64;31],_:bool)->Result<Option<i64>,RuntimeError>{panic!("unselected pipe seam")}
    fn runtime_clone(&mut self,_:&user::Context)->Result<u64,RuntimeError>{panic!("unselected clone seam")}
    // The clone handler itself runs in the clone harness. This seam accepts
    // only the original stopped clone and the fresh continuation deadline.
    fn runtime_syscall(&mut self,c:&mut user::Context,root:u64,deadline:u64)->Option<RunState>{
        assert_eq!((c.regs[8],c.regs[0],root,deadline),(220,0x007d_0f00,0,700));
        assert_eq!(self.runtime.contexts[0].wake_result,None);
        assert_eq!(self.receipt.unwrap().terminal,Some((0,77)));
        Some(RunState::Blocked)
    }
    // VM/D02 physical cleanup is outside this observation test. The actual
    // receipt publication and Scheduler removal execute below these seams.
    fn runtime_retire_child(&mut self){self.runtime.child.as_mut().unwrap().released=false;}
    fn disconnect_child(&mut self){}
    fn runtime_child_retirement_complete(&mut self){}
    fn runtime_release_vfork_exit(&mut self){}
    fn runtime_linux_child_signal(&mut self,_:i32){}
'''
    base = base.replace("impl Group{", "impl Group{\n" + methods.replace("pub(super)", "pub"), 1)
    wrapper = block(runtime, "pub(super) fn observe_child_terminal(").replace("pub(super)", "pub")
    base += '\n#[path="' + str(RUNTIME.with_suffix("") / "signal_restart.rs") + '"] mod signal_restart;\nuse signal_restart::InterruptedSyscall;\n'
    return base + "\nmod native_runtime{use super::{Identity,wait_diagnostic};\n" + wrapper + "\n}\n" + DIAGNOSTIC_TESTS


TESTS = r'''
thread_local! {
    static COPY_RESULT:Cell<Result<(),RuntimeError>>=const{Cell::new(Ok(()))};
    static VALIDATE_RESULT:Cell<Result<(),RuntimeError>>=const{Cell::new(Ok(()))};
    static KEY_RESULT:Cell<Result<FutexKey,RuntimeError>>=const{Cell::new(Ok(FutexKey{root:1}))};
    static COPY_ATTEMPTS:Cell<usize>=const{Cell::new(0)};
    static COPIES:RefCell<Vec<(u64,Vec<u8>)>>=const{RefCell::new(Vec::new())};
    static VALIDATIONS:RefCell<Vec<(u64,usize)>>=const{RefCell::new(Vec::new())};
    static LOOKUPS:RefCell<Vec<(u64,bool)>>=const{RefCell::new(Vec::new())};
}
fn wait_group()->Group{
    COPY_RESULT.set(Ok(()));VALIDATE_RESULT.set(Ok(()));KEY_RESULT.set(Ok(FutexKey{root:1}));
    COPY_ATTEMPTS.set(0);COPIES.with(|v|v.borrow_mut().clear());
    VALIDATIONS.with(|v|v.borrow_mut().clear());LOOKUPS.with(|v|v.borrow_mut().clear());
    let mut g=setup();g.runtime.child.as_mut().unwrap().mode=Mode::Fork;g
}
fn wait_context(g:&Group,options:u64)->user::Context{
    let mut c=user::Context::empty();
    c.regs=std::array::from_fn(|i|0x1000+i as u64);
    c.regs[0]=g.child.actor.id;c.regs[1]=0x4000;c.regs[2]=options;c.regs[3]=0;c.regs[8]=260;
    c.pc=0x1234;c.sp=0x8000;c.tpidr_el0=0x9876;
    c.simd=std::array::from_fn(|i|[i as u64,!i as u64]);c.fpcr=3;c.fpsr=7;c
}
fn context_words(c:&user::Context)->Vec<u64>{
    let mut v=c.regs.to_vec();v.extend([c.pc,c.sp,c.status,c.esr,c.far,c.kind,c.tpidr_el0,c.fpcr,c.fpsr]);
    for q in c.simd{v.extend(q);}v
}
fn held_wait(g:&Group,index:usize)->Option<[u64;5]>{
    g.runtime.contexts[index].wait.map(|w|match w{
        Wait::Child{status}=>[1,status,0,0,0],
        Wait::Futex{address,key,bitset,deadline}=>[2,address,key.root,u64::from(bitset),deadline.unwrap_or(u64::MAX)],
        Wait::Pipe=>[3,0,0,0,0],
    })
}
fn completed_child(g:&mut Group,code:i32){g.receipt.as_mut().unwrap().terminal=Some((code,77));}

#[test]
fn wait_custody_signal_and_normal_exit_do_not_alias_on_immediate_or_resumed_copy(){
    for delayed in [false,true] {
        for (signal,code,word) in [(Some(11),139,11u32),(None,139,139<<8),(Some(9),125,125<<8)] {
            let mut g=wait_group();let context=wait_context(&g,0);
            if delayed {assert_eq!(g.runtime_wait4(&context.regs),Ok(None));}
            g.runtime.processes[1].exit_signal=signal;
            completed_child(&mut g,code);
            if delayed {
                COPY_RESULT.set(Err(RuntimeError::Retained));g.wake();
                assert!(!g.runtime.child.as_ref().unwrap().reaped);
                COPY_RESULT.set(Ok(()));g.wake();
                assert_eq!(g.runtime.contexts[0].wake_result,Some(g.child.actor.id as i64));
            } else {
                assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(g.child.actor.id as i64)));
            }
            assert_eq!(COPIES.with(|v|v.borrow().clone()),vec![(0x4000,word.to_le_bytes().to_vec())]);
            assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-10)));
        }
    }
}

#[test]
fn wait_custody_linux_pid_t_selectors_reap_exactly_once(){
    for selector in [u64::MAX,0xffff_ffff,0xace0_1234_ffff_ffff] {
        let mut g=wait_group();let mut context=wait_context(&g,0);
        context.regs[0]=selector;context.regs[1]=0x1_0000_4000;
        completed_child(&mut g,37);
        assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(g.child.actor.id as i64)));
        assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-10)));
        assert_eq!(COPIES.with(|v|v.borrow().clone()),vec![(0x1_0000_4000,(37i32<<8).to_le_bytes().to_vec())]);
    }
}

#[test]
fn wait_custody_linux_int_options_never_truncate_pointers_or_owner_ids(){
    let mut g=wait_group();let mut context=wait_context(&g,0x1234_5678_0000_0001);
    assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(0)));
    context.regs[0]|=0xabc0_0000_0000_0000;
    assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(0)));
    context.regs[2]|=2;
    assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-38)));
    context.regs[2]=0;context.regs[3]=1<<32;
    assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-38)));
    context.regs[3]=0;g.child.actor.id|=1<<32;
    assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-10)));
    assert_eq!(held_wait(&g,0),None);assert_eq!(COPY_ATTEMPTS.get(),0);
}

#[test]
fn wait_custody_blocked_child_copyout_retries_then_reaps_once(){
    for error in [RuntimeError::Retained,RuntimeError::Rejected(-11)]{
        let mut g=wait_group();let context=wait_context(&g,0);let words=context_words(&context);
        let parent=start(0);
        assert_eq!(g.runtime_wait4(&context.regs),Ok(None));
        let original=held_wait(&g,0);completed_child(&mut g,7);COPY_RESULT.set(Err(error));
        g.wake();assert_active(parent);
        assert_eq!(held_wait(&g,0),original);assert_eq!(g.runtime.contexts[0].wake_result,None);
        assert!(!g.runtime.child.as_ref().unwrap().reaped);
        assert!(COPIES.with(|v|v.borrow().is_empty()));
        COPY_RESULT.set(Ok(()));g.wake();assert_active(parent);
        assert_eq!(g.runtime.contexts[0].wake_result,Some(g.child.actor.id as i64));
        assert!(g.runtime.child.as_ref().unwrap().reaped);
        assert_eq!(held_wait(&g,0),None);
        let attempts=COPY_ATTEMPTS.get();
        settle(parent,RunState::Blocked);assert!(dispatch(0).is_none());
        g.wake();assert_eq!(dispatch(0).unwrap().thread,parent.thread);
        assert_eq!(COPY_ATTEMPTS.get(),attempts);
        assert_eq!(COPIES.with(|v|v.borrow().clone()),vec![(0x4000,(7i32<<8).to_le_bytes().to_vec())]);
        assert_eq!(context_words(&context),words);
    }
}

#[test]
fn wait_custody_ready_child_retries_copyout_even_with_wnohang(){
    for error in [RuntimeError::Retained,RuntimeError::Rejected(-11)]{
        for options in [0,1]{
            let mut g=wait_group();completed_child(&mut g,3);
            let context=wait_context(&g,options);let words=context_words(&context);
            COPY_RESULT.set(Err(error));
            assert_eq!(g.runtime_wait4(&context.regs),Ok(None));
            assert_eq!(held_wait(&g,0),Some([1,0x4000,0,0,0]));
            assert!(!g.runtime.child.as_ref().unwrap().reaped);
            g.wake();assert_eq!(g.runtime.contexts[0].wake_result,None);
            COPY_RESULT.set(Ok(()));g.wake();
            assert_eq!(g.runtime.contexts[0].wake_result,Some(g.child.actor.id as i64));
            assert!(g.runtime.child.as_ref().unwrap().reaped);
            assert_eq!(COPIES.with(|v|v.borrow().clone()),vec![(0x4000,(3i32<<8).to_le_bytes().to_vec())]);
            assert_eq!(context_words(&context),words);
        }
    }
}

#[test]
fn wait_custody_validation_busy_retains_original_wait_without_an_errno(){
    for error in [RuntimeError::Retained,RuntimeError::Rejected(-11)]{
        let mut g=wait_group();let context=wait_context(&g,0);
        VALIDATE_RESULT.set(Err(error));
        assert_eq!(g.runtime_wait4(&context.regs),Ok(None));
        assert_eq!(held_wait(&g,0),Some([1,0x4000,0,0,0]));
        assert_eq!(g.runtime.contexts[0].wake_result,None);
        VALIDATE_RESULT.set(Ok(()));g.wake();
        assert_eq!(COPY_ATTEMPTS.get(),0);assert_eq!(g.runtime.contexts[0].wake_result,None);
        completed_child(&mut g,0);g.wake();
        assert_eq!(g.runtime.contexts[0].wake_result,Some(g.child.actor.id as i64));
        assert_eq!(COPIES.with(|v|v.borrow().clone()),vec![(0x4000,vec![0;4])]);
    }
}

#[test]
fn wait_custody_permanent_child_copyout_is_fault_without_reaping(){
    for errno in [-14,-13,-116]{
        let mut g=wait_group();let context=wait_context(&g,0);
        assert_eq!(g.runtime_wait4(&context.regs),Ok(None));completed_child(&mut g,9);
        COPY_RESULT.set(Err(RuntimeError::Rejected(errno)));g.wake();
        assert_eq!(g.runtime.contexts[0].wake_result,Some(-14));assert_eq!(held_wait(&g,0),None);
        assert!(!g.runtime.child.as_ref().unwrap().reaped);
        assert!(COPIES.with(|v|v.borrow().is_empty()));
        assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(errno)));
        assert!(!g.runtime.child.as_ref().unwrap().reaped);
    }
    let mut g=wait_group();let context=wait_context(&g,0);
    VALIDATE_RESULT.set(Err(RuntimeError::Rejected(-14)));
    assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-14)));
    assert_eq!(held_wait(&g,0),None);
}

#[test]
fn wait_custody_wnohang_no_terminal_never_waits_or_copies(){
    let mut g=wait_group();let context=wait_context(&g,1);
    COPY_RESULT.set(Err(RuntimeError::Retained));VALIDATE_RESULT.set(Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(0)));
    assert_eq!(held_wait(&g,0),None);assert_eq!(COPY_ATTEMPTS.get(),0);
    assert!(VALIDATIONS.with(|v|v.borrow().is_empty()));
    assert!(!g.runtime.child.as_ref().unwrap().reaped);
}

#[test]
fn wait_custody_futex_lookup_transient_preserves_key_and_expired_deadline(){
    for error in [RuntimeError::Retained,RuntimeError::Rejected(-11)]{
        for index in 0..2{
            let mut g=wait_group();
            g.runtime.contexts[index].wait=Some(Wait::Futex{address:0x9000,key:FutexKey{root:1},bitset:0xa5,deadline:Some(1)});
            let original=held_wait(&g,index);KEY_RESULT.set(Err(error));g.wake();
            assert_eq!(held_wait(&g,index),original);assert_eq!(g.runtime.contexts[index].wake_result,None);
            KEY_RESULT.set(Ok(FutexKey{root:1}));g.wake();
            assert_eq!(held_wait(&g,index),None);assert_eq!(g.runtime.contexts[index].wake_result,Some(-110));
            assert_eq!(LOOKUPS.with(|v|v.borrow().clone()),vec![(0x9000,true);2]);
        }
    }
}

#[test]
fn wait_custody_futex_changed_or_denied_key_is_a_real_fault(){
    for result in [Ok(FutexKey{root:2}),Err(RuntimeError::Rejected(-14)),
                   Err(RuntimeError::Rejected(-13)),Err(RuntimeError::Rejected(-116))]{
        let mut g=wait_group();
        g.runtime.contexts[0].wait=Some(Wait::Futex{address:0x9000,key:FutexKey{root:1},bitset:0xa5,deadline:Some(1)});
        KEY_RESULT.set(result);g.wake();
        assert_eq!(g.runtime.contexts[0].wake_result,Some(-14));assert_eq!(held_wait(&g,0),None);
    }
}
'''


DIAGNOSTIC_TESTS = r'''
use std::ptr::addr_of_mut;
mod signal{pub enum Delivery{Handler{},Terminate(u32)}}
fn continuation_count(_:usize){}
fn poll_later(){panic!("unexpected retirement deferral")}
struct Control;
static mut D02:Control=Control;
mod d02 {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub enum State { Created(super::Identity) }
}
thread_local! {
    static DENY_EXIT:Cell<bool>=const{Cell::new(false)};
}
impl Control{
    fn query(&self,caller:Identity,id:u64)->Result<d02::State,Error>{
        if (caller.id,caller.generation,id)!=(actor_key(0).id,7,9) {return Err(Error::Stale);}
        Ok(d02::State::Created(Identity{id:actor_key(1).id,generation:7}))
    }
    fn exited(&mut self,actor:Identity,_:u64,complete:impl FnOnce()->Result<(),Error>)->Result<(),Error>{
        // A physical stop may be observed before logical publication.
        let row=wait_words();assert_eq!((row[6],row[7]),(actor.id,actor.generation));
        assert_ne!(row[3]&1,0);complete()?;
        if DENY_EXIT.get(){Err(Error::Stale)}else{Ok(())}
    }
}
fn wait_words()->[u64;32]{std::array::from_fn(|i|wait_diagnostic::WORDS[i].load(std::sync::atomic::Ordering::Acquire))}
fn observed_group()->Group{
    DENY_EXIT.set(false);
    for word in &wait_diagnostic::WORDS{word.store(0,std::sync::atomic::Ordering::Relaxed);}
    wait_group()
}

#[test]
fn wait_observation_clone_retry_with_old_terminal_wakes_only_the_settled_parent(){
    let mut g=setup();let parent=start(0);
    let mut context=wait_context(&g,0);context.regs[8]=220;context.regs[0]=0x007d_0f00;
    let saved=context_words(&context);
    g.runtime.child.as_mut().unwrap().released=false;
    completed_child(&mut g,0);
    with_scheduler(|s|s.remove(g.child_key()).unwrap());
    g.runtime.contexts[0].wake_result=Some(i64::MIN);
    g.wake();assert_active(parent);
    settle(parent,RunState::Blocked);assert!(dispatch(0).is_none());
    LOCK.set(false);g.wake();assert!(dispatch(0).is_none());
    LOCK.set(true);g.wake();assert_eq!(dispatch(0).unwrap().thread,parent.thread);
    assert!(dispatch(1).is_none());
    assert_eq!(g.runtime_resume_wait(&mut context,700),Some(RunState::Blocked));
    assert_eq!(context_words(&context),saved);
    assert_eq!(g.runtime_resume_wait(&mut context,701),None);
}

#[test]
fn wait_observation_terminal_is_published_by_actual_retire_child(){
    let mut g=observed_group();assert_eq!(wait_words(),[0;32]);
    let child=start(1);settle(child,RunState::Exited);g.retire_child(-116);
    let row=wait_words();assert_eq!(wait_diagnostic::METADATA_BYTES,256);
    assert_eq!(row[0],0x4359585741495431);assert_eq!(row[1],1);
    assert_eq!(row[2],row[31]);assert_eq!(row[2]%2,0);assert_eq!(row[3],1);
    assert_eq!((row[4],row[6],row[7],row[8] as i64,row[9]),(6,g.child.actor.id,7,-116,now_ns()));
    assert_eq!(g.receipt.unwrap().terminal,Some((-116,now_ns())));
    NOW.set(now_ns()+15);
    g.retire_child(-116);
    assert_eq!(wait_words(),row);
    assert_eq!(g.receipt.unwrap().terminal,Some((-116,row[9])));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||g.retire_child(0))).is_err());
    assert_eq!(g.receipt.unwrap().terminal,Some((-116,row[9])));
}

#[test]
fn wait_observation_rejects_wrong_creation_or_failed_d02_exit_before_logical_delivery(){
    for case in 0..5 {
        let mut g=observed_group();
        let child=start(1);
        if case!=4 {settle(child,RunState::Exited);}
        match case {
            0=>g.receipt.as_mut().unwrap().request_id+=1,
            1=>g.child.actor.generation+=1,
            2=>DENY_EXIT.set(true),
            3=>g.grant.0+=1,
            _=>{},
        }
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||g.retire_child(7))).is_err());
        assert_eq!(g.receipt.unwrap().terminal,None);
        assert_eq!(with_scheduler(|s|s.thread_affinity(child.thread)).is_ok(),case!=2);
        assert_eq!(g.runtime.child.as_ref().unwrap().released,case!=2);
        if case==4 {assert_active(child);}
    }
}

#[test]
fn wait_observation_immediate_value_pending_and_errno_keep_distinct_kinds(){
    let mut g=observed_group();let mut context=wait_context(&g,1);
    assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(0)));
    let row=wait_words();assert_eq!((row[17],row[18]),(1,0));assert_eq!(row[3],6);
    assert_eq!((row[10],row[11],row[12],row[13]),(g.owner.actor.id,7,g.child.actor.id,7));
    assert_eq!((row[14],row[15],row[16]),(g.child.actor.id,0x4000,1));
    context.regs[2]=2;assert_eq!(g.runtime_wait4(&context.regs),Err(RuntimeError::Rejected(-38)));
    let row=wait_words();assert_eq!((row[17],row[18] as i64),(3,-38));assert_eq!(row[5],2);
    context.regs[2]=0;VALIDATE_RESULT.set(Err(RuntimeError::Retained));
    assert_eq!(g.runtime_wait4(&context.regs),Ok(None));
    let row=wait_words();assert_eq!((row[17],row[19],row[20],row[21]),(2,1,3,0));
    assert_eq!(&row[27..31],&[0;4]);assert_eq!(row[3],14);
}

#[test]
fn wait_observation_retried_copy_has_one_actual_context_delivery(){
    let mut g=observed_group();let mut context=wait_context(&g,0);
    let mut expected=context_words(&context);assert_eq!(g.runtime_wait4(&context.regs),Ok(None));
    g.retire_child(7);
    COPY_RESULT.set(Err(RuntimeError::Retained));g.wake();
    assert_eq!((wait_words()[20],wait_words()[29]),(3,1));assert_eq!(wait_words()[3]&48,0);
    COPY_RESULT.set(Err(RuntimeError::Rejected(-11)));g.wake();
    assert_eq!((wait_words()[20],wait_words()[21] as i64,wait_words()[28]),(2,-11,1));
    COPY_RESULT.set(Ok(()));g.wake();
    assert_eq!(context_words(&context),expected);
    assert_eq!((wait_words()[22],wait_words()[3]&48),(g.child.actor.id,16));
    assert_eq!(g.runtime_resume_wait(&mut context,100),Some(RunState::Runnable));
    expected[0]=g.child.actor.id;assert_eq!(context_words(&context),expected);
    let row=wait_words();assert_eq!(row[3],63);assert_eq!(row[4],5);
    assert_eq!((row[23],row[24],row[25],row[26]),(g.child.actor.id,g.owner.actor.id,7,0x4000));
    assert_eq!(&row[27..31],&[1,1,1,0]);assert_eq!(row[8],7);
    println!("WAIT_DIAGNOSTIC_SUCCESS={:?}",row);
    assert_eq!(COPIES.with(|v|v.borrow().clone()),vec![(0x4000,(7i32<<8).to_le_bytes().to_vec())]);
    assert_eq!(g.runtime_resume_wait(&mut context,100),None);assert_eq!(wait_words(),row);
}

#[test]
fn wait_observation_copy_errno_does_not_replace_child_terminal_code(){
    let mut g=observed_group();let mut context=wait_context(&g,0);
    assert_eq!(g.runtime_wait4(&context.regs),Ok(None));g.retire_child(139);
    COPY_RESULT.set(Err(RuntimeError::Rejected(-13)));g.wake();
    assert_eq!(g.runtime_resume_wait(&mut context,100),Some(RunState::Runnable));
    let row=wait_words();assert_eq!(row[8],139);assert_eq!(row[20],4);
    assert_eq!((row[21] as i64,row[22] as i64,row[23] as i64),(-13,-14,-14));
    assert_eq!(&row[27..31],&[0,0,0,1]);assert!(!g.runtime.child.as_ref().unwrap().reaped);
    assert_eq!(context.regs[0] as i64,-14);assert_eq!(context.regs[1],0x4000);
    println!("WAIT_DIAGNOSTIC_FAULT={:?}",row);
}

#[test]
fn wait_observation_new_wait_keeps_terminal_identity_but_clears_old_delivery(){
    let mut g=observed_group();let context=wait_context(&g,0);
    assert_eq!(g.runtime_wait4(&context.regs),Ok(None));g.retire_child(0);
    wait_diagnostic::wake_result(g.child.actor.id as i64);
    wait_diagnostic::delivered(g.owner.actor,0x4000,g.child.actor.id as i64);
    let mut child=g.child.actor;child.generation+=1;
    wait_diagnostic::begin(g.owner.actor,child,&context.regs);
    let row=wait_words();assert_eq!(row[3],3);assert_eq!(row[5],2);
    assert_eq!((row[7],row[13]),(7,8));assert_eq!(&row[17..31],&[0;14]);
}

#[test]
fn wait_observation_non_wait4_delivery_does_not_relabel_an_earlier_wait(){
    let mut g=observed_group();let mut context=wait_context(&g,1);
    assert_eq!(g.runtime_wait4(&context.regs),Ok(Some(0)));let before=wait_words();
    context.regs[8]=98;g.runtime.contexts[0].wake_result=Some(-110);
    assert_eq!(g.runtime_resume_wait(&mut context,100),Some(RunState::Runnable));
    assert_eq!(context.regs[0] as i64,-110);assert_eq!(wait_words(),before);
}
'''


class NativeOwnerWaitCustodyTests(unittest.TestCase):
    def test_actual_wait4_and_wake_keep_temporary_failures(self):
        with tempfile.TemporaryDirectory(prefix="cyx-wait-custody-") as directory:
            path, binary = Path(directory) / "wait.rs", Path(directory) / "wait"
            path.write_text(source())
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       str(path), "-o", str(binary),
                                       "--cfg", 'feature="v0303-native-owner-trial"',
                                       "--cfg", "cyxia_linux_process", "--cfg", 'feature="v0303-linux-process-trial"'],
                                      text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "wait_custody_", "--test-threads=1"],
                                 text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("10 passed", ran.stdout)

    def test_actual_terminal_wait_and_resume_observations(self):
        runtime = RUNTIME.read_text()
        metadata = next(line for line in runtime.splitlines() if line.startswith("pub(super) const METADATA_BYTES:"))
        self.assertIn("wait_diagnostic::METADATA_BYTES", metadata)
        libraries = library()
        dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
        with tempfile.TemporaryDirectory(prefix="cyx-wait-observation-") as directory:
            path, binary = Path(directory) / "wait.rs", Path(directory) / "wait"
            path.write_text(diagnostic_source())
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       "--extern", "cyxia_posix=" + str(libraries), "-L", "dependency=" + str(dependencies),
                                       str(path), "-o", str(binary),
                                       "--cfg", 'feature="v0303-native-owner-trial"',
                                       "--cfg", "cyxia_linux_process", "--cfg", 'feature="v0303-linux-process-trial"'],
                                      text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "wait_observation_", "--test-threads=1", "--nocapture"],
                                 text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("8 passed", ran.stdout)
            sys.path.insert(0, str(ROOT / "tools"))
            from native_owner_native_ci import decode_wait_diagnostic
            rows = dict(re.findall(r"WAIT_DIAGNOSTIC_(SUCCESS|FAULT)=(\[[^\n]+\])", ran.stdout))
            self.assertEqual(set(rows), {"SUCCESS", "FAULT"})
            decoded = {key: decode_wait_diagnostic(struct.pack("<32Q", *json.loads(value)))
                       for key, value in rows.items()}
            self.assertEqual(decoded["SUCCESS"]["copyout_counts"],
                             dict(completed=1, retry_linux_errno=1, retained=1, permanent_linux_errno=0))
            self.assertEqual(decoded["SUCCESS"]["delivery"]["value"], 288)
            self.assertEqual(decoded["FAULT"]["child_terminal"]["code"], 139)
            self.assertEqual(decoded["FAULT"]["last_status_probe"]["errno"], -13)
            self.assertEqual(decoded["FAULT"]["delivery"]["value"], -14)
            for row in decoded.values():
                self.assertTrue(row["terminal_matches_wait_child"])
                self.assertTrue(row["delivery_matches_wait_request"])
                self.assertFalse(row["authoritative"])


if __name__ == "__main__":
    unittest.main()

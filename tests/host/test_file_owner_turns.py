"""Exercise production FILE owner turns and D01 accounting.

EL0 entry, syscall inputs, handlers and clocks are host seams. The real owner
decides whether to resume on the original dispatch and when to block. These
checks do not measure native execution time.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import block, declaration
from tests.host.test_native_arena_recovery import scheduler_source

ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business"


def source_program():
    owner = (BUSINESS / "file_owner.rs").read_text()
    drive = block(owner, "pub(super) fn drive(")
    worker = BUSINESS.with_suffix(".rs").read_text()
    return (HARNESS.replace("// SCHEDULER", scheduler_source())
            .replace("ACTUAL_SLOTS", json.dumps(str(BUSINESS / "unified_slots.rs")))
            .replace("// RECORD", block(worker, "fn business_record("))
            .replace("// SLICE", declaration(worker, "MAX_SLICE_NS"))
            .replace("// MARGIN", declaration(owner, "EXIT_MARGIN_NS"))
            .replace("// DRIVE", drive)
            .replace("// SYSCALL", block(owner, "fn syscall(&mut self, epoch:"))
            .replace("// GRANT", '#[cfg(feature = "v0303-dynamic-runtime-trial")] (7, &dispatch),'
                     if "dispatch" in drive else ""))


class FileOwnerTurnTests(unittest.TestCase):
    def test_production_turn(self):
        with tempfile.TemporaryDirectory(prefix="cyx-file-owner-") as tmp:
            source = Path(tmp) / "owner.rs"
            source.write_text(source_program())
            for dynamic in (False, True):
                with self.subTest(dynamic=dynamic):
                    binary = Path(tmp) / ("dynamic" if dynamic else "ordinary")
                    features = ["--cfg", 'feature="v0303-dynamic-runtime-trial"'] if dynamic else []
                    built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                        "-O", "--test", "--cfg", "cyxia_file_read_client", *features,
                        str(source), "-o", str(binary)], text=True, capture_output=True, timeout=60)
                    self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                    ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                         text=True, capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    print(ran.stdout)


HARNESS = r'''
#![allow(dead_code)]
#[path = ACTUAL_SLOTS]
mod unified_slots;
// RECORD
// SCHEDULER
use domains::{Error, ObjectKey, tasks::{Dispatch, Scheduler, CpuLayout, ThreadSpec, RunState}};
use std::cell::{Cell,RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64,Ordering};
const WINDOW_NS:u64 = 100_000_000;
// SLICE
const BUSINESS_FAULT:u64 = 1;
fn fatal(_:u64)->! { panic!("fatal") }
fn file_owner_active(_:u64)->bool { true }
fn is_live_epoch(_:u64)->bool { OPEN.get() }
mod recovery {
    pub fn record_business_failure(_:super::ObjectKey,_:u64,_:u64)->Result<(),()>{Ok(())}
}
thread_local! {
    static OPEN:Cell<bool> = const { Cell::new(true) };
    static PMU:Cell<u64> = const { Cell::new(7) };
    static WALL:Cell<u64> = const { Cell::new(0) };
    static CALLS:RefCell<VecDeque<Event>> = const { RefCell::new(VecDeque::new()) };
    static PAID:Cell<usize> = const { Cell::new(0) };
    static SLEEP:Cell<Option<u64>> = const { Cell::new(None) };
}
mod timer {
    use super::*;
    pub fn cpu_ticks()->u64 { PMU.get() }
    pub fn cpu_elapsed_ns(start:u64)->u64 { PMU.get()-start }
    pub fn ticks()->u64 { WALL.get() }
    pub fn frequency()->u64 { 62_500_000 }
}
#[derive(Clone, Copy)]
enum Event { Ack, Receive, BadAck, Auth, Yield, Timer, DecodeError, Close, Busy, Slow, Delay, Clock, Sleep }
mod signed_exec_trap {
    pub type Execution=();
    pub enum Return { Timer,Yield,Emulated,Syscall,TerminateTask,FailStop }
}
struct Returned { event:signed_exec_trap::Return }
#[derive(Default)] struct Context { regs:[u64;31], esr:u64, far:u64 }
#[derive(Clone,Copy)] struct Root;
impl Root {
    fn bound_to(self,_:(),_:ObjectKey,_:usize,_:u8)->bool { true }
    fn address(self)->u64 { 4096 }
}
fn backing(){}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Syscall {Exit,Yield,Sleep,Clock,ServiceCall,IpcRecv,Other}
struct Call {operation:Syscall,args:[u64;6]}
fn preflight_errno(_:())->i64 {-1}
fn decode_aarch64_authorized_svc_v3(_:u16,_:u64,regs:&[u64;31],permits:impl FnOnce(Syscall,u64)->bool)
    -> Result<Call,()> {
    let operation = match regs[8] {
        0x31=>Syscall::IpcRecv, 0x50=>Syscall::ServiceCall, 2=>Syscall::Yield,
        3=>Syscall::Sleep,4=>Syscall::Clock,_=>Syscall::Other,
    };
    if !permits(operation,regs[0]) { return Err(()); }
    Ok(Call {operation,args:regs[..6].try_into().unwrap()})
}
fn lifecycle_call(_: &mut Context, sleep:&mut Option<u64>, call:Call)->RunState {
    if call.operation==Syscall::Sleep { *sleep=Some(40); RunState::Blocked }
    else { RunState::Runnable }
}
fn enter(record:usize,context:&mut Context,_:Root,_:(),deadline:u64)->Option<Returned>{
    assert_eq!(unified_slots::slot_of(record), Some(3));
    use signed_exec_trap::Return;
    let op=CALLS.with_borrow_mut(|queue|queue.pop_front().expect("unexpected extra EL0 entry"));
    // A resumed ACK still uses the earlier absolute stop, never a fresh timer.
    assert_eq!(deadline, if cfg!(feature="v0303-dynamic-runtime-trial") { 46_875 } else { 92_000 });
    PAID.set(PAID.get()+1);
    context.regs=[0;31];
    PMU.set(PMU.get()+if matches!(op,Event::Slow){1_100_000}else{80_000});
    context.regs[0]=10;
    context.regs[8]=0x31;
    context.regs[4]=2;
    match op {
        Event::Busy=>return None,
        Event::Timer=>return Some(Returned{event:Return::Timer}),
        Event::Ack => WALL.set(WALL.get()+1_000),
        Event::Slow=>(),
        Event::Receive=>context.regs[4]=1,
        Event::BadAck=>context.regs[5]=9,
        Event::Auth=>context.regs[8]=0x50,
        Event::Close=>OPEN.set(false),
        Event::Delay=>WALL.set(deadline-31_249),
        Event::DecodeError=>context.regs[0]=8,
        Event::Yield=>context.regs[8]=2,
        Event::Clock=>context.regs[8]=4,
        Event::Sleep=>context.regs[8]=3,
    }
    Some(Returned{event:Return::Syscall})
}
mod owner {
    use super::*;
    const CPU:usize=3;
    const ASID:u8=181;
    const ABI_VERSION:u16=3;
    // MARGIN
    static LIVE:AtomicU64=AtomicU64::new(1);
    static EVIDENCE:[AtomicU64;9]=[const{AtomicU64::new(0)};9];
    struct Owner { actor:ObjectKey,tables:Root,selector:u64,context:Context,sleeping_until:Option<u64> }
    impl Owner {
        fn stack(&self) {}
        fn file_auth(&self,_:u64,_:[u64;6])->Result<(),i64>{Ok(())}
        // SYSCALL
    }
    mod client_read {
        pub fn work_selector(_:u64)->Result<u64,()>{Ok(10)}
        pub fn receive(_:u64,_:(),args:[u64;6])->Result<i64,i64>{
            if args[5]==9 {Err(-5)}else{Ok(if args[4]==1 {376}else{0})}
        }
        pub fn meter_auth(_:u64,_:u64){}
        pub fn meter_work(_:u64){}
    }
    fn with_owner<T>(_:usize,_:u64,run:impl FnOnce(&mut Owner)->T)->Option<T>{
        let mut owner=Owner{actor:key(),tables:Root,selector:10,context:Context::default(),sleeping_until:None};
        let value=run(&mut owner);
        SLEEP.set(owner.sleeping_until);
        Some(value)
    }
    // DRIVE
}
fn key()->ObjectKey { ObjectKey{id:12,generation:1} }
fn layout()->CpuLayout { CpuLayout{business_mask:14,healthy_mask:15,generation:1} }
fn fresh()->Scheduler {
    let mut s=Scheduler::new();
    s.register_group(key()).unwrap();
    s.admit(ThreadSpec{key:key(),group:key(),cpu:3,allowed_mask:8,minimum_ns:0,
        budget_ns:12_000_000},layout(),1).unwrap();
    s
}
fn run(dispatch:Dispatch,events:&[Event])->(RunState,bool) {
    CALLS.with_borrow_mut(|v|*v=events.iter().copied().collect());
    PAID.set(0);
    PMU.set(7+4_875);
    WALL.set(0);
    OPEN.set(true);
    SLEEP.set(None);
    owner::drive(3,1,(),92_000,
        // GRANT
    )
}
#[test]
#[cfg(feature="v0303-dynamic-runtime-trial")]
fn earlier_caller_deadline_still_refuses_entry() {
    let d=fresh().dispatch(3,layout(),1,MAX_SLICE_NS).unwrap().unwrap();
    PMU.set(7+4_875);
    WALL.set(0);
    PAID.set(0);
    CALLS.with_borrow_mut(|queue|queue.clear());
    // The caller has less than the original 500 us exit margin.
    assert_eq!(owner::drive(3,1,(),31_249,(7,&d)), (RunState::Runnable,false));
    assert_eq!(PAID.get(),0);
}
#[test]
fn grant_reused_at_most_once_after_successful_ack_or_clock() {
    use Event::*;
    let d=fresh().dispatch(3,layout(),1,MAX_SLICE_NS).unwrap().unwrap();
    let dynamic=cfg!(feature="v0303-dynamic-runtime-trial");
    for first in [Ack,Clock] {
        let state=run(d,&[first,Ack,Receive]);
        assert_eq!(state,(RunState::Runnable,true));
        assert_eq!(PAID.get(),1+usize::from(dynamic));
        assert_eq!(timer::cpu_elapsed_ns(7),4_875 + PAID.get() as u64 * 80_000);
    }
    for first in [BadAck,Auth,Receive,Yield,Timer,DecodeError,Close,Slow,Delay] {
        assert_eq!(run(d,&[first,Receive]),(RunState::Runnable,true));
        assert_eq!(PAID.get(),1);
        assert_eq!(SLEEP.get(),None);
    }
    assert_eq!(run(d,&[Ack,Busy]),(RunState::Runnable,true));
    assert_eq!(run(d,&[Busy]),(RunState::Runnable,false));
    assert_eq!(run(d,&[Clock,Sleep]),(if dynamic {RunState::Blocked} else {RunState::Runnable},true));
}
#[test]
fn repeated_work_ack_and_receive_retain_every_trap_and_settle_once_per_grant() {
    use Event::*;
    let mut s=fresh();
    let mut stream=VecDeque::new();
    for _ in 0..15_013 {stream.extend([Receive, Auth, Auth, Ack]);}
    let mut paid=0;
    let mut now=1;
    let mut trapped=0;
    while !stream.is_empty() {
        let Some(d)=s.dispatch(3,layout(),now,MAX_SLICE_NS).unwrap() else {
            now=(now/WINDOW_NS+1)*WINDOW_NS;
            continue
        };
        // Compare the same sequence of full grants. The short-amount
        // settlement case below separately exercises the window tail.
        if d.reserved_ns<MAX_SLICE_NS {
            s.cancel_unstarted(d,now).unwrap();
            now=(now/WINDOW_NS+1)*WINDOW_NS;
            continue;
        }
        let mut next:Vec<_>=stream.iter().take(2).copied().collect();
        if next.len()==1 {next.push(Timer);}
        let (state,ran)=run(d,&next);
        let elapsed=timer::cpu_elapsed_ns(7);
        assert!(ran && state == RunState::Runnable);
        now+=elapsed;
        s.settle_dispatch(d,elapsed,state,now,ran).unwrap();
        paid+=1;
        let n=PAID.get().min(stream.len());
        trapped+=n;
        stream.drain(..n);
    }
    assert_eq!(trapped,60_052);
    assert_eq!(paid,if cfg!(feature="v0303-dynamic-runtime-trial"){45_040}else{60_052});
    assert_eq!(s.quarantine_mask(),0);
}
#[test]
#[cfg(feature="v0303-dynamic-runtime-trial")]
fn observed_window_965_short_credit_waits_for_refill_and_does_not_hide_overrun() {
    let start=965*WINDOW_NS;
    for overrun in [false,true] {
        let mut s=fresh();
        for i in 0..6 {
            let d=s.dispatch(3,layout(),start+i*2_000_000,MAX_SLICE_NS).unwrap().unwrap();
            s.complete(d,if i==5 {1_459_253}else{2_000_000},RunState::Runnable,
                       start+(i+1)*2_000_000).unwrap();
        }
        let at=start+60_292_992;
        let d=s.dispatch(3,layout(),at,MAX_SLICE_NS).unwrap().unwrap();
        assert_eq!(d.reserved_ns,540_747);
        let (state,ran)=run(d,&[Event::Receive]);
        assert_eq!((state,ran,PAID.get()),(RunState::Blocked,false,0));
        assert_eq!(SLEEP.get(),Some(start+WINDOW_NS));
        if overrun {
            assert_eq!(s.settle_dispatch(d,542_459,state,at+643_008,ran),Err(Error::Budget));
            assert_eq!(s.quarantine_mask(),8);
        } else {
            s.settle_dispatch(d,timer::cpu_elapsed_ns(7),state,at+5_000,ran).unwrap();
            assert!(s.dispatch(3,layout(),at+10_000,MAX_SLICE_NS).unwrap().is_none());
            s.set_runnable(key(),true,start+WINDOW_NS).unwrap();
            let renewed=s.dispatch(3,layout(),start+WINDOW_NS,MAX_SLICE_NS).unwrap().unwrap();
            assert_eq!(renewed.reserved_ns,MAX_SLICE_NS);
            assert_eq!(run(renewed,&[Event::Receive]),(RunState::Runnable,true));
        }
    }
}
'''

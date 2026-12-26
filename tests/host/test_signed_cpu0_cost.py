"""Extract the signed foreground fast paths and stress their ownership boundaries."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

PROD = Path(__file__).resolve().parents[2] / 'kernel/src/arch/aarch64/production'


def block(text, signature):
    begin = text.index(signature)
    pos = text.index('{', begin) + 1
    depth = 1
    while depth:
        depth += (text[pos] == '{') - (text[pos] == '}')
        pos += 1
    return text[begin:pos]


def run(code, *args):
    with tempfile.TemporaryDirectory(prefix='cyx-foreground-') as folder:
        exe = Path(folder) / 'run'
        subprocess.run([os.environ.get('RUSTC', 'rustc'), '--edition=2024', *args, '-o', exe, '-'],
                       input=code, text=True, check=True, timeout=60)
        subprocess.run([exe], check=True, timeout=30)


class ForegroundCost(unittest.TestCase):
    def test_role_stage_uses_only_immutable_embedded_catalog(self):
        text = (PROD / 'role_loader.rs').read_text()
        stage = block(text, 'fn stage_image(')
        load = block(text, 'pub(super) fn load_role_with_identity(')
        self.assertIn("bytes: &'static [u8]", block(text, 'struct BootPackage {'))
        self.assertIn('bytes: pkg.bytes,', stage)
        self.assertNotIn('COPY_BUFFER', load)
        self.assertLess(load.index('PACKAGE_LOAD.acquire()'), load.index('stage_image('))
        self.assertLess(stage.index('VerifiedRolePackage::verify_checkpointed'), stage.index('verified.stage('))

    def test_only_real_gate_ownership_conflicts_force_the_mailbox(self):
        # Advance one unrelated reservation at the gate linearization point.
        # The old compare-exchange rejected the stopped CPU in this case.
        claim = block((PROD / 'signed_business.rs').read_text(), 'fn try_claim_settlement_scheduler(')
        run(r'''
use std::sync::atomic::{AtomicU16, Ordering};
struct Gate;
const SCHEDULER_HELD:u16=1;
static SCHEDULER_GATE:Gate=Gate;
static WORD:AtomicU16=AtomicU16::new(0);
static CHANGE:AtomicU16=AtomicU16::new(0);
#[allow(dead_code)]
impl Gate {
    fn load(&self, order:Ordering)->u16 { WORD.load(order) }
    fn change(&self) { WORD.fetch_xor(CHANGE.swap(0,Ordering::Relaxed), Ordering::AcqRel); }
    fn compare_exchange(&self,a:u16,b:u16,c:Ordering,d:Ordering)->Result<u16,u16>{
        self.change(); WORD.compare_exchange(a,b,c,d)
    }
    fn fetch_or(&self,mask:u16,order:Ordering)->u16 {self.change(); WORD.fetch_or(mask,order)}
}
''' + claim + r'''
fn main() {
    for before in (0..32).step_by(2) {
        for change in 0..32 {
            WORD.store(before,Ordering::Release);
            CHANGE.store(change,Ordering::Release);
            assert_eq!(try_claim_settlement_scheduler(),change & 1 == 0);
            assert_eq!(WORD.load(Ordering::Acquire),(before^change)|1);
            assert!(!try_claim_settlement_scheduler());
        }
    }
}''')

    def test_stopped_ipc_rechecks_ownership_and_keeps_post_svc_pc(self):
        text = (PROD / 'signed_resident.rs').read_text()
        raw = (PROD / 'signed_syscalls.rs').read_text()
        quantum = block(text, 'fn run_quantum(')
        self.assertLess(quantum.index('registered_role_binding('), quantum.index('.take_ipc('))
        self.assertLess(quantum.index('.take_ipc('), quantum.index('claim_role_entry('))
        self.assertIn('trap_limit - 1', quantum)
        self.assertIn('task.stopped_ipc = signed_syscalls::IpcRetry::default();',
                      block(text, 'fn recover_role_step('))
        program = r'''
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error { Stale }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Syscall { IpcSend, IpcRecv, ServiceCall }
type Identity=(u64,u64);
''' + '#[derive(Default)]\n' + block(raw, 'struct IpcRetry {') + block(
            raw, 'impl IpcRetry {').replace('pub(super) ', '') + r'''
fn main() {
    for (op,n) in [(Syscall::IpcSend,48),(Syscall::IpcRecv,49)] {
        let mut t=IpcRetry::default();
        let actor=(3,2);
        let mut pc=4096;
        assert_eq!(t.take_ipc(actor,11,n),Ok(false));
        assert!(t.retain_ipc(actor,11,Syscall::ServiceCall,n,&mut pc).is_err());
        assert!(t.retain_ipc(actor,11,op,n,&mut 0).is_err());
        t.retain_ipc(actor,11,op,n,&mut pc).unwrap();
        if cfg!(feature="v040-ipc-wait-bridge-trial") {
            assert!(t.retain_ipc(actor,11,op,n,&mut pc).is_err());
            assert!(t.take_ipc((3,3),11,n).is_err());
            assert!(t.take_ipc(actor,12,n).is_err());
            assert!(t.take_ipc(actor,11,4).is_err());
            assert_eq!(t.take_ipc(actor,11,n),Ok(true));
            assert_eq!(t.take_ipc(actor,11,n),Ok(false));
            t.retain_ipc(actor,11,op,n,&mut pc).unwrap();
            assert_eq!(pc,4096);
        } else {
            assert_eq!(pc,4092);
            assert_eq!(core::mem::size_of_val(&t),0);
            assert_eq!(t.take_ipc(actor,11,n),Ok(false));
        }
    }
}'''
        run(program, '--cfg', 'feature="v040-ipc-wait-bridge-trial"')
        run(program)

    def test_actual_syscall_rechecks_parked_calls_and_skips_clock_attachment(self):
        resident = (PROD / 'signed_resident.rs').read_text()
        raw = (PROD / 'signed_syscalls.rs').read_text()
        # Exercise the actual Task::syscall and IpcRetry with controllable
        # registry, ABI decoder and object-owner responses. The real object
        # and endpoint checks run in test_signed_wait_observation.
        program = r'''
#![allow(dead_code)]
use std::cell::Cell;
#[derive(Debug)]
enum Error { Stale, Denied }
type Identity = (u64,u64);
struct NativeRole {actor:Identity}
struct ConfirmedBootPolicy<'a>(&'a ());
#[derive(Clone,Copy)]
enum Syscall { Clock, Sleep, Yield, Exit, IpcSend, IpcRecv }
enum CallOwner { Lifecycle, Objects }
fn call_owner(op:Syscall)->CallOwner {
    match op { Syscall::IpcSend|Syscall::IpcRecv=>CallOwner::Objects,_=>CallOwner::Lifecycle }
}
#[derive(Clone, Copy)] struct Call { operation:Syscall, args:[u64;6] }
enum Dispatch { Native(Call), Return(i64) }
#[derive(Clone,Copy)]
struct AbiBinding(u64);
impl AbiBinding {
    fn dispatch_aarch64(self,current:Self,_:u64,r:&[u64;31],permit:impl FnOnce(Syscall,u64)->bool)
        ->Result<Dispatch,Error> {
        if self.0!=current.0{return Err(Error::Denied)}
        let operation=match r[8]{4=>Syscall::Clock,48=>Syscall::IpcSend,49=>Syscall::IpcRecv,_=>panic!()};
        Ok(if permit(operation,r[0]) {
            Dispatch::Native(Call {operation,args:r[..6].try_into().unwrap()})
        } else {Dispatch::Return(-1)})
    }
}
thread_local! {static CURRENT:Cell<u64>=const{Cell::new(5)};}
fn registered_role_binding(_:usize,_:&NativeRole,_:u64)->Option<AbiBinding>{
    Some(AbiBinding(CURRENT.get()))
}
struct Services {captures:Cell<usize>,allowed:bool,reply:i64,calls:u32}
impl Services {
    fn caller(&self,_:usize,_:&NativeRole,_:u64)->u64{
        self.captures.set(self.captures.get()+1);
        self.captures.get() as u64
    }
    fn permits(&self,_:&u64,_:Syscall,sel:u64)->bool{self.allowed && sel==123}
    fn dispatch(&mut self,_:&u64,_:Call,_:&ConfirmedBootPolicy)->i64{
        self.calls+=1;
        self.reply
    }
}
const CLOCK:u16=1;
const YIELD:u16=2;
const SLEEP:u16=4;
fn read_clock_v3()->Result<i64,Error>{Ok(42)}
enum TaskAction {Resume, EndTurn, Exit(i32)}
struct Context {pc:u64,esr:u64,regs:[u64;31]}
mod signed_syscalls {
    use super::*;
    pub(super) const BLOCKED:i64=i64::MIN;
    #[derive(Default)]
''' + block(raw, 'pub(super) struct IpcRetry {') + block(raw, 'impl IpcRetry {') + r'''
}
struct Task {context:Context,stopped_ipc:signed_syscalls::IpcRetry,activity:u16,wake_ns:u64}
impl Task {
    fn record_rejection(&mut self,_:i64){}
''' + block(resident, 'fn syscall(') + r'''
}
fn main(){
    let role=NativeRole {actor:(9,2)};
    let policy=ConfirmedBootPolicy(&());
    let mut svc=Services {captures:Cell::new(0),allowed:true,reply:i64::MIN,calls:0};
    let mut t=Task {context:Context{pc:4100,esr:0x56000000,regs:[0;31]},
                    activity:0,wake_ns:0,stopped_ipc:Default::default()};
    let live=AbiBinding(5);
    t.context.regs[8]=4;
    assert!(matches!(t.syscall(live,Some(live),0,&role,&mut svc,8,&policy),Ok(TaskAction::Resume)));
    assert_eq!((svc.captures.get(),t.context.regs[0]),(0,42));
    for n in [48,49] {
        svc.allowed=true;
        t.context.regs[8]=n;
        t.context.regs[0]=123;
        let calls=svc.calls;
        assert!(matches!(t.syscall(live,Some(live),0,&role,&mut svc,8,&policy),Ok(TaskAction::EndTurn)));
        assert_eq!((t.context.pc,t.context.regs[0]),(4100,123));
        assert!(t.stopped_ipc.take_ipc(role.actor,8,n).unwrap());
        if n==48 {
            svc.allowed=false;
            assert!(matches!(t.syscall(live,None,0,&role,&mut svc,8,&policy),Ok(TaskAction::Resume)));
            assert_eq!(t.context.regs[0] as i64,-1);
        } else {
            CURRENT.set(6);
            assert!(t.syscall(live,None,0,&role,&mut svc,8,&policy).is_err());
        }
        assert_eq!(svc.calls,calls+1);
    }
}'''
        run(program, '--cfg', 'cyxia_startup_catalog', '--cfg', 'feature="v040-ipc-wait-bridge-trial"')

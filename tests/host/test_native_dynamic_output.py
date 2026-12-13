"""Run the real Linux output and continuation branches with a fallible copy-in.

The host supplies stopped registers, user bytes and VM copy failures. It does
not emulate native admission, scheduling, or signature checks.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from .test_file_execution_lease import rust_item
    from .native_runtime_file_support import library, link_args
else:
    from test_file_execution_lease import rust_item
    from native_runtime_file_support import library, link_args

ROOT = Path(__file__).resolve().parents[2]
DYNAMIC = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/dynamic_runtime.rs"


def source(dynamic):
    # Retain the syscall entry checks, output arms and the real completion
    # tail. Other syscalls and unrelated VM/FILE work are outside this test.
    syscall = rust_item(dynamic, "fn dynamic_syscall(")
    start = syscall.index("            64 ")
    end = syscall.index("            80 =>", start)
    syscall = (syscall[:syscall.index("            57 =>")] + syscall[start:end]
               + syscall[syscall.index("            _ => return None,", end):])
    work = rust_item(dynamic, "fn dynamic_work(")
    # In the historical implementation both of these prefixes are empty.
    work = work[:work.index("Work::Read {")] + "}}"
    variants = rust_item(dynamic, "enum Work {").split("Read {", 1)[0] + "}"
    methods = [rust_item(dynamic, "fn " + name + "(") for name in (
        "dynamic_fd", "dynamic_fcntl", "dynamic_write", "dynamic_writev", "dynamic_keep", "dynamic_resume")]
    if "fn dynamic_output(" in dynamic:
        methods.append(rust_item(dynamic, "fn dynamic_output("))
    return (HARNESS.replace("// METHODS", "\n".join([syscall, work, *methods]))
            .replace("// POSIX", rust_item(dynamic, "fn posix("))
            .replace("// OBSERVE", rust_item(dynamic, "fn observe("))
            .replace("// WORK", variants)
            .replace("// PENDING", rust_item(dynamic, "struct Pending {")))


class DynamicOutput(unittest.TestCase):
    def test_output_continuation(self):
        with tempfile.TemporaryDirectory(prefix="dynamic-output-") as temp:
            code, binary = Path(temp) / "output.rs", Path(temp) / "output"
            code.write_text(source(DYNAMIC.read_text()))
            for command in ([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                             str(code), "-o", str(binary), *link_args(library())], [str(binary), "--test-threads=1"]):
                result = subprocess.run(command, text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            print(result.stdout)


HARNESS = r"""
#![allow(dead_code, unused_variables, unreachable_code)]
use core::sync::atomic::{AtomicU64, Ordering};
use cyxia_posix::{OpenDescriptions, native_process::Descriptors};
use cyxia_posix::native_process::runtime_file::{RuntimeObject, FileKey, ReadLease};
const OUTPUT:usize=256;
const BUSINESS_FAULT:u32=1;
fn fatal(_:u32)->!{panic!("invalid lease")}
#[derive(Clone,Copy,Debug,PartialEq)]struct Identity{id:u64,generation:u64}
impl From<cyxia_posix::Errno> for RuntimeError{fn from(error:cyxia_posix::Errno)->Self{Self::Rejected(-(error as i64))}}
fn fd_errno(error:cyxia_posix::Errno)->i64{posix(error.into())}
struct Profile;
impl Profile{fn runtime_generation(&self)->u64{7}}
struct Runtime{table:Descriptors<'static>}
impl Runtime{
 fn descriptors(&self,index:usize)->Option<&Descriptors<'static>>{(index==0).then_some(&self.table)}
 fn descriptors_mut(&mut self,index:usize)->Option<&mut Descriptors<'static>>{(index==0).then_some(&mut self.table)}
}
static REPORT:[AtomicU64;96]=[const {AtomicU64::new(0)};96];
// OBSERVE
enum RuntimeError { Rejected(i64), Retained }
// POSIX
#[derive(Clone,Copy,Debug,PartialEq)]
enum RunState { Blocked, Runnable }
mod user {
    #[derive(Debug,PartialEq,Clone)]
    pub struct Context { pub regs:[u64;31], pub pc:u64, pub sp:u64 }
    impl Context {
        pub fn empty()->Self { Self{regs:[0;31],pc:0,sp:0} }
    }
}
#[derive(Clone,Copy)] struct Fd{object:u8,offset:u64,cloexec:bool,stream:u8}
#[derive(Clone,Copy)]
// WORK
// PENDING
struct State {
    stage:u8, pending:Option<Pending>, profile:Option<Profile>, file_read:Option<ReadLease<'static>>,
    stdout:[u8;OUTPUT], stderr:[u8;OUTPUT], stdout_bytes:usize, stderr_bytes:usize,
}
impl State { fn count(&self)->usize{3} fn fd_limit(&self)->usize{64} }
struct Group {
    dynamic:State, runtime:Runtime, owner:(), memory:[u8;512],
    fail_at:u64, failures:usize, error:i64, copies:usize,
}
impl Group {
    fn runtime_table(&self)->usize{0}
    fn runtime_current_actor(&self)->Identity{Identity{id:258,generation:7}}
    fn dynamic_report_balances(&self){}
    fn has_child(&self) -> bool { false } // single-context output fixture
    fn new(fail_at:u64, failures:usize)->Self {
        for cell in &REPORT { cell.store(0, Ordering::Relaxed); }
        let mut memory=[0;512];
        // Two iovecs at 32 and 48 point to independent payloads.
        for (index,word) in [128u64,3,144,2].iter().enumerate(){
            memory[32+index*8..40+index*8].copy_from_slice(&word.to_le_bytes());
        }
        memory[128..131].copy_from_slice(b"abc");
        memory[144..146].copy_from_slice(b"de");
        let objects=Box::leak(Box::new(OpenDescriptions::new()));
        let mut table=Descriptors::empty(objects,41);table.install_runtime_stdio().unwrap();
        Self{dynamic:State{stage:7,pending:None,profile:Some(Profile),file_read:None,
             stdout:[0;OUTPUT],stderr:[0;OUTPUT],stdout_bytes:0,stderr_bytes:0},
             runtime:Runtime{table},owner:(),memory,fail_at,failures,error:-11,copies:0}
    }
    fn runtime_copy_in(&mut self,address:u64,out:&mut [u8])->Result<(),RuntimeError>{
        self.copies+=1;
        if self.failures>0 && address==self.fail_at {
            self.failures-=1;
            return Err(RuntimeError::Rejected(self.error));
        }
        let start=address as usize;
        out.copy_from_slice(&self.memory[start..start+out.len()]);
        Ok(())
    }
    fn dynamic_open(&mut self,regs:&[u64;31])->Result<i64,i64>{
        // Model only the FILE lookup. Exercise real entry, custody and resume.
        self.runtime_copy_in(regs[1],&mut [0;3]).map_err(posix)?;
        self.runtime.table.open_runtime_file(FileKey{generation:7,object:2},false,64)
            .map(i64::from).map_err(fd_errno)
    }
    fn dynamic_boot_step(&mut self,_:&mut user::Context,_:u64)->Result<bool,i64>{panic!("boot")}
    fn dynamic_fail(&mut self,_:&mut user::Context,_:i64)->RunState{panic!("unexpected exit")}
    // METHODS
}
fn call(nr:u64, fd:u64)->user::Context {
    let mut c=user::Context {regs:[0x55;31],pc:0x1904,sp:0x2200};
    c.regs[0]=fd; c.regs[8]=nr;
    (c.regs[1],c.regs[2])=if nr==64 {(128,3)} else {(32,2)};
    c
}
#[test]
fn open_busy_keeps_the_exact_context_and_commits_once() {
    let mut g=Group::new(32,2);
    let mut c=call(56,(-100i64)as u64);
    let mut expected=c.clone();
    assert_eq!(g.dynamic_syscall(&mut c,0,10),Some(RunState::Blocked));
    assert_eq!(g.dynamic_resume(&mut c,20),Some(RunState::Blocked));
    assert_eq!(g.dynamic.pending.as_ref().unwrap().context,expected);
    assert!(g.runtime.table.runtime_view(3).is_err());
    assert_eq!(g.dynamic_resume(&mut c,30),Some(RunState::Runnable));
    expected.regs[0]=3;
    assert_eq!(c,expected);
    assert!(g.runtime.table.runtime_view(3).is_ok() && g.runtime.table.runtime_view(4).is_err());
    assert_eq!(g.dynamic_resume(&mut c,40),None);
    g.failures=2;
    g.error=-14;
    assert_eq!(g.dynamic_syscall(&mut c,0,50),Some(RunState::Runnable));
    assert_eq!(c.regs[0]as i64,-14);
    assert!(g.runtime.table.runtime_view(4).is_err());
}

fn retained(nr:u64,fail_at:u64,expected:&[u8]) {
    let mut g=Group::new(fail_at,2);
    let mut c=call(nr,1);
    let mut original=c.clone();
    for turn in 0..2 {
        let state=if turn==0 {g.dynamic_syscall(&mut c,0,10)} else {g.dynamic_resume(&mut c,20)};
        assert_eq!(state,Some(RunState::Blocked),"temporary copy failure escaped");
        assert_eq!(g.dynamic.pending.as_ref().unwrap().context,original);
        assert_eq!(c,user::Context::empty());
        assert_eq!(g.dynamic.stdout_bytes,0);
        assert_eq!(REPORT[12].load(Ordering::Acquire),0);
        assert_eq!(g.failures,1-turn);
    }
    assert_eq!(g.dynamic_resume(&mut c,30),Some(RunState::Runnable));
    original.regs[0]=expected.len() as u64;
    assert_eq!(c,original);
    assert!(g.dynamic.pending.is_none());
    let copies=g.copies;
    assert_eq!(g.dynamic_resume(&mut c,40),None);
    assert_eq!(g.copies,copies);
    assert_eq!(g.dynamic.stdout_bytes,expected.len());
    assert_eq!(&g.dynamic.stdout[..expected.len()],expected);
    assert_eq!(g.dynamic.stderr_bytes,0);
    assert_eq!(REPORT[30].load(Ordering::Acquire),expected.len() as u64);
}
#[test] fn write_busy_repeatedly(){ retained(64,128,b"abc"); }
#[test] fn writev_iov_busy(){ retained(66,32,b"abcde"); }
#[test] fn writev_first_payload_busy(){ retained(66,128,b"abcde"); }
#[test] fn writev_second_iov_or_payload_busy_returns_committed_prefix(){
    for at in [48,144] {
        let mut g=Group::new(at,1);
        let mut c=call(66,1);
        assert_eq!(g.dynamic_syscall(&mut c,0,10),Some(RunState::Runnable));
        assert_eq!(c.regs[0],3,"already published prefix must not be replayed");
        assert_eq!(g.failures,0);
        assert!(g.dynamic.pending.is_none());
        assert_eq!(g.dynamic_resume(&mut c,20),None);
        assert_eq!(g.dynamic.stdout_bytes,3);
        assert_eq!(&g.dynamic.stdout[..3],b"abc");
    }
}
#[test] fn writev_second_iov_or_payload_failure_returns_committed_prefix(){
    for (at,error) in [(48,-11),(144,-11),(48,-14),(144,-14)] {
        for retry in [false,true] {
            let mut g=Group::new(at,1);
            let mut c=call(66,1);
            if retry {
                g.fail_at=32;
                assert_eq!(g.dynamic_syscall(&mut c,0,10),Some(RunState::Blocked));
                g.fail_at=at;
                g.failures=1;
            }
            g.error=error;
            let result=if retry {g.dynamic_resume(&mut c,20)} else {g.dynamic_syscall(&mut c,0,10)};
            assert_eq!(result,Some(RunState::Runnable));
            assert_eq!(c.regs[0],3,"already published prefix must not be replayed");
            assert_eq!(REPORT[30].load(Ordering::Acquire),3);
            assert_eq!(g.failures,0);
            assert!(g.dynamic.pending.is_none());
            assert_eq!(g.dynamic_resume(&mut c,30),None);
            assert_eq!(g.dynamic.stdout_bytes,3);
            assert_eq!(&g.dynamic.stdout[..3],b"abc");
            // Retry only the suffix, exactly as a caller seeing the short count would.
            let mut rest=call(66,1);
            (rest.regs[1],rest.regs[2])=(48,1);
            assert_eq!(g.dynamic_syscall(&mut rest,0,40),Some(RunState::Runnable));
            assert_eq!(rest.regs[0],2);
            assert_eq!(&g.dynamic.stdout[..g.dynamic.stdout_bytes],b"abcde");
        }
    }
}
#[test] fn writev_overflow_keeps_the_prefix_and_reports_full_stream(){
    let mut g=Group::new(0,0);
    let mut fill=call(64,2);
    fill.regs[2]=253;
    assert_eq!(g.dynamic_syscall(&mut fill,0,10),Some(RunState::Runnable));
    assert_eq!(fill.regs[0],253);
    let mut c=call(66,2);
    assert_eq!(g.dynamic_syscall(&mut c,0,20),Some(RunState::Runnable));
    assert_eq!(c.regs[0],3);
    assert_eq!(REPORT[13].load(Ordering::Acquire),256);
    assert_eq!(REPORT[20].load(Ordering::Acquire),1);
    assert_eq!(REPORT[95].load(Ordering::Acquire).to_le_bytes(),*b"\0\0\0\0\0abc");
    let mut full=call(64,2);
    assert_eq!(g.dynamic_syscall(&mut full,0,30),Some(RunState::Runnable));
    assert_eq!(full.regs[0] as i64,-28);
    assert!(g.dynamic.pending.is_none());
}
#[test] fn every_append_preserves_prefix_and_zero_padding_across_word_boundaries(){
    for start in 0..OUTPUT {
        for len in 1..=OUTPUT-start {
            let mut g=Group::new(0,0);
            let mut expected=[0;OUTPUT];
            for (offset,count,byte) in [(0,start,0xab),(start,len,0xcd)] {
                g.memory[128..128+count].fill(byte);
                let mut c=call(64,1);
                c.regs[2]=count as u64;
                assert_eq!(g.dynamic_syscall(&mut c,0,10),Some(RunState::Runnable));
                assert_eq!(c.regs[0],count as u64);
                expected[offset..offset+count].fill(byte);
            }
            assert_eq!(REPORT[12].load(Ordering::Acquire),(start+len) as u64);
            for (index,word) in expected.chunks_exact(8).enumerate() {
                assert_eq!(REPORT[32+index].load(Ordering::Acquire).to_le_bytes(),word);
            }
            assert_eq!(REPORT[13].load(Ordering::Acquire),0);
        }
    }
}
#[test] fn permanent_copy_fault_is_a_syscall_result(){
    for nr in [64,66] {
        for retry in [false,true] {
            let mut g=Group::new(128,1+usize::from(retry));
            let mut c=call(nr,1);
            if retry {assert_eq!(g.dynamic_syscall(&mut c,0,10),Some(RunState::Blocked));}
            g.error=-14;
            let result=if retry {g.dynamic_resume(&mut c,20)} else {g.dynamic_syscall(&mut c,0,10)};
            assert_eq!(result,Some(RunState::Runnable));
            assert_eq!(c.regs[0] as i64,-14);
            assert!(g.dynamic.pending.is_none());
            assert_eq!(g.dynamic.stdout_bytes,0);
        }
    }
}
#[test] fn retained_stderr_is_separate_from_stdout(){
    let mut g=Group::new(32,1);
    let mut out=call(64,1);
    assert_eq!(g.dynamic_syscall(&mut out,0,10),Some(RunState::Runnable));
    let mut err=call(66,2);
    assert_eq!(g.dynamic_syscall(&mut err,0,20),Some(RunState::Blocked));
    assert_eq!(g.dynamic_resume(&mut err,30),Some(RunState::Runnable));
    assert_eq!(&g.dynamic.stdout[..g.dynamic.stdout_bytes],b"abc");
    assert_eq!(&g.dynamic.stderr[..g.dynamic.stderr_bytes],b"abcde");
    for (index,length) in [(12,3),(13,5),(30,5)] {
        assert_eq!(REPORT[index].load(Ordering::Acquire),length);
    }
}
"""


if __name__ == "__main__":
    unittest.main()

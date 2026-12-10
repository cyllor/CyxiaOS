"""Execute actual native thread-slot lifecycle methods with explicit owner seams.

Scheduler removal, D02 exit, ABI registration and the endpoint reset are seams
here; the native continuation fixture proves their real integrated ordering.
No host result is a target execution or simultaneous-context capacity claim.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import block, ROOT

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
SERVICES = RUNTIME.parent.parent / "task_services.rs"


def source():
    runtime = RUNTIME.read_text()
    methods = "\n".join(block(runtime, signature) for signature in (
        "pub(super) fn runtime_child_retirement_complete(",
        "fn runtime_recycle_thread_slot(",
    ))
    # Only visibility changes for this one-level standalone harness; method
    # bodies and their guard/order remain byte-for-byte production text.
    return HARNESS.replace("// ACTUAL_METHODS", methods.replace("pub(super)", "pub"))


HARNESS = r'''
#![allow(dead_code)]
use std::sync::atomic::{AtomicU64, Ordering};
const CHILD_ID:u64=0x120;
const CHILD_LIFETIMES:u64=32;
const BUSINESS_FAULT:u32=1;
static NATIVE_CHILD_ID:AtomicU64=AtomicU64::new(CHILD_ID);
fn fatal(_:u32)->!{panic!("native lifecycle precondition failed")}
fn continuation_count(_:usize){}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum RuntimeError{Rejected(i64),Retained}
#[derive(Clone,Copy,Eq,PartialEq)]
enum Mode{Thread,Fork}
struct Child{mode:Mode,released:bool}
#[derive(Clone,Copy)]
struct Receipt{terminal:Option<(i32,u64)>}
struct Space{actor:Identity,tables:Option<u8>}
struct Grant{group_id:u32}
#[derive(Clone,Copy)]
struct Signals;
impl Signals{fn new()->Self{Self}}
#[derive(Clone,Copy)]
struct AltStack;
impl AltStack{const DISABLED:Self=Self;}
struct State{
    child:Option<Child>, child_retired:Option<Identity>, admission:Option<u8>,
    launch:Option<u8>,exec:Option<u8>,descriptors:[Option<u8>;2],
    waits:[Option<u8>;2],wake_result:[Option<i64>;2],clear_tid:[u64;2],
    robust_list:[u64;2],retained:[bool;2],exit_pending:[bool;2],
    signals:[Signals;2],altstack:[AltStack;2],signal_stopped:[bool;2],
    signal_resume:[bool;2],pipe_operations:[Option<u8>;2],
}
struct Group{
    runtime:State,child:Space,receipt:Option<Receipt>,pending:Option<u8>,
    grant:Grant,endpoint_ready:bool,endpoint_resets:usize,
}
impl Group{
    // Explicit endpoint authority seam; its actual method has separate tests.
    fn native_owner_recycle_child(&mut self,actor:Identity)->bool{
        if !self.endpoint_ready || actor!=self.child.actor{return false;}
        self.endpoint_resets+=1;true
    }
    // ACTUAL_METHODS
}
fn retired()->Group{
    Group{
        runtime:State{
            child:Some(Child{mode:Mode::Thread,released:false}),child_retired:None,
            admission:None,launch:None,exec:None,descriptors:[None,None],
            waits:[None,None],wake_result:[None,None],clear_tid:[0,0],robust_list:[0,0],
            retained:[false;2],exit_pending:[false;2],signals:[Signals;2],altstack:[AltStack;2],
            signal_stopped:[false;2],signal_resume:[false;2],pipe_operations:[None,None],
        },
        child:Space{actor:Identity{id:CHILD_ID,generation:7},tables:None},
        receipt:Some(Receipt{terminal:Some((0,99))}),pending:None,
        grant:Grant{group_id:0x2000},endpoint_ready:true,endpoint_resets:0,
    }
}
#[test]
fn no_reuse_before_actual_terminal_receipt(){
    let mut g=retired();
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.child.actor.id,CHILD_ID);
    assert_eq!(g.endpoint_resets,0);
    g.runtime_child_retirement_complete();
    assert_eq!(NATIVE_CHILD_ID.load(Ordering::Acquire),0);
    assert_eq!(g.runtime_recycle_thread_slot(),Ok(()));
    assert_eq!(g.child.actor,Identity{id:CHILD_ID+1,generation:7});
    assert!(g.runtime.child.is_none()&&g.receipt.is_none());
    assert_eq!(g.endpoint_resets,1);
}
#[test]
fn every_pending_obligation_preserves_old_identity_and_receipt(){
    for case in 0..14{
        let mut g=retired();g.runtime_child_retirement_complete();
        match case{
            0=>g.pending=Some(1),1=>g.runtime.admission=Some(1),
            2=>g.runtime.launch=Some(1),3=>g.runtime.exec=Some(1),
            4=>g.runtime.descriptors[1]=Some(1),5=>g.runtime.waits[1]=Some(1),
            6=>g.runtime.wake_result[1]=Some(0),7=>g.runtime.clear_tid[1]=4096,
            8=>g.runtime.robust_list[1]=4096,9=>g.runtime.retained[1]=true,
            10=>g.runtime.exit_pending[1]=true,11=>g.child.tables=Some(1),
            12=>g.runtime.pipe_operations[1]=Some(1),13=>g.endpoint_ready=false,_=>unreachable!(),
        }
        assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)),"case {case}");
        assert_eq!(g.child.actor.id,CHILD_ID);
        assert!(g.runtime.child.is_some()&&g.receipt.is_some());
        assert_eq!(g.endpoint_resets,0);
    }
}
#[test]
fn all_lifetimes_have_distinct_ids_and_capacity_exhaustion_is_stable(){
    let mut g=retired();
    for expected in CHILD_ID+1..CHILD_ID+CHILD_LIFETIMES{
        g.runtime_child_retirement_complete();
        assert_eq!(g.runtime_recycle_thread_slot(),Ok(()));
        assert_eq!(g.child.actor.id,expected);
        g.runtime.child=Some(Child{mode:Mode::Thread,released:false});
        g.receipt=Some(Receipt{terminal:Some((0,100))});
    }
    g.runtime_child_retirement_complete();
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.child.actor.id,CHILD_ID+CHILD_LIFETIMES-1);
}
#[test]
fn independent_process_and_live_context_cannot_borrow_thread_reuse(){
    let mut g=retired();g.runtime_child_retirement_complete();
    g.runtime.child.as_mut().unwrap().mode=Mode::Fork;
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    g.runtime.child.as_mut().unwrap().mode=Mode::Thread;
    g.runtime.child.as_mut().unwrap().released=true;
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
}
#[test]
fn task_namespace_boundary_is_checked_before_endpoint_reset(){
    let mut g=retired();g.runtime_child_retirement_complete();
    g.grant.group_id=(CHILD_ID+1) as u32;
    assert_eq!(g.runtime_recycle_thread_slot(),Err(RuntimeError::Rejected(-11)));
    assert_eq!(g.endpoint_resets,0);
}
#[test]
#[should_panic(expected="native lifecycle precondition failed")]
fn missing_scheduler_terminal_cannot_mint_a_retirement_ticket(){
    let mut g=retired();g.receipt.as_mut().unwrap().terminal=None;
    g.runtime_child_retirement_complete();
}
'''


class NativeRuntimeLifecycleTests(unittest.TestCase):
    def test_actual_lifecycle_methods(self):
        rustc = os.environ.get("RUSTC", "rustc")
        with tempfile.TemporaryDirectory(prefix="cyx-native-lifecycle-") as directory:
            path = Path(directory) / "lifecycle.rs"
            binary = Path(directory) / "lifecycle"
            path.write_text(source())
            compiled = subprocess.run([rustc, "--edition=2024", "--test", str(path), "-o", str(binary)],
                                      text=True, capture_output=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True,
                                 capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("6 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

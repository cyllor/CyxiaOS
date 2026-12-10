"""Keep native fork failure identity observable without changing its custody.

The extracted production result adapter runs against the actual RPC enum.
These are host observation tests, not target copy/retirement evidence.
"""
import os
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block

sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
import struct

RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"


class NativeForkErrorObservationTests(unittest.TestCase):
    def test_actual_child_failure_keeps_the_owned_context_and_first_close_cause(self):
        parallel_path = RUNTIME.with_name("parallel.rs")
        failure_path = RUNTIME.parent / "parallel/child_failure.rs"
        parallel, failure = parallel_path.read_text(), failure_path.read_text()
        types = (ROOT / "crates/prototype/src/domains/types.rs").read_text()
        source = r'''
#![allow(dead_code)]
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool,Ordering};
#[derive(Clone,Copy,Debug,PartialEq)] struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,Debug,PartialEq)] struct ObjectKey{id:u64,generation:u64}
mod cyxia_prototype{pub mod domains{ // ACTUAL_ERROR
}}
mod user{
    #[derive(Clone,Default)] pub struct Context{pub pc:u64,pub esr:u64,pub far:u64,
        pub regs:[u64;31],pub kind:u64,pub sp:u64}
}
// Host CPU/clock and metadata-lock seams; Group intentionally has no VM.
mod cpu{pub fn registered_slot()->Option<usize>{Some(3)}}
fn now_ns()->u64{77}
const GROUP_CPU:usize=2;const BUSINESS_FAULT:u64=1;
fn fatal(_:u64)->!{panic!("unexpected observer control-flow change")}
fn thread(_:usize,generation:u64)->ObjectKey{ObjectKey{id:258,generation}}
mod owner_context{
    pub fn registration(_:super::Identity)->Result<(),()>{Ok(())}
    pub fn activate(_:())->Result<(),()>{Ok(())}
}
struct Space{actor:Identity}
struct Group{child:Space,child_context:user::Context,present:bool}
impl Group{fn has_child(&self)->bool{self.present}}
struct Custody(AtomicBool);impl Custody{fn closed(&self)->bool{self.0.load(Ordering::Acquire)}}
static CUSTODY:Custody=Custody(AtomicBool::new(false));
thread_local!{static GROUP:RefCell<Group>=RefCell::new(Group{child:Space{actor:Identity{id:288,generation:1}},
    child_context:context(),present:true});}
fn finish<T>(mut f:impl FnMut(&mut Group)->T)->T{GROUP.with(|g|f(&mut g.borrow_mut()))}
fn context()->user::Context{
    let mut c=user::Context{pc:0x1234,esr:0x9200_0045,far:0x2000_0000_00,
        kind:2,sp:0x8000,..Default::default()};c.regs[8]=63;c.regs[19]=14;c
}
mod actual{
    use super::*;
    mod child_failure{
        // ACTUAL_FAILURE
        pub(super) fn snapshot()->[u64;32]{core::array::from_fn(|i|WORDS[i].load(Ordering::Acquire))}
    }
    // ACTUAL_WRAPPERS
    pub fn snapshot()->[u64;32]{child_failure::snapshot()}
    pub fn metadata_bytes()->usize{child_failure::METADATA_BYTES}
}
use actual::*;
fn settle(key:ObjectKey,slot:usize,result:Result<(),cyxia_prototype::domains::Error>){
    observe_child_dispatch(key,slot,2_000_000,2_500_000,90,result,true,true,80,0);
}
fn child()->ObjectKey{ObjectKey{id:288,generation:1}}
#[test]fn rejected_dispatch_uses_retained_child_and_preserves_zero_error_discriminant(){
    settle(child(),3,Err(cyxia_prototype::domains::Error::Format));let r=snapshot();
    assert_eq!(metadata_bytes(),256);assert_eq!((r[2],r[31]),(2,2));
    assert_eq!(&r[3..9],&[1,3,288,1,90,125]);
    assert_eq!(&r[9..16],&[0x1234,0x9200_0045,0x2000_0000_00,63,14,2,0x8000]);
    assert_eq!(&r[17..28],&[1,2_000_000,2_500_000,90,2,0,1,1,80,0,2]);
}
#[test]fn auth_keeps_original_registers_when_retirement_rewrites_context(){
    let mut original=context();observe_child_auth_failure(Identity{id:288,generation:1},3,&original,0x1234000);
    original.pc=0xbeef;original.esr=0x5600_0000;original.regs[8]=93;
    finish(|g|g.child_context=original.clone());
    settle(child(),3,Ok(()));let r=snapshot();
    assert_eq!((r[2],r[31],r[3],r[7],r[9],r[10],r[12],r[16],r[21],r[27]),
        (4,4,3,77,0x1234,0x9200_0045,63,0x1234000,1,1));
    settle(child(),3,Err(cyxia_prototype::domains::Error::Budget));assert_eq!(snapshot(),r);
}
#[test]fn first_auth_cause_cannot_be_replaced_or_attach_a_foreign_settlement(){
    observe_child_auth_failure(Identity{id:288,generation:1},2,&context(),0x1000);let r=snapshot();
    observe_child_auth_failure(Identity{id:289,generation:2},4,&context(),0x2000);
    settle(ObjectKey{id:288,generation:2},3,Ok(()));settle(child(),2,Ok(()));assert_eq!(snapshot(),r);
    settle(child(),3,Err(cyxia_prototype::domains::Error::Budget));let complete=snapshot();
    assert_eq!((complete[3],complete[9],complete[16],complete[21],complete[22]),(2,0x1234,0x1000,2,5));
}
#[test]fn successful_child_and_failed_parent_do_not_create_child_failure(){
    settle(child(),3,Ok(()));settle(thread(2,1),2,Err(cyxia_prototype::domains::Error::Budget));
    assert_eq!(snapshot(),[0;32]);
}
#[test]fn missing_child_identity_never_borrows_another_context(){
    finish(|g|g.child.actor.generation=2);
    settle(child(),3,Err(cyxia_prototype::domains::Error::Budget));let r=snapshot();
    assert_eq!(&r[4..7],&[3,288,1]);assert_eq!(&r[9..18],&[0;9]);
    assert_eq!((r[21],r[22],r[27]),(2,5,0));
}
'''
        source = source.replace("// ACTUAL_FAILURE", failure)
        source = source.replace("// ACTUAL_ERROR", block(types, "pub enum Error", True))
        wrappers = "\n".join(block(parallel, signature) for signature in (
            "fn actor(", "fn child_failure_context(", "pub(super) fn observe_child_auth_failure(",
            "pub(in super::super) fn observe_child_dispatch("))
        source = source.replace("// ACTUAL_WRAPPERS", wrappers.replace("pub(in super::super)", "pub").replace("pub(super)", "pub"))
        with tempfile.TemporaryDirectory(prefix="cyx-child-failure-") as temporary:
            directory = Path(os.environ.get("CYX_CHILD_FAILURE_EVIDENCE_DIR", temporary))
            directory.mkdir(parents=True, exist_ok=True)
            path, binary = directory / "actual.rs", directory / "actual"
            path.write_text(source)
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       str(path), "-o", str(binary)], capture_output=True, text=True, timeout=60)
            (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            cases = ("rejected_dispatch_uses_retained_child_and_preserves_zero_error_discriminant",
                "auth_keeps_original_registers_when_retirement_rewrites_context",
                "first_auth_cause_cannot_be_replaced_or_attach_a_foreign_settlement",
                "successful_child_and_failed_parent_do_not_create_child_failure",
                "missing_child_identity_never_borrows_another_context")
            outputs = []
            for case in cases:
                ran = subprocess.run([str(binary), "--exact", case], capture_output=True, text=True, timeout=30)
                outputs.append(ran.stdout + ran.stderr)
                self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                self.assertIn("1 passed", ran.stdout)
            (directory / "run.log").write_text("\n".join(outputs))
            (directory / "receipt.json").write_text(json.dumps({"status": "PASS", "cases": list(cases),
                "proof_scope": "actual observer source; host CPU, clock and Group guard seams; no native execution",
                "inputs": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in (parallel_path, failure_path)},
                "harness_sha256": hashlib.sha256(source.encode()).hexdigest()}, indent=2) + "\n")

    def test_actual_arena_observation_never_resolves_vm_and_ignores_stale_selection(self):
        raw = RUNTIME.read_text()
        source = r'''
#![allow(dead_code)]
use std::sync::atomic::{AtomicU64,Ordering};
const ADMISSION_DIAGNOSTIC_MAGIC:u64=0x43595841444d3131;
static ADMISSION_DIAGNOSTIC:[AtomicU64;9]=[const{AtomicU64::new(0)};9];
fn now_ns()->u64{77}
#[derive(Clone,Copy,PartialEq)] struct Identity{id:u64,generation:u64}
#[derive(Clone,Copy,PartialEq)] struct ContextKey{slot:usize,generation:u64}
impl ContextKey{fn slot(self)->usize{self.slot}}
struct Record{key:ContextKey,actor:Identity}
impl Record{fn matches(&self,key:ContextKey)->bool{self.key==key} fn actor(&self)->Identity{self.actor}}
struct Context{record:Record}
struct Space{actor:Identity}
struct Child{released:bool}
struct Runtime{admission:Option<()>,child:Option<Child>,current_key:Option<ContextKey>,contexts:[Context;1]}
struct Group{owner:Space,runtime:Runtime,pending:Option<()>,receipt:Option<()>}
impl Group{
    fn runtime_arena(&self)->bool{true}
    // Deliberately no VM, runtime_current_space, or runtime_current_actor.
    // ACTUAL_OBSERVATION
}
fn snapshot()->[u64;9]{core::array::from_fn(|i|ADMISSION_DIAGNOSTIC[i].load(Ordering::Acquire))}
#[test]
fn identity_is_local_and_stale_selection_cannot_mutate_the_last_observation(){
    let key=ContextKey{slot:0,generation:7};
    let mut g=Group{owner:Space{actor:Identity{id:258,generation:1}},pending:None,receipt:None,
        runtime:Runtime{admission:None,child:None,current_key:Some(key),contexts:[Context{record:Record{key,actor:Identity{id:288,generation:1}}}]}};
    g.runtime_admission_diagnostic(9,0x222,3,(-13i64) as u64);
    let valid=snapshot();
    assert_eq!(valid,[ADMISSION_DIAGNOSTIC_MAGIC,9,288,1,0x222,3,(-13i64) as u64,0,77]);
    for stale in [None,Some(ContextKey{slot:0,generation:8}),Some(ContextKey{slot:99,generation:7})]{
        g.runtime.current_key=stale;g.runtime_admission_diagnostic(10,0x200,4,1);
        assert_eq!(snapshot(),valid,"missing or stale caller must not alter control flow or invent an actor");
    }
}
'''.replace("// ACTUAL_OBSERVATION", block(raw, "fn runtime_admission_diagnostic("))
        with tempfile.TemporaryDirectory(prefix="cyx-arena-observation-") as directory:
            path = Path(directory)
            (path / "observe.rs").write_text(source)
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       "--cfg", 'feature="v0303-group-arena-trial"',
                                       str(path / "observe.rs"), "-o", str(path / "observe")],
                                      capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(path / "observe")], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)

    def test_actual_adapter_preserves_pending_and_complete_results_and_retains_errors(self):
        raw = RUNTIME.read_text()
        rpc = (ROOT / "crates/kernel-core/src/control_plane/control_rpc_v1.rs").read_text()
        source = r'''
#![allow(dead_code)]
use std::cell::RefCell;
// ACTUAL_ERRNO
type Errno=Error;
// ACTUAL_RUNTIME_ERROR
struct Group { observations:RefCell<Vec<(u64,u64,u64,u64)>>, request_custody:[u64;3] }
impl Group {
    fn runtime_admission_diagnostic(&self,request:u64,stage:u64,domain:u64,error:u64){
        self.observations.borrow_mut().push((request,stage,domain,error));
    }
    // ACTUAL_ADAPTER
}
#[test]
fn success_and_pending_do_not_create_failure_observations(){
    let g=Group{observations:RefCell::new(vec![]),request_custody:[9,2,73]};
    assert_eq!(g.runtime_retain_vm_result(9,0x122,Ok(false)),Ok(false));
    assert_eq!(g.runtime_retain_vm_result(9,0x122,Ok(true)),Ok(true));
    assert!(g.observations.borrow().is_empty());assert_eq!(g.request_custody,[9,2,73]);
}
#[test]
fn each_error_keeps_its_original_native_value_request_stage_and_custody(){
    for stage in [0x122,0x222] {
        for error in [Errno::Auth,Errno::Conflict,Errno::Stale,Errno::Busy,Errno::Again,Errno::Capacity] {
            let g=Group{observations:RefCell::new(vec![]),request_custody:[9,2,73]};
            assert_eq!(g.runtime_retain_vm_result::<bool>(9,stage,Err(error)),Err(RuntimeError::Retained));
            assert_eq!(*g.observations.borrow(),[(9,stage,3,error as i32 as i64 as u64)]);
            assert_eq!(g.request_custody,[9,2,73]);
            assert_eq!(g.runtime_retain_vm_result(9,stage,Ok(true)),Ok(true));
            assert_eq!(g.observations.borrow().len(),1,"later success must not erase the failure");
        }
    }
}
'''
        source = source.replace("// ACTUAL_ERRNO", block(rpc, "pub enum Error", True))
        source = source.replace("// ACTUAL_RUNTIME_ERROR", block(raw, "pub(super) enum RuntimeError", True).replace("pub(super)", "pub"))
        source = source.replace("// ACTUAL_ADAPTER", block(raw, "fn runtime_retain_vm_result<"))
        with tempfile.TemporaryDirectory(prefix="cyx-fork-observation-") as directory:
            path = Path(directory)
            (path / "observe.rs").write_text(source)
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                       str(path / "observe.rs"), "-o", str(path / "observe")],
                                      capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            ran = subprocess.run([str(path / "observe")], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("2 passed", ran.stdout)

    def test_decoder_keeps_rpc_wire_bits_and_distinguishes_security_errors(self):
        for stage, name in ((0x122, "fork_copy"), (0x220, "arena_fork_start"), (0x222, "arena_fork_copy")):
            for errno in (-1, -4, -5, -8, -10, -13):
                raw = struct.pack("<9Q", ci.ADMISSION_DIAGNOSTIC_MAGIC, 9, 288, 1,
                                  stage, 3, errno % (1 << 64), 0, 77)
                row = ci.decode_admission_diagnostic(raw)
                self.assertEqual((row["actor_id"], row["request_id"], row["stage_name"]), (288, 9, name))
                self.assertEqual((row["error_domain_name"], row["native_errno"], row["raw_error"]),
                                 ("CYXIA_NATIVE_RPC", errno, errno % (1 << 64)))
                self.assertFalse(row["authoritative"])
        raw = struct.pack("<9Q", ci.ADMISSION_DIAGNOSTIC_MAGIC, 9, 288, 1, 0x200, 4, 3, 0, 77)
        row = ci.decode_admission_diagnostic(raw)
        self.assertEqual((row["stage_name"], row["error_domain_name"]),
                         ("arena_root_prepare", "CYXIA_SECURITY_MEMORY_ERROR"))
        self.assertNotIn("native_errno", row)


if __name__ == "__main__":
    unittest.main()

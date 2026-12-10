"""Keep native fork failure identity observable without changing its custody.

The extracted production result adapter runs against the actual RPC enum.
These are host observation tests, not target copy/retirement evidence.
"""
import os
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

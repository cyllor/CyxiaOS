"""Actual native wait/pipe, delivery and syscall methods linked to real POSIX.

The physical futex key, loader mapping, clock and stopped-memory window are
explicit host seams. No scheduler/EL0 or unwind execution is claimed here.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host import test_native_owner_pipe_continuation as pipes
from tests.host.test_native_wait_signal_mask import library
from tests.host.test_chromium_native_vm import block


RUNTIME = pipes.RUNTIME
TEMPLATE = Path(__file__).with_name("native_signal_restart_harness.rs.in")


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise AssertionError("restart seam changed: " + old)
    return text.replace(old, new)


def source(mutation=None):
    runtime = RUNTIME.read_text()
    common = pipes.REAL_BACKEND_HARNESS.split("\n#[test]", 1)[0]
    common = replace_once(common, "use cyxia_posix::signal::{self,Signals,Actions,AltStack};",
        "use cyxia_posix::signal::{self,Action,Signals,Actions,AltStack};")
    common = replace_once(common, "enum Wait{Pipe}",
        "enum Wait{Pipe,Futex{address:u64,key:FutexKey,bitset:u32,deadline:Option<u64>}}\n"
        "#[derive(Clone,Copy,PartialEq,Eq)]struct FutexKey{address:u64,private:bool}\n"
        "const RUNTIME_CONTEXT_SLOTS:usize=2;")
    common = replace_once(common,
        "fn runtime_futex(&mut self,_:&[u64;31])->Result<Option<i64>,RuntimeError>{Err(RuntimeError::Rejected(-38))}",
        "fn runtime_futex_key(&mut self,_:Space,address:u64,private:bool)->Result<FutexKey,RuntimeError>{"
        "if address & 3 != 0 || address>=32768{return Err(RuntimeError::Rejected(-14));}"
        "Ok(FutexKey{address,private})}\n"
        "fn runtime_read_u32(&self,space:Space,address:u64)->Result<u32,RuntimeError>{"
        "let mut bytes=[0;4];self.runtime_user_read(space,address,&mut bytes)?;Ok(u32::from_le_bytes(bytes))}")
    common += "\nimpl Group { fn runtime_futex_probe(&mut self,space:Space,address:u64,private:bool)->Result<(FutexKey,u32),RuntimeError>{"
    common += "Ok((self.runtime_futex_key(space,address,private)?,self.runtime_read_u32(space,address)?))} }\n"
    common = replace_once(common,
        "fn runtime_signal_state(&mut self,_:&mut user::Context)->Result<i64,RuntimeError>{Err(RuntimeError::Rejected(-14))}", "")
    common = common.replace("memory:[u8;PAGE]", "memory:[u8;32768]").replace("memory:[0;PAGE]", "memory:[0;32768]")
    common = common.replace("|end|end>PAGE", "|end|end>self.memory.len()")
    common = replace_once(common, "pub struct Context{pub regs:", "#[derive(Clone)]\n    pub struct Context{pub regs:")
    common = replace_once(common, "sp:2048,pc:4096", "sp:16384,pc:4096")
    records = "\n".join(block(runtime, item, True) for item in ("enum PipePhase {", "struct PipeOperation {"))
    records += "\n" + block(runtime, "mod wait_diagnostic {")
    records += '\n#[path="' + str(RUNTIME.with_suffix("") / "signal_restart.rs") + '"] mod signal_restart;\nuse signal_restart::InterruptedSyscall;\n'
    methods = "\n".join(block(runtime, item) for item in (
        "fn runtime_pipe_io(", "fn runtime_cancel_wait(", "fn runtime_publish_wait(",
        "fn runtime_complete_wait(", "fn runtime_futex(", "fn runtime_wake_futex(", "fn runtime_requeue_futex(",
        "pub(super) fn runtime_resume_wait(", "pub(super) fn runtime_deliver_signal(",
        "fn runtime_signal_state(", "fn runtime_finish_exit(", "fn runtime_thread_exit(",
        "pub(super) fn runtime_syscall("))
    if mutation == "skip-frame-rewind":
        methods = replace_once(methods, "restart.apply(&mut saved.regs, &mut saved.pc, saved.sp);", "let _ = restart;")
    elif mutation == "publish-before-lease-release":
        methods = replace_once(methods, "&& row.pipe_operation.is_none() && !row.retained", "")
    elif mutation == "clear-receipt-before-frame-copy":
        methods = replace_once(methods, "let stack=self.runtime.contexts[index].altstack;",
            "self.runtime.contexts[index].interrupted_syscall=None;let stack=self.runtime.contexts[index].altstack;")
    elif mutation is not None:
        raise AssertionError(mutation)
    return common.replace("// RECORDS", records).replace("// METHODS", methods.replace("pub(super)", "pub")) + TEMPLATE.read_text()


def execute(directory, libraries, mutation=None, case=None):
    directory.mkdir(parents=True, exist_ok=True)
    source_file, binary = directory / "restart.rs", directory / "restart"
    source_file.write_text(source(mutation))
    dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(source_file),
        "--extern", "cyxia_posix=" + str(libraries), "-L", "dependency=" + str(dependencies), "-o", str(binary)]
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    command = [str(binary), "--test-threads=1", "--nocapture"]
    if case is not None:
        command += ["--exact", case]
    ran = subprocess.run(command, text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(ran.stdout + ran.stderr)
    (directory / "source.json").write_text(json.dumps({"kind":"ACTUAL_NATIVE_RESTART_METHODS_REAL_POSIX_HOST_SEAMS",
        "native_execution":False,"runtime_sha256":hashlib.sha256(RUNTIME.read_bytes()).hexdigest(),
        "harness_sha256":hashlib.sha256(source_file.read_bytes()).hexdigest(),"mutation":mutation,
        "exit_code":ran.returncode},indent=2)+"\n")
    return ran


class NativeSignalRestartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = library()
        cls.temp = tempfile.TemporaryDirectory(prefix="cyx-signal-restart-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_SIGNAL_RESTART_EVIDENCE", cls.temp.name))

    def test_actual_no_effect_wait_restart_and_committed_io(self):
        result = execute(self.directory / "actual", self.libraries)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("12 passed", result.stdout)
        print(result.stdout)

    def test_rewind_and_original_lease_negative_controls(self):
        for mutation, case in (
            ("skip-frame-rewind", "pipe_restart_restores_original_call_only_after_original_lease_finishes"),
            ("publish-before-lease-release", "receipt_is_impossible_while_original_lease_or_unknown_effect_is_owned"),
            ("clear-receipt-before-frame-copy", "busy_frame_copy_keeps_the_one_restart_receipt_until_publication")):
            with self.subTest(mutation=mutation):
                result = execute(self.directory / mutation, self.libraries, mutation, case)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()

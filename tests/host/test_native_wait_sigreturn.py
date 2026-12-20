"""Execute the actual wait, signal frame, sigreturn and retry owner methods.

The original wait-mask harness supplies explicit clock, authentication and
stopped-memory seams. This suite adds the real syscall dispatcher and its
continuation, instead of substituting a set_mask call for rt_sigreturn. It is
host behavioral evidence; no EL0 instructions or target scheduler are run.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host import test_native_wait_signal_mask as masks
from tests.host.test_chromium_native_vm import block


HARNESS = Path(__file__).with_name("native_wait_sigreturn_harness.rs.in")


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise AssertionError("wait/sigreturn harness seam changed: " + old[:100])
    return source.replace(old, new)


def source(runtime_text=None, mutation=None):
    runtime = masks.RUNTIME.read_text() if runtime_text is None else runtime_text
    # Reuse the established actual wait/delivery methods and memory seams.
    # Its earlier tests deliberately are not counted as this suite's cases.
    common = masks.source().split("\n#[test]", 1)[0]
    common = replace_once(common,
        "use cyxia_posix::signal::{self, Actions, AltStack, Signals};",
        "use cyxia_posix::signal::{self, Action, Actions, AltStack, Signals};")
    common = replace_once(common, "#[derive(Debug)]\nenum RuntimeError",
                          "#[derive(Debug, PartialEq, Eq)]\nenum RuntimeError")
    common = replace_once(common, "#[derive(Clone)]\n    pub struct Context",
                          "#[derive(Clone, Debug, PartialEq, Eq)]\n    pub struct Context")
    common = replace_once(common, "#[derive(Clone, Copy)]\nstruct Space;",
        "#[derive(Clone, Copy)]\nstruct Space { actor:Identity, asid:u8 }\n"
        "impl Space { fn root(self)->u64 { 19 } }")
    common = replace_once(common, "#[derive(Clone, Copy)]\nstruct Identity { generation:u64 }",
        "#[derive(Clone, Copy, PartialEq, Eq)]\nstruct Identity { id:u64, generation:u64 }")
    common = replace_once(common, "subject:Identity{generation:1}",
                          "subject:Identity{id:1,generation:1}")
    common = replace_once(common, "matches!(nr,20|21|22|73)",
                          "matches!(nr,20|21|22|73|132|134|135|136|139|220)")
    common = replace_once(common,
        "struct Operation { phase:PipePhase,lease:cyxia_posix::native_process::PipeLease<'static> }",
        "struct Operation { phase:PipePhase,lease:cyxia_posix::native_process::PipeLease<'static>, actor:Identity }")
    common = replace_once(common, "pipes:Pipes,exec_in_progress:Option<usize>,parent_exited:bool }",
        "pipes:Pipes,exec_in_progress:Option<usize>,parent_exited:bool,"
        "exec:Option<Exec>,child:Option<Child>,exit_code:u8 }")
    common = replace_once(common, "struct Group<'a> { runtime:Runtime<'a>,vm:VmOwner<'a> }",
        "struct Group<'a> { runtime:Runtime<'a>,vm:VmOwner<'a>,owner:Space,receipt:Option<Receipt>,vfork_grant:bool }")
    common = replace_once(common,
        "pipes:Pipes::new(),exec_in_progress:None,parent_exited:false},vm:VmOwner{memory}}",
        "pipes:Pipes::new(),exec_in_progress:None,parent_exited:false,exec:None,child:None,exit_code:0},"
        "vm:VmOwner{memory},owner:Space{actor:Identity{id:1,generation:1},asid:0},receipt:None,vfork_grant:false}")
    common = replace_once(common, "fn runtime_current_space(&self)->Space { Space }",
                          "fn runtime_current_space(&self)->Space { self.owner }")
    common = replace_once(common, "fn runtime_space_for(&self,_:usize)->Space { Space }",
                          "fn runtime_space_for(&self,_:usize)->Space { self.owner }")
    methods = "\n".join(block(runtime, name) for name in (
        "fn runtime_signal_state(", "pub(super) fn runtime_syscall(",
        "pub(super) fn runtime_resume_wait("))
    result = HARNESS.read_text().replace("// COMMON_WAIT_HARNESS", common).replace(
        "// ACTUAL_SIGNAL_METHODS", methods.replace("pub(super)", "pub"))
    if mutation == "drop-restored-mask":
        result = replace_once(result,
            "self.runtime.contexts[index].signals.set_mask(mask);self.runtime.contexts[index].altstack=alt;",
            "let _ = mask;self.runtime.contexts[index].altstack=alt;")
    elif mutation == "drop-restored-registers":
        result = replace_once(result, "context.regs=saved.regs;context.pc=saved.pc;",
                              "let _ = saved.regs;context.pc=saved.pc;")
    elif mutation == "save-temporary-mask":
        result = replace_once(result, "let mask = self.runtime_signal_frame_mask(index);",
                              "let mask = self.runtime.contexts[index].signals.mask();")
    elif mutation == "treat-busy-as-bad-frame":
        retry = block(result, "Err(RuntimeError::Rejected(-11)) if nr==139=>{")
        result = replace_once(result, retry + ",", "")
    elif mutation == "bypass-process-sandbox":
        result = replace_once(result, "if !allowed {", "if false {")
    elif mutation == "alias-vfork-to-thread":
        branch = block(result, "Ok(Some(ProcessCall::Vfork)) => match")
        result = replace_once(result, branch,
            "Ok(Some(ProcessCall::Vfork)) => self.runtime_clone(context).map(|v| v as i64)")
    elif mutation is not None:
        raise AssertionError("unknown sigreturn mutation: " + mutation)
    return result


def execute(directory, libraries, runtime_text=None, mutation=None, case=None):
    directory.mkdir(parents=True, exist_ok=True)
    path, binary = directory / "sigreturn.rs", directory / "sigreturn"
    path.write_text(source(runtime_text, mutation))
    dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
               "--cfg", 'feature="v0303-native-ipc-trial"',
               "--extern", "cyxia_posix=" + str(libraries),
               "-L", "dependency=" + str(dependencies), "-o", str(binary)]
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    run = [str(binary), "--test-threads=1", "--nocapture"]
    if case is not None:
        run += ["--exact", case]
    result = subprocess.run(run, text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(result.stdout + result.stderr)
    (directory / "source.json").write_text(json.dumps({
        "kind": "ACTUAL_OWNER_SIGNAL_AND_WAIT_METHODS_HOST_MEMORY_SEAMS",
        "native_execution": False,
        "runtime_sha256": hashlib.sha256((masks.RUNTIME.read_text() if runtime_text is None else runtime_text).encode()).hexdigest(),
        "ipc_sha256": hashlib.sha256(masks.IPC.read_bytes()).hexdigest(),
        "harness_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "mutation": mutation, "compile_command": command, "run_command": run,
        "exit_code": result.returncode,
    }, indent=2) + "\n")
    return result


class NativeWaitSigreturnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = masks.library()
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-wait-sigreturn-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(os.environ.get("CYXIA_WAIT_SIGRETURN_EVIDENCE", cls.temporary.name))

    def test_actual_sigreturn_and_dispatch_continuation(self):
        result = execute(self.directory / "actual", self.libraries)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("14 passed", result.stdout)
        print(result.stdout)

    def test_frame_mask_and_saved_register_negative_controls(self):
        for mutation in ("drop-restored-mask", "drop-restored-registers", "save-temporary-mask"):
            with self.subTest(mutation=mutation):
                result = execute(self.directory / mutation, self.libraries, mutation=mutation,
                    case="actual_epoll_and_ppoll_sigreturn_restore_the_interrupted_context")
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("1 failed", result.stdout)

    def test_process_classification_cannot_grant_execve(self):
        result = execute(self.directory / "bypass-process-sandbox", self.libraries,
            mutation="bypass-process-sandbox",
            case="non_thread_clone_never_enters_the_signed_thread_backend")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertIn("unexpected exec", result.stderr)

    def test_vfork_must_never_reach_thread_creation(self):
        result = execute(self.directory / "alias-vfork-to-thread", self.libraries,
            mutation="alias-vfork-to-thread",
            case="non_thread_clone_never_enters_the_signed_thread_backend")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertIn("unexpected clone", result.stderr)

    def test_busy_frame_negative_control_executes_the_old_terminal_behavior(self):
        result = execute(self.directory / "treat-busy-as-bad-frame", self.libraries,
            mutation="treat-busy-as-bad-frame",
            case="temporary_frame_copy_busy_retries_the_same_nr139_before_any_el0_return")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 failed", result.stdout)
        self.assertIn("Some(Exited)", result.stderr)


if __name__ == "__main__":
    unittest.main()

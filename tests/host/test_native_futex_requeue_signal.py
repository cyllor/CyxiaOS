"""Actual native requeue, signal cancellation, timeout and resume transitions.

The current production methods and real POSIX signals/frames are exercised
together. Clock, virtual-to-physical mapping, stopped-memory copies and the
final D01 wake are explicit host seams. Atomic LDAR/MMU/EL0 execution belongs
to the separate native fixture; this module makes no native or L2 claim.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host import test_native_signal_restart as restart
from tests.host.test_chromium_native_vm import block
from tests.host.test_native_wait_signal_mask import library


RUNTIME = restart.RUNTIME
TEMPLATE = Path(__file__).with_name("native_futex_requeue_signal_harness.rs.in")


def source(mutation=None):
    runtime = RUNTIME.read_text()
    original_tests = restart.TEMPLATE.read_text()
    common = restart.source()
    if not common.endswith(original_tests):
        raise AssertionError("signal harness template boundary changed")
    # Keep the existing setup/frame helpers, without re-counting their tests.
    common = common[:-len(original_tests)]
    helpers = original_tests.split("\n#[test]", 1)[0]
    common = restart.replace_once(common, "fn now_ns()->u64{1}",
        "fn now_ns()->u64{CLOCK.get()}")
    read = "fn runtime_user_read(&self,_:Space,address:u64,out:&mut[u8])->Result<(),RuntimeError>{"
    common = restart.replace_once(common, read, read +
        "if address==192 && PIPE_INPUT_BUSY.get(){out[0]=b'!';return Err(RuntimeError::Rejected(-11));}")
    validate = "fn runtime_validate_write(&self,_:Space,address:u64,count:usize)->Result<(),RuntimeError>{"
    common = restart.replace_once(common, validate,
        validate + "if address==32 && PIPE_OUTPUT_BUSY.get(){return Err(RuntimeError::Rejected(-11));}")
    common = restart.replace_once(common, block(common, "enum Wait{", True),
        block(runtime, "enum Wait {", True))
    common = restart.replace_once(common,
        "#[derive(Clone,Copy,PartialEq,Eq)]struct FutexKey{address:u64,private:bool}",
        block(runtime, "struct FutexKey {", True))
    common = restart.replace_once(common, block(common, "fn runtime_futex_key("),
        block(runtime, "fn runtime_futex_key("))
    common = restart.replace_once(common,
        "struct Child{mode:Mode,released:bool}",
        "struct Child{mode:Mode,released:bool,reaped:bool}")
    for method in ("runtime_send_signal", "runtime_wait4", "runtime_table", "runtime_space_for",
                   "runtime_current_space", "runtime_process_identity"):
        anchor = "fn " + method + "("
        common = restart.replace_once(common, block(common, anchor), block(runtime, anchor))
    methods = "\n".join(block(runtime, name) for name in (
        "fn runtime_signal_target(", "fn runtime_futex_wait_result(",
        "fn runtime_pipe_wait_result(", "fn runtime_wait_word(", "pub(super) fn runtime_wake("))
    combined = common + "\nimpl Group {\n" + methods.replace("pub(super)", "pub") + "\n}\n" + helpers + TEMPLATE.read_text()
    if mutation == "remove-terminal-guard":
        combined = restart.replace_once(combined,
            "if row.wait.is_none() || row.wake_result.is_some(){return false;}", "")
    elif mutation == "drop-requeued-deadline":
        combined = restart.replace_once(combined,
            "address:target_address,key:target,bitset,deadline",
            "address:target_address,key:target,bitset,deadline:None")
    elif mutation == "accept-remapped-frame":
        combined = restart.replace_once(combined,
            "Ok(current) if current==key=>", "Ok(_)=>")
    elif mutation == "lose-pipe-input-retry":
        combined = restart.replace_once(combined,
            "operation.bytes[..operation.length].fill(0);",
            "return Err(RuntimeError::Rejected(-11));")
    elif mutation == "drop-wait-signal":
        combined = restart.replace_once(combined,
            "match self.runtime.processes[table].exit_signal {", "match None::<u32> {")
    elif mutation == "reverse-pipe-direction":
        combined = restart.replace_once(combined,
            "self.runtime_pipe_io(&regs, call == ProcessCall::Write)",
            "self.runtime_pipe_io(&regs, call == ProcessCall::Read)")
    elif mutation is not None:
        raise AssertionError(mutation)
    return combined


def execute(directory, libraries, mutation=None, case=None):
    directory.mkdir(parents=True, exist_ok=True)
    source_file, binary = directory / "requeue-signal.rs", directory / "requeue-signal"
    source_file.write_text(source(mutation))
    dependencies = libraries.parent if libraries.parent.name == "deps" else libraries.parent / "deps"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(source_file),
        "--extern", "cyxia_posix=" + str(libraries), "-L", "dependency=" + str(dependencies), "-o", str(binary)]
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    command = [str(binary), "--test-threads=1", "--nocapture"]
    if case:
        command += ["--exact", case]
    ran = subprocess.run(command, text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(ran.stdout + ran.stderr)
    (directory / "source.json").write_text(json.dumps({
        "kind": "ACTUAL_NATIVE_REQUEUE_SIGNAL_TIMEOUT_RESUME_REAL_POSIX_HOST_SEAMS",
        "native_execution": False,
        "runtime_sha256": hashlib.sha256(RUNTIME.read_bytes()).hexdigest(),
        "restart_source_sha256": hashlib.sha256((RUNTIME.with_suffix("") / "signal_restart.rs").read_bytes()).hexdigest(),
        "source_sha256": hashlib.sha256(source_file.read_bytes()).hexdigest(),
        "mutation": mutation, "exit_code": ran.returncode,
    }, indent=2) + "\n")
    return ran


class NativeFutexRequeueSignalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libraries = library()
        cls.temp = tempfile.TemporaryDirectory(prefix="cyx-futex-requeue-signal-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.output = Path(os.environ.get("CYXIA_FUTEX_REQUEUE_SIGNAL_EVIDENCE", cls.temp.name))

    def test_actual_requeue_signal_timeout_and_mapping_lifecycle(self):
        result = execute(self.output / "actual", self.libraries)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("10 passed", result.stdout)
        print(result.stdout)

    def test_terminal_deadline_and_mapping_negative_controls(self):
        for mutation, case in (
            ("lose-pipe-input-retry", "busy_first_write_keeps_the_original_description_after_close"),
            ("drop-wait-signal", "kill_and_wait4_keep_signal_cause_across_real_dispatch"),
            ("reverse-pipe-direction", "dispatch_preserves_pipe_direction_and_descriptor_ownership"),
            ("remove-terminal-guard", "requeued_first_terminal_rejects_late_publications"),
            ("drop-requeued-deadline", "requeued_timeout_publishes_once_and_survives_late_signal"),
            ("accept-remapped-frame", "remapped_target_cannot_wake_old_key_and_resumes_efault_once"),
        ):
            with self.subTest(mutation=mutation):
                result = execute(self.output / mutation, self.libraries, mutation, case)
                self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
                self.assertIn("1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()

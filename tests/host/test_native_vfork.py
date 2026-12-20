"""Exercise the real static vfork loan and bounded exec continuation.

D02, the loader, stopped page windows and registration are explicit host
seams. POSIX FD and signal state are real. Guest execution is a separate test.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block, declaration
from tests.host.test_native_wait_signal_mask import RUNTIME, library


def source():
    runtime = RUNTIME.read_text()
    loan = (RUNTIME.with_suffix("") / "vfork.rs").read_text()
    context = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
    methods = (
        "runtime_current_actor", "runtime_current_space", "runtime_space_for", "runtime_table",
        "runtime_session_id", "runtime_process_identity", "runtime_thread_context",
        "runtime_exec", "runtime_exec_snapshot", "runtime_exec_memory_step", "runtime_resume_exec",
        "runtime_commit_exec", "runtime_read_u64", "runtime_argument_geometry",
        "runtime_environment_stack", "runtime_build_stack", "runtime_cstring", "runtime_authenticate",
    )
    records = ("enum Mode {", "struct Child {", "enum ExecPhase {", "struct ExecPreparation {")
    constants = ("MAX_ARGUMENTS", "MAX_ENVIRONMENT", "MAX_EXEC_STRINGS", "MAX_COPY",
                 "MAX_ARGUMENT_BYTES", "SELF_EXEC_PATH", "EXEC_SNAPSHOT_BYTES_PER_TURN",
                 "LAUNCH_COPY_PAGES_PER_TURN")
    substitutions = {
        "// CONTEXT": block(context, "pub struct Context {", True) + "\n" + block(context, "impl Context {"),
        "// RECORDS": "\n".join(block(runtime, name, True) for name in records)
        + "\n" + block(runtime, "fn clone_context(")
        + "\n" + "\n".join(declaration(runtime, name).replace("pub(super)", "pub") for name in constants),
        "// METHODS": "\n".join(block(runtime, "fn " + name + "(") for name in methods),
        "// LOAN": block(loan, "impl Group {").replace("pub(in super::super)", "pub(super)"),
    }
    harness = Path(__file__).with_name("native_vfork_harness.rs.in").read_text()
    for marker, value in substitutions.items():
        harness = harness.replace(marker, value)
    return harness


class NativeVforkTests(unittest.TestCase):
    def test_loan_exit_exec_and_stale_receipts(self):
        lib = library()
        with tempfile.TemporaryDirectory(prefix="cyx-native-vfork-") as temporary:
            path, binary = Path(temporary) / "vfork.rs", Path(temporary) / "vfork"
            path.write_text(source())
            deps = lib.parent if lib.parent.name == "deps" else lib.parent / "deps"
            cmd = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
                   "--extern", "cyxia_posix=" + str(lib),
                   "-L", "dependency=" + str(deps), "-o", str(binary)]
            built = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1"], text=True, capture_output=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("5 passed", ran.stdout)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()

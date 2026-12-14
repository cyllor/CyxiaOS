"""Run actual dynamic read/caller continuations with the original POSIX owner.

Only the already-authorized FILE transport and stopped user-memory copies are
host seams. This does not stand in for admission, tokens, or native execution.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_file_execution_lease import rust_item
from native_runtime_file_support import ROOT, library, link_args

DYNAMIC = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/dynamic_runtime.rs"


def source():
    text = DYNAMIC.read_text()
    work = rust_item(text, "fn dynamic_work(")
    work = work[:work.index("            Work::Vm {")] + "}}"
    methods = [rust_item(text, "fn " + name + "(") for name in
               ("dynamic_fd", "dynamic_read_call", "dynamic_keep", "dynamic_resume", "dynamic_fail", "dynamic_fault_exit")]
    entry = rust_item(text, "fn dynamic_syscall(")
    entry = entry[:entry.index('        #[cfg(feature = "v0303-segmented-runtime-trial")]')] + "None}"
    methods.append(entry)
    return (Path(__file__).with_name("native_dynamic_file_owner_harness.rs.in").read_text()
            .replace("// ACTUAL_WORK", rust_item(text, "enum Work {").split("    Map {", 1)[0] + "}")
            .replace("// ACTUAL_PENDING", rust_item(text, "struct Pending {"))
            .replace("// ACTUAL_FD", rust_item(text, "struct Fd {"))
            .replace("// ACTUAL_METHODS", "\n".join([work, *methods])))


def execute(directory, parallel=False):
    path, binary = directory / "file-owner.rs", directory / "file-owner"
    path.write_text(source())
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(path),
               "-o", str(binary), *link_args(library()),
               "--cfg", 'feature="v0303-dynamic-thread-trial"']
    if parallel:
        command += ["--cfg", 'feature="v0303-group-parallel-trial"']
    built = subprocess.run(command, text=True, capture_output=True, timeout=60)
    (directory / "compile.log").write_text(built.stdout + built.stderr)
    if built.returncode:
        raise AssertionError(built.stdout + built.stderr)
    ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                         text=True, capture_output=True, timeout=30)
    (directory / "result.log").write_text(ran.stdout + ran.stderr)
    return ran


class NativeDynamicFileOwnerTests(unittest.TestCase):
    def test_actual_read_context_offset_close_and_failure_continuations(self):
        with tempfile.TemporaryDirectory(prefix="cyx-dynamic-file-owner-") as temporary:
            result = execute(Path(temporary))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            print(result.stdout)

    def test_parallel_worker_file_read_is_rejected_before_acceptance(self):
        with tempfile.TemporaryDirectory(prefix="cyx-dynamic-file-parallel-") as temporary:
            result = execute(Path(temporary), parallel=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            print(result.stdout)


if __name__ == "__main__":
    unittest.main()

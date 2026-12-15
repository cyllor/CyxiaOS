"""Actual native futex decoder/queue commits with explicit memory/clock seams.

The mapped-word primitive, when present, is extracted unchanged too. These
host checks prove bounded state transitions, not EL0, MMU or native timing.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block


RUNTIME = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs"
WINDOW = ROOT / "kernel/src/arch/aarch64/copy_window.rs"
TEMPLATE = Path(__file__).with_name("native_futex_requeue_harness.rs.in")


def source(mutation=None):
    runtime = RUNTIME.read_text()
    methods = "\n".join(block(runtime, signature) for signature in (
        "fn runtime_futex_key(", "fn runtime_futex(", "fn runtime_wake_futex(",
        "fn runtime_publish_wait(", "fn runtime_futex_wait_result("))
    for signature in ("fn runtime_futex_probe(", "fn runtime_requeue_futex("):
        if signature in runtime:
            methods += "\n" + block(runtime, signature)
    window = WINDOW.read_text()
    primitive = (block(window, "pub(crate) unsafe fn load_futex_word(")
                 if "pub(crate) unsafe fn load_futex_word(" in window else "")
    if mutation == "drop-requeued-deadline":
        needle = "address:target_address,key:target,bitset,deadline"
        assert methods.count(needle) == 1
        methods = methods.replace(needle, "address:target_address,key:target,bitset,deadline:None")
    elif mutation == "omit-compare":
        needle = "if observed!=regs[5] as u32"
        assert methods.count(needle) == 1
        methods = methods.replace(needle, "if false")
    elif mutation == "return-only-woken":
        needle = "woken+requeued"
        assert methods.count(needle) == 1
        methods = methods.replace(needle, "woken")
    elif mutation is not None:
        raise AssertionError(mutation)
    return TEMPLATE.read_text().replace("// ACTUAL_KEY", block(runtime, "struct FutexKey {", True)).replace(
        "// ACTUAL_METHODS", methods).replace("// ACTUAL_WORD_PRIMITIVE", primitive)


def execute(directory, mutation=None, case=None, arena=False):
    directory.mkdir(parents=True, exist_ok=True)
    test = directory / "requeue.rs"
    test.write_text(source(mutation))
    binary = directory / "requeue"
    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test", str(test), "-o", str(binary)]
    if arena:
        command += ["--cfg", 'feature="v0303-group-arena-trial"']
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
        "scope": "ACTUAL_NATIVE_FUTEX_HOST_MEMORY_CLOCK_SEAMS", "native_execution": False,
        "runtime_sha256": hashlib.sha256(RUNTIME.read_bytes()).hexdigest(),
        "window_sha256": hashlib.sha256(WINDOW.read_bytes()).hexdigest(),
        "test_sha256": hashlib.sha256(test.read_bytes()).hexdigest(),
        "mutation": mutation, "arena": arena, "exit_code": ran.returncode,
    }, indent=2) + "\n")
    return ran


class NativeFutexRequeueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="cyx-futex-requeue-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.output = Path(os.environ.get("CYXIA_FUTEX_REQUEUE_EVIDENCE", cls.temp.name))

    def test_actual_private_requeue_and_original_wait_custody(self):
        for arena in (False, True):
            with self.subTest(arena=arena):
                result = execute(self.output / ("arena" if arena else "fixed"), arena=arena)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                print(result.stdout)

    def test_comparison_deadline_and_affected_count_negative_controls(self):
        for mutation, case in (
            ("drop-requeued-deadline", "deadline_and_bitset_survive_without_new_enrollment"),
            ("omit-compare", "mismatching_compare_has_no_wake_or_move"),
            ("return-only-woken", "requeue_reports_both_woken_and_moved_waiters"),
        ):
            with self.subTest(mutation=mutation):
                result = execute(self.output / mutation, mutation, case)
                self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
                self.assertIn("1 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()

"""Execute native arena identity/loan/wait state machines from actual source.

The finite pool, user Context/pending payload, scheduler and copy-out adapters
are explicit host seams. Production selection, wake and retained-wake bodies
execute unchanged; these tests prove neither EL0 nor physical retirement.
Negative controls mutate the extracted production gate, never the assertions.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block, declaration


def actual_items():
    directory = ROOT / "kernel/src/arch/aarch64/production/signed_business"
    arena = (directory / "task_services/native_runtime/arena.rs").read_text()
    runtime = (directory / "task_services/native_runtime.rs").read_text()
    parallel = (directory / "task_services/parallel.rs").read_text()
    services = (directory / "task_services.rs").read_text()
    pool = (directory / "task_vm/pool.rs").read_text()
    methods = (
        "pub(super) fn runtime_checked_context(",
        "pub(super) fn runtime_selected_context(",
        "pub(super) fn runtime_selected_process(",
        "pub(in super::super) fn runtime_context_key(",
        "pub(in super::super) fn runtime_select_key(",
        "pub(in super::super) fn runtime_clear_selection(",
        "pub(in super::super) fn runtime_context_actor(",
        "pub(in super::super) fn runtime_context_space(",
        "pub(in super::super) fn runtime_context_live(",
        "pub(in super::super) fn runtime_context_closing(",
        "pub(in super::super) fn runtime_context_object(",
        "pub(in super::super) fn runtime_install_root_context(",
        "pub(in super::super) fn runtime_take_context(",
        "pub(in super::super) fn runtime_return_context(",
        "fn runtime_wait_target(", "fn runtime_wait_status(",
        "pub(super) fn runtime_commit_arena_wait(", "fn runtime_reap_orphaned_zombies(",
        "pub(super) fn runtime_arena_wait4(", "fn runtime_release_zombies(",
        "pub(in super::super) fn runtime_arena_wake(",
    )
    return "\n".join((
        declaration(arena, "SLOTS"),
        next(line for line in arena.splitlines() if line.startswith("static ARENA_REPORT:")),
        block(runtime, "pub(super) enum RuntimeError {", True),
        block(runtime, "enum Wait {", True),
        block(pool, "pub(in super::super) struct AddressSpaceKey {", True),
        *(block(arena, marker, True) for marker in (
            "pub(in super::super) struct ProcessKey {", "impl ProcessKey {",
            "pub(in super::super) struct ContextKey {", "impl ContextKey {",
            "pub(in super::super) enum Phase {",
            "pub(in super::super) struct ProcessRecord {", "impl ProcessRecord {",
            "pub(in super::super) struct ContextRecord {", "impl ContextRecord {")),
        "impl ContextRecord {", block(arena, "fn abandon_prepared("), "}",
        "impl Group {", *(block(arena, method) for method in methods),
        block(runtime, "fn runtime_futex_wait_result("),
        block(runtime, "fn runtime_pipe_wait_result("),
        block(runtime, "fn runtime_wait_word("),
        block(runtime, "fn runtime_publish_wait("),
        block(runtime, "fn runtime_complete_wait("),
        block(runtime, "pub(super) fn runtime_linux("),
        block(services, "fn wake_retained("), "}",
        block(parallel, "pub(in super::super) struct Turn {"),
        "impl Turn {", block(parallel, "fn complete("), "}",
    ))


class NativeArenaLifecycleTests(unittest.TestCase):
    def test_actual_identity_loan_wait_and_negative_controls(self):
        actual = actual_items()
        harness = Path(__file__).with_name("native_arena_lifecycle_harness.rs.in").read_text()
        linux = (ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs").read_text()
        harness = harness.replace("// ACTUAL_LINUX_PENDING", block(linux, "pub(super) fn pending("))
        no_copy_gate = actual.replace(
            "match copied{Ok(())=>(),Err(RuntimeError::Retained|RuntimeError::Rejected(-11))=>return Ok(None),Err(error)=>return Err(error)}",
            "// negative control: consume terminal even though copy-out failed")
        no_generation = actual.replace(
            "self.key == Some(key) && self.phase != Phase::Vacant",
            "self.key.is_some() && self.phase != Phase::Vacant")
        no_linux_wake = actual.replace("||self.runtime_linux().pending()", "")
        variants = (
            ("actual", actual, None, 0),
            ("copy-failure-reaps", no_copy_gate,
             "busy_copyout_preserves_terminal_and_original_wait", 101),
            ("ignores-record-generation", no_generation,
             "context_loan_cannot_be_returned_with_a_stale_key", 101),
            ("omit-linux-continuation-wake", no_linux_wake,
             "pending_linux_child_is_woken_without_consuming_request_or_context", 101),
        )
        for name, selected, case, expected in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory(prefix="cyx-arena-lifecycle-") as folder:
                if name != "actual":
                    self.assertNotEqual(selected, actual, "negative-control anchor must change actual source")
                folder = Path(folder)
                source = folder / "arena.rs"
                source.write_text(harness.replace("// ACTUAL_ITEMS", selected))
                built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                    "--cfg", 'feature="v0303-group-arena-trial"', str(source), "-o", str(folder / "arena")],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                command = [str(folder / "arena"), "--test-threads=1", "--nocapture"]
                if case:
                    command += ["--exact", f"native::arena::tests::{case}"]
                ran = subprocess.run(command, capture_output=True, text=True, timeout=60)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                if name == "actual":
                    print(ran.stdout)
                else:
                    self.assertIn(f"::{case} ... FAILED", ran.stdout)
                    print(f"negative-control {name}: expected exit {expected}, observed {ran.returncode}")


if __name__ == "__main__":
    unittest.main()

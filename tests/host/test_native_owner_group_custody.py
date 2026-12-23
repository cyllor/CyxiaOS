"""Execute the production context-loan gate with competing host threads.

This tests exclusive metadata and exact context release. Native scheduling,
EL0 entry, SGI and architectural ACK still require the separate Guest case.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/group_custody.rs"
PARALLEL = GATE.with_name("parallel.rs")

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import block
from test_native_owner_runtime_lifecycle import wake_source


def closing_source():
    parallel = PARALLEL.read_text()
    # Reuse the current actual Scheduler/domain types and production Group
    # wake methods. Their standalone test cases are not duplicated here.
    base = wake_source().split("\n#[test]\n", 1)[0]
    template = Path(__file__).with_name("native_owner_closing_harness.rs.in").read_text()
    actual = "\n".join(block(parallel, signature) for signature in (
        "fn actor(", "pub(in super::super) fn owns(", "fn access<", "fn finish<",
        "pub(in super::super) fn wake(", "pub(in super::super) struct Turn {",
        "impl Turn {", "enum Preparation {", "pub(in super::super) fn drive(",
        "fn drive_context(", "pub(in super::super) fn retire(",
    )).replace("pub(in super::super)", "pub")
    return base + template.replace("// ACTUAL_PARALLEL", actual).replace("ACTUAL_CUSTODY_PATH", str(GATE))


class GroupCustodyTests(unittest.TestCase):
    def test_actual_parallel_parent_terminal_publication(self):
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        cases = (
            "parent_fault_continuation_closes_before_settlement",
            "parent_linux_continuation_closes_before_settlement",
            "parent_syscall_exit_closes_before_settlement",
            "parent_unhandled_fault_closes_before_settlement",
            "timer_return_restores_child_under_the_stop_capture_guard",
            "deferred_child_returns_context_without_a_second_metadata_turn",
            "metadata_miss_retains_the_original_child_in_place",
            "child_exit_keeps_the_parent_admission_open",
            "wake_rechecks_closing_after_its_outer_check",
            "existing_child_return_is_captured_before_parent_drain",
            "nonterminal_parent_turns_keep_wake_and_admission_open",
        )
        with tempfile.TemporaryDirectory(prefix="cyx-parallel-closing-") as directory:
            path = Path(directory)
            source, binary = path / "test.rs", path / "test"
            source.write_text(closing_source())
            build = subprocess.run([
                rustc, "--edition=2024", "--test", str(source), "-o", str(binary),
                "--cfg", 'feature="v0303-native-owner-trial"',
                "--cfg", "cyxia_linux_process", "--cfg", 'feature="v0303-linux-process-trial"',
                "--cfg", 'feature="v0303-group-parallel-trial"',
            ], capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            # The actual production Custody is one-way and never reset. A
            # separate process gives each interleaving a fresh real static.
            for case in cases:
                with self.subTest(case=case):
                    run = subprocess.run([str(binary), "--exact", "closing::" + case],
                                         capture_output=True, text=True, timeout=30)
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    self.assertIn("1 passed", run.stdout)

    def test_actual_context_loans_and_metadata_exclusion(self):
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-group-custody-") as directory:
            path = Path(directory)
            source = path / "test.rs"
            source.write_text(f'#[path = "{GATE}"] mod actual;\n')
            build = subprocess.run([rustc, "--edition=2024", "--test", str(source), "-o", str(path / "test")],
                                   capture_output=True, text=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run([str(path / "test")], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("2 passed", run.stdout)


if __name__ == "__main__":
    unittest.main()

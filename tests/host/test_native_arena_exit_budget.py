"""Exercise the actual arena exit coordinator with explicit clock/VM seams.

The coordinator is extracted unchanged. These cases prove where work is
admitted and who retains closing/finalizer custody, not native execution time,
physical retirement, or scheduler settlement.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block


class NativeArenaExitBudgetTests(unittest.TestCase):
    def test_actual_exit_turn_and_deadline_custody(self):
        path = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/arena.rs"
        production = path.read_text()
        actual = block(production, "pub(super) fn runtime_arena_finish_exit(")
        if "fn runtime_arena_finish_exit_step(" in production:
            actual += "\n" + block(production, "fn runtime_arena_finish_exit_step(")
        actual += "\n" + block(production, "pub(in super::super) fn runtime_arena_shutdown_step(").replace("pub(in super::super)", "pub(super)")
        harness = Path(__file__).with_name("native_arena_exit_budget_harness.rs.in").read_text()
        with tempfile.TemporaryDirectory(prefix="cyx-arena-exit-budget-") as folder:
            folder = Path(folder)
            source = folder / "exit.rs"
            binary = folder / "exit"
            source.write_text(harness.replace("// ACTUAL_EXIT", actual))
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    str(source), "-o", str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"],
                                 capture_output=True, text=True, timeout=30)
            print(ran.stdout)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("8 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

"""Preserve real-grant fork accounting boundaries through the shared VM pool.

The implementation now has one pool and no Snapshot. The common actual-source
harness executes stored_usage/usage, retained ForkJob promises and the real
VmBudget/TableBudget/SparsePages. The old owned-one/vm-four grant still refuses
a sixth page; the fork grant permits it and refuses a seventh. Reserved child
frames consume their existing promise exactly once in all supported profiles.
This is accounting evidence, not physical frame or Guest execution evidence.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_native_vm_pool import native_source


class NativeOwnerForkBudgetTests(unittest.TestCase):
    def test_actual_aggregate_budget_with_old_and_fork_grants(self):
        with tempfile.TemporaryDirectory(prefix="cyx-fork-budget-") as directory:
            path, binary = Path(directory) / "budget.rs", Path(directory) / "budget"
            path.write_text(native_source())
            for profile, features in (
                ("bounded-v1", []),
                ("browser-capacity-v2", ["v0303-browser-capacity-trial"]),
                ("group-arena-v3", ["v0303-browser-capacity-trial", "v0303-group-arena-trial"]),
            ):
                with self.subTest(profile=profile):
                    command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test"]
                    for feature in ["v0303-native-fork-vm-trial", "v0303-native-owner-trial", *features]:
                        command.extend(["--cfg", f'feature="{feature}"'])
                    compiled = subprocess.run(command + [str(path), "-o", str(binary)],
                                              text=True, capture_output=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    ran = subprocess.run([str(binary), "native_pool_tests::", "--test-threads=1"],
                                         text=True, capture_output=True, timeout=30)
                    self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
                    for case in (
                        "planned_child_data_and_partial_reservations_count_once_with_real_grant_boundary",
                        "current_fork_grant_allows_third_child_page_but_refuses_another",
                        "planned_fork_copies_remain_charged_before_each_page_is_present",
                    ):
                        self.assertIn(case + " ... ok", ran.stdout)
                    print(profile + "\n" + ran.stdout)


if __name__ == "__main__":
    unittest.main()

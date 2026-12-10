"""Exercise actual managed-root fence methods with explicit hardware seams.

This checks ordering of root unlink, a fresh ExecutionSet phase, target ACK,
reader drain, and entry to canonical cleanup. The table/IRQ/cleanup adapters
are instrumented models; it does not claim native frame or cache evidence.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block


class ManagedRootFenceTests(unittest.TestCase):
    def test_actual_unlink_and_reclaim_gate(self):
        path = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/managed_roots.rs"
        actual = path.read_text()
        methods = "\n".join(block(actual, marker) for marker in (
            "fn execution_complete(", "pub(super) fn unlink_root(", "pub(super) fn reclaim_step(",
        ))
        self.assertEqual(methods.count("core::arch::asm!"), 1)
        methods = methods.replace("core::arch::asm!", "host_barrier!")
        harness = Path(__file__).with_name("native_managed_root_fence_harness.rs.in").read_text()
        harness = harness.replace("// ACTUAL_METHODS", methods)
        harness = harness.replace("ACTUAL_PROCESS_OWNER", str(ROOT / "crates/kernel-core/src/security/memory/process_owner.rs"))
        with tempfile.TemporaryDirectory(prefix="cyx-managed-root-fence-") as folder:
            folder = Path(folder)
            (folder / "root.rs").write_text(harness)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    str(folder / "root.rs"), "-o", str(folder / "root")],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(folder / "root"), "--test-threads=1", "--nocapture"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


if __name__ == "__main__":
    unittest.main()

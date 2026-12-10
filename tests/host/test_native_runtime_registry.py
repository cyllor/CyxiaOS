"""Run the real reusable registry against bounded platform/owner seams.

The registry, reader gates, generations and state transitions are actual
production source. Root/IRQ receipts are explicit test doubles: this is host
lifecycle evidence, not native root reclamation or target-CPU ACK evidence.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/runtime_registry.rs"

class RuntimeRegistryTests(unittest.TestCase):
    def test_actual_registry_lifecycle(self):
        harness = (Path(__file__).with_name("native_runtime_registry_harness.rs.in")).read_text()
        actual = "\n".join(line for line in REGISTRY.read_text().splitlines() if not line.startswith("//!"))
        memory = ROOT / "crates/kernel-core/src/security/memory/process_owner.rs"
        harness = harness.replace("// ACTUAL_REGISTRY", actual).replace("ACTUAL_PROCESS_OWNER", str(memory))
        with tempfile.TemporaryDirectory(prefix="cyx-runtime-registry-") as folder:
            path = Path(folder)
            (path / "registry.rs").write_text(harness)
            rustc = os.environ.get("RUSTC", "rustc")
            built = subprocess.run([rustc, "--edition=2024", "--cfg", 'feature="v0303-native-owner-trial"',
                                    "--test", str(path / "registry.rs"), "-o", str(path / "test")],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(path / "test"), "--test-threads=1", "--nocapture"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("test result: ok", ran.stdout)
            print(ran.stdout)

if __name__ == "__main__":
    unittest.main()

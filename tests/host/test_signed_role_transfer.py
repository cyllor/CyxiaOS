"""Compile the actual resident role transfer and race its ownership transitions."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class SignedRoleTransferTests(unittest.TestCase):
    def test_checked_transfer(self):
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        harness = Path(__file__).with_name("signed_role_transfer_harness.rs")
        with tempfile.TemporaryDirectory(prefix="cyx-role-transfer-") as out:
            binary = Path(out) / "transfer"
            for command in ([rustc, "--edition=2024", "--test", "-O", str(harness), "-o", str(binary)],
                            [str(binary), "--test-threads=1"]):
                run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("cross_cpu_claim_or_withdraw", run.stdout)
            self.assertIn("generation_exhaustion", run.stdout)


if __name__ == "__main__":
    unittest.main()

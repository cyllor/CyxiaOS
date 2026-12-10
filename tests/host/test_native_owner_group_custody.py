"""Execute the production context-loan gate with competing host threads.

This tests exclusive metadata and exact context release. Native scheduling,
EL0 entry, SGI and architectural ACK still require the separate Guest case.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/group_custody.rs"


class GroupCustodyTests(unittest.TestCase):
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

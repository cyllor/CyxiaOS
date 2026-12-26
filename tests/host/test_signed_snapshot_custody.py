"""Exercise the resident's actual advance method with a fault-injectable media owner."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "kernel/src/arch/aarch64/production/signed_resident/snapshots.rs"


class SignedSnapshotCustody(unittest.TestCase):
    def test_protection_custody(self):
        source = SOURCE.read_text()
        start = source.index("    pub(super) fn advance(")
        end = source.index("    fn maintain(", start)
        harness = Path(__file__).with_name("signed_snapshot_custody.rs.in").read_text()
        with tempfile.TemporaryDirectory(prefix="snapshot-custody-") as tmp:
            program = Path(tmp) / "custody.rs"
            binary = program.with_suffix("")
            program.write_text(harness.replace("// ADVANCE", source[start:end]))
            subprocess.run(["rustc", "--edition=2024", "--test", str(program), "-o", str(binary)],
                           cwd=ROOT, check=True, timeout=60)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("3 passed", run.stdout)


if __name__ == "__main__":
    unittest.main()

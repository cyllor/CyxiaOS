"""Host model for the FILE_SERVICE_EVIDENCE single-writer guard."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "host"))
from doctor import RUST_BIN, env
from test_governance_billing_priority import function


class FileEvidenceWriters(unittest.TestCase):
    def test_writers_are_serialized_by_busy_and_never_interleave_begin_finish(self):
        file_abi = (
            ROOT / "kernel/src/runtime/files/domain_file_abi.rs"
        ).read_text()
        diagnostics = (
            ROOT / "kernel/src/runtime/files/domain_file_abi/diagnostics.rs"
        ).read_text()
        template = (
            ROOT / "tests/host/file_evidence_writer_harness.rs"
        ).read_text()

        # Every writer to the bank goes through the same BUSY CAS.
        dispatch = function(file_abi, "pub(crate) fn dispatch(")
        guard = dispatch.index("let _guard = match acquire()")
        self.assertNotIn(".begin(", dispatch[:guard])
        self.assertNotIn("diagnostic_finish(", dispatch[:guard])
        self.assertEqual(dispatch.count(".begin("), 2)

        attempt = function(file_abi, "pub(crate) fn record_credit_attempt(")
        self.assertLess(
            attempt.index("acquire()"), attempt.index(".credit_attempt("),
            "record_credit_attempt must hold BUSY before touching the bank",
        )

        guard_source = (
            "static BUSY: AtomicBool = AtomicBool::new(false);\n"
            + file_abi[
                file_abi.index("struct Guard;"):file_abi.index("fn generation()")
            ]
        )
        template = template.replace("// WRITER_GUARD", guard_source)
        template = template.replace("// CREDIT_ATTEMPT", attempt)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "Cargo.toml").write_text(
                '[package]\nname="file-evidence-writers"\nversion="0.1.0"\n'
                'edition="2024"\n[lib]\npath="harness.rs"\n[workspace]\n'
            )
            (directory / "diagnostics.rs").write_text(diagnostics)
            (directory / "harness.rs").write_text(template)
            command = [
                str(RUST_BIN / "cargo"), "test", "--offline",
                "--manifest-path", str(directory / "Cargo.toml"),
                "--target-dir", str(ROOT / "target/host-file-evidence-writers"),
                "--", "--test-threads=1",
            ]
            result = subprocess.run(
                command, cwd=ROOT, env=env(), capture_output=True, text=True,
                timeout=120,
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("3 passed; 0 failed", output)

            # Negative control: without the BUSY acquisition the same host
            # model observes the credit writer entering the active window.
            unguarded = template.replace(
                "    let Ok(_guard) = acquire() else {\n        return;\n    };\n",
                "    // removed BUSY guard\n",
            )
            self.assertNotEqual(unguarded, template)
            (directory / "harness.rs").write_text(unguarded)
            result = subprocess.run(
                command, cwd=ROOT, env=env(), capture_output=True, text=True,
                timeout=120,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn(
                "credit attempt wrote inside an active begin..finish", output
            )


if __name__ == "__main__":
    unittest.main()

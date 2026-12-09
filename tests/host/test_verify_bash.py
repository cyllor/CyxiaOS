"""Evidence and isolation checks for the Bash host-reference acceptance runner."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import verify_bash


IDS = (
    "language", "arguments", "exit_status", "external_bash", "environment",
    "subshell", "command_substitution", "pipeline", "pipefail",
    "redirection_order", "append_truncate", "heredoc", "glob_cwd",
    "trap_wait", "command_failure", "wait_next", "process_substitution",
    "coprocess", "large_pipeline", "large_heredoc",
)


class BashEvidenceTests(unittest.TestCase):
    def test_complete_host_reference_ignores_parent_startup_and_loader_environment(self):
        bash = Path("/usr/bin/bash").resolve()
        if not bash.is_file():
            self.skipTest("the explicit host reference /usr/bin/bash is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            poisoned = root / "startup.bash"
            poisoned.write_text("printf 'STARTUP_FILE_WAS_EXECUTED\\n'; exit 94\n")
            output = root / "reference"
            with mock.patch.dict(os.environ, {
                "BASH_ENV": str(poisoned), "ENV": str(poisoned),
                "SHELLOPTS": "errexit:nounset", "BASHOPTS": "failglob",
                "LD_PRELOAD": "/nonexistent/injected-library.so",
                "BASH_FUNC_printf%%": "() { builtin printf 'POISON'; }",
            }):
                report = verify_bash.run_suite(bash, output)
            self.assertEqual(report["status"], "PASS",
                             [(case["id"], case["status"], case.get("checks"))
                              for case in report["cases"]])
            self.assertEqual(report["evidence_class"], "HOST_REFERENCE")
            self.assertFalse(report["native_support_claim"])
            self.assertEqual(report["denominator"], len(IDS))
            self.assertEqual(tuple(case["id"] for case in report["cases"]), IDS)
            self.assertEqual(report["passed"], len(IDS))
            self.assertEqual(report["binary"]["sha256_before"],
                             hashlib.sha256(bash.read_bytes()).hexdigest())
            self.assertEqual(report["binary"]["sha256_before"],
                             report["binary"]["sha256_after"])
            self.assertIn("GNU bash, version", report["version"]["text"])
            self.assertEqual(json.loads((output / "report.json").read_text()), report)
            for case in report["cases"]:
                self.assertEqual(case["status"], "PASS", case)
                self.assertEqual(case["timeout_seconds"], 10)
                for key in ("script", "stdout", "stderr"):
                    item = case[key]
                    raw = (output / item["path"]).read_bytes()
                    self.assertEqual(item["sha256"], hashlib.sha256(raw).hexdigest())
                    self.assertEqual(item["bytes"], len(raw))
                self.assertNotIn(b"POISON", (output / case["stdout"]["path"]).read_bytes())
            self.assertFalse(any(path.name.startswith(".work-") for path in output.iterdir()))

    def test_existing_output_and_relative_binary_are_rejected_without_overwriting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinel = root / "keep.txt"
            sentinel.write_text("preserve")
            with self.assertRaises((ValueError, FileExistsError)):
                verify_bash.run_suite(Path("/usr/bin/bash"), root)
            self.assertEqual(sentinel.read_text(), "preserve")
            with self.assertRaises(ValueError):
                verify_bash.run_suite(Path("bash"), root / "relative")
            self.assertFalse((root / "relative").exists())
            with self.assertRaises(FileNotFoundError):
                verify_bash.run_suite(root / "missing-bash", root / "missing")
            self.assertFalse((root / "missing").exists())

    def test_missing_behaviors_fail_every_case_without_reducing_the_denominator(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / "selected-test-executable"
            fake.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "if '--version' in sys.argv:\n"
                " print('GNU bash, version test-double')\n"
                "else:\n"
                " print('unsupported', file=sys.stderr)\n"
                " sys.exit(38)\n"
            )
            fake.chmod(0o700)
            report = verify_bash.run_suite(fake, root / "failed")
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["denominator"], len(IDS))
            self.assertEqual(report["passed"], 0)
            self.assertEqual(tuple(case["id"] for case in report["cases"]), IDS)
            self.assertTrue(all(case["status"] == "FAIL" for case in report["cases"]))

    def test_cli_cannot_self_label_host_execution_as_native(self):
        result = subprocess.run(
            [sys.executable, str(Path(verify_bash.__file__)), "--bash", "/usr/bin/bash",
             "--output", "/unused-output", "--evidence-class", "QEMU"],
            capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"invalid choice", result.stderr)

    def test_export_contains_every_case_and_no_execution_claim(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "export"
            with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("must not run")):
                manifest = verify_bash.export_cases(output)
            self.assertEqual(manifest["status"], "NOT_RUN")
            self.assertIsNone(manifest["evidence_class"])
            self.assertFalse(manifest["native_support_claim"])
            self.assertEqual(tuple(item["id"] for item in manifest["cases"]), IDS)
            for item in manifest["cases"]:
                self.assertEqual(item["status"], "NOT_RUN")
                self.assertIn("expected", item)
                path = output / item["script"]["path"]
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                                 item["script"]["sha256"])
            self.assertEqual(json.loads((output / "manifest.json").read_text()), manifest)

    @unittest.skipUnless(os.name == "posix", "process-group cleanup uses POSIX sessions")
    def test_timeout_preserves_raw_logs_and_kills_the_child_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            program = (
                "import os,time,sys\n"
                "child=os.fork()\n"
                "if child == 0:\n"
                " time.sleep(60)\n"
                "else:\n"
                " print(child,flush=True)\n"
                " print('raw-error',file=sys.stderr,flush=True)\n"
                " time.sleep(60)\n"
            )
            record = verify_bash.execute(
                [sys.executable, "-c", program], cwd=root, env={"PATH": ""},
                stdout_path=root / "out.log", stderr_path=root / "err.log",
                timeout_seconds=0.3,
            )
            self.assertTrue(record["timed_out"])
            self.assertEqual(record["returncode"], -signal.SIGKILL)
            self.assertEqual((root / "err.log").read_bytes(), b"raw-error\n")
            child = int((root / "out.log").read_text().strip())
            stat = Path(f"/proc/{child}/stat")
            deadline = time.monotonic() + 1
            state = None
            while time.monotonic() < deadline:
                try:
                    state = stat.read_text().split(")", 1)[1].split()[0]
                except FileNotFoundError:
                    state = None
                    break
                if state in ("Z", "X"):
                    break
                time.sleep(0.01)
            # Reaping an orphan belongs to the host init; a zombie is stopped.
            self.assertIn(state, (None, "Z", "X"))


if __name__ == "__main__":
    unittest.main()

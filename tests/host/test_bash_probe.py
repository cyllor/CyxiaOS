"""HOST_REFERENCE tests of the libc semantic probe, never CyxiaOS evidence.

The C program executes real fork/exec/file/pipe/signal operations.  These tests
compile it with the installed host compiler and run each case in a fresh process
group with an external deadline.  Set BASH_PROBE_HOST_LOG_DIR to retain commands,
stdout and stderr for each independent experiment.
"""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "user/ported/bash_probe.c"
COMPILER = shutil.which("cc") or shutil.which("gcc")


@unittest.skipUnless(os.name == "posix" and COMPILER, "requires a POSIX host and C compiler")
class BashProbeHostReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="bash-probe-host-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        cls.binary = cls.directory / "bash-probe"
        cls.log_directory = None
        if os.environ.get("BASH_PROBE_HOST_LOG_DIR"):
            cls.log_directory = Path(os.environ["BASH_PROBE_HOST_LOG_DIR"]).resolve()
            cls.log_directory.mkdir(parents=True, exist_ok=True)
        command = [COMPILER, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   str(SOURCE), "-o", str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        cls.record("compile", command, result.returncode, result.stdout, result.stderr)
        if result.returncode:
            raise AssertionError("HOST_REFERENCE compiler failed:\n" + result.stderr)

    @classmethod
    def record(cls, name, command, returncode, stdout, stderr):
        if cls.log_directory:
            (cls.log_directory / (name + ".stdout.txt")).write_text(stdout)
            (cls.log_directory / (name + ".stderr.txt")).write_text(stderr)
            (cls.log_directory / (name + ".json")).write_text(json.dumps({
                "evidence_class": "HOST_REFERENCE", "argv": command,
                "exit_code": returncode, "target_execution": "NOT_RUN",
                "stdout_file": name + ".stdout.txt", "stderr_file": name + ".stderr.txt",
            }, indent=2) + "\n")

    def run_probe(self, name, arguments):
        command = [str(self.binary), *arguments]
        process = subprocess.Popen(command, cwd=self.directory, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=3)
            self.record(name, command, process.returncode, stdout, stderr)
            self.fail(f"HOST_REFERENCE deadline exceeded for {name}")
        finally:
            # A failed probe must not leave an orphaned child in the host suite.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.record(name, command, process.returncode, stdout, stderr)
        return process.returncode, stdout, stderr

    def assert_case(self, case):
        result, stdout, stderr = self.run_probe(case, [
            "--case", case, "--self", str(self.binary), "--host-timeout", "5",
        ])
        self.assertEqual(result, 0, (case, stdout, stderr))
        self.assertEqual(stdout, f"BASH_PROBE case={case} PASS\n")
        self.assertEqual(stderr, "")

    def test_fork_private_memory_and_wait_status(self):
        self.assert_case("fork-wait")

    def test_exec_failure_then_same_pid_and_replaced_environment(self):
        self.assert_case("exec")

    def test_cloexec_closes_only_marked_descriptor(self):
        self.assert_case("cloexec")

    def test_fork_shares_offset_but_not_descriptor_table(self):
        self.assert_case("ofd")

    def test_pipe_writer_lifetime_eof_and_epipe(self):
        self.assert_case("pipe")

    def test_signal_pending_mask_and_handler_delivery(self):
        self.assert_case("signal")

    def test_missing_exec_image_cannot_report_pass(self):
        result, stdout, stderr = self.run_probe("missing-exec-image", [
            "--case", "exec", "--self", str(self.directory / "does-not-exist"),
            "--host-timeout", "5",
        ])
        self.assertNotEqual(result, 0)
        self.assertNotIn("PASS", stdout)
        self.assertIn("FAIL", stderr)

    def test_unknown_case_cannot_report_pass(self):
        result, stdout, _ = self.run_probe("unknown-case", ["--case", "not-a-case"])
        self.assertEqual(result, 2)
        self.assertNotIn("PASS", stdout)

    def test_exec_requires_explicit_self_path(self):
        result, stdout, _ = self.run_probe("missing-self", ["--case", "exec"])
        self.assertEqual(result, 2)
        self.assertNotIn("PASS", stdout)

    def test_host_watchdog_rejects_unbounded_or_invalid_values(self):
        for value in ("0", "61", "-1", "junk"):
            with self.subTest(value=value):
                result, stdout, _ = self.run_probe("bad-timeout-" + value, [
                    "--case", "signal", "--host-timeout", value,
                ])
                self.assertEqual(result, 2)
                self.assertNotIn("PASS", stdout)


if __name__ == "__main__":
    unittest.main()

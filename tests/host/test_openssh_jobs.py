"""Bash job-control oracle/evidence checks; Linux execution is HOST_REFERENCE."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import termios
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from tools import openssh_jobs as jobs
from tools import openssh_pty as pty
from tools import verify_openssh_service as service
from tools import verify_ported as ported

NONCE = "0123456789abcdef0123456789abcdef"


class JobEvidenceTests(unittest.TestCase):
    def test_three_denominators_remain_independent(self):
        self.assertEqual((len(service.STAGES), len(pty.STAGES), len(jobs.STAGES)), (7, 7, 8))
        self.assertEqual(jobs.stage_summary({})["counts"], {"PASS": 0, "FAIL": 0, "NOT_RUN": 8})
        complete = {name: {"status": "PASS"} for name in jobs.STAGES}
        self.assertEqual(jobs.stage_summary(complete)["status"], "PASS")
        complete["background_read"] = {"status": "FAIL"}
        self.assertEqual(jobs.stage_summary(complete)["status"], "FAIL")
        with self.assertRaises(ValueError):
            jobs.stage_summary({"synthetic_stage": {"status": "PASS"}})

    def test_complete_receipts_require_order_uniqueness_and_exact_nonce(self):
        expected = ["CYXIA_JOB_SETUP nonce=" + NONCE, "CYXIA_JOB_COMPLETE nonce=" + NONCE + " pid=7"]
        first, last = [line.encode() + b"\r\n" for line in expected]
        prompt = ("CYXIA_JOB_PROMPT nonce=" + NONCE + "\r\n").encode()
        self.assertEqual(jobs.parse_receipts(first + prompt + last, NONCE, expected), expected)
        for raw in (last, last + first, first + first + last, first + last + first,
                    first + last.replace(NONCE.encode(), b"f" * 32),
                    first + last + b"CYXIA_JOB_UNEXPECTED nonce=" + NONCE.encode() + b"\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                jobs.parse_receipts(raw, NONCE, expected)

    def test_jobs_requires_target_pid_and_specific_terminal_stop_reason(self):
        raw = b'[3]+    17 Stopped (tty input)        "$BASH" --noprofile --norc -c command\r\n'
        self.assertEqual(jobs.stopped_job(raw, 17, "input"), 3)
        self.assertIsNone(jobs.stopped_job(raw, 18, "input"))
        self.assertIsNone(jobs.stopped_job(raw, 17, "output"))
        self.assertIsNone(jobs.stopped_job(raw, 17, "suspend"))
        self.assertIsNone(jobs.stopped_job(raw.replace(b"Stopped (tty input)", b"Running"), 17, "input"))
        with self.assertRaises(ValueError):
            jobs.stopped_job(raw + raw, 17, "input")

    def test_commands_obey_the_real_canonical_line_budget(self):
        sent = []
        client = SimpleNamespace(stdout=bytearray(), send=sent.append)
        protocol = jobs.Protocol(client, NONCE)
        protocol.command("x" * 511)
        self.assertEqual(len(sent[0]), 512)
        for command in ("x" * 512, "printf ok\nexit", "printf ok\rexit"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                protocol.command(command)

    def test_only_the_new_terminal_profile_enables_tostop(self):
        master, slave = os.openpty()
        try:
            pty.configure_terminal(slave)
            self.assertFalse(termios.tcgetattr(slave)[3] & termios.TOSTOP)
            pty.configure_terminal(slave, tostop=True)
            self.assertTrue(termios.tcgetattr(slave)[3] & termios.TOSTOP)
            with self.assertRaises(ValueError):
                pty.configure_terminal(slave, tostop=1)
        finally:
            os.close(master)
            os.close(slave)

    def native_console(self, *, architecture="x86_64", **changes):
        row = dict(pid=17, state="Exited", code=130, exit_signal=2, parent_pid=16,
                   syscalls=40, heap_pages=0, image_pages=0, thread_count=0)
        row.update(changes)
        event = service.terminal_label(architecture) + b" pid=17 Exited code=130 free_pages=64\r\n"
        encoded = ("UserStatus { " + ", ".join(f"{key}: {value}" for key, value in row.items()) + " }\r\n").encode()
        return SimpleNamespace(raw=bytearray(event + encoded), until=lambda *args, **kwargs: None,
                               command=lambda command: len(event))

    def test_native_sigint_requires_signal_status_parent_and_reclaimed_resources(self):
        modules = (None, None, None, None, None, ported, None, None)
        for architecture in ("x86_64", "aarch64"):
            console = self.native_console(architecture=architecture)
            self.assertEqual(service.observe_job_exit(console, 17, 16, 130, 2, modules, architecture)["exit_signal"], 2)
        for change in (dict(exit_signal=0), dict(parent_pid=1), dict(code=0), dict(state="Waiting"),
                       dict(syscalls=0), dict(heap_pages=1), dict(image_pages=1), dict(thread_count=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                service.observe_job_exit(self.native_console(**change), 17, 16, 130, 2, modules, "x86_64")
        with self.assertRaises(ValueError):
            service.observe_job_exit(self.native_console(), 17, 16, 130, 0, modules, "x86_64")

    def test_late_capture_failure_cannot_preserve_job_acceptance(self):
        stages = {name: {"status": "PASS"} for name in service.STAGES}
        report = dict(sftp="PASS", pty="PASS", job_control="PASS", capture_failure="late UART failure",
                      pty_validation=dict(status="PASS", total=7),
                      job_control_validation=dict(status="PASS", total=8))
        service.finalize_status(report, stages, with_pty=True, with_job_control=True)
        self.assertEqual((report["status"], report["pty"], report["job_control"]), ("FAIL", "FAIL", "FAIL"))
        self.assertEqual((report["total"], report["pty_validation"]["total"],
                          report["job_control_validation"]["total"]), (7, 7, 8))
        self.assertIn("finalization_failure", report["job_control_validation"])

    def test_requested_jobs_missing_result_fails_otherwise_successful_service(self):
        stages = {name: {"status": "PASS"} for name in service.STAGES}
        report = dict(sftp="PASS", pty="NOT_RUN", job_control="NOT_RUN")
        service.finalize_status(report, stages, with_job_control=True)
        self.assertEqual(report["status"], "FAIL")


def host_controlling_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.dup2(0, 2)


@unittest.skipUnless(os.uname().sysname == "Linux" and shutil.which("bash")
                     and (os.geteuid() == 0 or (os.geteuid(), os.getegid()) == (1000, 1000)),
                     "HOST_REFERENCE requires Linux Bash and ordinary UID/GID1000")
class BashJobsHostReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="bash-jobs-host-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.logs = Path(os.environ.get("OPENSSH_JOB_HOST_LOG_DIR", cls.temporary.name)).resolve()
        cls.logs.mkdir(parents=True, exist_ok=True)
        cls.bash = Path(os.environ.get("CYXIA_BASH_JOB_HOST_BINARY", shutil.which("bash"))).resolve(strict=True)
        cls.identity = dict(evidence_class="HOST_REFERENCE", guest_execution="NOT_RUN",
                            bash_path=str(cls.bash), bash_sha256=hashlib.sha256(cls.bash.read_bytes()).hexdigest(),
                            sources={str(Path(module.__file__).resolve()):
                                     hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
                                     for module in (jobs, pty, service)})
        (cls.logs / "identities.json").write_text(json.dumps(cls.identity, indent=2) + "\n")

    def exercise(self, *, tostop=True):
        env = os.environ.copy()
        env.update(LC_ALL="C", TERM="dumb", HOME="/tmp")
        for variable in ("BASH_ENV", "ENV", "PROMPT_COMMAND"):
            env.pop(variable, None)
        identity = dict(user=1000, group=1000, extra_groups=[]) if os.geteuid() == 0 else {}
        directory = self.logs / ("complete" if tostop else "missing-tostop")
        client = pty.PtyClient([str(self.bash), "--noprofile", "--norc", "--noediting", "-i"],
                              None, directory, env, terminal_owner=(1000, 1000), tostop=tostop,
                              preexec_fn=host_controlling_terminal, **identity)
        stages = {}
        try:
            result = jobs.exercise(client, NONCE, stages, host_reference=True)
        finally:
            client.close()
        report = dict(self.identity, **result, **jobs.stage_summary(stages))
        report["capture_sha256"] = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                                    for name in ("stdout.log", "stderr.log", "input.bin", "events.json")}
        (directory / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
        return report, (directory / "stdout.log").read_bytes()

    def test_real_bash_stop_jobs_bg_fg_terminal_stops_and_interrupts(self):
        report, transcript = self.exercise()
        self.assertEqual(report["status"], "PASS", transcript.decode(errors="replace"))
        self.assertEqual(report["counts"], {"PASS": 8, "FAIL": 0, "NOT_RUN": 0})
        jobs.parse_receipts(transcript, NONCE, report["expected_receipts"])
        self.assertEqual(len({report["shell"]["pid"], report["reader_pid"], report["writer_pid"],
                              report["interrupted_pid"]}), 4)
        prompt = next(row for row in report["stages"] if row["stage"] == "prompt_interrupt")
        self.assertEqual(prompt["interrupts"], 8)
        self.assertFalse(prompt["general_siglongjmp_verified"])
        self.assertEqual(report["evidence_class"], "HOST_REFERENCE")

    def test_missing_tostop_cannot_imitate_background_write_acceptance(self):
        report, _ = self.exercise(tostop=False)
        self.assertEqual(report["status"], "FAIL")
        row = next(row for row in report["stages"] if row["stage"] == "background_write")
        self.assertEqual(row["status"], "FAIL")
        self.assertNotIn("interrupted_pid", report)


if __name__ == "__main__":
    unittest.main()

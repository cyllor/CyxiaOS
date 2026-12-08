"""HOST_REFERENCE checks for the OpenSSH dependency probe, not native acceptance."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "user/ported/openssh_probe.c"
COMPILER = shutil.which("cc")


@unittest.skipUnless(os.name == "posix" and COMPILER, "requires POSIX and a C compiler")
class OpenSSHProbeHostReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="openssh-probe-host-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        cls.directory.chmod(0o755)
        cls.binary = cls.directory / "openssh-probe"
        cls.logs = None
        if os.environ.get("OPENSSH_PROBE_HOST_LOG_DIR"):
            cls.logs = Path(os.environ["OPENSSH_PROBE_HOST_LOG_DIR"]).resolve()
            cls.logs.mkdir(parents=True, exist_ok=True)
        command = [COMPILER, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   str(SOURCE), "-o", str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        cls.record("compile", command, result.returncode, result.stdout, result.stderr)
        if result.returncode:
            raise AssertionError("HOST_REFERENCE compile failed:\n" + result.stderr)
        # This disposable exec target deliberately never sends a receipt. The
        # seccomp worker must kill and reap it within its own child deadline.
        cls.hanging_binary = cls.directory / "hanging-exec"
        hanging_source = cls.directory / "hanging-exec.c"
        hanging_source.write_text("#include <unistd.h>\nint main(void) { for (;;) pause(); }\n")
        command = [COMPILER, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   str(hanging_source), "-o", str(cls.hanging_binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        cls.record("compile-hanging-exec", command, result.returncode, result.stdout, result.stderr)
        if result.returncode:
            raise AssertionError("HOST_REFERENCE hanging target compile failed:\n" + result.stderr)
        cls.no_restart = None
        if os.uname().sysname == "Linux":
            # Fault injection: acknowledge SA_RESTART while installing a real
            # non-restarting handler. The probe must detect this via the saved
            # instruction/register context, rather than retrying in user space.
            cls.no_restart = cls.directory / "ignore-restart.so"
            injection_source = cls.directory / "ignore-restart.c"
            injection_source.write_text(r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
int sigaction(int number, const struct sigaction *action, struct sigaction *old)
{
    static int (*real_action)(int, const struct sigaction *, struct sigaction *);
    struct sigaction changed;
    if (!real_action) real_action = dlsym(RTLD_NEXT, "sigaction");
    if (!real_action) { errno = ENOSYS; return -1; }
    if (number == SIGUSR1 && action && (action->sa_flags & SA_SIGINFO)) {
        changed = *action;
        changed.sa_flags &= ~SA_RESTART;
        action = &changed;
    }
    return real_action(number, action, old);
}
''')
            command = [COMPILER, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                       "-shared", "-fPIC", str(injection_source), "-ldl", "-o", str(cls.no_restart)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            cls.record("compile-ignore-restart", command, result.returncode, result.stdout, result.stderr)
            if result.returncode:
                raise AssertionError("HOST_REFERENCE fault injector compile failed:\n" + result.stderr)

    @classmethod
    def record(cls, name, command, code, stdout, stderr):
        if cls.logs:
            (cls.logs / (name + ".stdout.txt")).write_text(stdout)
            (cls.logs / (name + ".stderr.txt")).write_text(stderr)
            (cls.logs / (name + ".json")).write_text(json.dumps({
                "evidence_class": "HOST_REFERENCE", "target_execution": "NOT_RUN",
                "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
                "native_no_dump_define": False,
                "argv": command, "exit_code": code,
                "stdout": name + ".stdout.txt", "stderr": name + ".stderr.txt",
            }, indent=2) + "\n")

    @staticmethod
    def unprivileged():
        return dict(user=65534, group=65534, extra_groups=[]) if os.geteuid() == 0 else {}

    def run_probe(self, case, self_path=None, receipt_label=None, preload=None):
        command = [str(self.binary), "--case", case, "--self",
                   str(self.binary if self_path is None else self_path)]
        # Never run the host probe with root authority, even on root CI workers.
        environment = os.environ.copy()
        if preload is not None:
            environment["LD_PRELOAD"] = str(preload)
        process = subprocess.Popen(command, cwd=self.directory, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, start_new_session=True,
                                   env=environment,
                                   **self.unprivileged())
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=3)
            self.fail(f"HOST_REFERENCE deadline for {case}: {stdout} {stderr}")
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.record(receipt_label or case + ("-missing-self" if self_path is not None else ""),
                    command, process.returncode, stdout, stderr)
        match = re.fullmatch(
            r"OPENSSH_PROBE case=([a-z-]+) status=(PASS|FAIL|BLOCKED) errno=([0-9]+)\n",
            stdout)
        self.assertIsNotNone(match, (process.returncode, stdout, stderr))
        self.assertEqual(match[1], case)
        self.assertEqual(process.returncode, {"PASS": 0, "FAIL": 1, "BLOCKED": 77}[match[2]])
        return match[2], int(match[3]), stderr

    def test_fork_exec_ppoll_itimer_read_restart_and_isolated_group_signals(self):
        self.assertEqual(self.run_probe("fork-exec")[:2], ("PASS", 0))

    @unittest.skipUnless(os.uname().sysname == "Linux", "requires Linux handler and preload ABI")
    def test_read_restart_acceptance_without_replay_is_rejected(self):
        status, error, detail = self.run_probe("fork-exec", receipt_label="fork-exec-ignored-restart",
                                              preload=self.no_restart)
        self.assertEqual((status, error), ("FAIL", errno.EPROTO))
        self.assertIn("stage=read-restart-saved-svc-context", detail)

    def test_scm_rights_survives_sender_close(self):
        self.assertEqual(self.run_probe("scm-rights")[:2], ("PASS", 0))

    def test_random_bytes_are_actually_read(self):
        self.assertEqual(self.run_probe("random")[:2], ("PASS", 0))

    def test_tcp_listener_exchanges_only_loopback_bytes(self):
        self.assertEqual(self.run_probe("tcp-listen")[:2], ("PASS", 0))

    def test_credentials_need_root_and_do_not_fake_success(self):
        self.assertEqual(self.run_probe("credentials")[:2], ("BLOCKED", errno.EPERM))

    def test_chroot_needs_root_and_does_not_fake_success(self):
        self.assertEqual(self.run_probe("chroot")[:2], ("BLOCKED", errno.EPERM))

    def test_single_3073_byte_write_partial_fsize_and_sandbox_limits_are_effective(self):
        limits = (resource.RLIMIT_FSIZE, resource.RLIMIT_NOFILE, resource.RLIMIT_NPROC)
        before = [resource.getrlimit(kind) for kind in limits]
        identity = (os.getuid(), os.geteuid(), os.getgid(), os.getegid(), os.getgroups())
        self.assertEqual(self.run_probe("rlimit")[:2], ("PASS", 0))
        self.assertEqual([resource.getrlimit(kind) for kind in limits], before)
        self.assertEqual((os.getuid(), os.geteuid(), os.getgid(), os.getegid(), os.getgroups()), identity)

    @unittest.skipUnless(os.uname().sysname == "Linux", "requires Linux seccomp UAPI")
    def test_seccomp_enforces_errno_kill_stacking_and_fork_exec_inheritance(self):
        self.assertEqual(self.run_probe("seccomp")[:2], ("PASS", 0))

    @unittest.skipUnless(os.uname().sysname == "Linux", "requires Linux seccomp UAPI")
    def test_seccomp_exec_failure_preserves_real_errno(self):
        status, error, detail = self.run_probe("seccomp", self.directory / "missing")
        self.assertEqual((status, error), ("FAIL", errno.ENOENT))
        self.assertIn("stage=seccomp-execve", detail)

    @unittest.skipUnless(os.uname().sysname == "Linux" and shutil.which("true"),
                         "requires Linux seccomp UAPI and a harmless exec target")
    def test_seccomp_exec_success_without_policy_receipt_is_not_pass(self):
        status, error, detail = self.run_probe("seccomp", Path(shutil.which("true")).resolve(),
                                               "seccomp-wrong-exec")
        self.assertEqual((status, error), ("FAIL", errno.ECHILD))
        self.assertIn("stage=seccomp-exec-child-status", detail)

    @unittest.skipUnless(os.uname().sysname == "Linux", "requires Linux seccomp UAPI")
    def test_seccomp_exec_hang_is_killed_before_supervisor_deadline(self):
        status, error, detail = self.run_probe("seccomp", self.hanging_binary,
                                               "seccomp-exec-timeout")
        self.assertEqual((status, error), ("FAIL", errno.ETIMEDOUT))
        self.assertIn("stage=seccomp-exec-child-deadline", detail)

    def test_seccomp_requires_absolute_self_before_starting_work(self):
        result = subprocess.run([str(self.binary), "--case", "seccomp"],
                                capture_output=True, text=True, timeout=3,
                                **self.unprivileged())
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("missing absolute --self", result.stderr)

    def test_exec_failure_preserves_real_errno(self):
        self.assertEqual(self.run_probe("fork-exec", self.directory / "missing")[:2],
                         ("FAIL", errno.ENOENT))

    def test_unknown_case_never_reports_pass(self):
        result = subprocess.run([str(self.binary), "--case", "unknown"],
                                capture_output=True, text=True, timeout=3,
                                **self.unprivileged())
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("status=PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()

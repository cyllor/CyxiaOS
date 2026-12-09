"""PTY evidence parsing and real Linux HOST_REFERENCE, never native acceptance."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import termios
from types import SimpleNamespace
import unittest

from tools import openssh_pty as pty
from tools import verify_openssh_service as service


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "user/ported/openssh_probe.c"
NONCE = "0123456789abcdef0123456789abcdef"
SHELL = ("CYXIA_SSH_PTY_SHELL nonce=" + NONCE +
         " uid=1000 euid=1000 gid=1000 bash=5.3.20(1)-release pid=17 ppid=16 "
         "flags=himBHs home=/home/cyxia cwd=/home/cyxia\r\n").encode()
READY = ("CYXIA_SSH_PTY_READY nonce=" + NONCE +
         " uid=1000 gid=1000 pid=18 ppid=17 sid=17 pgrp=18 foreground=18 "
         "tty=/dev/pts/0 rows=24 cols=80 erase=8 ispeed_code=14 ospeed_code=14 isolated_pid=19\r\n").encode()


class PtyEvidenceTests(unittest.TestCase):
    def test_interactive_shell_requires_nonce_real_identity_job_control_and_home(self):
        shell = pty.shell_identity(SHELL, NONCE)
        self.assertEqual((shell["pid"], shell["parent_pid"]), (17, 16))
        for data, nonce in ((SHELL + SHELL, NONCE), (SHELL, "a" * 32),
                            (SHELL.replace(b"euid=1000", b"euid=0"), NONCE),
                            (SHELL.replace(b"gid=1000", b"gid=0"), NONCE),
                            (SHELL.replace(b"himBHs", b"hiBHs"), NONCE),
                            (SHELL.replace(b"himBHs", b"hmBHs"), NONCE),
                            (SHELL.replace(b"bash=5.3.20(1)-release", b"bash=fake"), NONCE),
                            (SHELL.replace(b"cwd=/home/cyxia", b"cwd=/"), NONCE)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                pty.shell_identity(data, nonce)

    def test_foreground_probe_is_a_distinct_process_in_the_shell_session(self):
        shell = pty.shell_identity(SHELL, NONCE)
        row = pty.tty_identity(READY, NONCE, shell)
        self.assertEqual((row["pid"], row["sid"], row["foreground"], row["isolated_pid"]), (18, 17, 18, 19))
        self.assertTrue(row["foreign_session_steal_rejected"])
        for data in (READY + READY, READY.replace(b"sid=17", b"sid=18"),
                     READY.replace(b"pgrp=18", b"pgrp=17"), READY.replace(b"foreground=18", b"foreground=17"),
                     READY.replace(b"ppid=17", b"ppid=16"), READY.replace(b"isolated_pid=19", b"isolated_pid=18"),
                     READY.replace(b"rows=24", b"rows=0"), READY.replace(b"tty=/dev/pts/0", b"tty=/dev/null"),
                     READY.replace(b"erase=8", b"erase=127"), READY.replace(b"ispeed_code=14", b"ispeed_code=0"),
                     READY.replace(b"ospeed_code=14", b"ospeed_code=15"),
                     READY.replace(b"erase=8 ispeed_code=14 ospeed_code=14 ", b"")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                pty.tty_identity(data, NONCE, shell)

    def test_pty_ssh_forces_a_real_login_shell_without_a_remote_command(self):
        argv = service.pty_client_argv("/usr/bin/ssh", 41234, Path("/private/key"), Path("/private/known"))
        self.assertEqual(argv[-1], "cyxia@127.0.0.1")
        self.assertNotIn("-T", argv)
        self.assertNotIn("-oRequestTTY=no", argv)
        for value in ("-tt", "-vv", "-oRequestTTY=force", "-oEscapeChar=none",
                      "-oStrictHostKeyChecking=yes", "-oIdentityAgent=none", "-oIdentitiesOnly=yes",
                      "-oClearAllForwardings=yes", "-oPasswordAuthentication=no", "-oKbdInteractiveAuthentication=no"):
            self.assertIn(value, argv)
        for invalid in (True, 22, 65536):
            with self.assertRaises(ValueError):
                service.pty_client_argv("ssh", invalid, Path("key"), Path("known"))

    def test_explicit_host_terminal_modes_do_not_smuggle_flow_control(self):
        master, slave = os.openpty()
        try:
            pty.configure_terminal(slave)
            mode = termios.tcgetattr(slave)
            self.assertEqual(mode[0], termios.ICRNL)
            self.assertEqual(mode[1], termios.OPOST | termios.ONLCR)
            self.assertEqual(mode[3], termios.ICANON | termios.ISIG | termios.ECHO |
                             termios.ECHOE | termios.ECHOK | termios.ECHOCTL)
            self.assertEqual(mode[6][termios.VINTR], b"\x03")
            self.assertEqual(mode[6][termios.VERASE], b"\x08")
            self.assertEqual(mode[6][termios.VEOF], b"\x04")
            self.assertEqual((mode[4], mode[5]), (termios.B19200, termios.B19200))
            self.assertEqual(termios.tcgetwinsize(slave), (24, 80))
        finally:
            os.close(master)
            os.close(slave)

    def test_pty_and_original_service_denominators_are_independent(self):
        self.assertEqual(len(service.STAGES), 7)
        self.assertNotIn("pty_interactive", service.STAGES)
        partial = pty.stage_summary({"interactive_shell": {"status": "PASS"}})
        self.assertEqual((partial["status"], partial["total"], partial["counts"]["NOT_RUN"]), ("PARTIAL", 7, 6))
        complete = {name: {"status": "PASS"} for name in pty.STAGES}
        self.assertEqual(pty.stage_summary(complete)["status"], "PASS")
        complete["shell_return"] = {"status": "FAIL"}
        self.assertEqual(pty.stage_summary(complete)["status"], "FAIL")
        with self.assertRaises(ValueError):
            pty.stage_summary({"arbitrary": {"status": "PASS"}})

    def test_reclamation_needs_real_zero_pty_ownership_and_all_four_free_slots(self):
        raw = b"PTY_OBJECTS live=0 endpoints=0 sessions=0 pending_signals=0 free=4 capacity=4\r\n"
        service.require_pty_empty(service.pty_snapshot(raw))
        for field in (b"live", b"endpoints", b"sessions", b"pending_signals"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                service.require_pty_empty(service.pty_snapshot(raw.replace(field + b"=0", field + b"=1")))
        for data in (raw.replace(b"free=4", b"free=3"), raw.replace(b"capacity=4", b"capacity=8")):
            with self.assertRaises(ValueError):
                service.require_pty_empty(service.pty_snapshot(data))
        for data in (b"", raw + raw):
            with self.assertRaises(ValueError):
                service.pty_snapshot(data)

    def test_terminal_input_accepts_only_bounded_hex_nonces(self):
        self.assertIn(b"test -t 0", pty.shell_command(NONCE))
        self.assertIn(b'IFS= read -r cyx_after', pty.return_command(NONCE))
        for nonce in ("../etc/passwd", "a" * 31, "b" * 33, NONCE + "\nexit", "A" * 32):
            with self.assertRaises(ValueError):
                pty.shell_command(nonce)
            with self.assertRaises(ValueError):
                pty.return_command(nonce)

    def test_terminal_negotiation_failure_overrides_success_after_final_uart_drain(self):
        # Exercise the actual EOF gate and final report reducer. Even a fully
        # successful payload must fail if the diagnostic only arrives at drain.
        for diagnostic in pty.TTY_MODE_FAILURES:
            for late in (False, True):
                with self.subTest(diagnostic=diagnostic, late=late):
                    read_fd, write_fd = os.pipe()
                    os.close(write_fd)
                    warning = diagnostic + b"Invalid argument\r\n"
                    console = SimpleNamespace(raw=bytearray() if late else bytearray(warning))
                    def pump(*, require_running):
                        self.assertFalse(require_running)
                        if late:
                            console.raw.extend(warning)
                    console.pump = pump
                    report = dict(sftp="PASS", pty="PASS", pty_validation=dict(
                        status="PASS", total=7, counts={"PASS": 7, "FAIL": 0, "NOT_RUN": 0}))
                    stages = {name: {"status": "PASS"} for name in service.STAGES}
                    with os.fdopen(read_fd, "rb", buffering=0) as stream:
                        vm = SimpleNamespace(stdout=stream, poll=lambda: 0)
                        try:
                            service.finish_capture(console, vm, "x86_64", with_pty=True)
                        except ValueError as error:
                            report["capture_failure"] = str(error)
                    service.finalize_status(report, stages, with_pty=True)
                    self.assertEqual((report["status"], report["pty"], report["pty_validation"]["status"]),
                                     ("FAIL", "FAIL", "FAIL"))
                    self.assertEqual((report["total"], report["pty_validation"]["total"]), (7, 7))
                    self.assertIn("terminal-mode negotiation failed", report["capture_failure"])


def host_controlling_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    # The production remote Bash has all three standard FDs on the guest
    # slave. The HOST_REFERENCE shell must have the same real PTY condition.
    os.dup2(0, 2)


@unittest.skipUnless(os.uname().sysname == "Linux" and shutil.which("cc") and shutil.which("bash")
                     and (os.geteuid() == 0 or (os.geteuid(), os.getegid()) == (1000, 1000)),
                     "HOST_REFERENCE requires Linux C/Bash and an available ordinary UID/GID 1000")
class PtyProbeHostReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="openssh-pty-host-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        cls.directory.chmod(0o755)
        cls.binary = cls.directory / "openssh-probe"
        cls.compiler = Path(shutil.which("cc")).resolve()
        cls.bash = Path(shutil.which("bash")).resolve()
        command = [str(cls.compiler), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   str(SOURCE), "-o", str(cls.binary)]
        compiled = subprocess.run(command, capture_output=True, timeout=30)
        if compiled.returncode:
            raise AssertionError(compiled.stderr.decode())
        cls.logs = Path(os.environ["OPENSSH_PTY_HOST_LOG_DIR"]).resolve() if os.environ.get("OPENSSH_PTY_HOST_LOG_DIR") else cls.directory
        cls.logs.mkdir(parents=True, exist_ok=True)
        cls.identities = dict(evidence_class="HOST_REFERENCE", guest_execution="NOT_RUN",
                             source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
                             driver_sha256=hashlib.sha256(Path(pty.__file__).read_bytes()).hexdigest(),
                             binary_sha256=hashlib.sha256(cls.binary.read_bytes()).hexdigest(),
                             bash_sha256=hashlib.sha256(cls.bash.read_bytes()).hexdigest(),
                             compiler_sha256=hashlib.sha256(cls.compiler.read_bytes()).hexdigest(),
                             compile_argv=command, compile_exit_code=compiled.returncode)
        (cls.logs / "identities.json").write_text(json.dumps(cls.identities, indent=2) + "\n")

    def exercise(self, *, bad_permissions=False, old_defaults=False, old_speed=False):
        environment = os.environ.copy()
        environment.update(LC_ALL="C", TERM="dumb", HOME="/tmp")
        identity = dict(user=1000, group=1000, extra_groups=[]) if os.geteuid() == 0 else {}
        output = self.logs / ("bad-permissions" if bad_permissions else "old-default-modes" if old_defaults else
                              "old-speed-metadata" if old_speed else "interactive")
        client = pty.PtyClient([str(self.bash), "--noprofile", "--norc", "--noediting", "-i"],
                              None, output, environment, terminal_owner=(1000, 1000),
                              preexec_fn=host_controlling_terminal, **identity)
        stages = {}
        try:
            if bad_permissions:
                # TIOCGPTN's native-endian value, not the master ttyname.
                import struct
                number, = struct.unpack("I", fcntl.ioctl(client.master, 0x80045430, b"\0" * 4))
                os.chmod("/dev/pts/" + str(number), 0o620)
            if old_defaults or old_speed:
                modes = termios.tcgetattr(client.master)
                modes[4] = modes[5] = termios.B38400
                if old_defaults:
                    modes[6][termios.VERASE] = b"\x7f"
                termios.tcsetattr(client.master, termios.TCSANOW, modes)
            result = pty.exercise(client, NONCE, stages, probe=str(self.binary), host_reference=True)
        finally:
            client.close()
        report = dict(self.identities, result=result, **pty.stage_summary(stages))
        (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
        return result, report, (output / "stdout.log").read_bytes()

    def test_real_bash_terminal_line_signals_resize_eof_and_stop_continue(self):
        result, report, transcript = self.exercise()
        self.assertEqual(report["status"], "PASS", transcript.decode(errors="replace"))
        self.assertEqual(report["counts"], {"PASS": 7, "FAIL": 0, "NOT_RUN": 0})
        self.assertTrue(result["terminal"]["isolated_stop_continue_group_wait"])
        self.assertTrue(result["terminal"]["foreign_session_steal_rejected"])
        self.assertTrue(result["terminal"]["terminal_modes_negotiated"])
        self.assertEqual((result["terminal"]["erase_character"], result["terminal"]["input_speed_code"],
                          result["terminal"]["output_speed_code"]), (8, termios.B19200, termios.B19200))
        self.assertEqual(report["evidence_class"], "HOST_REFERENCE")
        self.assertEqual(report["guest_execution"], "NOT_RUN")

    def test_wrong_slave_permissions_cannot_be_reported_as_a_working_pty(self):
        _, report, transcript = self.exercise(bad_permissions=True)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn(b"stage=slave-metadata", transcript)
        self.assertNotIn(b"CYXIA_SSH_PTY_READY nonce=" + NONCE.encode(), transcript)

    def test_old_guest_default_modes_cannot_imitate_successful_negotiation(self):
        _, report, transcript = self.exercise(old_defaults=True)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn(b"stage=negotiated-modes-and-size", transcript)
        self.assertNotIn(b"CYXIA_SSH_PTY_READY nonce=" + NONCE.encode(), transcript)

    def test_nondefault_erase_alone_cannot_hide_unchanged_speed_metadata(self):
        _, report, transcript = self.exercise(old_speed=True)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn(b"stage=negotiated-modes-and-size", transcript)
        self.assertNotIn(b"CYXIA_SSH_PTY_READY nonce=" + NONCE.encode(), transcript)

    def test_probe_rejects_no_tty_and_invalid_nonce_without_a_success_receipt(self):
        for nonce in (NONCE, "bad-nonce"):
            process = subprocess.run([str(self.binary), "--pty-session", nonce], capture_output=True, timeout=3)
            self.assertEqual(process.returncode, 1)
            self.assertNotIn(b"CYXIA_SSH_PTY_READY", process.stdout)
            self.assertIn(b"CYXIA_SSH_PTY_ERROR", process.stderr)


if __name__ == "__main__":
    unittest.main()

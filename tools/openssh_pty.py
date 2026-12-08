#!/usr/bin/env python3
"""Bounded interactive SSH PTY control and strict target-evidence parsing.

This module does not launch a guest or establish kernel/catalog provenance.
verify_openssh_service supplies that boundary and witnesses native PID exits.
The control process is a real host ssh attached to a local PTY; terminal input
and SIGWINCH reach the guest through SSH, never through the guest console.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import subprocess
import termios
import time


STAGES = ("interactive_shell", "tty_identity", "canonical_input",
          "foreground_interrupt", "window_resize", "canonical_eof", "shell_return")
SCHEMA = "cyxia-openssh-interactive-pty-v1"
BUDGET = 256 * 1024
FATAL = re.compile(rb"^(?:USER|EL0) pid=[1-9][0-9]* (?:Fault|Timeout) code=[0-9]+\b", re.M)
AUTH = re.compile(rb'Authenticated to 127\.0\.0\.1[^\r\n]*using "publickey"\.')
ACCEPTED = re.compile(rb"PTY allocation request accepted on channel [0-9]+\r?\n")
TTY_MODE_FAILURES = (b"Setting tty modes failed:", b"cfsetispeed failed for ",
                     b"cfsetospeed failed for ", b"tcgetattr:")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def require_terminal_modes(raw):
    for diagnostic in TTY_MODE_FAILURES:
        require(diagnostic not in raw, "SSH terminal-mode negotiation failed: " + diagnostic.decode("ascii"))


def nonce_bytes(nonce):
    require(isinstance(nonce, str) and re.fullmatch(r"[0-9a-f]{32}", nonce) is not None,
            "invalid PTY session nonce")
    return nonce.encode("ascii")


def stage_summary(stages):
    require(set(stages) <= set(STAGES), "unknown PTY stage")
    rows = [dict(stage=name, **stages.get(name, {"status": "NOT_RUN"})) for name in STAGES]
    require(all(row["status"] in ("PASS", "FAIL", "NOT_RUN") for row in rows), "invalid PTY status")
    counts = {state: sum(row["status"] == state for row in rows) for state in ("PASS", "FAIL", "NOT_RUN")}
    status = "FAIL" if counts["FAIL"] else "PASS" if counts["PASS"] == len(STAGES) else (
        "PARTIAL" if counts["PASS"] else "NOT_RUN")
    return dict(status=status, total=len(STAGES), counts=counts, stages=rows)


def configure_terminal(fd, *, tostop=False):
    """Only explicit, implemented line-discipline flags enter SSH tty modes."""
    require(type(tostop) is bool, "invalid terminal TOSTOP request")
    attrs = termios.tcgetattr(fd)
    cc = [b"\0"] * len(attrs[6])
    for index, value in ((termios.VINTR, 3), (termios.VQUIT, 28), (termios.VERASE, 8),
                         (termios.VKILL, 21), (termios.VEOF, 4), (termios.VSUSP, 26),
                         (termios.VMIN, 1), (termios.VTIME, 0)):
        cc[index] = bytes([value])
    termios.tcsetattr(fd, termios.TCSANOW,
                     [termios.ICRNL, termios.OPOST | termios.ONLCR,
                      termios.CS8 | termios.CREAD | termios.HUPCL,
                      termios.ICANON | termios.ISIG | termios.ECHO | termios.ECHOE |
                      termios.ECHOK | termios.ECHOCTL | (termios.TOSTOP if tostop else 0),
                      termios.B19200, termios.B19200, cc])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))


def shell_command(nonce):
    nonce_bytes(nonce)
    return ("PS1=; PS2=; unset HISTFILE; test -t 0 && test -t 1 && test -t 2 && "
            "test \"$UID\" -eq 1000 && test \"$EUID\" -eq 1000 && "
            "test \"${GROUPS[0]}\" -eq 1000 && [[ $- == *i* && $- == *m* ]] && "
            "! test -r /ssh-test/hostkey && "
            "printf '\\nCYXIA_SSH_PTY_SHELL nonce=%s uid=%s euid=%s gid=%s bash=%s "
            "pid=%s ppid=%s flags=%s home=%s cwd=%s\\n' '" + nonce + "' "
            '"$UID" "$EUID" "${GROUPS[0]}" "$BASH_VERSION" "$$" "$PPID" "$-" "$HOME" "$PWD"'
            " || exit 70\n").encode("ascii")


def return_command(nonce):
    nonce_bytes(nonce)
    return ("cyx_status=$?; printf '\\nCYXIA_SSH_PTY_RETURN_READY nonce=%s pid=%s result=%s\\n' '" + nonce +
            "' \"$$\" \"$cyx_status\"; IFS= read -r cyx_after; "
            "test \"$cyx_after\" = 'RETURN_" + nonce + "' && test \"$cyx_status\" -eq 0 && "
            "printf '\\nCYXIA_SSH_PTY_RETURN nonce=%s pid=%s result=%s\\n' '" + nonce +
            "' \"$$\" \"$cyx_status\"; exit \"$cyx_status\"\n").encode("ascii")


def one(pattern, data, message):
    rows = list(re.finditer(pattern, data, re.M))
    require(len(rows) == 1, message)
    return rows[0]


def shell_identity(data, nonce, *, host_reference=False):
    n = nonce_bytes(nonce)
    row = one(rb"^CYXIA_SSH_PTY_SHELL nonce=" + n + rb" uid=([0-9]+) euid=([0-9]+) gid=([0-9]+) "
              rb"bash=([!-~]+) pid=([1-9][0-9]*) ppid=([1-9][0-9]*) flags=([a-zA-Z]+) "
              rb"home=([^\r\n ]+) cwd=([^\r\n ]+)\r?$", data, "missing or duplicate interactive Bash receipt")
    require(tuple(map(int, row.group(1, 2, 3))) == (1000, 1000, 1000), "PTY shell is not ordinary UID/GID 1000")
    require(re.fullmatch(rb"[0-9]+\.[0-9]+\.[0-9]+\([0-9]+\)-[a-z]+", row[4]) is not None,
            "PTY shell did not report an actual GNU Bash version")
    require(b"i" in row[7] and b"m" in row[7], "Bash interactive job control is disabled")
    if not host_reference:
        require(row.group(8, 9) == (b"/home/cyxia", b"/home/cyxia"), "PTY shell has wrong account home/cwd")
    return dict(uid=1000, euid=1000, gid=1000, bash_version=row[4].decode(), pid=int(row[5]),
                parent_pid=int(row[6]), flags=row[7].decode(), home=row[8].decode(), cwd=row[9].decode())


def tty_identity(data, nonce, shell):
    n = nonce_bytes(nonce)
    row = one(rb"^CYXIA_SSH_PTY_READY nonce=" + n + rb" uid=([0-9]+) gid=([0-9]+) "
              rb"pid=([1-9][0-9]*) ppid=([1-9][0-9]*) sid=([1-9][0-9]*) "
              rb"pgrp=([1-9][0-9]*) foreground=([1-9][0-9]*) tty=(/dev/pts/[0-9]+) "
              rb"rows=([0-9]+) cols=([0-9]+) erase=([0-9]+) "
              rb"ispeed_code=([0-9]+) ospeed_code=([0-9]+) isolated_pid=([1-9][0-9]*)\r?$",
              data, "missing or duplicate native PTY identity")
    uid, gid, pid, parent, sid, group, foreground = map(int, row.group(1, 2, 3, 4, 5, 6, 7))
    isolated = int(row[14])
    require((uid, gid) == (1000, 1000) and parent == sid == shell["pid"], "PTY process identity/session mismatch")
    require(pid == group == foreground and len({pid, isolated, shell["pid"]}) == 3,
            "PTY foreground group or isolation child is invalid")
    require(row.group(9, 10) == (b"24", b"80"), "initial SSH window size was not negotiated")
    require(tuple(map(int, row.group(11, 12, 13))) == (8, termios.B19200, termios.B19200),
            "SSH terminal modes did not replace the old guest defaults")
    return dict(uid=uid, gid=gid, pid=pid, parent_pid=parent, sid=sid, pgrp=group, foreground=foreground,
                tty=row[8].decode(), initial_rows=24, initial_cols=80, isolated_pid=isolated,
                terminal_modes_negotiated=True, erase_character=8,
                input_speed_code=int(row[12]), output_speed_code=int(row[13]),
                virtual_baud_metadata=19200, physical_baud_rate_verified=False,
                slave_owner_mode="1000:1000:0600", slave_stat_fstat_match=True,
                independent_ctty_open_flags=True, foreign_session_steal_rejected=True,
                isolated_stop_continue_group_wait=True, isolated_child_reaped_once=True,
                isolated_no_progress_while_stopped=True, ignored_sigcont_resumed_execution=True)


class PtyClient:
    """One bounded host controller; stdout and all typed input are retained."""
    def __init__(self, argv, console, directory, env, *, terminal_owner=None, tostop=False, **popen_kwargs):
        self.directory = Path(directory)
        self.directory.mkdir()
        self.console = console
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.input = bytearray()
        self.events = []
        self.tostop = tostop
        self.started = time.monotonic()
        self.master, slave = os.openpty()
        self.closed = set()
        self.process = None
        try:
            configure_terminal(slave, tostop=tostop)
            if terminal_owner is not None:
                os.fchown(slave, *terminal_owner)
                os.fchmod(slave, 0o600)
            os.set_blocking(self.master, False)
            self.process = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=subprocess.PIPE,
                                            env=env, start_new_session=True, **popen_kwargs)
            self.error_fd = self.process.stderr.fileno()
            os.set_blocking(self.error_fd, False)
            self.event("start", argv=[str(part) for part in argv], host_pid=self.process.pid)
        except BaseException:
            os.close(self.master)
            raise
        finally:
            os.close(slave)

    def event(self, name, **fields):
        self.events.append(dict(event=name, elapsed_seconds=time.monotonic() - self.started,
                                stdout_offset=len(self.stdout), stderr_offset=len(self.stderr), **fields))

    def pump(self, timeout=0.02):
        if self.console is not None:
            self.console.pump()
            require(not FATAL.search(self.console.raw), "guest Fault/Timeout during interactive SSH")
            require_terminal_modes(self.console.raw)
        open_fds = [fd for fd in (self.master, self.error_fd) if fd not in self.closed]
        ready = select.select(open_fds, [], [], timeout)[0] if open_fds else []
        for fd in ready:
            while True:
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    break
                except OSError as error:
                    if fd == self.master and error.errno == errno.EIO:
                        data = b""
                    else:
                        raise
                if not data:
                    self.closed.add(fd)
                    break
                buffer = self.stdout if fd == self.master else self.stderr
                buffer.extend(data)
                require(len(buffer) <= BUDGET, "interactive SSH output budget")

    def until(self, pattern, *, stream="stdout", timeout=20):
        require(stream in ("stdout", "stderr"), "unknown PTY output stream")
        deadline = time.monotonic() + timeout
        while True:
            self.pump()
            data = bytes(getattr(self, stream))
            match = re.search(pattern, data, re.M)
            if match:
                self.event("observed", pattern=pattern.decode("ascii"), stream=stream)
                return match
            require(b"CYXIA_SSH_PTY_ERROR " not in self.stdout, "native PTY probe failed; see stdout.log")
            if self.process.poll() is not None:
                self.pump(timeout=0)
                match = re.search(pattern, bytes(getattr(self, stream)), re.M)
                if match:
                    return match
                raise ValueError("interactive controller exited before required target evidence")
            require(time.monotonic() < deadline, "interactive PTY deadline: " + pattern.decode("ascii"))

    def send(self, data):
        require(isinstance(data, bytes) and len(self.input) + len(data) <= BUDGET, "PTY input budget")
        self.event("input", input_offset=len(self.input), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        self.input.extend(data)
        remaining = memoryview(data)
        deadline = time.monotonic() + 10
        while remaining:
            require(time.monotonic() < deadline and self.process.poll() is None, "PTY input write deadline")
            try:
                count = os.write(self.master, remaining)
                require(count > 0, "empty PTY write")
                remaining = remaining[count:]
            except BlockingIOError:
                self.pump()

    def resize(self, rows, cols):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        # The controller deliberately has no inherited host controlling tty.
        # Deliver the local resize notification explicitly; ssh still obtains
        # the actual local size and sends its ordinary SSH window-change packet.
        os.kill(self.process.pid, signal.SIGWINCH)
        self.event("local-window-change", rows=rows, cols=cols, host_signal="SIGWINCH")

    def finish(self, timeout=20):
        deadline = time.monotonic() + timeout
        while self.process.poll() is None or len(self.closed) != 2:
            require(time.monotonic() < deadline, "interactive SSH exit/EOF deadline")
            self.pump()
        self.event("exit", host_exit_code=self.process.returncode)
        return self.process.returncode

    def close(self):
        try:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=5)
                self.event("failure-cleanup-host-kill", host_exit_code=self.process.returncode)
            for _ in range(8):
                self.pump(timeout=0)
        finally:
            # Preserve observed evidence even when a late guest fault or a
            # console-capture error makes final draining fail.
            os.close(self.master)
            self.process.stderr.close()
            for name, data in (("stdout.log", self.stdout), ("stderr.log", self.stderr), ("input.bin", self.input)):
                (self.directory / name).write_bytes(data)
            (self.directory / "events.json").write_text(json.dumps(self.events, indent=2) + "\n")


def exercise(client, nonce, stages, *, probe="/bin/openssh-probe", host_reference=False):
    """Protocol only; host-reference callers cannot produce SSH acceptance."""
    n = nonce_bytes(nonce)
    current = "interactive_shell"
    result = {}
    try:
        if not host_reference:
            client.until(ACCEPTED.pattern, stream="stderr")
            require(AUTH.search(client.stderr), "interactive SSH lacked public-key authentication")
        client.send(shell_command(nonce))
        client.until(rb"^CYXIA_SSH_PTY_SHELL nonce=" + n + rb" [^\r\n]+\r?$")
        result["shell"] = shell_identity(bytes(client.stdout), nonce, host_reference=host_reference)
        stages[current] = dict(status="PASS", **result["shell"])
        current = "tty_identity"
        require(re.fullmatch(r"/[A-Za-z0-9_./-]+", probe) is not None and ".." not in Path(probe).parts,
                "invalid target PTY probe path")
        client.send((probe + " --pty-session " + nonce + "\n").encode("ascii"))
        client.until(rb"^CYXIA_SSH_PTY_READY nonce=" + n + rb" [^\r\n]+\r?$")
        result["terminal"] = tty_identity(bytes(client.stdout), nonce, result["shell"])
        stages[current] = dict(status="PASS", **result["terminal"])
        current = "canonical_input"
        prefix = b"PTY_EDIT_" + n + b"_helx"
        client.send(prefix + b"\x08lo\r")
        expected_bytes = len(b"PTY_EDIT_" + n + b"_hello\n")
        client.until(rb"^CYXIA_SSH_PTY_LINE nonce=" + n + rb" bytes=" + str(expected_bytes).encode() + rb"\r?$")
        require(prefix + b"\x08 \x08lo\r\n" in client.stdout,
                "real terminal canonical erase/echo was not observed")
        stages[current] = dict(status="PASS", bytes=expected_bytes, input_cr_to_nl=True,
                               erase_byte=8, erase_echo_hex="082008", echo_observed=True)
        current = "foreground_interrupt"
        client.until(rb"^CYXIA_SSH_PTY_INT_READY nonce=" + n + rb"\r?$")
        client.send(b"\x03")
        client.until(rb"^CYXIA_SSH_PTY_INT nonce=" + n + rb" count=1\r?$")
        require(b"^C" in client.stdout, "ECHOCTL did not expose the terminal interrupt character")
        stages[current] = dict(status="PASS", signal="SIGINT", count=1,
                               foreground_pgrp=result["terminal"]["pgrp"], control_byte=3)
        current = "window_resize"
        client.until(rb"^CYXIA_SSH_PTY_WINCH_READY nonce=" + n + rb"\r?$")
        client.resize(31, 97)
        client.until(rb"^CYXIA_SSH_PTY_WINCH nonce=" + n + rb" count=1 rows=31 cols=97\r?$")
        stages[current] = dict(status="PASS", signal="SIGWINCH", count=1,
                               initial_rows=24, initial_cols=80, rows=31, cols=97)
        current = "canonical_eof"
        client.until(rb"^CYXIA_SSH_PTY_EOF_READY nonce=" + n + rb"\r?$")
        client.send(b"\x04")
        client.until(rb"^CYXIA_SSH_PTY_EOF nonce=" + n + rb" bytes=0\r?$")
        client.until(rb"^CYXIA_SSH_PTY_DONE nonce=" + n + rb" pid=" + str(result["terminal"]["pid"]).encode() + rb"\r?$")
        stages[current] = dict(status="PASS", control_byte=4, read_bytes=0)
        current = "shell_return"
        client.send(return_command(nonce))
        shell_pid = str(result["shell"]["pid"]).encode()
        client.until(rb"^CYXIA_SSH_PTY_RETURN_READY nonce=" + n + rb" pid=" + shell_pid + rb" result=0\r?$")
        client.send(b"RETURN_" + n + b"\r")
        client.until(rb"^CYXIA_SSH_PTY_RETURN nonce=" + n + rb" pid=" + shell_pid + rb" result=0\r?$")
        require(client.finish() == 0, "interactive SSH did not exit 0")
        # Reject duplicate/replayed identity rows, including ones arriving at
        # EOF after a successful first observation. Authentication is separate.
        require(shell_identity(bytes(client.stdout), nonce, host_reference=host_reference) == result["shell"]
                and tty_identity(bytes(client.stdout), nonce, result["shell"]) == result["terminal"],
                "PTY identity changed during interaction")
        for name in ("LINE", "INT", "WINCH", "EOF", "DONE", "RETURN"):
            one(rb"^CYXIA_SSH_PTY_" + name.encode() + rb" nonce=" + n + rb" [^\r\n]+\r?$",
                bytes(client.stdout), "duplicate or missing final PTY phase: " + name)
        if not host_reference:
            require(AUTH.search(client.stderr) and ACCEPTED.search(client.stderr), "SSH PTY acceptance missing")
        stages[current] = dict(status="PASS", shell_pid=result["shell"]["pid"], probe_exit_code=0,
                               host_exit_code=0, shell_read_after_foreground_job=True)
        return result
    except Exception as error:
        stages[current] = dict(status="FAIL", error=str(error))
        result["error"] = str(error)
        return result


def run(argv, console, directory, env, nonce):
    stages = {}
    client = None
    report = dict(schema=SCHEMA, nonce=nonce, evidence_class="SSH_INTERACTIVE_PTY_QEMU",
                  production_verified=False, full_job_control_verified=False)
    try:
        nonce_bytes(nonce)
        client = PtyClient(argv, console, directory, env)
        report.update(exercise(client, nonce, stages))
    except Exception as error:
        stages[STAGES[0]] = dict(status="FAIL", error=str(error))
        report["error"] = str(error)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception as error:
                report["capture_failure"] = str(error)
    report.update(stage_summary(stages))
    if report.get("capture_failure"):
        report["status"] = "FAIL"
    directory = Path(directory)
    directory.mkdir(exist_ok=True)
    report["capture_sha256"] = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                                for name in ("stdout.log", "stderr.log", "input.bin", "events.json")
                                if (directory / name).is_file()}
    (directory / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report

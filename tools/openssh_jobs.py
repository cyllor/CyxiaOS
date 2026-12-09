#!/usr/bin/env python3
"""Real interactive Bash jobs over SSH; eight separate, bounded acceptance cases.

The existing SSH and PTY denominators do not change. Only Bash and its builtins
are needed in the target catalog. The service verifier supplies native process
observations and final reclamation; Linux host tests remain HOST_REFERENCE.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import time

if __package__:
    from . import openssh_pty as pty
else:
    import openssh_pty as pty

STAGES = ("interactive_shell", "stop_and_jobs", "background_read", "foreground_read",
          "background_write", "prompt_interrupt", "foreground_interrupt", "shell_exit")
SCHEMA = "cyxia-openssh-bash-jobs-v1"
PROMPT_INTERRUPTS = 8
MAX_JOB_POLLS = 64
LINE_BYTES = 512
require = pty.require


def stage_summary(stages):
    require(set(stages) <= set(STAGES), "unknown Bash job-control stage")
    rows = [dict(stage=name, **stages.get(name, {"status": "NOT_RUN"})) for name in STAGES]
    require(all(row["status"] in ("PASS", "FAIL", "NOT_RUN") for row in rows), "invalid Bash job status")
    counts = {state: sum(row["status"] == state for row in rows) for state in ("PASS", "FAIL", "NOT_RUN")}
    status = "FAIL" if counts["FAIL"] else "PASS" if counts["PASS"] == len(STAGES) else (
        "PARTIAL" if counts["PASS"] else "NOT_RUN")
    return dict(status=status, total=len(STAGES), counts=counts, stages=rows)


def parse_receipts(data, nonce, expected):
    """Every non-prompt job record must occur exactly once in observed order."""
    n = pty.nonce_bytes(nonce)
    prompt = b"CYXIA_JOB_PROMPT nonce=" + n
    actual = [line for line in re.findall(rb"^CYXIA_JOB_[^\r\n]*", data, re.M) if line != prompt]
    require(expected and actual == [line.encode("ascii") for line in expected],
            "missing, duplicate, reordered or unexpected Bash job receipts")
    return expected


def stopped_job(data, pid, reason):
    require(type(pid) is int and pid > 0 and reason in ("suspend", "input", "output"),
            "invalid expected Bash stopped job")
    state = b"Stopped" + (b"" if reason == "suspend" else b" \\(tty " + reason.encode() + b"\\)")
    rows = re.findall(rb"^\[([1-9][0-9]*)\][+ -][ \t]+" + str(pid).encode() +
                      rb"[ \t]+" + state + rb"[ \t]+\"\$BASH\"[^\r\n]*\r?$", data, re.M)
    require(len(rows) <= 1, "duplicate Bash jobs snapshot for one PID")
    return int(rows[0]) if rows else None


class Protocol:
    def __init__(self, client, nonce):
        self.client = client
        self.nonce = nonce
        self.n = pty.nonce_bytes(nonce)
        self.prompt = rb"^CYXIA_JOB_PROMPT nonce=" + self.n + rb"\r?$"
        self.deadline = time.monotonic() + 90
        self.receipts = []

    def until(self, pattern, after=0, timeout=20):
        require(type(after) is int and 0 <= after <= len(self.client.stdout), "invalid transcript cursor")
        end = min(self.deadline, time.monotonic() + timeout)
        expression = re.compile(pattern, re.M)
        while True:
            self.client.pump()
            match = expression.search(self.client.stdout, after)
            if match is not None:
                self.client.event("job-observed", pattern=pattern.decode("ascii"), after=after)
                return match
            if self.client.process.poll() is not None:
                self.client.pump(timeout=0)
                match = expression.search(self.client.stdout, after)
                if match is not None:
                    return match
                raise ValueError("interactive Bash exited before job-control evidence")
            require(time.monotonic() < end, "Bash job-control deadline: " + pattern.decode("ascii"))

    def command(self, command):
        require(isinstance(command, str) and "\n" not in command and "\r" not in command,
                "job-control command must be one canonical line")
        data = command.encode("ascii") + b"\n"
        require(len(data) <= LINE_BYTES, "job-control command exceeds target canonical line")
        before = len(self.client.stdout)
        self.client.send(data)
        return before

    def receipt(self, name, fields=b"", after=0):
        match = self.until(rb"^CYXIA_JOB_" + name.encode() + b" nonce=" + self.n + fields + rb"\r?$", after)
        self.receipts.append(match[0].rstrip(b"\r").decode("ascii"))
        return match

    def ready(self, after):
        return self.until(self.prompt, after)

    def jobs(self, pid, reason, tag):
        for attempt in range(MAX_JOB_POLLS):
            after = self.command('jobs -l; printf "\\nCYXIA_JOB_' + tag +
                                 ' nonce=%s n=' + str(attempt) + '\\n" "$CYX_JOB_NONCE"')
            done = self.receipt(tag, b" n=" + str(attempt).encode(), after)
            job = stopped_job(bytes(self.client.stdout[after:done.start()]), pid, reason)
            self.ready(done.end())
            if job is not None:
                return job
            # Pump rather than busy-send commands; both the native UART and
            # SSH transport make progress while the bounded child is admitted.
            self.client.pump(timeout=0.05)
        raise ValueError("Bash did not report the expected stopped job: " + reason)


def exercise(client, nonce, stages, *, host_reference=False, observe_exit=None):
    protocol = Protocol(client, nonce)
    current = STAGES[0]
    result = {"expected_receipts": protocol.receipts, "guest_processes": {}}

    def observe(pid, parent, code=0, signal=0):
        if observe_exit is not None:
            result["guest_processes"][str(pid)] = observe_exit(pid, parent, code, signal)

    try:
        require(host_reference or observe_exit is not None, "native Bash jobs require process observations")
        if not host_reference:
            client.until(pty.ACCEPTED.pattern, stream="stderr")
            require(pty.AUTH.search(client.stderr), "Bash jobs lacked public-key authentication")
        client.send(pty.shell_command(nonce))
        protocol.until(rb"^CYXIA_SSH_PTY_SHELL nonce=" + protocol.n + rb" [^\r\n]+\r?$")
        shell = pty.shell_identity(bytes(client.stdout), nonce, host_reference=host_reference)
        result["shell"] = shell
        protocol.command('export CYX_JOB_NONCE=' + nonce + ' LC_ALL=C; set +b; unset PROMPT_COMMAND BASH_ENV ENV; '
                         "PS1=$'\\nCYXIA_JOB_PROMPT nonce=" + nonce + "\\n'; "
                         'printf "\\nCYXIA_JOB_SETUP nonce=%s\\n" "$CYX_JOB_NONCE"')
        ready = protocol.receipt("SETUP")
        protocol.ready(ready.end())
        stages[current] = dict(status="PASS", **shell, terminal_tostop_requested=client.tostop)

        current = "stop_and_jobs"
        child = ('printf "\\nCYXIA_JOB_READ_READY nonce=%s pid=%s\\n" "$CYX_JOB_NONCE" "$$"; '
                 'IFS= read -r x; test "$x" = "RESUME_$CYX_JOB_NONCE" || exit 71; '
                 'printf "\\nCYXIA_JOB_READ_DONE nonce=%s pid=%s\\n" "$CYX_JOB_NONCE" "$$"')
        protocol.command('"$BASH" --noprofile --norc -c \'' + child + "'")
        reader = int(protocol.receipt("READ_READY", rb" pid=([1-9][0-9]*)")[1])
        require(reader != shell["pid"], "foreground reader reused shell PID")
        result["reader_pid"] = reader
        after = len(client.stdout)
        client.send(b"\x1a")
        protocol.ready(after)
        job = protocol.jobs(reader, "suspend", "STOP_JOBS")
        stages[current] = dict(status="PASS", pid=reader, job=job, control_byte=26,
                               bash_jobs_state="Stopped")

        current = "background_read"
        after = protocol.command("bg %" + str(job))
        protocol.ready(after)
        require(protocol.jobs(reader, "input", "READ_JOBS") == job,
                "background reader changed Bash job identity")
        stages[current] = dict(status="PASS", pid=reader, job=job, signal="SIGTTIN",
                               bash_jobs_state="Stopped (tty input)")

        current = "foreground_read"
        protocol.command('fg %' + str(job) + '; s=$?; printf "\\nCYXIA_JOB_FG_READ '
                         'nonce=%s result=%s\\n" "$CYX_JOB_NONCE" "$s"')
        client.send(b"RESUME_" + protocol.n + b"\r")
        protocol.receipt("READ_DONE", b" pid=" + str(reader).encode())
        done = protocol.receipt("FG_READ", b" result=0")
        protocol.ready(done.end())
        observe(reader, shell["pid"])
        stages[current] = dict(status="PASS", pid=reader, result=0, original_read_completed=True)

        current = "background_write"
        after = protocol.command('"$BASH" --noprofile --norc -c \'printf "\\nCYXIA_JOB_WRITE_DONE '
                                 'nonce=%s pid=%s\\n" "$CYX_JOB_NONCE" "$$"\' & p=$!; '
                                 'printf "\\nCYXIA_JOB_WRITE_LAUNCH nonce=%s pid=%s\\n" "$CYX_JOB_NONCE" "$p"')
        launched = protocol.receipt("WRITE_LAUNCH", rb" pid=([1-9][0-9]*)", after)
        writer = int(launched[1])
        require(writer not in (reader, shell["pid"]), "background writer reused a process identity")
        result["writer_pid"] = writer
        protocol.ready(launched.end())
        write_job = protocol.jobs(writer, "output", "WRITE_JOBS")
        require(re.search(rb"^CYXIA_JOB_WRITE_DONE ", client.stdout, re.M) is None,
                "background writer produced output before foreground continuation")
        protocol.command('fg %' + str(write_job) + '; s=$?; printf "\\nCYXIA_JOB_FG_WRITE '
                         'nonce=%s result=%s\\n" "$CYX_JOB_NONCE" "$s"')
        protocol.receipt("WRITE_DONE", b" pid=" + str(writer).encode())
        done = protocol.receipt("FG_WRITE", b" result=0")
        protocol.ready(done.end())
        observe(writer, shell["pid"])
        stages[current] = dict(status="PASS", pid=writer, job=write_job, signal="SIGTTOU",
                               bash_jobs_state="Stopped (tty output)", output_before_fg=False, result=0)

        current = "prompt_interrupt"
        for iteration in range(PROMPT_INTERRUPTS):
            after = len(client.stdout)
            client.send(b"\x03")
            # A newly printed PS1 is essential: sending the command alongside
            # Ctrl-C can lose its first character even on a real Linux Bash.
            protocol.ready(after)
            after = protocol.command('s=$?; printf "\\nCYXIA_JOB_PROMPT_INT nonce=%s n=' + str(iteration) +
                                     ' status=%s\\n" "$CYX_JOB_NONCE" "$s"')
            done = protocol.receipt("PROMPT_INT", b" n=" + str(iteration).encode() + b" status=130", after)
            protocol.ready(done.end())
        stages[current] = dict(status="PASS", shell_pid=shell["pid"], interrupts=PROMPT_INTERRUPTS,
                               control_byte=3, status_each=130, fresh_prompt_barriers=True,
                               general_siglongjmp_verified=False)

        current = "foreground_interrupt"
        after = protocol.command('"$BASH" --noprofile --norc -c \'printf "\\nCYXIA_JOB_INT_READY '
                                 'nonce=%s pid=%s\\n" "$CYX_JOB_NONCE" "$$"; IFS= read -r x; exit 72\'')
        interrupted = int(protocol.receipt("INT_READY", rb" pid=([1-9][0-9]*)", after)[1])
        require(interrupted not in (reader, writer, shell["pid"]), "interrupt job reused a process identity")
        result["interrupted_pid"] = interrupted
        after = len(client.stdout)
        client.send(b"\x03")
        protocol.ready(after)
        after = protocol.command('s=$?; printf "\\nCYXIA_JOB_FOREGROUND_INT nonce=%s '
                                 'status=%s\\n" "$CYX_JOB_NONCE" "$s"')
        done = protocol.receipt("FOREGROUND_INT", b" status=130", after)
        protocol.ready(done.end())
        observe(interrupted, shell["pid"], 130, 2)
        stages[current] = dict(status="PASS", pid=interrupted, shell_pid=shell["pid"],
                               control_byte=3, signal="SIGINT", shell_status=130)

        current = "shell_exit"
        after = protocol.command('jobs -p; printf "\\nCYXIA_JOB_COMPLETE nonce=%s pid=%s\\n" '
                                 '"$CYX_JOB_NONCE" "$$"; exit 0')
        done = protocol.receipt("COMPLETE", b" pid=" + str(shell["pid"]).encode(), after)
        require(re.search(rb"^[1-9][0-9]*\r?$", client.stdout[after:done.start()], re.M) is None,
                "Bash still has a live or stopped job")
        require(client.finish() == 0, "Bash job-control SSH client did not exit zero")
        observe(shell["pid"], shell["parent_pid"])
        parse_receipts(bytes(client.stdout), nonce, protocol.receipts)
        require(pty.shell_identity(bytes(client.stdout), nonce, host_reference=host_reference) == shell,
                "Bash shell identity changed during job control")
        if not host_reference:
            require(pty.AUTH.search(client.stderr) and pty.ACCEPTED.search(client.stderr),
                    "Bash jobs SSH public-key/PTY evidence is missing")
        stages[current] = dict(status="PASS", shell_pid=shell["pid"], host_exit_code=0, jobs_empty=True)
    except Exception as error:
        stages[current] = dict(status="FAIL", error=str(error))
        result["error"] = str(error)
    return result


def run(argv, console, directory, env, nonce, *, observe_exit):
    stages = {}
    client = None
    report = dict(schema=SCHEMA, nonce=nonce, evidence_class="SSH_BASH_JOB_CONTROL_QEMU",
                  production_verified=False, posix_certified=False)
    try:
        pty.nonce_bytes(nonce)
        client = pty.PtyClient(argv, console, directory, env, tostop=True)
        report.update(exercise(client, nonce, stages, observe_exit=observe_exit))
    except Exception as error:
        stages[STAGES[0]] = dict(status="FAIL", error=str(error))
        report["error"] = str(error)
    finally:
        if client is not None:
            try:
                client.close()
                if stages.get("shell_exit", {}).get("status") == "PASS":
                    parse_receipts(bytes(client.stdout), nonce, report["expected_receipts"])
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

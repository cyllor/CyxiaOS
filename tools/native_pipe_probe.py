"""Bounded native UART capture through QEMU's real stdin/stdout pipes.

This transport uses no socket or QMP. The guest's exit receipts establish user
program results; the subsequent host termination of the persistent VM is
recorded separately and never substituted for a guest process exit code.
"""
from __future__ import annotations

import os
from pathlib import Path
import select
import subprocess
import time

import os_signal_restart
import os_smoke
import os_x86
import x86_64 as pc
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
from storage import create_disk


class PipeTransport:
    def __init__(self, process):
        self.process = process

    def setblocking(self, blocking):
        os.set_blocking(self.process.stdout.fileno(), blocking)
        os.set_blocking(self.process.stdin.fileno(), blocking)

    def recv(self, size):
        return os.read(self.process.stdout.fileno(), size)

    def sendall(self, data):
        pc.require(len(data) <= 4096, "UART command exceeds bounded pipe write")
        remaining = memoryview(data)
        deadline = time.monotonic() + 5
        while remaining:
            pc.require(self.process.poll() is None, "QEMU exited before UART input")
            try:
                written = os.write(self.process.stdin.fileno(), remaining)
                pc.require(written > 0, "UART pipe accepted no bytes")
                remaining = remaining[written:]
            except BlockingIOError:
                left = deadline - time.monotonic()
                pc.require(left > 0, "UART pipe write timeout")
                select.select([], [self.process.stdin], [], min(left, 0.05))


class PipeConsole(os_smoke.Console):
    """The existing Console parser over actual guest UART pipe bytes."""
    def __init__(self, process, capture_path):
        super().__init__(PipeTransport(process), process, capture_path)


def stdio_run_probe(build, output, program, marker, checks, *, producer_entry=None,
                    end_pattern=None, required_fragments=(), verify_reclamation=False,
                    observe_exit=None, prepare=None, probe_timeout=20):
    pc.require(isinstance(probe_timeout, (int, float)) and 0 < probe_timeout <= 120,
               "probe timeout must be bounded to 120 seconds")
    build, output = Path(build), Path(output)
    output.mkdir(parents=True, exist_ok=False)
    manifest = pc.read_json(build / "build-manifest.json")
    image = build / "boot.bin"
    pc.require(manifest["status"] == "BUILT_NOT_RUN"
               and pc.sha(image) == manifest["artifacts"]["boot.bin"], "probe image identity mismatch")
    result = dict(status="FAIL", program=program, image_sha256=pc.sha(image),
                  full_os_verified=False, transport="qemu-uart-stdio-pipes",
                  producers=os_x86.producer_sources(producer_entry or __file__))
    process = console = None
    pc.prepare_native_lock(DEFAULT_NATIVE_LOCK)
    with native_lease(DEFAULT_NATIVE_LOCK):
        idle_native_host()
        disk = create_disk(output / "data.raw")
        argv = os_x86.launch_argv(pc.executable("qemu-system-x86_64"), image, disk=disk)
        result["qemu"] = pc.qemu_identity(argv[0])
        result["argv"] = argv
        pc.write_json(output / "qemu-command.json", argv)
        with (output / "qemu-stderr.log").open("wb") as errors:
            try:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=errors, bufsize=0, env=pc.env())
                console = PipeConsole(process, output / "serial.raw")
                console.until(os_smoke.PROMPT, timeout=60)
                if prepare is not None:
                    prepare(console)
                if verify_reclamation:
                    before = os_signal_restart.rights_snapshot(console)
                    result["reclamation"] = dict(status="FAIL", before=before)
                    pc.require(before["objects"]["capacity"] > 0 and
                               all(value == 0 for key, value in before["objects"].items()
                                   if key != "capacity"), "probe begins with live OFD state")
                started = time.monotonic()
                at = console.command("posix exec " + program)
                pid = console.until(rb"ELF pid=(\d+) started;", at).group(1)
                console.until(end_pattern or marker.encode() + rb" PASS\r?\n", at,
                              timeout=probe_timeout)
                console.until(rb"USER pid=" + pid + rb" Exited code=0\b", at, timeout=10)
                result["guest_process"] = {"pid": int(pid), "state": "Exited", "exit_code": 0}
                if observe_exit is not None:
                    result["exit_receipts"] = observe_exit(console)
                for name in checks:
                    pc.require((marker + " " + name + " PASS").encode() in console.raw[at:],
                               "missing actual guest check: " + name)
                for fragment in required_fragments:
                    pc.require(fragment in console.raw[at:], "missing actual guest result: " + repr(fragment))
                if verify_reclamation:
                    after = os_signal_restart.rights_snapshot(console)
                    result["reclamation"]["after"] = after
                    pc.require(after["objects"] == before["objects"], "guest leaked OFD state")
                    for name, counters in after["domains"].items():
                        initial = before["domains"][name]
                        grants = counters["granted"] - initial["granted"]
                        releases = counters["released"] - initial["released"]
                        units = counters["grant_units"] - initial["grant_units"]
                        released = counters["release_units"] - initial["release_units"]
                        pc.require(grants == releases and grants > 0 and units == released and units > 0,
                                   "unbalanced guest rights receipts: " + name)
                    result["reclamation"]["status"] = "PASS"
                result.update(status="PASS", checks=list(checks),
                              probe_seconds=round(time.monotonic() - started, 3))
            except Exception as error:
                result["error"] = str(error)
            finally:
                if console is not None:
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (ValueError, OSError) as error:
                            # pump treats normal pipe EOF as an empty read. An
                            # exception here instead means lost capture or a
                            # real failure marker, even after case success.
                            detail = f"{type(error).__name__}: {error}"
                            result.update(status="FAIL", tail_error=detail)
                            result.setdefault("error", "tail capture failed: " + detail)
                            break
                        time.sleep(0.01)
                    pc.write_json(output / "commands.json", console.commands)
                    result["serial_sha256"] = pc.sha(output / "serial.raw")
                if process is not None:
                    result["qemu_exit_before_host_stop"] = process.poll()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                            result["qemu_stop"] = "host-terminate-after-capture"
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
                            result["qemu_stop"] = "host-kill-after-stop-timeout"
                            result["status"] = "FAIL"
                    else:
                        result["qemu_stop"] = "exited-without-host-stop"
                        result["status"] = "FAIL"
                    result["qemu_exit_code"] = process.returncode
                    process.stdin.close()
                    process.stdout.close()
    pc.write_json(output / "result.json", result)
    return int(result["status"] != "PASS")

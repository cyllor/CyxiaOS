#!/usr/bin/env python3
"""Exercise the x86 V0.30.2 CPU pool, user IPC and VirtIO checkpoint recovery."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import time

import os_x86
import x86_64 as pc
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease


TURN = re.compile(
    rb"^USER_(BSP|AP) cpu=(\d+) enters=(\d+) cancelled=\d+ preemptions=\d+"
    rb" syscalls=(\d+) faults=(\d+) last_pid=\d+ last_tid=\d+ entered_ns=(\d+)"
    rb" returned_ns=(\d+) local_syscalls=\d+ source=HPET_WALL cpu_billing=false\r?$",
    re.MULTILINE,
)
CONTROL_LABEL = b"CYXIA_CONTROL_PLANE"
READY = re.compile(rb"^USER_CPU_READY slot=(\d+) apic_id=(\d+) generation=(\d+)\r?$", re.MULTILINE)
DURABLE = re.compile(
    rb"^STORAGE_DURABLE generation=([1-9]\d*) slot=(\d+) bytes=([1-9]\d*)"
    rb" flushes=(\d+) MECHANISM\r?\n", re.MULTILINE,
)
RECOVERED = re.compile(rb"^STORAGE_RECOVERED generation=(\d+) slot=(\d+) BOOTSTRAP\r?\n", re.MULTILINE)
PROMPT = b"cyxia:/> "
FILE_CONTENTS = re.compile(rb"^hello from EL0\r?\n", re.MULTILINE)
VOLATILE_PATH = "/v0302-volatile"
NOT_FOUND = re.compile(rb"^error: NotFound\r?\n", re.MULTILINE)
DISK_BYTES = 2 * 1024 * 1024
SERIAL_LIMIT = 1024 * 1024
CLEANUP_TIMEOUT = 2
POSIX_OK = b"POSIX EL0 C program: PASS"
IPC_SERVER_OK = b"NATIVE_IPC_SERVER_PASS"
IPC_CLIENT_OK = b"NATIVE_IPC_CLIENT_PASS"
REPORT_END = b"AI_SYSTEM_END"
USER_EXIT = re.compile(rb"USER pid=(\d+) Exited code=(-?\d+) free_pages=\d+"
                       rb" fault=0x[0-9a-fA-F]+ far=0x[0-9a-fA-F]+")


def verify_control_state(serial: bytes, mode: str) -> None:
    pc.require(mode in ("on", "off"), "invalid control plane expectation")
    enabled = b"true" if mode == "on" else b"false"
    expected = CONTROL_LABEL + b" enabled=" + enabled + b" attachment=absent"
    observed = [line for line in serial.splitlines() if line.split(maxsplit=1)[:1] == [CONTROL_LABEL]]
    pc.require(observed == [expected], f"expected one x86 control state for {mode}, got {observed!r}")


def verify_final_control_state(raw: bytes, mode: str, count: int) -> None:
    """Fixed-mode candidate only: no authorized attachment transition in this run."""
    pc.require(mode in ("on", "off"), "invalid control plane expectation")
    enabled = b"true" if mode == "on" else b"false"
    expected = CONTROL_LABEL + b" enabled=" + enabled + b" attachment=absent"
    parts = raw.split(b"\n")
    pc.require(CONTROL_LABEL not in parts[-1], "unterminated control state")
    observed = [line.removesuffix(b"\r") for line in parts[:-1] if CONTROL_LABEL in line]
    pc.require(observed == [expected] * count, "invalid final control state receipts")


class Serial:
    def __init__(self, vm, timeout):
        self.vm = vm
        self.capture = bytearray()
        self.deadline = time.monotonic() + timeout

    def receive(self, expected):
        wait = self.deadline - time.monotonic()
        pc.require(wait > 0 and select.select([self.vm.stdout], [], [], wait)[0],
                   f"guest timeout waiting for {expected!r}")
        data = os.read(self.vm.stdout.fileno(), 65536)
        pc.require(data, f"QEMU exited waiting for {expected!r}")
        self.capture.extend(data)
        pc.require(len(self.capture) <= SERIAL_LIMIT, "guest serial exceeded 1 MiB")

    def wait_for(self, *markers: bytes, start: int = 0) -> None:
        while any(self.capture.find(marker, start) == -1 for marker in markers):
            self.receive(markers)

    def until(self, pattern, start=0):
        while (outcome := pattern.search(self.capture, start)) is None:
            self.receive(pattern.pattern)
        return outcome

    def wait_line(self, marker, start=0):
        return self.until(re.compile(rb"^" + re.escape(marker) + rb"\r?\n", re.MULTILINE), start)

    def wait_exit(self, pid, start=0):
        pattern = rb"^USER pid=" + str(pid).encode() + rb" Exited code=0 free_pages=\d+"
        return self.until(re.compile(pattern + rb" fault=0x[0-9a-fA-F]+ far=0x[0-9a-fA-F]+\r?\n",
                                     re.MULTILINE), start)

    def drain(self, deadline):
        """Read until actual pipe EOF, without extending the cleanup deadline."""
        while True:
            remaining = deadline - time.monotonic()
            pc.require(remaining > 0 and select.select([self.vm.stdout], [], [], remaining)[0],
                       "QEMU UART drain timeout")
            data = os.read(self.vm.stdout.fileno(), 65536)
            if not data:
                return
            self.capture.extend(data)
            pc.require(len(self.capture) <= SERIAL_LIMIT, "guest serial exceeded 1 MiB during drain")

    def command(self, line: str) -> int:
        start = len(self.capture)
        self.vm.stdin.write(line.encode("ascii") + b"\n")
        return start


def finish_host(serial, result, stderr_path):
    """Host-only cleanup. No implication about Guest resource retirement."""
    vm = serial.vm
    result.update(host_terminate_requested=False, host_forced_kill=False,
                  host_uart_eof=False, host_returncode=None)
    try:
        pc.require(vm.poll() is None, "QEMU exited before requested cleanup")
        vm.terminate()
        result["host_terminate_requested"] = True
        deadline = time.monotonic() + CLEANUP_TIMEOUT
        serial.drain(deadline)
        result["host_uart_eof"] = True
        vm.wait(timeout=max(0, deadline - time.monotonic()))
        result["host_returncode"] = vm.returncode
        if vm.returncode == 0:
            # QEMU can handle SIGTERM and return zero. Require its own explicit
            # termination diagnostic, bound to the requesting host process.
            with stderr_path.open("rb") as stream:
                diagnostic = stream.read(SERIAL_LIMIT + 1)
            expected = rb"^[^:\r\n]+: terminating on signal 15 from pid " + str(os.getpid()).encode() + rb"(?: \([^\r\n]*\))?\r?$"
            pc.require(len(diagnostic) <= SERIAL_LIMIT and len(re.findall(expected, diagnostic, re.MULTILINE)) == 1,
                       "zero QEMU exit without requested termination diagnostic")
        else:
            pc.require(vm.returncode == -signal.SIGTERM, "unexpected QEMU cleanup exit")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        result["host_cleanup_error"] = str(error)
    finally:
        if vm.poll() is None:
            result["host_forced_kill"] = True
            try:
                vm.kill()
                vm.wait(timeout=CLEANUP_TIMEOUT)
            except (OSError, subprocess.TimeoutExpired) as error:
                result["host_kill_error"] = str(error)
        result["host_returncode"] = vm.poll()
        # Even a spontaneous exit or forced kill can leave diagnostic bytes.
        # Preserve them if the pipe permits; never turn that path into PASS.
        if not result["host_uart_eof"] and len(serial.capture) <= SERIAL_LIMIT:
            try:
                serial.drain(time.monotonic() + CLEANUP_TIMEOUT)
                result["host_uart_eof"] = True
            except (OSError, ValueError) as error:
                result["host_drain_error"] = str(error)
    pc.require("host_cleanup_error" not in result and not result["host_forced_kill"]
               and result["host_uart_eof"] and result["host_returncode"] is not None,
               "QEMU host cleanup did not complete as requested")


def execute(binary, image, output, cpus, disk, timeout, check, *, control_plane, final_check=None, control_records=1):
    output.mkdir()
    argv = os_x86.launch_argv(binary, image, cpus=cpus, disk=disk)
    result = {"cpus": cpus, "command": argv, "status": "FAIL"}
    stderr_path = output / "qemu-stderr.log"
    with stderr_path.open("xb") as stderr:
        vm = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
        serial = Serial(vm, timeout)
        try:
            serial.wait_for(b"CYXIA_OS_BOOT architecture=x86_64 profile=os-runtime", PROMPT)
            verify_control_state(bytes(serial.capture), control_plane)
            check(serial, result)
        except (OSError, ValueError) as error:
            result["error"] = str(error)
        finally:
            try:
                finish_host(serial, result, stderr_path)
            except (OSError, ValueError) as error:
                result["cleanup_error"] = str(error)
            # Do not let Popen.__exit__ perform a second unbounded wait if
            # even forced host cleanup could not obtain a return code.
            vm.stdin.close()
            vm.stdout.close()
            (output / "uart.log").write_bytes(serial.capture)
        if "error" not in result and "cleanup_error" not in result:
            try:
                raw = bytes(serial.capture)
                verify_final_control_state(raw, control_plane, control_records)
                if final_check is not None:
                    final_check(raw, result)
                result.update(status="PASS", control_plane=control_plane, control_rpc_attached=False)
            except (OSError, ValueError) as error:
                result["error"] = str(error)
    result.update(uart_sha256=pc.sha(output / "uart.log"),
                  qemu_stderr_sha256=pc.sha(stderr_path),
                  disk_sha256=pc.sha(disk))
    return result


def cpu_receipts(raw, cpus):
    ready = [tuple(map(int, row)) for row in READY.findall(raw)]
    pc.require(len(re.findall(rb"^USER_CPU_READY\b", raw, re.MULTILINE)) == cpus
               and sorted(slot for slot, _, _ in ready) == list(range(cpus))
               and len({apic_id for _, apic_id, _ in ready}) == cpus
               and len({generation for _, _, generation in ready}) == cpus
               and all(apic_id < 2**32 and 0 < generation < 2**64
                       for _, apic_id, generation in ready), "invalid qualified CPU inventory")
    rows = {}
    turns = TURN.findall(raw)
    pc.require(len(re.findall(rb"^USER_(?:BSP|AP)\b", raw, re.MULTILINE)) == len(turns),
               "malformed CPU execution receipt")
    for label, slot, enters, syscalls, faults, entered_ns, returned_ns in turns:
        cpu, entries, calls, faults = map(int, (slot, enters, syscalls, faults))
        pc.require(cpu not in rows and (label == b"BSP") == (cpu == 0),
                   "duplicate or inconsistent CPU receipt")
        pc.require(faults == 0 and calls <= entries and (cpu < cpus or entries == 0),
                   "invalid CPU execution receipt")
        pc.require(int(entered_ns) <= int(returned_ns), "CPU receipt time order invalid")
        rows[cpu] = calls
    pc.require(set(range(cpus)) <= rows.keys() and rows[0] > 0,
               "qualified CPU execution receipt missing")
    if cpus > 1:
        pc.require(any(rows[cpu] > 0 for cpu in range(1, cpus)),
                   "application CPU user execution receipt missing")
    return dict(qualified_cpus=[dict(slot=slot, apic_id=apic_id, generation=generation)
                                for slot, apic_id, generation in ready], user_syscalls=rows)


def verify_business_terminal(raw, cpus, control_plane):
    """Validate all complete terminal records after host UART EOF."""
    parts = raw.split(b"\n")
    lines = [line.removesuffix(b"\r") for line in parts[:-1]]
    markers = (POSIX_OK, IPC_SERVER_OK, IPC_CLIENT_OK, REPORT_END)
    pc.require(PROMPT.startswith(parts[-1]), "unterminated business terminal record")
    required = {POSIX_OK, REPORT_END}
    if cpus > 1:
        required.update((IPC_SERVER_OK, IPC_CLIENT_OK))
    for marker in markers:
        matching = [line for line in lines if marker in line]
        pc.require(matching == ([marker] if marker in required else []),
                   f"invalid business terminal marker {marker!r}")
    exits = {}
    for index, line in enumerate(lines):
        if b"USER pid=" in line and b"Exited" in line:
            match = USER_EXIT.fullmatch(line)
            pc.require(match is not None, "malformed user exit record")
            pid, code = map(int, match.groups())
            pc.require(pid not in exits and code == 0, "duplicate or unsuccessful user exit")
            exits[pid] = index
    pc.require(set(exits) == ({1, 2, 3} if cpus > 1 else {1}), "user exit identity mismatch")
    headers = [i for i, line in enumerate(lines) if b"AI_SYSTEM schema=" in line]
    prefix = f"AI_SYSTEM schema=1 architecture=x86_64 cpus={cpus} ".encode()
    end = lines.index(REPORT_END)
    pc.require(len(headers) == 1 and lines[headers[0]].startswith(prefix)
               and len(lines[headers[0]]) > len(prefix) and max(exits.values()) < headers[0] < end,
               "invalid AI report boundary")
    pc.require(lines.index(POSIX_OK) < exits[1], "POSIX success not before its exit")
    # Fixed posix-pair fixture: bind the producer's role record to the
    # already-required exit identities, without treating it as owner proof.
    pair_label = b"USER IPC pair"
    pair_expected = b"USER IPC pair server=2 client=3 memory AI_DIRECT model=8193"
    pairs = [(i, line) for i, line in enumerate(lines) if pair_label in line]
    if cpus > 1:
        pc.require(len(pairs) == 1 and pairs[0][1] == pair_expected,
                   "invalid IPC role pair receipt")
        pc.require(exits[1] < pairs[0][0] < lines.index(IPC_SERVER_OK) < exits[2]
                   and pairs[0][0] < lines.index(IPC_CLIENT_OK) < exits[3], "IPC role terminal order invalid")
    else:
        pc.require(not pairs, "unexpected IPC role pair receipt")
    report = b"\n".join(lines[headers[0]:end + 1]) + b"\n"
    verify_control_state(report, control_plane)
    # Reject receipt labels outside the complete report as well as duplicates within it.
    for index, line in enumerate(lines):
        if any(label in line for label in (b"USER_CPU_READY", b"USER_BSP", b"USER_AP")):
            pc.require(headers[0] < index < end and
                       (READY.fullmatch(line) is not None or TURN.fullmatch(line) is not None),
                       "malformed CPU receipt or receipt outside AI report")
    return cpu_receipts(report, cpus)


def checkpoint(serial, disk):
    at = serial.command("storage checkpoint")
    generation, slot, size, flushes = map(int, serial.until(DURABLE, at).groups())
    pc.require(slot == 0 and flushes >= 2, "first checkpoint lacks two device flushes in slot zero")
    persisted = pc.sha(disk)
    at = serial.command(f"write {VOLATILE_PATH} pending")
    serial.wait_for(PROMPT, start=at)
    serial.until(re.compile(rb"^pending\r?\n", re.MULTILINE), serial.command(f"cat {VOLATILE_PATH}"))
    pc.require(pc.sha(disk) == persisted, "volatile write changed the dedicated disk")
    return dict(generation=generation, slot=slot, bytes=size, flushes=flushes, disk_sha256=persisted)


def run_case(binary: str, image: Path, output: Path, cpus: int, timeout: float,
             *, control_plane: str) -> dict:
    def check(serial, result):
        serial.wait_for(b"STORAGE_EMPTY BOOTSTRAP")
        at = serial.command("posix run demo")
        serial.wait_line(POSIX_OK, start=at)
        serial.wait_exit(1, start=at)
        if cpus > 1:
            at = serial.command("posix pair")
            serial.wait_line(IPC_SERVER_OK, start=at)
            serial.wait_line(IPC_CLIENT_OK, start=at)
            serial.wait_exit(2, start=at)
            serial.wait_exit(3, start=at)
        at = serial.command("ai system")
        serial.wait_line(REPORT_END, start=at)
        verify_control_state(bytes(serial.capture[at:]), control_plane)
        cpu_receipts(serial.capture[at:], cpus)
        if cpus == 4:
            serial.until(FILE_CONTENTS, serial.command("cat /posix-result"))
            result["checkpoint"] = checkpoint(serial, disk)

    disk = output.parent / f"scratch-{cpus}.raw"
    with disk.open("xb") as stream:
        stream.truncate(DISK_BYTES)
    def final_check(raw, result):
        result.update(verify_business_terminal(raw, cpus, control_plane), native_ipc_verified=cpus > 1)
        if cpus == 4:
            pc.require(pc.sha(disk) == result["checkpoint"]["disk_sha256"],
                       "final disk differs from the durable receipt")

    return execute(binary, image, output, cpus, disk, timeout, check,
                   control_plane=control_plane, final_check=final_check, control_records=2)


def recovery(binary, image, output, disk, receipt, timeout, *, control_plane):
    def reopen(serial, result):
        generation, slot = map(int, serial.until(RECOVERED).groups())
        pc.require((generation, slot) == (receipt["generation"], receipt["slot"]),
                   "recovered snapshot differs from the committed generation and slot")
        serial.until(FILE_CONTENTS, serial.command("cat /posix-result"))
        serial.until(NOT_FOUND, serial.command(f"cat {VOLATILE_PATH}"))
        result.update(generation=generation, slot=slot, durable_file="/posix-result",
                      volatile_file_absent=VOLATILE_PATH)

    error_marker = b"STORAGE_ERROR Response MECHANISM; disk retained; restart required"

    def reject(serial, result):
        serial.wait_line(error_marker)
        serial.until(NOT_FOUND, serial.command("cat /posix-result"))
        pc.require(RECOVERED.search(serial.capture) is None, "corrupt header was accepted")
        result["corrupt_header_rejected"] = True

    pc.require(pc.sha(disk) == receipt["disk_sha256"], "reboot disk differs from the durable receipt")
    def final_reopen(raw, result):
        records = RECOVERED.findall(raw)
        pc.require(len(records) == 1 and raw.count(b"STORAGE_RECOVERED") == 1
                   and tuple(map(int, records[0])) == (receipt["generation"], receipt["slot"]),
                   "final UART recovery receipt differs from the committed generation and slot")
        pc.require(b"STORAGE_ERROR" not in raw, "storage error in final recovery UART")
        pc.require(PROMPT.startswith(raw.rsplit(b"\n", 1)[-1]), "unterminated recovery UART record")

    runs = [execute(binary, image, output / "cold-reboot", 4, disk, timeout, reopen,
                    control_plane=control_plane, final_check=final_reopen)]
    if runs[0]["host_returncode"] is None:
        return runs  # Do not launch another VM with unknown host termination.
    pc.require(pc.sha(disk) == receipt["disk_sha256"], "cold reopen changed the committed disk")
    clone = output / "corrupt-header.raw"
    raw = bytearray(pc.bounded_bytes(disk, DISK_BYTES))
    pc.require(raw[:8] == b"CYXSNAP1"
               and int.from_bytes(raw[16:24], "little") == receipt["generation"],
               "durable receipt does not identify the runtime snapshot header")
    raw[508] ^= 1  # Damage only slot zero's header checksum on a disposable copy.
    clone.write_bytes(raw)
    clone_digest = pc.sha(clone)
    def final_reject(raw, result):
        pc.require(b"STORAGE_RECOVERED" not in raw, "corrupt header was accepted in final UART")
        parts = raw.split(b"\n")
        pc.require(PROMPT.startswith(parts[-1]), "unterminated rejection UART record")
        pc.require([line.removesuffix(b"\r") for line in parts[:-1] if b"STORAGE_ERROR" in line]
                   == [error_marker], "invalid final storage rejection record")

    runs.append(execute(binary, image, output / "corrupt-reboot", 4, clone, timeout, reject,
                        control_plane=control_plane, final_check=final_reject))
    pc.require(pc.sha(clone) == clone_digest, "rejecting the corrupt header modified the input")
    return runs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=25)
    parser.add_argument("--control-plane", choices=("on", "off"), default="on",
                        help="expected control plane mode from the build manifest")
    args = parser.parse_args()
    pc.require(1 <= args.timeout <= 60, "invalid QEMU timeout")
    with native_lease(pc.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        manifest = os_x86.validate_build(args.build)
        pc.require(manifest["features"] == ["os-runtime", "v0302-candidate"],
                   "build the base x86 OS with --feature v0302-candidate")
        pc.require(manifest.get("control_plane") == args.control_plane,
                   "build manifest control plane mode differs from the requested mode")
        output = pc.fresh_output(args.output)
        binary = pc.executable(args.qemu)
        image = args.build / "boot.bin"
        result = {
            "scope": "x86 candidate user execution, native IPC and VirtIO checkpoint recovery",
            "proof_class": "RUNTIME_QEMU",
            "formal_verdict": False,
            "control_plane": args.control_plane,
            "boot_sha256": manifest["artifacts"]["boot.bin"],
            "source_sha256": manifest["source_sha256"],
            "qemu_sha256": pc.sha(binary),
            "qemu_version": pc.version(binary),
            "verifier_sha256": pc.sha(__file__),
        }
        result["runs"] = []
        for cpus in (1, 2, 4):
            run = run_case(binary, image, output / str(cpus), cpus, args.timeout,
                           control_plane=args.control_plane)
            result["runs"].append(run)
            if run["host_returncode"] is None:
                break  # Preserve the failed run; do not start another VM.
        cold = result["runs"][-1]
        if len(result["runs"]) == 3 and cold["status"] == "PASS":
            try:
                result["runs"].extend(recovery(binary, image, output, output / "scratch-4.raw",
                                               cold["checkpoint"], args.timeout,
                                               control_plane=args.control_plane))
            except (OSError, ValueError) as error:
                result["runs"].append({"status": "FAIL", "error": str(error)})
        os_x86.validate_build(args.build)
        pc.require(pc.sha(__file__) == result["verifier_sha256"], "verifier changed during QEMU execution")
        pc.write_json(output / "summary.json", result)
    return int(any(run["status"] != "PASS" for run in result["runs"]))


if __name__ == "__main__":
    raise SystemExit(main())

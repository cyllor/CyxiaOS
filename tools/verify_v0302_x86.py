#!/usr/bin/env python3
"""Exercise the x86 V0.30.2 CPU pool, user IPC and VirtIO checkpoint recovery."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import select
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


def verify_control_state(serial: bytes, mode: str) -> None:
    pc.require(mode in ("on", "off"), "invalid control plane expectation")
    enabled = b"true" if mode == "on" else b"false"
    expected = CONTROL_LABEL + b" enabled=" + enabled + b" attachment=absent"
    observed = [line for line in serial.splitlines() if line.split(maxsplit=1)[:1] == [CONTROL_LABEL]]
    pc.require(observed == [expected], f"expected one x86 control state for {mode}, got {observed!r}")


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
        pc.require(len(self.capture) <= 1024 * 1024, "guest serial exceeded 1 MiB")

    def wait_for(self, *markers: bytes, start: int = 0) -> None:
        while any(self.capture.find(marker, start) == -1 for marker in markers):
            self.receive(markers)

    def until(self, pattern, start=0):
        while (outcome := pattern.search(self.capture, start)) is None:
            self.receive(pattern.pattern)
        return outcome

    def command(self, line: str) -> int:
        start = len(self.capture)
        self.vm.stdin.write(line.encode("ascii") + b"\n")
        return start


def execute(binary, image, output, cpus, disk, timeout, check, *, control_plane):
    output.mkdir()
    argv = os_x86.launch_argv(binary, image, cpus=cpus, disk=disk)
    result = {"cpus": cpus, "command": argv, "status": "FAIL"}
    with (output / "qemu-stderr.log").open("xb") as stderr, subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0
    ) as vm:
        serial = Serial(vm, timeout)
        try:
            serial.wait_for(b"CYXIA_OS_BOOT architecture=x86_64 profile=os-runtime", PROMPT)
            verify_control_state(bytes(serial.capture), control_plane)
            check(serial, result)
            result.update(status="PASS", control_plane=control_plane, control_rpc_attached=False)
        except (OSError, ValueError) as error:
            result["error"] = str(error)
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()
            (output / "uart.log").write_bytes(serial.capture)
    result.update(uart_sha256=pc.sha(output / "uart.log"),
                  qemu_stderr_sha256=pc.sha(output / "qemu-stderr.log"),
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
        serial.wait_for(b"POSIX EL0 C program: PASS", b"USER pid=1 Exited code=0 ", start=at)
        if cpus > 1:
            at = serial.command("posix pair")
            serial.wait_for(b"NATIVE_IPC_SERVER_PASS", b"NATIVE_IPC_CLIENT_PASS",
                            b"USER pid=2 Exited code=0 ", b"USER pid=3 Exited code=0 ", start=at)
        at = serial.command("ai system")
        serial.wait_for(f"AI_SYSTEM schema=1 architecture=x86_64 cpus={cpus} ".encode(),
                        b"AI_SYSTEM_END", start=at)
        verify_control_state(bytes(serial.capture[at:]), control_plane)
        result.update(cpu_receipts(serial.capture[at:], cpus), native_ipc_verified=cpus > 1)
        if cpus == 4:
            serial.until(FILE_CONTENTS, serial.command("cat /posix-result"))
            result["checkpoint"] = checkpoint(serial, disk)

    disk = output.parent / f"scratch-{cpus}.raw"
    with disk.open("xb") as stream:
        stream.truncate(DISK_BYTES)
    return execute(binary, image, output, cpus, disk, timeout, check, control_plane=control_plane)


def recovery(binary, image, output, disk, receipt, timeout, *, control_plane):
    def reopen(serial, result):
        generation, slot = map(int, serial.until(RECOVERED).groups())
        pc.require((generation, slot) == (receipt["generation"], receipt["slot"]),
                   "recovered snapshot differs from the committed generation and slot")
        serial.until(FILE_CONTENTS, serial.command("cat /posix-result"))
        serial.until(NOT_FOUND, serial.command(f"cat {VOLATILE_PATH}"))
        result.update(generation=generation, slot=slot, durable_file="/posix-result",
                      volatile_file_absent=VOLATILE_PATH)

    def reject(serial, result):
        serial.wait_for(b"STORAGE_ERROR Response MECHANISM; disk retained; restart required")
        serial.until(NOT_FOUND, serial.command("cat /posix-result"))
        pc.require(RECOVERED.search(serial.capture) is None, "corrupt header was accepted")
        result["corrupt_header_rejected"] = True

    pc.require(pc.sha(disk) == receipt["disk_sha256"], "reboot disk differs from the durable receipt")
    runs = [execute(binary, image, output / "cold-reboot", 4, disk, timeout, reopen,
                    control_plane=control_plane)]
    pc.require(pc.sha(disk) == receipt["disk_sha256"], "cold reopen changed the committed disk")
    clone = output / "corrupt-header.raw"
    raw = bytearray(pc.bounded_bytes(disk, DISK_BYTES))
    pc.require(raw[:8] == b"CYXSNAP1"
               and int.from_bytes(raw[16:24], "little") == receipt["generation"],
               "durable receipt does not identify the runtime snapshot header")
    raw[508] ^= 1  # Damage only slot zero's header checksum on a disposable copy.
    clone.write_bytes(raw)
    clone_digest = pc.sha(clone)
    runs.append(execute(binary, image, output / "corrupt-reboot", 4, clone, timeout, reject,
                        control_plane=control_plane))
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
        result["runs"] = [run_case(binary, image, output / str(cpus), cpus, args.timeout,
                                   control_plane=args.control_plane)
                          for cpus in (1, 2, 4)]
        cold = result["runs"][-1]
        if cold["status"] == "PASS":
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

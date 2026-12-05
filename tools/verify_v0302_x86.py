#!/usr/bin/env python3
"""Verify the x86 boot mode, native user execution and IPC on QEMU."""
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
    rb" syscalls=(\d+) faults=(\d+) last_pid=\d+ last_tid=\d+ entered_ns=\d+"
    rb" returned_ns=\d+ local_syscalls=\d+ source=HPET_WALL cpu_billing=false\r?$",
    re.MULTILINE,
)
CONTROL_LABEL = b"CYXIA_CONTROL_PLANE"


def verify_control_state(serial: bytes, mode: str) -> None:
    pc.require(mode in ("on", "off"), "invalid control plane expectation")
    enabled = b"true" if mode == "on" else b"false"
    expected = CONTROL_LABEL + b" enabled=" + enabled + b" attachment=absent"
    observed = [line for line in serial.splitlines() if line.split(maxsplit=1)[:1] == [CONTROL_LABEL]]
    pc.require(observed == [expected], f"expected one x86 control state for {mode}, got {observed!r}")


def run_case(binary: str, image: Path, output: Path, cpus: int, timeout: float,
             *, control_plane: str) -> dict:
    output.mkdir()
    disk = output / "scratch.raw"
    with disk.open("xb") as stream:
        stream.truncate(2 * 1024 * 1024)
    argv = os_x86.launch_argv(binary, image, cpus=cpus, disk=disk)
    capture = bytearray()
    deadline = time.monotonic() + timeout
    result = {"cpus": cpus, "command": argv, "status": "FAIL"}
    with (output / "qemu-stderr.log").open("xb") as stderr, subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0
    ) as vm:
        try:
            def wait_for(*markers: bytes, start: int = 0) -> None:
                while any(capture.find(marker, start) == -1 for marker in markers):
                    wait = deadline - time.monotonic()
                    pc.require(wait > 0 and select.select([vm.stdout], [], [], wait)[0],
                               f"guest timeout waiting for {markers!r}")
                    data = os.read(vm.stdout.fileno(), 65536)
                    pc.require(data, f"QEMU exited waiting for {markers!r}")
                    capture.extend(data)
                    pc.require(len(capture) <= 1024 * 1024, "guest serial exceeded 1 MiB")

            wait_for(b"CYXIA_OS_BOOT architecture=x86_64 profile=os-runtime", b"cyxia:/> ")
            verify_control_state(bytes(capture), control_plane)
            start = len(capture)
            vm.stdin.write(b"posix run demo\n")
            wait_for(b"POSIX EL0 C program: PASS", b"USER pid=1 Exited code=0 ", start=start)
            if cpus > 1:
                start = len(capture)
                vm.stdin.write(b"posix pair\n")
                wait_for(b"NATIVE_IPC_SERVER_PASS", b"NATIVE_IPC_CLIENT_PASS",
                         b"USER pid=2 Exited code=0 ", b"USER pid=3 Exited code=0 ", start=start)

            start = len(capture)
            vm.stdin.write(b"ai system\n")
            wait_for(f"AI_SYSTEM schema=1 architecture=x86_64 cpus={cpus} ".encode(),
                     b"AI_SYSTEM_END", start=start)
            verify_control_state(bytes(capture[start:]), control_plane)
            rows = {}
            for label, slot, enters, syscalls, faults in TURN.findall(capture[start:]):
                cpu, entries, calls, faults = map(int, (slot, enters, syscalls, faults))
                pc.require(cpu not in rows and (label == b"BSP") == (cpu == 0),
                           "duplicate or inconsistent CPU receipt")
                pc.require(faults == 0 and calls <= entries and (cpu < cpus or entries == 0),
                           "invalid CPU execution receipt")
                rows[cpu] = calls
            pc.require(rows.get(0, 0) > 0, "CPU0 user execution receipt missing")
            if cpus > 1:
                pc.require(any(rows.get(cpu, 0) > 0 for cpu in range(1, cpus)),
                           "application CPU user execution receipt missing")
            result.update(status="PASS", user_syscalls=rows, control_plane=control_plane,
                          control_rpc_attached=False,
                          native_ipc_verified=cpus > 1)
        except (OSError, ValueError) as error:
            result["error"] = str(error)
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait(timeout=2)
            (output / "uart.log").write_bytes(capture)
    return result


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
            "scope": "x86 unified CPU development runtime",
            "proof_class": "RUNTIME_QEMU",
            "formal_verdict": False,
            "control_plane": args.control_plane,
            "boot_sha256": manifest["artifacts"]["boot.bin"],
            "source_sha256": manifest["source_sha256"],
            "qemu_sha256": pc.sha(binary),
            "qemu_version": pc.version(binary),
            "verifier_sha256": pc.sha(__file__),
            "runs": [run_case(binary, image, output / str(cpus), cpus, args.timeout,
                              control_plane=args.control_plane)
                     for cpus in (1, 2, 4)],
        }
        pc.write_json(output / "summary.json", result)
    return int(any(run["status"] != "PASS" for run in result["runs"]))


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run six real libc semantic probes in independent manifest-bound x86 guests.

Reuses the existing OS console and session owner over real UART stdio pipes. A marker alone cannot
pass: each case requires its exact launch, same-PID clean exit, reclaimed image
and heap pages, and no live open descriptions. This proves only the selected
bounded static-musl profile, not production/LAC or interactive Bash acceptance.
"""
from __future__ import annotations

import argparse
import contextlib
import json
from pathlib import Path
import re

from native_pipe_probe import stdio_run_probe
import os_smoke
import os_x86
from verify_v0302_x86 import TURN, verify_control_state
from verify_ported import parse_processes
import x86_64 as pc
from native_session import DEFAULT_NATIVE_LOCK


CASES = {
    "fork-wait": "bash-probe-fork",
    "exec": "bash-probe-exec",
    "cloexec": "bash-probe-cloexec",
    "ofd": "bash-probe-ofd",
    "pipe": "bash-probe-pipe",
    "signal": "bash-probe-signal",
}


def validate_transcript(raw: bytes, case: str) -> int:
    pc.require(case in CASES, "unknown semantic probe case")
    launches = list(re.finditer(rb"^ELF pid=([1-9][0-9]*) started;[^\r\n]*\r?$", raw, re.M))
    pc.require(len(launches) == 1, "expected exactly one genuine ELF launch")
    pid = int(launches[0][1])
    stages = list(re.finditer(rb"^(?:cyxia:/> )?(BASH_PROBE[^\r\n]*)\r?$", raw, re.M))
    wanted = f"BASH_PROBE case={case} PASS".encode()
    pc.require(len(stages) == 1 and stages[0][1] == wanted,
               "missing, duplicate, wrong-case or failed semantic probe marker")
    exits = list(re.finditer(rb"^USER pid=" + str(pid).encode()
                           + rb" ([A-Za-z]+) code=([0-9]+)\b[^\r\n]*\r?$", raw, re.M))
    pc.require(len(exits) == 1 and exits[0].groups() == (b"Exited", b"0"),
               "semantic probe lacks exactly one same-PID zero exit")
    pc.require(launches[0].start() < stages[0].start() < exits[0].start(),
               "semantic probe evidence is out of execution order")
    return pid


def require_processes_reclaimed(raw, parent, capacity):
    rows = parse_processes(raw)
    pc.require(parent in rows and rows[parent].get('code') == 0,
               'parent lacks a clean process exit receipt')
    expected = dict(state='Exited', free_pages=capacity['free_pages'],
                    heap_pages=0, image_pages=0, thread_count=0,
                    heap_free=capacity['heap_pages'], heap_allocations=0,
                    heap_largest_free=capacity['heap_pages'], image_free=capacity['exec_pages'],
                    esr=0, far=0)
    for pid, row in rows.items():
        for name, value in expected.items():
            pc.require(row.get(name) == value, f'pid {pid} did not reclaim {name}')
    # Children may intentionally return nonzero (fork-wait=37, OFD=39,
    # Bash exit-status tests), but none may remain live or retain memory.
    return list(rows.values())


def observe_exit(console):
    launches = re.findall(rb"^ELF pid=([1-9][0-9]*) started;", console.raw, re.M)
    pc.require(len(launches) == 1, "ambiguous launch at reclamation boundary")
    capacity = os_smoke.boot_user_capacity(console)
    process_offset = console.command('posix list')
    processes = require_processes_reclaimed(bytes(console.raw[process_offset:]),
                                           int(launches[0]), capacity)
    objects = os_smoke.object_snapshot(console)
    pc.require(objects["live"] == 0 and objects["references"] == 0,
               "semantic probe leaked an open description or FD reference")
    status_offset = console.commands[-1]["serial_offset"]
    status = bytes(console.raw[status_offset:])
    verify_control_state(status, "off")
    cpus = {}
    for label, slot, enters, syscalls, faults in TURN.findall(status):
        cpu, enters, syscalls, faults = map(int, (slot, enters, syscalls, faults))
        pc.require(cpu not in cpus and (label == b"BSP") == (cpu == 0),
                   "duplicate or inconsistent CPU entry receipt")
        pc.require(faults == 0 and syscalls <= enters, "invalid CPU execution receipt")
        cpus[cpu] = {"enters": enters, "syscalls": syscalls, "faults": faults}
    pc.require(cpus.get(0, {}).get("enters", 0) > 0
               and cpus.get(0, {}).get("syscalls", 0) > 0,
               "probe lacks real BSP Linux-user execution")
    return {"processes": processes, "objects": objects, "capacity": capacity,
            "cpu_execution": cpus, "observed_control_plane": "off"}


def run(build: Path, output: Path, cases: list[str], *, cc: str = "clang") -> int:
    build = build.resolve(strict=True)
    pc.require(cases and len(set(cases)) == len(cases) and all(case in CASES for case in cases),
               "select unique known semantic cases")
    manifest = os_x86.validate_build(build, cc=cc)
    pc.require("ported" in manifest["features"] and "bash-probe.elf" in manifest["external_inputs"],
               "build must embed the genuine static-musl Bash prerequisite probe")
    pc.require("v0302-candidate" in manifest["features"] and manifest["control_plane"] == "off",
               "this probe profile requires the unified-CPU candidate with control plane off")
    embedded = os_smoke.embedded_images(build, manifest, ("bash-probe.elf",))
    output = pc.fresh_output(output)
    pc.prepare_native_lock(DEFAULT_NATIVE_LOCK)
    producers = os_x86.producer_sources(__file__)
    result = {
        "status": "FAIL", "proof_class": "RUNTIME_QEMU", "architecture": "x86_64",
        "scope": "single-thread static-musl fork/exec/FD/pipe/signal prerequisites",
        "formal_verdict": False, "production_verified": False, "full_bash_verified": False,
        "control_plane": manifest["control_plane"], "features": manifest["features"],
        "architecture_gate_passed": False,
        "limitations": ["The candidate composition still calls existing local AI runtime policies; "
                        "control-plane off is an observed configuration, not an architecture-gate verdict."],
        "source_sha256": manifest["source_sha256"],
        "build_manifest_sha256": pc.sha(build / "build-manifest.json"),
        "boot_sha256": manifest["artifacts"]["boot.bin"],
        "probe_sha256": embedded["bash-probe.elf"],
        "producer_sources": producers,
        "runs": [],
    }
    try:
        for case in cases:
            directory = output / case
            # Preserve the reusable producer's full diagnostics without filling
            # the caller's console with its transitive source-hash map.
            with (output / (case + ".runner.log")).open("x") as log, contextlib.redirect_stdout(log):
                exit_code = stdio_run_probe(
                    build, directory, CASES[case], "BASH_PROBE case=" + case, (),
                    producer_entry=__file__, observe_exit=observe_exit,
                )
            run_result = pc.read_json(directory / "result.json")
            run_result.update(case=case, runner_exit_code=exit_code)
            try:
                pid = validate_transcript((directory / "serial.raw").read_bytes(), case)
                run_result["validated_pid"] = pid
            except (OSError, ValueError) as error:
                run_result.update(status="FAIL", transcript_error=str(error))
            result["runs"].append(run_result)
            pc.write_json(output / "summary.json", result)
            print(f"BASH_NATIVE_CASE case={case} status={run_result['status']}", flush=True)
        os_x86.validate_build(build, cc=cc)
        pc.require(os_x86.producer_sources(__file__) == producers, "verifier changed during capture")
        result["status"] = "PASS" if all(run["status"] == "PASS" for run in result["runs"]) else "FAIL"
    except Exception as error:
        result["error"] = str(error)
    finally:
        pc.write_json(output / "summary.json", result)
    print(json.dumps({"status": result["status"], "runs": len(result["runs"]),
                      "summary": str(output / "summary.json")}, indent=2))
    return int(result["status"] != "PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=tuple(CASES), action="append")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    return run(args.build, args.output, args.case or list(CASES), cc=args.cc)


if __name__ == "__main__":
    raise SystemExit(main())

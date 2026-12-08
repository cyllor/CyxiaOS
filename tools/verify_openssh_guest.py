#!/usr/bin/env python3
"""Run OpenSSH prerequisite cases on real, manifest-bound CyxiaOS x86 guests.

Eight fixed cases remain in the denominator. A probe status is accepted only
with its actual launch, same-PID exit, current input identities and resource
reclamation. This suite does not establish an SSH handshake or service support.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

PROBE_CASES = ("fork-exec", "scm-rights", "random", "tcp-listen", "credentials", "chroot", "rlimit", "seccomp")
EXIT_CODES = {"PASS": 0, "FAIL": 1, "BLOCKED": 77}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_probe(raw: bytes, case: str) -> dict:
    require(case in PROBE_CASES, "unknown OpenSSH probe case")
    launches = list(re.finditer(rb"^ELF pid=([1-9][0-9]*) started;[^\r\n]*\r?$", raw, re.M))
    require(len(launches) == 1, "expected one real ELF launch")
    pid = int(launches[0][1])
    lines = list(re.finditer(rb"^(?:cyxia:/> )?(OPENSSH_PROBE(?!_DETAIL(?: |\r?$))[^\r\n]*)\r?$", raw, re.M))
    require(len(lines) == 1, "missing, duplicate or late OpenSSH probe result")
    record = re.fullmatch(rb"OPENSSH_PROBE case=([a-z-]+) status=(PASS|FAIL|BLOCKED) errno=([0-9]+)", lines[0][1])
    require(record is not None, "invalid OpenSSH probe record")
    identity, status, error = record.groups()
    status, error = status.decode(), int(error)
    require(identity.decode() == case and error <= 4095, "case/errno mismatch")
    require(status != "PASS" or error == 0, "PASS cannot hide a failed syscall")
    exits = list(re.finditer(rb"^USER pid=" + str(pid).encode()
                            + rb" ([A-Za-z]+) code=([0-9]+)\b[^\r\n]*\r?$", raw, re.M))
    require(len(exits) == 1, "expected one same-PID terminal receipt")
    require(exits[0][1] == b"Exited" and int(exits[0][2]) == EXIT_CODES[status],
            "probe result differs from actual process exit")
    require(launches[0].start() < lines[0].start() < exits[0].start(), "probe evidence out of order")
    return dict(case=case, status=status, errno=error, exit_code=EXIT_CODES[status], pid=pid)


def summarize(rows: list[dict]) -> dict:
    by_case = {}
    for row in rows:
        case, status = row.get("case"), row.get("status")
        require(case in PROBE_CASES and case not in by_case, "unknown or duplicate probe case")
        require(status in (*EXIT_CODES, "NOT_RUN"), "unknown probe outcome")
        by_case[case] = row
    ordered = [by_case.get(case, dict(case=case, status="NOT_RUN")) for case in PROBE_CASES]
    counts = {status: sum(row["status"] == status for row in ordered)
              for status in (*EXIT_CODES, "NOT_RUN")}
    if counts["FAIL"]:
        status = "FAIL"
    elif counts["BLOCKED"]:
        status = "BLOCKED"
    elif counts["NOT_RUN"]:
        status = "PARTIAL" if counts["PASS"] else "NOT_RUN"
    else:
        status = "PASS"
    return dict(status=status, total=len(PROBE_CASES), counts=counts, cases=ordered,
                ssh_handshake="NOT_RUN", publickey_login="NOT_RUN", remote_bash="NOT_RUN",
                service_support="NOT_VERIFIED", production_verified=False)


def runtime_modules():
    # Keep transcript tests independent of QEMU and the cross toolchain.
    directory = str(Path(__file__).resolve().parent)
    if directory not in sys.path:
        sys.path.insert(0, directory)
    import native_pipe_probe
    import native_session
    import os_smoke
    import os_x86
    import storage
    import verify_ported
    import verify_v0302_x86
    import x86_64
    return (native_pipe_probe, native_session, os_smoke, os_x86, storage,
            verify_ported, verify_v0302_x86, x86_64)


def observe_reclamation(console, pid, code, modules):
    from verify_bash_guest import require_shared_reclaimed
    _, _, smoke, _, _, ported, state, _ = modules
    capacity = smoke.boot_user_capacity(console)
    at = console.command("posix list")
    processes = ported.parse_processes(bytes(console.raw[at:]))
    require(pid in processes and processes[pid].get("code") == code, "missing final probe process state")
    expected = dict(state="Exited", free_pages=capacity["free_pages"], heap_pages=0,
                    image_pages=0, thread_count=0, heap_free=capacity["heap_pages"],
                    heap_allocations=0, heap_largest_free=capacity["heap_pages"],
                    image_free=capacity["exec_pages"], esr=0, far=0)
    for child, row in processes.items():
        for field, value in expected.items():
            require(row.get(field) == value, f"pid {child} retained {field} or faulted")
    objects = smoke.object_snapshot(console)
    require(all(objects[name] == 0 for name in ("live", "references", "epolls", "watches")),
            "probe leaked native FD/OFD or epoll references")
    at = console.commands[-1]["serial_offset"]
    state.verify_control_state(bytes(console.raw[at:]), "off")
    shared = require_shared_reclaimed(bytes(console.raw[at:]))
    network = None
    # When the optional network owner is present, all endpoint references must
    # be gone. TCP teardown remains charged until the real FIN/TIME_WAIT ends.
    pattern = rb"OPENSSH_NETWORK initialized=true physical=(true|false) endpoints=(\d+) active=(\d+) pending=(\d+) draining=(\d+)"
    match = re.search(pattern, bytes(console.raw[at:]))
    if match:
        deadline = time.monotonic() + 25
        while any(int(value) for value in match.groups()[1:]):
            require(time.monotonic() < deadline, "native TCP resources did not retire")
            time.sleep(0.1)
            at = console.command("ai objects")
            console.until(rb"AI_OBJECTS_END", at)
            match = re.search(pattern, bytes(console.raw[at:]))
            require(match is not None, "native network status disappeared")
        network = dict(physical=match[1] == b"true", endpoints=int(match[2]),
                       active=int(match[3]), pending=int(match[4]), draining=int(match[5]))
    return dict(processes=list(processes.values()), objects=objects, shared_memory=shared, network=network,
                capacity=capacity, control_plane="off")


def run_case(build, output, case, modules):
    pipe, session, smoke, os_x86, storage, _, _, pc = modules
    output.mkdir(parents=True, exist_ok=False)
    manifest = pc.read_json(build / "build-manifest.json")
    result = dict(case=case, status="FAIL", proof_class="RUNTIME_QEMU", guest_exit_code=None)
    process = console = None
    pc.prepare_native_lock(session.DEFAULT_NATIVE_LOCK)
    with session.native_lease(session.DEFAULT_NATIVE_LOCK):
        session.idle_native_host()
        disk = storage.create_disk(output / "data.raw")
        argv = os_x86.launch_argv(pc.executable("qemu-system-x86_64"), build / "boot.bin", disk=disk)
        result.update(qemu=pc.qemu_identity(argv[0]), argv=argv,
                      boot_sha256=manifest["artifacts"]["boot.bin"], transport="real-uart-stdio")
        pc.write_json(output / "qemu-command.json", argv)
        with (output / "qemu-stderr.log").open("wb") as errors:
            try:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=errors, bufsize=0, env=pc.env())
                console = pipe.PipeConsole(process, output / "serial.raw")
                console.until(smoke.PROMPT, timeout=60)
                console.command("mkdir /tmp")
                at = console.command("posix exec openssh-probe-" + case)
                pid = console.until(rb"ELF pid=([1-9][0-9]*) started;", at).group(1)
                console.until(rb"OPENSSH_PROBE case=" + case.encode()
                              + rb" status=(?:PASS|FAIL|BLOCKED) errno=[0-9]+\r?\n", at, timeout=45)
                console.until(rb"USER pid=" + pid + rb" Exited code=[0-9]+\b", at, timeout=10)
                parsed = parse_probe(bytes(console.raw), case)
                result.update(parsed, guest_exit_code=parsed["exit_code"])
                result["reclamation"] = observe_reclamation(console, parsed["pid"], parsed["exit_code"], modules)
            except Exception as error:
                result.update(status="FAIL", error=str(error))
            finally:
                if console is not None:
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (ValueError, OSError) as error:
                            result.update(status="FAIL", tail_error=str(error))
                            break
                        time.sleep(0.01)
                if process is not None:
                    result["qemu_exit_before_stop"] = process.poll()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                            result["stop"] = "host-terminate-after-capture"
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
                            result.update(status="FAIL", stop="host-kill-after-timeout")
                    else:
                        result.update(status="FAIL", stop="unexpected-qemu-exit")
                    result["qemu_exit_code"] = process.returncode
                    # The producer has stopped; now consume the pipe through EOF.
                    # This includes any failure bytes emitted between the last
                    # observation and QEMU termination.
                    if console is not None:
                        try:
                            console.pump(require_running=False)
                            final = parse_probe(bytes(console.raw), case)
                            if result["status"] != "FAIL":
                                require(final["status"] == result["status"], "late probe status change")
                        except (ValueError, OSError) as error:
                            result.update(status="FAIL", transcript_error=str(error))
                        pc.write_json(output / "commands.json", console.commands)
                        result["serial_sha256"] = pc.sha(output / "serial.raw")
                    process.stdin.close()
                    process.stdout.close()
    pc.write_json(output / "result.json", result)
    return result


def run(build: Path, output: Path, cases, *, cc="clang"):
    modules = runtime_modules()
    _, _, smoke, os_x86, _, _, _, pc = modules
    build = build.resolve(strict=True)
    require(cases and len(cases) == len(set(cases)) and set(cases) <= set(PROBE_CASES), "invalid case selection")
    manifest = os_x86.validate_build(build, cc=cc)
    require({"ported", "large-memory", "v0302-candidate"} <= set(manifest["features"])
            and manifest["control_plane"] == "off", "require isolated ported candidate with control plane off")
    require("openssh-probe.elf" in manifest["external_inputs"], "manifest lacks the real OpenSSH probe")
    catalog = Path(manifest["sysroot"])
    receipt_path = catalog / "guest-inputs.json"
    receipt = pc.read_json(receipt_path)
    require(receipt.get("schema") == "cyxia-openssh-guest-inputs-v1"
            and receipt.get("status") == "PREPARED_NOT_RUN"
            and receipt.get("architecture") == "x86_64", "invalid guest catalog receipt")
    require(receipt.get("artifacts") == manifest["external_inputs"], "kernel inputs differ from prepared catalog")
    required_producers = {str(pc.ROOT / name) for name in (
        "user/ported/openssh_probe.c", "ports/openssh/sshd_config",
        "tools/prepare_openssh_guest.py", "tools/build_openssh.py", "tools/build_bash.py")}
    require(required_producers <= set(receipt.get("producers", {})), "missing catalog source bindings")
    for path, digest in receipt["producers"].items():
        require(pc.sha(Path(path)) == digest, "catalog producer changed: " + path)
    require(pc.sha(Path(receipt["cross_build_report"])) == receipt["cross_build_report_sha256"],
            "cross-build receipt changed")
    cross = pc.read_json(Path(receipt["cross_build_report"]))
    require(cross.get("status") == "PASS" and cross.get("evidence_class") == "CROSS_BUILD"
            and cross.get("classification") == "LINUX_REBUILD"
            and cross.get("target", {}).get("architecture") == "x86_64", "invalid cross-build result")
    for name in ("sshd", "sshd-session", "sshd-auth", "ssh-keygen", "sftp-server"):
        require(cross["staged_files"][name]["sha256"] == receipt["artifacts"][name + ".elf"],
                "catalog differs from cross-built upstream executable: " + name)
    embedded = smoke.embedded_images(build, manifest, tuple(
        name for name in receipt["artifacts"] if name.endswith(".elf")))
    output = pc.fresh_output(output)
    producers = os_x86.producer_sources(__file__)
    rows = []
    report = dict(proof_class="RUNTIME_QEMU", architecture="x86_64",
                  source_sha256=manifest["source_sha256"],
                  build_manifest_sha256=pc.sha(build / "build-manifest.json"),
                  probe_sha256=manifest["external_inputs"]["openssh-probe.elf"],
                  guest_inputs_sha256=pc.sha(receipt_path), embedded_images=embedded,
                  producers=producers, **summarize(rows))
    try:
        for case in cases:
            rows.append(run_case(build, output / case, case, modules))
            report.update(summarize(rows))
            pc.write_json(output / "summary.json", report)
            print(f"OPENSSH_NATIVE case={case} status={rows[-1]['status']}", flush=True)
        os_x86.validate_build(build, cc=cc)
        require(os_x86.producer_sources(__file__) == producers, "verifier changed during native execution")
        require(pc.sha(receipt_path) == report["guest_inputs_sha256"]
                and pc.sha(Path(receipt["cross_build_report"])) == receipt["cross_build_report_sha256"],
                "catalog or cross-build receipt changed during native execution")
        require(all(pc.sha(Path(path)) == digest for path, digest in receipt["producers"].items()),
                "catalog producer changed during native execution")
    except Exception as error:
        report.update(status="FAIL", error=str(error))
    finally:
        pc.write_json(output / "summary.json", report)
    print(json.dumps({key: report[key] for key in ("status", "counts", "total", "service_support")}, indent=2))
    return 0 if report["status"] == "PASS" else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=PROBE_CASES, action="append")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    return run(args.build, args.output, args.case or list(PROBE_CASES), cc=args.cc)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build and run the bounded POSIX job-control probes in native CyxiaOS VMs.

The host oracle, source-bound kernel builds, guest UART records and resource
reclamation are separate evidence. A successful run is not POSIX certification
or production activation. Outputs must be fresh; failed evidence is retained.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import time

import cdcf_dpt
from build_sources import build_cache_context, code_source_map
from check_elf import boot_profile, inspect_elf
from doctor import ROOT
from native_pipe_probe import PipeConsole
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
import os_smoke
import os_x86
from storage import create_disk
from verify_bash_aarch64 import ArmPipeConsole, qemu_identity as arm_qemu_identity
from verify_bash_guest import require_shared_reclaimed
import verify_openssh_aarch64 as arm
from verify_ported import parse_processes
import x86_64 as common

CASES = {
    "job-control-probe": (
        "JOB_CONTROL_PROBE",
        ("BACKGROUND_READ", "BACKGROUND_WRITE", "BACKGROUND_EXCEPTIONS",
         "BACKGROUND_TCSETATTR", "ZERO_VECTOR_IO", "DRAIN_NONBLOCK",
         "NONLEADER_DETACH", "ORPHAN_EXIT_HUP_CONT_EIO", "ORPHAN_STOP_SIGNALS",
         "VMIN_VTIME", "STOP_RESTART_TIMER", "CANONICAL_FLOW"),
    ),
    "pty-probe": ("PTY_PROBE", ("RAW_BOUNDS", "CANONICAL_CHILD", "SIGNALS_EOF", "LIFETIME", "SHELL")),
    "signal-unwind-probe": ("SIGNAL_UNWIND_PROBE", (
        "NORMAL_LONGJMP", "ALTSTACK_LONGJMP", "NESTED_LONGJMP", "NESTED_RETURNS",
        "MASK_RESTORE", "FORK_HANDLER", "BAD_CONTEXT_REJECT", "NORMAL_RETURN")),
    "termios-edit-probe": ("TERMIOS_EDIT_PROBE", (
        "REPRINT_ECHO_OFF", "LNEXT_ECHOCTL_OFF", "QUOTED_NEWLINE", "WORD_BOUNDARY", "KILL_ECHOK_OFF")),
}
ARM_SCHEMA = "cyxia-posix-job-control-arm-v1"
OFD_FIELDS = frozenset((
    "live", "references", "retired", "capacity", "epolls", "watches",
    "fd_refs", "staged_refs", "inflight_refs", "staged_messages",
    "inflight_messages", "inotify_instances", "inotify_watches", "inotify_events",
))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def build(architecture, catalog, output):
    catalog = Path(catalog).resolve(strict=True)
    inputs = os_x86.catalog_inputs(catalog)
    common.require(all(name + ".elf" in inputs for name in (*CASES, "cyxia-sh")),
                   "catalog must contain all fresh probes and the spawned shell")
    if architecture == "x86_64":
        return os_x86.build(output, ported=True,
                            extras=("large-memory", "openssh-server", "v0302-candidate"),
                            sysroot=catalog)
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        output = common.fresh_output(output)
        sources = code_source_map(ROOT)
        producers = os_x86.producer_sources(__file__)
        cache = build_cache_context(ROOT / "artifacts/job-control/arm-cache", ROOT,
                                    arm.cache_inputs(sources, catalog, inputs))
        cargo, rustc, compiler = (common.executable(name) for name in ("cargo", "rustc", "clang"))
        versions, binaries = common.compiler_tools(cargo, rustc)
        command = arm.kernel_command(cargo, "dev")
        with (output / "build.log").open("wb") as log:
            completed = subprocess.run(command, cwd=ROOT,
                                       env=arm.build_environment(cache, compiler, catalog),
                                       stdout=log, stderr=subprocess.STDOUT, timeout=900)
        common.require(completed.returncode == 0, "ARM compilation failed; see build.log")
        artifact = Path(cache["effective"]) / arm.TARGET / "debug/cyxia-kernel"
        common.require(artifact.resolve(strict=True).is_relative_to(Path(cache["effective"]).resolve()),
                       "ARM artifact is outside the selected Cargo cache")
        raw = common.bounded_bytes(artifact, 128 * 1024 * 1024)
        layout, boot = inspect_elf(raw), boot_profile(raw)
        arm.require_boot_profile(boot)
        embedded = {}
        for name in inputs:
            if name.endswith(".elf"):
                payload = (catalog / name).read_bytes()
                common.require(payload and raw.count(payload) == 1 and any(
                    payload in raw[s["offset"]:s["offset"] + s["size"]]
                    for s in layout["loads"] if not s["flags"] & 2),
                    "ELF is not embedded exactly once in a read-only load: " + name)
                embedded[name] = common.sha_bytes(payload)
        common.require(code_source_map(ROOT) == sources and os_x86.producer_sources(__file__) == producers,
                       "source changed during compilation")
        common.require(os_x86.catalog_inputs(catalog) == inputs, "catalog changed during compilation")
        (output / "kernel.elf").write_bytes(raw)
        manifest = dict(schema=ARM_SCHEMA, status="BUILT_NOT_RUN", architecture=architecture,
                        target=arm.TARGET, features=arm.FEATURES, profile="dev", control_plane="off",
                        source_root=str(ROOT), sources=sources, source_sha256=common.digest_map(sources),
                        producer_sources=producers, catalog=str(catalog), external_inputs=inputs,
                        embedded_images=embedded, cache=cache, build_argv=command,
                        rustflags=arm.RUSTFLAGS, boot_profile=boot, tool_versions=versions,
                        compiler_binaries=binaries, layout=layout,
                        cargo=dict(path=cargo, sha256=common.sha(cargo)),
                        rustc=dict(path=rustc, sha256=common.sha(rustc)),
                        cc=dict(path=compiler, sha256=common.sha(compiler), version=common.version(compiler)),
                        kernel_sha256=common.sha_bytes(raw),
                        cdcf=cdcf_dpt.package_receipt(raw, ROOT, cdcf_dpt.compiler(rustc),
                                                     output / "build.log", expected_control_plane="off"),
                        scope="isolated legacy AArch64 CPU0 fixture", production_verified=False,
                        guest_execution="NOT_RUN")
        write_json(output / "build-manifest.json", manifest)
        return manifest


def validate_build(architecture, directory):
    directory = Path(directory).resolve(strict=True)
    if architecture == "x86_64":
        manifest = os_x86.validate_build(directory)
        catalog = Path(manifest["sysroot"])
    else:
        manifest = common.read_json(directory / "build-manifest.json")
        common.require(manifest.get("schema") == ARM_SCHEMA and manifest.get("status") == "BUILT_NOT_RUN"
                       and manifest.get("target") == arm.TARGET and manifest.get("features") == arm.FEATURES
                       and manifest.get("profile") == "dev" and manifest.get("control_plane") == "off"
                       and manifest.get("source_root") == str(ROOT)
                       and manifest.get("production_verified") is False,
                       "unsupported ARM job-control build")
        common.require(manifest["sources"] == code_source_map(ROOT)
                       and manifest["source_sha256"] == common.digest_map(manifest["sources"])
                       and manifest["producer_sources"] == os_x86.producer_sources(__file__),
                       "compiled ARM source or producer changed")
        catalog = Path(manifest["catalog"])
        raw = common.bounded_bytes(directory / "kernel.elf", 128 * 1024 * 1024)
        arm.require_boot_profile(boot_profile(raw))
        common.require(common.sha_bytes(raw) == manifest["kernel_sha256"]
                       and inspect_elf(raw) == manifest["layout"]
                       and boot_profile(raw) == manifest["boot_profile"], "ARM kernel changed")
        common.require(manifest["cache"] == build_cache_context(
            ROOT / "artifacts/job-control/arm-cache", ROOT,
            arm.cache_inputs(manifest["sources"], catalog, manifest["external_inputs"])),
            "ARM cache identity changed")
        cargo, rustc, compiler = (common.executable(name) for name in ("cargo", "rustc", "clang"))
        versions, binaries = common.compiler_tools(cargo, rustc)
        common.require(manifest["tool_versions"] == versions and manifest["compiler_binaries"] == binaries,
                       "ARM Rust toolchain changed")
        for name, path in (("cargo", cargo), ("rustc", rustc)):
            common.require(manifest[name] == dict(path=path, sha256=common.sha(path)), "ARM tool changed")
        common.require(manifest["cc"] == dict(path=compiler, sha256=common.sha(compiler),
                                             version=common.version(compiler))
                       and manifest["build_argv"] == arm.kernel_command(cargo, manifest["profile"])
                       and manifest["rustflags"] == arm.RUSTFLAGS, "ARM compiler or command changed")
        cdcf_dpt.verify_receipt(raw, ROOT, cdcf_dpt.compiler(rustc), manifest["cdcf"],
                              expected_control_plane="off")
    common.require(os_x86.catalog_inputs(catalog) == manifest["external_inputs"], "embedded input drift")
    kernel = (directory / "kernel.elf").read_bytes()
    for name in CASES:
        image = (catalog / (name + ".elf")).read_bytes()
        common.require(kernel.count(image) == 1, "exact probe missing from kernel: " + name)
    return manifest


def parse_stages(raw, marker, stages):
    actual = re.findall(rb"^(?:cyxia:/> )?(" + marker.encode() + rb"[^\r\n]*)\r?$", raw, re.M)
    expected = [(marker + " " + stage + " PASS").encode() for stage in stages]
    expected.append((marker + " PASS").encode())
    common.require(actual == expected, "missing, duplicate, reordered or failed probe stages: " + repr(actual))
    return [line.decode() for line in actual]


def parse_ofd_snapshot(raw):
    lines = re.findall(rb"^OFD_OBJECTS[^\r\n]*", raw, re.M)
    common.require(len(lines) == 1, "missing or duplicate OFD snapshot")
    tokens = lines[0].split(b" ")
    common.require(tokens[0] == b"OFD_OBJECTS" and len(tokens) == len(OFD_FIELDS) + 1,
                   "incomplete OFD snapshot")
    fields = {}
    for token in tokens[1:]:
        match = re.fullmatch(rb"([a-z_]+)=(\d+)", token)
        common.require(match is not None, "malformed OFD snapshot field")
        key, value = match.groups()
        key = key.decode()
        common.require(key in OFD_FIELDS and key not in fields,
                       "unknown or duplicate OFD snapshot field")
        fields[key] = int(value)
    common.require(fields.keys() == OFD_FIELDS, "missing OFD snapshot fields")
    common.require(fields["capacity"] > 0 and all(
        value == 0 for key, value in fields.items() if key != "capacity"),
        "OFD resources not reclaimed")
    return fields


def reclamation(console):
    at = console.command("posix list")
    rows = parse_processes(bytes(console.raw[at:]))
    common.require(rows and all(row["state"] not in ("Running", "Waiting") for row in rows.values()),
                   "probe left a live process")
    for row in rows.values():
        common.require(row["heap_pages"] == row["image_pages"] == row["thread_count"] == 0,
                       "process did not release heap, image or thread resources")
    at = console.command("ai system")
    console.until(rb"AI_SYSTEM_END\r?\n", at)
    raw = bytes(console.raw[at:])
    # Every object family must be sampled after the actual terminal exit.
    terminal = re.findall(rb"^PTY_OBJECTS live=(\d+) endpoints=(\d+) sessions=(\d+) pending_signals=(\d+) free=(\d+) capacity=(\d+)\r?$", raw, re.M)
    common.require(len(terminal) == 1, "missing or duplicate PTY snapshot")
    values = tuple(map(int, terminal[0]))
    common.require(values[:4] == (0, 0, 0, 0) and values[4] == values[5] > 0, "PTY resources not reclaimed")
    fields = parse_ofd_snapshot(raw)
    return dict(processes=list(rows.values()), pty=dict(zip(
        ("live", "endpoints", "sessions", "pending_signals", "free", "capacity"), values)),
        ofd=fields, shared=require_shared_reclaimed(raw))


def run(architecture, build_dir, output, program):
    build_dir, output = Path(build_dir).resolve(strict=True), Path(output).absolute()
    manifest = validate_build(architecture, build_dir)
    output.mkdir(parents=True, exist_ok=False)
    marker, stages = CASES[program]
    report = dict(status="FAIL", architecture=architecture, program=program,
                  source_sha256=manifest["source_sha256"],
                  kernel_sha256=common.sha(build_dir / "kernel.elf"),
                  probe_sha256=manifest["external_inputs"][program + ".elf"],
                  evidence_class="QEMU_NATIVE", production_verified=False,
                  producers=os_x86.producer_sources(__file__))
    process = console = None
    with native_lease(common.prepare_native_lock(DEFAULT_NATIVE_LOCK)):
        idle_native_host()
        disk = create_disk(output / "data.raw")
        if architecture == "x86_64":
            qemu = common.qemu_identity(common.executable("qemu-system-x86_64"))
            argv = os_x86.launch_argv(qemu["path"], build_dir / "boot.bin", disk=disk)
        else:
            qemu = arm_qemu_identity()
            argv = arm.launch_argv(qemu["path"], build_dir, manifest, disk=disk)
        report.update(qemu=qemu, argv=argv)
        write_json(output / "qemu-command.json", argv)
        with (output / "qemu-stderr.log").open("wb") as errors:
            try:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=errors, bufsize=0, env=common.env())
                console = (PipeConsole(process, output / "console.txt") if architecture == "x86_64"
                           else ArmPipeConsole(process, output))
                console.until(os_smoke.PROMPT, timeout=60)
                started = time.monotonic()
                at = console.command("posix exec " + program)
                pid = console.until(rb"ELF pid=(\d+) started;", at).group(1)
                console.until(marker.encode() + rb" PASS\r?\n", at, timeout=90)
                label = b"USER" if architecture == "x86_64" else b"EL0"
                console.until(label + rb" pid=" + pid + rb" Exited code=0\b", at, timeout=15)
                report["stages"] = parse_stages(bytes(console.raw[at:]), marker, stages)
                report["guest_process"] = dict(pid=int(pid), state="Exited", exit_code=0)
                report["reclamation"] = reclamation(console)
                report.update(status="PASS", elapsed_seconds=round(time.monotonic() - started, 3))
            except Exception as error:
                report["error"] = f"{type(error).__name__}: {error}"
            finally:
                if console is not None:
                    for _ in range(10):
                        try:
                            console.pump(require_running=False)
                        except (ValueError, OSError) as error:
                            report.update(status="FAIL", tail_error=str(error))
                            break
                        time.sleep(0.01)
                    write_json(output / "commands.json", console.commands)
                    report["serial_sha256"] = common.sha(output / "console.txt")
                    if architecture == "aarch64":
                        try:
                            console.require_complete_capture()
                        except ValueError as error:
                            report.update(status="FAIL", capture_error=str(error))
                if process is not None:
                    report["qemu_exit_before_host_stop"] = process.poll()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                            report["qemu_stop"] = "host-terminate-after-capture"
                        except subprocess.TimeoutExpired:
                            process.kill(); process.wait(timeout=5)
                            report.update(status="FAIL", qemu_stop="host-kill-after-stop-timeout")
                    else:
                        report.update(status="FAIL", qemu_stop="unexpected-exit")
                    report["qemu_exit_code"] = process.returncode
    try:
        common.require(validate_build(architecture, build_dir) == manifest, "build changed during capture")
    except Exception as error:
        report.update(status="FAIL", identity_error=str(error))
    write_json(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "run"))
    parser.add_argument("--architecture", choices=("x86_64", "aarch64"), required=True)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--probe", choices=tuple(CASES), default="job-control-probe")
    args = parser.parse_args()
    if args.command == "build":
        if args.catalog is None: parser.error("build requires --catalog")
        result = build(args.architecture, args.catalog, args.output)
    else:
        if args.build is None: parser.error("run requires --build")
        result = run(args.architecture, args.build, args.output, args.probe)
    print(json.dumps({key: value for key, value in result.items()
                      if key in ("status", "error", "source_sha256", "stages", "guest_process")}, indent=2))
    return 0 if result["status"] in ("PASS", "BUILT_NOT_RUN") else 1


if __name__ == "__main__":
    raise SystemExit(main())

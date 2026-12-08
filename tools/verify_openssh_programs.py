#!/usr/bin/env python3
"""Execute the actual upstream OpenSSH programs in isolated CyxiaOS x86 VMs.

Version and fresh Ed25519 key generation are finite program checks. Neither
starts a listener nor proves authentication, privilege separation or a session.
The test account and keys exist only in each disposable guest; private key
bytes are never read into logs or included in an executable catalog.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess

from verify_openssh_guest import observe_reclamation, require, runtime_modules


PROGRAMS = {"version": "sshd-version", "keygen": "ssh-keygen-test"}


def run_one(build, output, name, modules):
    pipe, session, smoke, os_x86, storage, _, _, pc = modules
    output.mkdir(parents=True, exist_ok=False)
    result = dict(case=name, status="FAIL", evidence_class="UPSTREAM_PROGRAM_RUNTIME_QEMU",
                  architecture="x86_64", program=PROGRAMS[name],
                  ssh_handshake="NOT_RUN", publickey_login="NOT_RUN", service_support="NOT_VERIFIED")
    process = console = None
    with session.native_lease(pc.prepare_native_lock(session.DEFAULT_NATIVE_LOCK)):
        session.idle_native_host()
        disk = storage.create_disk(output / "data.raw")
        argv = os_x86.launch_argv(pc.executable("qemu-system-x86_64"), build / "boot.bin", disk=disk)
        result.update(argv=argv, qemu=pc.qemu_identity(argv[0]))
        pc.write_json(output / "qemu-command.json", argv)
        with (output / "qemu-stderr.log").open("wb") as errors:
            try:
                process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=errors, bufsize=0, env=pc.env())
                console = pipe.PipeConsole(process, output / "serial.raw")
                console.until(smoke.PROMPT, timeout=60)
                if name == "keygen":
                    # A locked test account satisfies upstream getpwuid(0).
                    # This is fixture data, not proof of kernel credentials.
                    catalog = Path(pc.read_json(build / "build-manifest.json")["sysroot"])
                    if not pc.read_json(catalog / "guest-inputs.json").get("service_test"):
                        console.command("mkdir /etc")
                        console.command("write /etc/passwd root:*:0:0:root:/:/bin/bash")
                    console.command("mkdir /ssh-test")
                at = console.command("posix exec " + PROGRAMS[name])
                pid = int(console.until(rb"ELF pid=([1-9][0-9]*) started;", at)[1])
                terminal = console.until(rb"USER pid=" + str(pid).encode()
                                         + rb" (Exited|Fault) code=([0-9]+)\b", at, timeout=90)
                state, code = terminal[1].decode(), int(terminal[2])
                result.update(pid=pid, guest_state=state, guest_exit_code=code)
                require(state == "Exited" and code == 0, "upstream executable did not exit successfully")
                if name == "version":
                    expected = rb"OpenSSH_10\.6p2, OpenSSL 3\.5\.10[^\r\n]*"
                    result["version"] = console.until(expected, at)[0].decode()
                else:
                    listing = console.command("ls /ssh-test")
                    require(b"hostkey.pub" in console.raw[listing:]
                            and b"hostkey" in console.raw[listing:], "missing generated key pair")
                    result["key_pair"] = dict(algorithm="ed25519", generated_in_guest=True,
                                              private_bytes_exported=False, persisted=False)
                result["reclamation"] = observe_reclamation(console, pid, 0, modules)
                result["status"] = "PASS"
            except Exception as error:
                result["error"] = str(error)
            finally:
                if process is not None:
                    result["qemu_exit_before_stop"] = process.poll()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                            result["stop"] = "host-terminate-after-observation"
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
                            result.update(status="FAIL", stop="host-kill-after-timeout")
                    else:
                        result.update(status="FAIL", stop="unexpected-qemu-exit")
                    result["qemu_exit_code"] = process.returncode
                    if console is not None:
                        try:
                            console.pump(require_running=False)
                            if result["status"] == "PASS":
                                launches = re.findall(rb"^ELF pid=([1-9][0-9]*) started;", console.raw, re.M)
                                exits = re.findall(rb"^USER pid=" + str(result["pid"]).encode()
                                                   + rb" (\w+) code=([0-9]+)\b", console.raw, re.M)
                                require(launches == [str(result["pid"]).encode()]
                                        and exits == [(b"Exited", b"0")], "late/ambiguous process receipt")
                        except (ValueError, OSError) as error:
                            result.update(status="FAIL", transcript_error=str(error))
                        pc.write_json(output / "commands.json", console.commands)
                        result["serial_sha256"] = pc.sha(output / "serial.raw")
                    process.stdin.close()
                    process.stdout.close()
    pc.write_json(output / "result.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=PROGRAMS, action="append")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    modules = runtime_modules()
    _, _, smoke, os_x86, _, _, _, pc = modules
    build = args.build.resolve(strict=True)
    manifest = os_x86.validate_build(build, cc=args.cc)
    require({"ported", "large-memory", "v0302-candidate"} <= set(manifest["features"])
            and manifest["control_plane"] == "off", "wrong native program test profile")
    catalog = Path(manifest["sysroot"])
    inputs = pc.read_json(catalog / "guest-inputs.json")
    require(inputs.get("architecture") == "x86_64"
            and inputs.get("artifacts") == manifest["external_inputs"], "program catalog receipt mismatch")
    cross_path = Path(inputs["cross_build_report"])
    require(pc.sha(cross_path) == inputs["cross_build_report_sha256"], "cross-build receipt changed")
    cross = pc.read_json(cross_path)
    require(cross.get("status") == "PASS" and cross.get("evidence_class") == "CROSS_BUILD"
            and cross.get("target", {}).get("architecture") == "x86_64", "invalid cross-build evidence")
    names = ("sshd.elf", "ssh-keygen.elf")
    for name in names:
        require(cross["staged_files"][name[:-4]]["sha256"] == manifest["external_inputs"][name],
                "upstream target executable identity differs")
    embedded = smoke.embedded_images(build, manifest, names)
    output = pc.fresh_output(args.output)
    producers = os_x86.producer_sources(__file__)
    report = dict(status="RUNNING", evidence_class="UPSTREAM_PROGRAM_RUNTIME_QEMU",
                  architecture="x86_64", producers=producers, embedded_images=embedded,
                  source_sha256=manifest["source_sha256"],
                  build_manifest_sha256=pc.sha(build / "build-manifest.json"),
                  guest_inputs_sha256=pc.sha(catalog / "guest-inputs.json"),
                  cross_build_report_sha256=pc.sha(cross_path),
                  ssh_handshake="NOT_RUN", publickey_login="NOT_RUN", service_support="NOT_VERIFIED", cases=[])
    try:
        selected = args.case or list(PROGRAMS)
        require(len(selected) == len(set(selected)), "duplicate program test selection")
        for name in selected:
            row = run_one(build, output / name, name, modules)
            report["cases"].append(row)
            pc.write_json(output / "summary.json", report)
            print("OPENSSH_PROGRAM case=" + name + " status=" + row["status"], flush=True)
        os_x86.validate_build(build, cc=args.cc)
        require(os_x86.producer_sources(__file__) == producers
                and pc.sha(cross_path) == report["cross_build_report_sha256"]
                and pc.sha(catalog / "guest-inputs.json") == report["guest_inputs_sha256"],
                "program inputs or verifier changed during execution")
        report["status"] = "PASS" if all(c["status"] == "PASS" for c in report["cases"]) else "FAIL"
    except Exception as error:
        report.update(status="FAIL", error=str(error))
    pc.write_json(output / "summary.json", report)
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

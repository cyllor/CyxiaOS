#!/usr/bin/env python3
"""Prepare a fresh CyxiaOS ELF catalog from an actual OpenSSH cross build.

This copies only verified target ELFs and the candidate configuration. It does
not create host keys, install accounts, launch a listener or alter an SDK.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil

if __package__:
    from . import build_bash, build_openssh
    from .build_sysroot import inspect_elf
    from .desktop_ports import unique_object
    from .target_profile import profile_for
else:
    import build_bash
    import build_openssh
    from build_sysroot import inspect_elf
    from desktop_ports import unique_object
    from target_profile import profile_for

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ("sshd", "sshd-session", "sshd-auth", "ssh-keygen", "sftp-server")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_bash_build(build, target, sdk):
    build = Path(build).resolve(strict=True)
    path = build / "build-report.json"
    receipt = json.loads(path.read_text(), object_pairs_hook=unique_object)
    require(receipt.get("status") == "PASS" and receipt.get("evidence_class") == "CROSS_BUILD"
            and receipt.get("classification") == "LINUX_REBUILD"
            and receipt.get("target") == json.loads(json.dumps(target.identity())),
            "require a verified matching Bash cross build")
    require(receipt.get("sdk") == sdk, "Bash SDK differs from the OpenSSH SDK")
    build_bash.check_inputs_unchanged(receipt["producer_inputs_sha256"])
    image = build / "rootfs/bin/bash"
    require(image.is_file() and not image.is_symlink()
            and sha(image) == receipt.get("staged_sha256"), "Bash executable differs from its receipt")
    inspect_elf(image, target)
    return image, dict(report=str(path), report_sha256=sha(path), elf_sha256=sha(image))


def test_public_key(path):
    raw = Path(path).read_bytes()
    require(len(raw) <= 1024 and b"\0" not in raw, "invalid test public key length")
    fields = raw.strip().split()
    require(len(fields) >= 2 and fields[0] == b"ssh-ed25519", "test fixture requires an Ed25519 public key")
    wire = base64.b64decode(fields[1], validate=True)
    require(len(wire) == 51 and wire[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20",
            "invalid Ed25519 public key wire format")
    return fields[0] + b" " + fields[1] + b" cyxia-openssh-test\n"


def prepare(build, sdk, output, architecture, *, bash_build=None,
            service_test_public_key=None, service_test_external=False, service_test_pty=False):
    build, sdk, output = Path(build).resolve(strict=True), Path(sdk).resolve(strict=True), Path(output).absolute()
    target = profile_for(architecture)
    receipt_file = build / "build-report.json"
    receipt_digest = sha(receipt_file)
    receipt = json.loads(receipt_file.read_text(), object_pairs_hook=unique_object)
    require(receipt.get("status") == "PASS" and receipt.get("evidence_class") == "CROSS_BUILD"
            and receipt.get("target") == json.loads(json.dumps(target.identity())), "require a matching target CROSS_BUILD")
    require(receipt.get("classification") == "LINUX_REBUILD", "unexpected application classification")
    require(set(receipt.get("staged_files", {})) == set(PROGRAMS), "incomplete OpenSSH executable closure")
    before = build_bash.check_sdk(sdk, target)
    require(receipt.get("sdk") == before, "probe SDK differs from the OpenSSH build SDK")
    headers = build_openssh.check_linux_headers(receipt["linux_headers"]["root"], target)
    require(headers == receipt["linux_headers"], "UAPI differs from the OpenSSH build inputs")
    build_bash.check_inputs_unchanged(receipt["producer_inputs_sha256"])
    inputs = {}
    for name in PROGRAMS:
        path = build / "rootfs/bin" / name
        require(path.is_file() and not path.is_symlink(), "missing or linked target executable: " + name)
        row = receipt["staged_files"][name]
        require(sha(path) == row["sha256"] and path.stat().st_size == row["bytes"], "target executable differs from build receipt: " + name)
        inspect_elf(path, target)
        inputs[name] = path
    generic = sdk / "probe.elf"
    require(generic.is_file() and not generic.is_symlink(), "SDK lacks its real target probe")
    inspect_elf(generic, target)
    config = ROOT / "ports/openssh/sshd_config"
    probe = ROOT / "user/ported/openssh_probe.c"
    source_hashes = {str(path): sha(path) for path in
                     (config, probe, generic, Path(__file__).resolve(),
                      Path(build_openssh.__file__).resolve(), Path(build_bash.__file__).resolve())}
    require(not service_test_public_key or bash_build, "SSH service test requires the actual Bash build")
    require(not service_test_external or service_test_public_key, "external test listen requires the explicit service fixture")
    require(not service_test_pty or service_test_public_key, "PTY test requires the explicit service fixture")
    bash_image, bash_receipt = (check_bash_build(bash_build, target, before)
                                if bash_build else (None, None))
    if bash_image:
        source_hashes[str(bash_image)] = sha(bash_image)
        source_hashes[bash_receipt["report"]] = bash_receipt["report_sha256"]
    authorized = None
    if service_test_public_key:
        public_path = Path(service_test_public_key).resolve(strict=True)
        authorized = test_public_key(public_path)
        source_hashes[str(public_path)] = sha(public_path)
    output = build_bash.fresh_output(output)
    probe_elf = output / "openssh-probe.elf"
    # Native CyxiaOS permanently refuses tracing and memory/core exports.
    # Exercise that stricter contract in target ELFs; a Linux-host reference
    # run must not mistake its reversible dumpability for the target policy.
    build_bash.run([str(target.cc(sdk)), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-DCYXIA_NATIVE_NO_DUMP=1",
                    "-idirafter", str(Path(headers["root"]) / "include"),
                    str(probe), "-o", str(probe_elf)], output, "probe-compile",
                   env=build_bash.build_environment(), timeout=120)
    inspect_elf(probe_elf, target)
    for name, source in inputs.items():
        shutil.copyfile(source, output / (name + ".elf"))
    shutil.copyfile(generic, output / "probe.elf")
    configuration = output / "rootfs/etc/ssh/sshd_config"
    configuration.parent.mkdir(parents=True)
    shutil.copyfile(config, configuration)
    if bash_image:
        shutil.copyfile(bash_image, output / "bash.elf")
    fixture = None
    if authorized:
        root = output / "rootfs"
        files = {
            "etc/passwd": b"root:*:0:0:root:/:/bin/bash\nsshd:*:65534:65534:sshd:/var/empty:/bin/false\ncyxia:x:1000:1000:SSH test user:/home/cyxia:/bin/bash\n",
            "etc/group": b"root:x:0:\nsshd:x:65534:\ncyxia:x:1000:\n",
            "home/cyxia/.ssh/authorized_keys": authorized,
        }
        for name, contents in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        text = configuration.read_text()
        if service_test_external:
            text = text.replace("ListenAddress 127.0.0.1", "ListenAddress 0.0.0.0")
        if service_test_pty:
            require(text.count("PermitTTY no") == 1, "candidate PTY policy changed")
            text = text.replace("PermitTTY no", "PermitTTY yes")
        # A disposable native test creates this key with the target ssh-keygen.
        text = text.replace("HostKey /etc/ssh/ssh_host_ed25519_key", "HostKey /ssh-test/hostkey")
        configuration.write_text(text)
        fixture = dict(scope="disposable native SSH test", user="cyxia", uid=1000, gid=1000,
                       public_key_sha256=hashlib.sha256(authorized).hexdigest(),
                       listen="0.0.0.0:2222" if service_test_external else "127.0.0.1:2222",
                       private_key_in_catalog=False, host_key="GENERATE_IN_GUEST",
                       interactive_pty=bool(service_test_pty))
    require(sha(receipt_file) == receipt_digest, "cross-build receipt changed during preparation")
    require(build_bash.check_sdk(sdk, target) == before, "SDK changed during preparation")
    require(build_openssh.check_linux_headers(headers["root"], target) == headers,
            "UAPI changed during preparation")
    build_bash.check_inputs_unchanged(receipt["producer_inputs_sha256"])
    require(all(sha(Path(path)) == digest for path, digest in source_hashes.items()), "catalog source changed during preparation")
    require(all(sha(source) == receipt["staged_files"][name]["sha256"] for name, source in inputs.items()), "cross-built ELF changed during preparation")
    require(all(sha(output / (name + ".elf")) == receipt["staged_files"][name]["sha256"]
                for name in PROGRAMS), "copied executable differs from the cross-build receipt")
    require(sha(output / "probe.elf") == source_hashes[str(generic)], "copied probe differs from source")
    if not fixture:
        require(sha(configuration) == source_hashes[str(config)], "copied configuration differs from source")
    files = sorted(path for path in output.rglob("*") if path.is_file() and path.suffix == ".elf")
    artifacts = {str(path.relative_to(output)): sha(path)
                 for path in [*files, *sorted(path for path in (output / "rootfs").rglob("*") if path.is_file())]}
    result = dict(schema="cyxia-openssh-guest-inputs-v1", status="PREPARED_NOT_RUN",
                  evidence_class="GUEST_INPUTS", architecture=architecture,
                  cross_build_report=str(receipt_file), cross_build_report_sha256=receipt_digest,
                  artifacts=artifacts, producers=source_hashes, sdk=before,
                  linux_headers=headers, guest_execution="NOT_RUN",
                  host_keys="NOT_CREATED", accounts="TEST_FIXTURE" if fixture else "NOT_CREATED",
                  activation="NOT_PERFORMED", bash_build=bash_receipt, service_test=fixture)
    (output / "guest-inputs.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=("x86_64", "aarch64"), required=True)
    parser.add_argument("--bash-build", type=Path)
    parser.add_argument("--service-test-public-key", type=Path)
    parser.add_argument("--service-test-external", action="store_true")
    parser.add_argument("--service-test-pty", action="store_true")
    args = parser.parse_args()
    result = prepare(args.build, args.sdk, args.output, args.target,
                     bash_build=args.bash_build, service_test_public_key=args.service_test_public_key,
                     service_test_external=args.service_test_external, service_test_pty=args.service_test_pty)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

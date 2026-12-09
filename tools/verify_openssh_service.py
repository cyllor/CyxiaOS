#!/usr/bin/env python3
"""Finite SSH interoperability on a manifest-bound CyxiaOS x86 or ARM guest.

The target ssh-keygen creates the host private key inside a disposable guest.
Only its public key is exported to a pinned known_hosts file. A caller supplies
the dedicated test account's matching client key; no key bytes enter reports.
All networking is an explicit QEMU usernet forward on host 127.0.0.1. Host SSH
controls the test and never substitutes for the guest sshd, auth or Bash ELF.
The internal-sftp stage transfers and deletes a fresh 3073-byte binary fixture.
No daemon is installed or left running. Optional --with-pty adds a separately
counted real interactive Bash/PTY exercise. --with-job-control adds eight real
Bash jobs cases without changing either existing denominator; production remains NOT_RUN.
ARM uses the explicitly limited CPU0 legacy fixture, not unified production.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import tempfile
import time

STAGES = ("host_key_generation", "listener", "publickey_command",
          "wrong_key_rejected", "reconnect_command", "sftp_roundtrip", "reclamation")
SCHEMA = "cyxia-openssh-service-x86-v1"
ARM_SCHEMA = "cyxia-openssh-service-aarch64-legacy-v1"
TARGETS = {"x86_64-unknown-none": "x86_64", "aarch64-unknown-none-softfloat": "aarch64"}
SESSION = re.compile(rb"CYXIA_SSH_SESSION nonce=([0-9a-f]{32}) uid=([0-9]+) euid=([0-9]+) "
                     rb"gid=([0-9]+) bash=([!-~]+) pid=([1-9][0-9]*) ppid=([1-9][0-9]*) "
                     rb"home=/home/cyxia cwd=/home/cyxia\r?\n")
FATAL = re.compile(rb"^(?:USER|EL0) pid=[1-9][0-9]* (?:Fault|Timeout) code=[0-9]+\b", re.M)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def public_key(raw):
    require(len(raw) <= 1024 and b"\0" not in raw, "public-key size or encoding")
    fields = raw.strip().split()
    require(len(fields) >= 2 and fields[0] == b"ssh-ed25519", "require an Ed25519 test key")
    wire = base64.b64decode(fields[1], validate=True)
    require(len(wire) == 51 and wire[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20",
            "invalid Ed25519 public-key wire encoding")
    return b"ssh-ed25519 " + fields[1]


def fingerprint(key):
    wire = base64.b64decode(public_key(key).split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode().rstrip("=")


def architecture_for(manifest, requested=None):
    architecture = TARGETS.get(manifest.get("target"))
    require(architecture is not None, "unsupported service kernel target")
    require(requested is None or requested == architecture, "requested architecture differs from kernel target")
    require(manifest.get("architecture", architecture) == architecture, "inconsistent kernel architecture")
    return architecture


def terminal_label(architecture):
    require(architecture in ("x86_64", "aarch64"), "unsupported terminal architecture")
    return b"EL0" if architecture == "aarch64" else b"USER"


def service_argv(argv, port, architecture="x86_64"):
    require(type(port) is int and 1024 <= port <= 65535, "invalid loopback-forward port")
    terminal_label(architecture)
    require(argv.count("-nic") == 1 and argv[argv.index("-nic") + 1] == "none"
            and "-netdev" not in argv and "-net" not in argv, "unexpected preexisting VM network")
    command = list(argv)
    at = command.index("-nic")
    del command[at:at + 2]
    device = ("virtio-net-device,netdev=sshnet" if architecture == "aarch64" else
              "virtio-net-pci,netdev=sshnet,disable-legacy=on")
    if architecture == "aarch64":
        require("virtio-mmio.force-legacy=false" in command, "ARM requires modern VirtIO MMIO")
    command += ["-netdev", f"user,id=sshnet,hostfwd=tcp:127.0.0.1:{port}-:2222", "-device", device]
    return command


def remote_command(nonce):
    require(re.fullmatch(r"[0-9a-f]{32}", nonce) is not None, "invalid session nonce")
    # UID/EUID/GROUPS are Bash's protected process identity variables, populated
    # by the target libc/kernel. Also verify the dropped user cannot read the
    # private host key. No optional utility package is needed for these checks.
    return ("test \"$UID\" -eq 1000 && test \"$EUID\" -eq 1000 && "
            "test \"${GROUPS[0]}\" -eq 1000 && "
            "! test -r /ssh-test/hostkey && "
            "printf 'CYXIA_SSH_SESSION nonce=%s uid=%s euid=%s gid=%s bash=%s pid=%s ppid=%s "
            "home=%s cwd=%s\\n' '" + nonce + "' \"$UID\" \"$EUID\" \"${GROUPS[0]}\" "
            "\"$BASH_VERSION\" \"$$\" \"$PPID\" \"$HOME\" \"$PWD\"")


def parse_session(stdout, stderr, code, nonce):
    require(code == 0, "authenticated remote command did not exit 0")
    match = SESSION.fullmatch(stdout)
    require(match is not None and match[1].decode() == nonce, "missing or ambiguous fresh Bash response")
    require(tuple(map(int, match.group(2, 3, 4))) == (1000, 1000, 1000),
            "remote Bash did not run with the ordinary test identity")
    require(re.fullmatch(rb"[0-9]+\.[0-9]+\.[0-9]+\([0-9]+\)-[a-z]+", match[5]) is not None,
            "missing actual GNU Bash version")
    require(re.search(rb'Authenticated to 127\.0\.0\.1[^\r\n]*using "publickey"\.', stderr) is not None,
            "host SSH did not witness public-key authentication")
    return dict(nonce=nonce, uid=1000, euid=1000, gid=1000, bash_version=match[5].decode(),
                pid=int(match[6]), parent_pid=int(match[7]), host_exit_code=code,
                home="/home/cyxia", cwd="/home/cyxia", host_private_key_unreadable=True)


def require_rejection(stdout, stderr, code):
    require(code == 255 and not stdout and re.search(rb"Permission denied \(publickey\)\.?", stderr),
            "wrong key was not explicitly rejected by public-key authentication")
    require(b'Authenticated to ' not in stderr, "wrong key authenticated before rejection")


def terminal(raw, pid, state="Exited", code=0, *, architecture="x86_64"):
    rows = re.findall(rb"^(USER|EL0) pid=" + str(pid).encode() + rb" ([A-Za-z]+) code=([0-9]+)\b[^\r\n]*\r?$",
                      raw, re.M)
    require(rows == [(terminal_label(architecture), state.encode(), str(code).encode())],
            "missing, wrong-architecture or duplicate same-PID terminal receipt")


def observe_job_exit(console, pid, parent, code, exit_signal, modules, architecture):
    """Observe each job before a later fork can reuse its bounded Runner slot."""
    _, _, _, _, _, ported, _, _ = modules
    require(type(pid) is int and pid > 0 and type(parent) is int and parent > 0
            and (code, exit_signal) in ((0, 0), (130, 2)), "unexpected Bash job terminal contract")
    console.until(rb"^" + terminal_label(architecture) + rb" pid=" + str(pid).encode()
                  + rb" Exited code=" + str(code).encode() + rb"\b", timeout=10)
    terminal(bytes(console.raw), pid, code=code, architecture=architecture)
    at = console.command("posix list")
    row = ported.parse_processes(bytes(console.raw[at:])).get(pid, {})
    require(row.get("state") == "Exited" and row.get("code") == code
            and row.get("exit_signal") == exit_signal and row.get("parent_pid") == parent
            and row.get("syscalls", 0) > 0, "Bash job lacks matching native PID/parent/signal evidence")
    require(all(row.get(name) == 0 for name in ("heap_pages", "image_pages", "thread_count")),
            "Bash job retained native process resources")
    return row


def launch_record(raw, architecture):
    abi = b"AArch64" if architecture == "aarch64" else b"x86_64"
    terminal_label(architecture)
    rows = re.findall(rb"^ELF pid=([1-9][0-9]*) started; ABI=Linux-" + abi
                      + rb"-subset image AI_DIRECT model=8195 pages=[1-9][0-9]*\r?$", raw, re.M)
    require(len(rows) == 1 and len(re.findall(rb"^ELF pid=", raw, re.M)) == 1,
            "missing or ambiguous actual target ELF launch")
    return int(rows[0])


def network_snapshot(raw):
    rows = re.findall(rb"^OPENSSH_NETWORK initialized=(true|false) physical=(true|false) "
                      rb"endpoints=([0-9]+) active=([0-9]+) pending=([0-9]+) draining=([0-9]+) "
                      rb"denied=([0-9]+) turns=([0-9]+) frames=([0-9]+) owner=COMPAT_FOREGROUND\r?$",
                      raw, re.M)
    require(len(rows) == 1, "missing or ambiguous real network-owner receipt")
    row = rows[0]
    require(row[:2] == (b"true", b"true"), "service used no initialized physical VirtIO network")
    return dict(zip(("endpoints", "active", "pending", "draining", "denied", "turns", "frames"),
                    map(int, row[2:])))


def network_empty(row):
    return all(row[name] == 0 for name in ("endpoints", "active", "pending", "draining"))


def pty_snapshot(raw):
    rows = re.findall(rb"^PTY_OBJECTS live=([0-9]+) endpoints=([0-9]+) sessions=([0-9]+) "
                      rb"pending_signals=([0-9]+) free=([0-9]+) capacity=([0-9]+)\r?$", raw, re.M)
    require(len(rows) == 1, "missing or ambiguous real PTY ownership receipt")
    return dict(zip(("live", "endpoints", "sessions", "pending_signals", "free", "capacity"), map(int, rows[0])))


def require_pty_empty(row):
    require(row["capacity"] == row["free"] == 4
            and all(row[name] == 0 for name in ("live", "endpoints", "sessions", "pending_signals")),
            "PTY retained a slot, endpoint, controlling session or queued signal")


def summary(stages):
    require(set(stages) <= set(STAGES), "unknown service verification stage")
    rows = [dict(stage=name, **stages.get(name, {"status": "NOT_RUN"})) for name in STAGES]
    require(all(row["status"] in ("PASS", "FAIL", "BLOCKED", "NOT_RUN") for row in rows),
            "invalid service stage status")
    counts = {status: sum(row["status"] == status for row in rows)
              for status in ("PASS", "FAIL", "BLOCKED", "NOT_RUN")}
    status = "FAIL" if counts["FAIL"] else "BLOCKED" if counts["BLOCKED"] else (
        "PASS" if counts["PASS"] == len(STAGES) else "PARTIAL" if counts["PASS"] else "NOT_RUN")
    return dict(status=status, total=len(STAGES), counts=counts, stages=rows)


def validate_inputs(build, modules, cc, architecture=None, *, with_pty=False):
    _, _, smoke, os_x86, _, _, _, pc = modules
    import build_bash
    import build_openssh
    from prepare_openssh_guest import check_bash_build
    from target_profile import profile_for
    architecture = architecture_for(pc.read_json(build / "build-manifest.json"), architecture)
    if architecture == "aarch64":
        import verify_openssh_aarch64 as arm
        manifest = arm.validate_kernel(build)
        require(pc.executable(cc) == manifest["cc"]["path"], "ARM compiler selection differs from manifest")
        catalog = Path(manifest["catalog"]).resolve(strict=True)
        scope = arm.SCOPE
    else:
        manifest = os_x86.validate_build(build, cc=cc)
        require({"ported", "large-memory", "v0302-candidate", "openssh-server"} <= set(manifest["features"])
                and manifest["control_plane"] == "off", "wrong isolated SSH service build profile")
        catalog = Path(manifest["sysroot"]).resolve(strict=True)
        scope = "isolated x86_64 v0302-candidate service fixture; not production"
    receipt = pc.read_json(catalog / "guest-inputs.json")
    require(receipt.get("schema") == "cyxia-openssh-guest-inputs-v1"
            and receipt.get("status") == "PREPARED_NOT_RUN"
            and receipt.get("evidence_class") == "GUEST_INPUTS"
            and receipt.get("guest_execution") == "NOT_RUN"
            and receipt.get("architecture") == architecture
            and receipt.get("artifacts") == manifest["external_inputs"], "unbound service catalog")
    expected_files = {name + ".elf" for name in ("sshd", "sshd-session", "sshd-auth", "ssh-keygen",
                      "sftp-server", "bash", "probe", "openssh-probe")}
    expected_files.update(("rootfs/etc/passwd", "rootfs/etc/group", "rootfs/etc/ssh/sshd_config",
                           "rootfs/home/cyxia/.ssh/authorized_keys"))
    require(set(receipt["artifacts"]) == expected_files, "unexpected service executable/file closure")
    fixture = receipt.get("service_test") or {}
    require(all(fixture.get(k) == v for k, v in dict(user="cyxia", uid=1000, gid=1000,
            listen="0.0.0.0:2222", private_key_in_catalog=False, host_key="GENERATE_IN_GUEST").items()),
            "require the explicit ordinary-user external service fixture")
    pty_fixture = fixture.get("interactive_pty", False)
    require(type(pty_fixture) is bool, "invalid PTY fixture declaration")
    require(not with_pty or pty_fixture, "--with-pty requires the explicit interactive PTY catalog fixture")
    required = {str(pc.ROOT / name) for name in ("tools/prepare_openssh_guest.py", "tools/build_openssh.py",
                "tools/build_bash.py", "user/ported/openssh_probe.c", "ports/openssh/sshd_config")}
    require(required <= set(receipt.get("producers", {})), "missing catalog producer identities")
    for path, digest in receipt["producers"].items():
        require(pc.sha(Path(path)) == digest, "catalog source changed: " + path)
    cross_path = Path(receipt["cross_build_report"]).resolve(strict=True)
    require(pc.sha(cross_path) == receipt["cross_build_report_sha256"], "OpenSSH receipt changed")
    cross = pc.read_json(cross_path)
    target = profile_for(architecture)
    require(cross.get("status") == "PASS" and cross.get("evidence_class") == "CROSS_BUILD"
            and cross.get("classification") == "LINUX_REBUILD"
            and cross.get("target") == json.loads(json.dumps(target.identity())), "wrong OpenSSH target build")
    sdk = build_bash.check_sdk(Path(receipt["sdk"]["root"]), target)
    require(sdk == receipt["sdk"] == cross["sdk"], "service SDK differs from actual cross build")
    headers = build_openssh.check_linux_headers(receipt["linux_headers"]["root"], target)
    require(headers == receipt["linux_headers"] == cross["linux_headers"], "service UAPI changed")
    build_bash.check_inputs_unchanged(cross["producer_inputs_sha256"])
    require(set(cross.get("staged_files", {})) == set(build_openssh.PROGRAMS),
            "OpenSSH executable closure differs from cross build")
    for name in ("sshd", "sshd-session", "sshd-auth", "ssh-keygen", "sftp-server"):
        require(cross["staged_files"][name]["sha256"] == receipt["artifacts"][name + ".elf"]
                and cross["staged_files"][name]["bytes"] == (catalog / (name + ".elf")).stat().st_size,
                "cross-built executable differs: " + name)
    bash = receipt.get("bash_build") or {}
    bash_image, current_bash = check_bash_build(Path(bash["report"]).parent, target, sdk)
    require(current_bash == bash and pc.sha(bash_image) == receipt["artifacts"]["bash.elf"],
            "Bash build/ELF identity changed")
    authorized_path = catalog / "rootfs/home/cyxia/.ssh/authorized_keys"
    require(pc.sha(authorized_path) == fixture["public_key_sha256"], "authorized key fixture changed")
    authorized = public_key(authorized_path.read_bytes())
    config = (pc.ROOT / "ports/openssh/sshd_config").read_text().replace(
        "ListenAddress 127.0.0.1", "ListenAddress 0.0.0.0").replace(
        "HostKey /etc/ssh/ssh_host_ed25519_key", "HostKey /ssh-test/hostkey")
    if pty_fixture:
        config = config.replace("PermitTTY no", "PermitTTY yes")
    require((catalog / "rootfs/etc/ssh/sshd_config").read_text() == config, "unexpected service configuration")
    require((catalog / "rootfs/etc/passwd").read_bytes() ==
            b"root:*:0:0:root:/:/bin/bash\nsshd:*:65534:65534:sshd:/var/empty:/bin/false\n"
            b"cyxia:x:1000:1000:SSH test user:/home/cyxia:/bin/bash\n", "unexpected account fixture")
    require((catalog / "rootfs/etc/group").read_bytes() ==
            b"root:x:0:\nsshd:x:65534:\ncyxia:x:1000:\n", "unexpected group fixture")
    if architecture == "aarch64":
        embedded = arm.embedded_images((build / "kernel.elf").read_bytes(), manifest["layout"], catalog)
    else:
        embedded = smoke.embedded_images(build, manifest, tuple(name for name in receipt["artifacts"] if name.endswith(".elf")))
    require(set(embedded) == {name for name in receipt["artifacts"] if name.endswith(".elf")},
            "service ELF embedding closure differs from catalog")
    return dict(architecture=architecture, target=manifest["target"], scope=scope,
                source_sha256=manifest["source_sha256"], build_manifest_sha256=pc.sha(build / "build-manifest.json"),
                guest_inputs_sha256=pc.sha(catalog / "guest-inputs.json"), cross_build_report_sha256=pc.sha(cross_path),
                bash_build_report_sha256=bash["report_sha256"], embedded_images=embedded,
                authorized_key=authorized.decode(), authorized_key_fingerprint=fingerprint(authorized),
                interactive_pty_fixture=pty_fixture,
                producers=os_x86.producer_sources(__file__))


def connection_options(key, known_hosts):
    return ["-i", str(key),
            "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
            "-oPreferredAuthentications=publickey", "-oPasswordAuthentication=no",
            "-oKbdInteractiveAuthentication=no", "-oNumberOfPasswordPrompts=0",
            "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + str(known_hosts),
            "-oGlobalKnownHostsFile=/dev/null", "-oHostKeyAlgorithms=ssh-ed25519",
            "-oPubkeyAcceptedAlgorithms=ssh-ed25519", "-oConnectionAttempts=1", "-oConnectTimeout=10",
            "-oControlMaster=no", "-oProxyCommand=none", "-oProxyJump=none",
            "-oClearAllForwardings=yes", "-oPermitLocalCommand=no", "-oSendEnv=-*", "-oRequestTTY=no"]


def client_argv(binary, port, key, known_hosts, command):
    return ([str(binary), "-F", "/dev/null", "-v", "-T", "-p", str(port)]
            + connection_options(key, known_hosts) + ["cyxia@127.0.0.1", command])


def pty_client_argv(binary, port, key, known_hosts):
    require(type(port) is int and 1024 <= port <= 65535, "invalid PTY loopback-forward port")
    options = [option for option in connection_options(key, known_hosts) if option != "-oRequestTTY=no"]
    # No remote command: sshd must start the account's real login shell.
    # EscapeChar=none keeps typed control bytes in the SSH channel.
    return ([str(binary), "-F", "/dev/null", "-vv", "-tt", "-p", str(port)] + options
            + ["-oRequestTTY=force", "-oEscapeChar=none", "cyxia@127.0.0.1"])


def sftp_fixture(control, nonce):
    """Only generated local names and one nonce-scoped guest /tmp path enter batch syntax."""
    require(re.fullmatch(r"[0-9a-f]{32}", nonce) is not None, "invalid SFTP fixture nonce")
    control = Path(control)
    require(control.is_absolute() and ".." not in control.parts
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(control)) is not None,
            "SFTP control path must be an absolute path without batch metacharacters")
    source, destination = control / "sftp-upload.bin", control / "sftp-download.bin"
    remote = "/tmp/cyx-" + nonce
    batch = f'put "{source}" "{remote}"\nget "{remote}" "{destination}"\nrm "{remote}"\nbye\n'
    marker = b"CYXIA_SFTP_NONCE=" + nonce.encode("ascii") + b"\0"
    # The nonce makes each transfer fresh. This deterministic binary tail
    # covers all byte values and lets a reviewer reproduce the expected hash.
    payload = marker + (bytes(range(256)) * 13)[:3073 - len(marker)]
    return source, destination, remote, batch, payload


def sftp_argv(binary, ssh, port, key, known_hosts, batch):
    require(type(port) is int and 1024 <= port <= 65535, "invalid SFTP loopback-forward port")
    return ([str(binary), "-F", "/dev/null", "-v", "-P", str(port), "-S", str(ssh), "-b", str(batch),
             "-s", "sftp", "-B", "4096", "-R", "1"] + connection_options(key, known_hosts)
            + ["cyxia@127.0.0.1"])


def verify_sftp_transfer(code, stderr, downloaded, expected):
    require(code == 0, "SFTP batch put/get/rm did not exit 0")
    require(re.search(rb'Authenticated to 127\.0\.0\.1[^\r\n]*using "publickey"\.', stderr) is not None,
            "SFTP did not witness public-key authentication")
    require(re.search(rb"Sending subsystem: sftp\r?\n", stderr) is not None,
            "SFTP client did not request the configured internal-sftp subsystem")
    require(len(expected) == 3073 and b"\0" in expected, "invalid binary transfer fixture")
    expected_sha = hashlib.sha256(expected).hexdigest()
    downloaded_sha = hashlib.sha256(downloaded).hexdigest()
    require(len(downloaded) == len(expected) and downloaded == expected and downloaded_sha == expected_sha,
            "SFTP downloaded bytes differ from the complete uploaded binary fixture")
    return dict(host_exit_code=code, bytes=len(expected), expected_sha256=expected_sha,
                downloaded_sha256=downloaded_sha, binary_nul_verified=True,
                operations=["put", "get", "rm"], subsystem="internal-sftp")


def run_client(argv, console, directory, env, timeout=35):
    directory.mkdir()
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    buffers = {process.stdout: bytearray(), process.stderr: bytearray()}
    for stream in buffers:
        os.set_blocking(stream.fileno(), False)
    open_streams = set(buffers)
    deadline = time.monotonic() + timeout
    try:
        while open_streams or process.poll() is None:
            console.pump()
            require(not FATAL.search(console.raw), "guest process fault during SSH request")
            require(time.monotonic() < deadline, "host SSH request deadline")
            ready = select.select(list(open_streams), [], [], 0.02)[0] if open_streams else []
            for stream in ready:
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    open_streams.remove(stream)
                else:
                    buffers[stream].extend(chunk)
                    require(len(buffers[stream]) <= 256 * 1024, "host SSH output budget")
        return process.returncode, bytes(buffers[process.stdout]), bytes(buffers[process.stderr])
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for stream, name in ((process.stdout, "stdout.log"), (process.stderr, "stderr.log")):
            # Preserve diagnostics even on timeouts; never substitute kill's
            # return code for a successful remote command completion.
            try:
                while chunk := os.read(stream.fileno(), 65536):
                    buffers[stream].extend(chunk)
            except BlockingIOError:
                pass
            (directory / name).write_bytes(bytes(buffers[stream]))
            stream.close()


def require_system_identity(raw, architecture):
    terminal_label(architecture)
    rows = list(re.finditer(rb"^AI_SYSTEM schema=1 architecture=([a-z0-9_]+) cpus=([1-9][0-9]*) "
                           rb"(ram_mib|ram_bytes)=([1-9][0-9]*)[^\r\n]*\r?$", raw, re.M))
    require(len(rows) == 1 and rows[0][1].decode() == architecture,
            "missing or wrong architecture in native system receipt")
    if architecture == "aarch64":
        require(rows[0].group(2, 3, 4) == (b"1", b"ram_mib", b"512")
                and b" full_contract=false" in rows[0][0],
                "ARM service is not the admitted CPU0 512 MiB legacy fixture")
    else:
        require(rows[0].group(2, 3) == (b"4", b"ram_bytes"),
                "x86 service system receipt differs from its validated build")


def snapshot(console, modules, architecture="x86_64", *, with_pty=False):
    from os_signal_restart import rights_snapshot
    from verify_bash_guest import require_shared_reclaimed
    _, _, _, _, _, ported, state, _ = modules
    at = console.command("posix list")
    processes = ported.parse_processes(bytes(console.raw[at:]))
    objects = rights_snapshot(console)
    at = console.commands[-1]["serial_offset"]
    raw = bytes(console.raw[at:])
    require_system_identity(raw, architecture)
    if architecture == "x86_64":
        state.verify_control_state(raw, "off")
    return dict(processes=processes, rights=objects, network=network_snapshot(raw), raw=raw,
                ptys=pty_snapshot(raw) if with_pty else None,
                shared_check=require_shared_reclaimed)


def require_clean(rows, capacity):
    for pid, row in rows.items():
        require(row["state"] in ("Exited", "Killed"), f"pid {pid} remains active or faulted")
        if row["state"] == "Killed":
            require(row.get("code") == 137, "invalid supervisor kill state")
        for name, value in dict(free_pages=capacity["free_pages"], heap_pages=0, image_pages=0,
                                thread_count=0, heap_free=capacity["heap_pages"], heap_allocations=0,
                                heap_largest_free=capacity["heap_pages"], image_free=capacity["exec_pages"],
                                esr=0, far=0).items():
            require(row.get(name) == value, f"pid {pid} retained {name}")


def reclaim(console, daemon_pid, modules, initial, capacity, architecture="x86_64", *, with_pty=False):
    stopped = []
    # Close the listener first. It may race a normal child exit; query each
    # current generation again and accept only an actual later terminal state.
    for _ in range(64):
        current = snapshot(console, modules, architecture, with_pty=with_pty)
        active = [pid for pid, row in current["processes"].items() if row["state"] in ("Running", "Waiting")]
        if not active:
            break
        pid = daemon_pid if daemon_pid in active else active[0]
        at = console.command("posix kill " + str(pid))
        stopped.append(dict(pid=pid, serial_offset=at, method="supervisor-kill-not-natural-exit"))
    else:
        raise ValueError("bounded process cleanup did not terminate")
    deadline = time.monotonic() + 25
    while True:
        current = snapshot(console, modules, architecture, with_pty=with_pty)
        require_clean(current["processes"], capacity)
        objects = current["rights"]["objects"]
        require(all(objects[name] == 0 for name in ("live", "references", "epolls", "watches", "fd_refs",
                    "staged_refs", "inflight_refs", "staged_messages", "inflight_messages",
                    "inotify_instances", "inotify_watches", "inotify_events")),
                "service retained descriptor, epoll or SCM ownership")
        shared = current["shared_check"](current["raw"])
        if with_pty:
            require_pty_empty(current["ptys"])
        if network_empty(current["network"]):
            break
        require(time.monotonic() < deadline, "network endpoint/TCP draining obligation exceeds 25 seconds")
        # Keep draining UART while allowing the native owner to retire FIN/TIME_WAIT.
        until = time.monotonic() + 0.1
        while time.monotonic() < until:
            console.pump()
            time.sleep(0.01)
    for name, after in current["rights"]["domains"].items():
        before = initial["rights"]["domains"][name]
        require(after["granted"] - before["granted"] == after["released"] - before["released"]
                and after["grant_units"] - before["grant_units"] == after["release_units"] - before["release_units"],
                "unbalanced ancillary service ownership: " + name)
    return dict(method="explicit-supervisor-stop", stopped=stopped, processes=current["processes"],
                rights=current["rights"], network=current["network"], shared_memory=shared, ptys=current["ptys"])


def finish_capture(console, vm, architecture, *, with_pty=False):
    terminal_label(architecture)
    require(vm.poll() is not None, "UART final capture requires the producer to have stopped")
    console.pump(require_running=False)
    require(os.read(vm.stdout.fileno(), 1) == b"", "UART did not drain through EOF")
    if architecture == "aarch64":
        console.require_complete_capture()
    require(not FATAL.search(console.raw), "late guest Fault/Timeout")
    if with_pty:
        if __package__:
            from .openssh_pty import require_terminal_modes
        else:
            from openssh_pty import require_terminal_modes
        require_terminal_modes(console.raw)


def finalize_status(report, stages, *, with_pty=False, with_job_control=False):
    """A successful payload cannot override a failed final capture/identity gate."""
    report.update(summary(stages))
    if report.get("capture_failure") or report.get("identity_failure"):
        report["status"] = "FAIL"
        if report["sftp"] == "PASS":
            report["sftp"] = "FAIL"
            stages["sftp_roundtrip"].update(status="FAIL", finalization_failure=
                report.get("capture_failure") or report["identity_failure"])
            report.update(summary(stages))
        if report["pty"] == "PASS":
            report["pty"] = "FAIL"
            report["pty_validation"].update(status="FAIL", finalization_failure=
                report.get("capture_failure") or report["identity_failure"])
        if report.get("job_control") == "PASS":
            report["job_control"] = "FAIL"
            report["job_control_validation"].update(status="FAIL", finalization_failure=
                report.get("capture_failure") or report["identity_failure"])
    if with_pty and report["pty"] != "PASS":
        report["status"] = "FAIL"
    if with_job_control and report.get("job_control") != "PASS":
        report["status"] = "FAIL"
    return report


def run(build, output, client_key, *, cc="clang", architecture=None, with_pty=False, with_job_control=False):
    from verify_openssh_guest import runtime_modules, observe_reclamation
    modules = runtime_modules()
    pipe, session, smoke, os_x86, storage, ported, _, pc = modules
    build = Path(build).resolve(strict=True)
    client_key = Path(client_key).absolute()
    require(client_key.is_file() and not client_key.is_symlink()
            and client_key.stat().st_mode & 0o077 == 0, "require a private dedicated test client key file")
    uses_terminal = with_pty or with_job_control
    identities = validate_inputs(build, modules, cc, architecture, with_pty=uses_terminal)
    architecture = identities["architecture"]
    label = terminal_label(architecture)
    arm = None
    if architecture == "aarch64":
        import verify_openssh_aarch64 as arm
    manifest = pc.read_json(build / "build-manifest.json")
    require(pc.sha(build / "build-manifest.json") == identities["build_manifest_sha256"],
            "kernel manifest changed before execution setup")
    output = pc.fresh_output(Path(output))
    ssh = Path(pc.executable("ssh")).resolve(strict=True)
    sftp = Path(pc.executable("sftp")).resolve(strict=True)
    keygen = Path(pc.executable("ssh-keygen")).resolve(strict=True)
    env = pc.env()
    for variable in ("SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS", "DISPLAY"):
        env.pop(variable, None)
    env["LC_ALL"] = "C"
    env["TERM"] = "dumb"
    derived = subprocess.run([str(keygen), "-y", "-f", str(client_key)], stdin=subprocess.DEVNULL,
                             capture_output=True, env=env, timeout=10)
    require(derived.returncode == 0 and public_key(derived.stdout).decode() == identities["authorized_key"],
            "client key does not match the catalog's dedicated public key")
    tool_identity = {name: dict(path=str(path), sha256=pc.sha(path)) for name, path in (
        ("ssh", ssh), ("ssh-keygen", keygen), ("sftp", sftp))}
    tool_identity["ssh"]["version"] = subprocess.run([str(ssh), "-V"], capture_output=True, env=env,
                                                    timeout=10, check=True).stderr.decode().strip()
    stages, service_pids, service_exit_codes = {}, [], {}
    report = dict(schema=ARM_SCHEMA if arm else SCHEMA, evidence_class="UPSTREAM_SERVICE_RUNTIME_QEMU", architecture=architecture,
                  identities=identities, host_control_tools=tool_identity, service_scope=identities["scope"],
                  transport="real-framed-uart-stdio" if arm else "real-uart-stdio",
                  publickey_login="NOT_RUN", ssh_handshake="NOT_RUN", remote_bash="NOT_RUN",
                  wrong_key_rejection="NOT_RUN", pty="NOT_RUN", job_control="NOT_RUN", sftp="NOT_RUN", production_verified=False,
                  formal_gate=False, native_authority="COMPAT_FOREGROUND", private_key_bytes_exported=False)
    report["interactive_pty_requested"] = with_pty
    report["job_control_requested"] = with_job_control
    if arm:
        report.update(unified_cpu_verified=False, architecture_gate_passed=False,
                      control_plane=dict(mode="off", evidence="validated build manifest and CDCF stamp",
                                         runtime_marker="NOT_EXPOSED_BY_LEGACY_FIXTURE"))
    vm = console = None
    current_stage = STAGES[0]
    disk = None
    with session.native_lease(pc.prepare_native_lock(session.DEFAULT_NATIVE_LOCK)), tempfile.TemporaryDirectory(prefix="cyxia-ssh-control-") as temporary:
        session.idle_native_host()
        control = Path(temporary)
        wrong_key = control / "untrusted_ed25519"
        subprocess.run([str(keygen), "-q", "-t", "ed25519", "-N", "", "-f", str(wrong_key)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       env=env, timeout=10, check=True)
        require(public_key(wrong_key.with_suffix(".pub").read_bytes()).decode() != identities["authorized_key"],
                "wrong-key fixture unexpectedly matches authorized identity")
        reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        # Test disk may contain a target-generated private host key after an
        # fsync. Keep it disposable, outside the evidence directory, and remove
        # it only after QEMU has stopped. Public receipts persist separately.
        disk = storage.create_disk(control / "data.raw")
        if arm:
            qemu = arm.qemu_identity()
            base = arm.launch_argv(qemu["path"], build, manifest, disk=disk)
        else:
            base = os_x86.launch_argv(pc.executable("qemu-system-x86_64"), build / "boot.bin", disk=disk)
            qemu = pc.qemu_identity(base[0])
        argv = service_argv(base, port, architecture)
        report.update(qemu=qemu, host_forward=dict(address="127.0.0.1", port=port, guest_port=2222))
        pc.write_json(output / "qemu-command.json", argv)
        with (output / "qemu-stderr.log").open("wb") as errors:
            try:
                reservation.close()
                vm = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                      bufsize=0, env=pc.env())
                console = arm.ArmPipeConsole(vm, output) if arm else pipe.PipeConsole(vm, output / "serial.raw")
                console.until(smoke.PROMPT, timeout=60)
                if arm:
                    require(b"ENTROPY_READY VIRTIO MECHANISM" in console.raw,
                            "ARM service lacks real VirtIO entropy initialization")
                    # This fixture has no x86 SYSTEM_CAPACITY/USER_IMAGE_PROFILE
                    # ABI. Its fixed grant/pool sizes are checked against every
                    # actual ARM UserStatus below, as in observe_exit().
                    capacity = dict(free_pages=64, exec_pages=4096,
                                    heap_pages=manifest["boot_profile"]["heap_pages"])
                else:
                    capacity = smoke.boot_user_capacity(console)
                report["capacity"] = capacity
                console.command("mkdir /ssh-test")
                at = console.command("posix exec ssh-keygen-test")
                console.until(rb"^ELF pid=[1-9][0-9]* started;[^\r\n]*\r?\n", at)
                key_pid = launch_record(bytes(console.raw[at:]), architecture)
                console.until(rb"^" + label + rb" pid=" + str(key_pid).encode()
                              + rb" (Exited|Fault) code=[0-9]+\b", at, timeout=90)
                terminal(bytes(console.raw), key_pid, architecture=architecture)
                key_cleanup = (arm.observe_exit(console, key_pid, 0, manifest["boot_profile"]) if arm else
                               observe_reclamation(console, key_pid, 0, modules))
                public_at = console.command("cat /ssh-test/hostkey.pub")
                keys = re.findall(rb"^ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?\r?$", console.raw[public_at:], re.M)
                require(len(keys) == 1, "missing or ambiguous target-generated host public key")
                host_public = public_key(keys[0])
                known_hosts = control / "known_hosts"
                known_hosts.write_bytes(f"[127.0.0.1]:{port} ".encode() + host_public + b"\n")
                (output / "host-key.pub").write_bytes(host_public + b"\n")
                stages[current_stage] = dict(status="PASS", pid=key_pid, guest_exit_code=0,
                                             host_key_fingerprint=fingerprint(host_public), reclamation=key_cleanup)
                current_stage = "listener"
                initial = snapshot(console, modules, architecture, with_pty=uses_terminal)
                require(network_empty(initial["network"]) and initial["rights"]["objects"]["live"] == 0,
                        "service did not start from reclaimed native ownership")
                if uses_terminal:
                    require_pty_empty(initial["ptys"])
                at = console.command("posix exec sshd-foreground")
                console.until(rb"^ELF pid=[1-9][0-9]* started;[^\r\n]*\r?\n", at)
                daemon_pid = launch_record(bytes(console.raw[at:]), architecture)
                report["daemon_pid"] = daemon_pid
                console.until(rb"Server listening on 0\.0\.0\.0 port 2222\.", at, timeout=45)
                running = snapshot(console, modules, architecture)
                require(running["processes"].get(daemon_pid, {}).get("state") in ("Running", "Waiting")
                        and running["network"]["endpoints"] > 0, "sshd is not a live native listener")
                stages[current_stage] = dict(status="PASS", pid=daemon_pid, network=running["network"])
                for name, key, negative in (("publickey_command", client_key, False),
                                             ("wrong_key_rejected", wrong_key, True),
                                             ("reconnect_command", client_key, False)):
                    current_stage = name
                    nonce = secrets.token_hex(16)
                    command = remote_command(nonce)
                    argv_client = client_argv(ssh, port, key, known_hosts, command)
                    code, stdout, stderr = run_client(argv_client, console, output / name, env)
                    if negative:
                        require_rejection(stdout, stderr, code)
                        row = dict(status="PASS", host_exit_code=code, publickey_rejected=True)
                        report["wrong_key_rejection"] = "PASS"
                    else:
                        row = parse_session(stdout, stderr, code, nonce)
                        require(row["pid"] not in service_pids and row["pid"] != daemon_pid,
                                "remote command reused an earlier process identity")
                        service_pids.append(row["pid"])
                        console.until(rb"^" + label + rb" pid=" + str(row["pid"]).encode() + rb" Exited code=0\b", timeout=10)
                        terminal(bytes(console.raw), row["pid"], architecture=architecture)
                        at = console.command("posix list")
                        process_rows = ported.parse_processes(bytes(console.raw[at:]))
                        actual = process_rows.get(row["pid"], {})
                        require(actual.get("state") == "Exited" and actual.get("code") == 0
                                and actual.get("parent_pid") == row["parent_pid"] and actual.get("syscalls", 0) > 0,
                                "remote Bash response lacks matching kernel process evidence")
                        row.update(status="PASS", guest_process=actual)
                        report.update(publickey_login="PASS", ssh_handshake="PASS", remote_bash="PASS")
                    stages[name] = row
                    report.update(summary(stages))
                    pc.write_json(output / "summary.json", report)
                current_stage = "sftp_roundtrip"
                nonce = secrets.token_hex(16)
                upload, download, remote, batch_text, payload = sftp_fixture(control, nonce)
                require(not download.exists() and not download.is_symlink(),
                        "SFTP destination must begin absent")
                with upload.open("xb") as stream:
                    stream.write(payload)
                batch = control / "sftp.batch"
                with batch.open("x", encoding="ascii") as stream:
                    stream.write(batch_text)
                argv_client = sftp_argv(sftp, ssh, port, client_key, known_hosts, batch)
                code, _, stderr = run_client(argv_client, console, output / current_stage, env)
                require(batch.is_file() and not batch.is_symlink() and batch.read_text(encoding="ascii") == batch_text,
                        "SFTP batch changed during the transfer")
                require(upload.is_file() and not upload.is_symlink() and upload.read_bytes() == payload,
                        "SFTP source changed during the transfer")
                require(code == 0, "SFTP batch put/get/rm did not exit 0; see the preserved client logs")
                require(download.is_file() and not download.is_symlink() and download.stat().st_size == 3073,
                        "SFTP did not create the bounded regular download file")
                row = verify_sftp_transfer(code, stderr, download.read_bytes(), payload)
                stages[current_stage] = dict(status="PASS", nonce=nonce, remote_path=remote,
                                             batch_sha256=hashlib.sha256(batch_text.encode("ascii")).hexdigest(), **row)
                report["sftp"] = "PASS"
                report.update(summary(stages))
                pc.write_json(output / "summary.json", report)
                if with_pty:
                    import openssh_pty
                    current_stage = "pty_interactive"
                    nonce = secrets.token_hex(16)
                    argv_client = pty_client_argv(ssh, port, client_key, known_hosts)
                    pty_result = openssh_pty.run(argv_client, console, output / current_stage, env, nonce)
                    report["pty_validation"] = pty_result
                    report["pty"] = pty_result["status"]
                    if pty_result["status"] == "PASS":
                        terminal_identity = pty_result["terminal"]
                        expected_processes = ((terminal_identity["isolated_pid"], terminal_identity["pid"]),
                                              (terminal_identity["pid"], pty_result["shell"]["pid"]),
                                              (pty_result["shell"]["pid"], pty_result["shell"]["parent_pid"]))
                        native_processes = {}
                        for pid, parent in expected_processes:
                            require(pid not in service_pids and pid != daemon_pid,
                                    "interactive PTY reused an earlier process identity")
                            console.until(rb"^" + label + rb" pid=" + str(pid).encode()
                                          + rb" Exited code=0\b", timeout=10)
                            terminal(bytes(console.raw), pid, architecture=architecture)
                            at = console.command("posix list")
                            actual = ported.parse_processes(bytes(console.raw[at:])).get(pid, {})
                            require(actual.get("state") == "Exited" and actual.get("code") == 0
                                    and actual.get("parent_pid") == parent and actual.get("syscalls", 0) > 0,
                                    "interactive PTY response lacks matching native process evidence")
                            native_processes[str(pid)] = actual
                            service_pids.append(pid)
                        pty_result["guest_processes"] = native_processes
                    pc.write_json(output / "pty_interactive/summary.json", pty_result)
                    pc.write_json(output / "summary.json", report)
                if with_job_control:
                    import openssh_jobs
                    current_stage = "bash_job_control"
                    nonce = secrets.token_hex(16)
                    argv_client = pty_client_argv(ssh, port, client_key, known_hosts)

                    def observe_job(pid, parent, code, exit_signal):
                        require(pid not in service_pids and pid != daemon_pid,
                                "Bash job reused an earlier native process identity")
                        row = observe_job_exit(console, pid, parent, code, exit_signal, modules, architecture)
                        service_pids.append(pid)
                        service_exit_codes[pid] = code
                        return row

                    jobs_result = openssh_jobs.run(argv_client, console, output / current_stage, env, nonce,
                                                   observe_exit=observe_job)
                    report["job_control_validation"] = jobs_result
                    report["job_control"] = jobs_result["status"]
                    pc.write_json(output / "summary.json", report)
                current_stage = "reclamation"
                stages[current_stage] = dict(status="PASS", **reclaim(console, daemon_pid, modules, initial, capacity,
                                                                     architecture, with_pty=uses_terminal))
            except Exception as error:
                if current_stage == "pty_interactive":
                    report["pty"] = "FAIL"
                    report.setdefault("pty_validation", {}).update(status="FAIL", native_evidence_failure=str(error))
                elif current_stage == "bash_job_control":
                    report["job_control"] = "FAIL"
                    report.setdefault("job_control_validation", {}).update(status="FAIL", native_evidence_failure=str(error))
                else:
                    stages[current_stage] = dict(status="FAIL", error=str(error))
                if current_stage == "sftp_roundtrip":
                    report["sftp"] = "FAIL"
                report["error"] = str(error)
            finally:
                reservation.close()
                if vm is not None:
                    before_stop = vm.poll()
                    report["qemu_exit_before_stop"] = before_stop
                    if before_stop is None:
                        vm.terminate()
                        try:
                            vm.wait(timeout=5)
                            report["qemu_stop"] = "host-terminate-after-guest-observation"
                        except subprocess.TimeoutExpired:
                            vm.kill(); vm.wait(timeout=5)
                            report["capture_failure"] = "QEMU stop timeout"
                    else:
                        report["capture_failure"] = "QEMU exited before explicit host stop"
                    report["qemu_exit_code"] = vm.returncode
                    if console is not None:
                        try:
                            finish_capture(console, vm, architecture, with_pty=uses_terminal)
                            for pid in service_pids:
                                terminal(bytes(console.raw), pid, code=service_exit_codes.get(pid, 0), architecture=architecture)
                            if stages.get("host_key_generation", {}).get("status") == "PASS":
                                terminal(bytes(console.raw), stages["host_key_generation"]["pid"], architecture=architecture)
                            report["uart_eof_drained"] = True
                        except Exception as error:
                            report["capture_failure"] = str(error)
                        pc.write_json(output / "commands.json", console.commands)
                        report["serial_sha256"] = pc.sha(output / "serial.raw")
                        if arm:
                            report["console_sha256"] = pc.sha(output / "console.txt")
                            report["framing"] = dict(frames=console.decoder.frames, loss=console.decoder.loss,
                                                     corrupt=console.decoder.corrupt, pending_bytes=len(console.decoder.buffer))
                    vm.stdin.close(); vm.stdout.close()
    try:
        require(validate_inputs(build, modules, cc, architecture, with_pty=uses_terminal) == identities,
                "service source/build/catalog changed during run")
        require((arm.qemu_identity() if arm else pc.qemu_identity(qemu["path"])) == qemu,
                "QEMU identity changed during service execution")
        require(all(pc.sha(Path(tool["path"])) == tool["sha256"] for tool in tool_identity.values()), "host control binary changed")
    except Exception as error:
        report["identity_failure"] = str(error)
    finalize_status(report, stages, with_pty=with_pty, with_job_control=with_job_control)
    if "pty_validation" in report:
        pc.write_json(output / "pty_interactive/summary.json", report["pty_validation"])
    if "job_control_validation" in report:
        pc.write_json(output / "bash_job_control/summary.json", report["job_control_validation"])
    report["service_support"] = "VERIFIED_ISOLATED_TEST_FIXTURE" if report["status"] == "PASS" else "NOT_VERIFIED"
    report["guest_disk_removed"] = disk is not None and not Path(disk).exists()
    pc.write_json(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--client-key", type=Path, required=True,
                        help="dedicated private test key matching the prepared public-key fixture")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--architecture", choices=("x86_64", "aarch64"),
                        help="optional assertion; the validated kernel target selects the runtime")
    parser.add_argument("--with-pty", action="store_true",
                        help="also verify real interactive Bash, controlling terminal, signals and window changes")
    parser.add_argument("--with-job-control", action="store_true",
                        help="also verify eight independent real Bash stop/bg/fg/TTY/interrupt cases")
    args = parser.parse_args()
    result = run(args.build, args.output, args.client_key, cc=args.cc, architecture=args.architecture,
                 with_pty=args.with_pty, with_job_control=args.with_job_control)
    print("OPENSSH_SERVICE status=" + result["status"], flush=True)
    return 0 if result["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

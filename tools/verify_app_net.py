#!/usr/bin/env python3
"""V0.30.3 app-net slice 1: stock-QEMU functional acceptance (candidate).

Builds the netconfig EL0 guest and the opt-in `v0303-app-net` diagnostic
kernel once per NetworkProfile, boots each on stock QEMU, decodes the framed
UART and reads the sealed evidence page (words 138 and 200..207). Every
assertion is functional; latency/PMU/IRQ-off items are reported NOT_RUN and
no G-gate is claimed. Exit 0 only when every assertion passes.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import verify_smp
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import NATIVE_MAC, connect_qmp, sha, shutdown

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
COMPLETION = b"V020_PRODUCTION_SKELETON_PASS"
RUN_MARKER = "V0303_APP_NET_RUN "
RAM = "1024M"  # prototype-memory topology
RUN_TIMEOUT = 300.0
GATEWAY = "10.0.2.2"
ECHO_BYTES = 30  # len(b"cyxia-app-net-echo-0123456789\n")
GUEST_IP = "10.0.2.15"
LISTEN_PORT = 18080
PASSIVE_LENGTHS = (37, 83)
ACTIVE_LIMIT = 2
W_DEVICE = 138
W_STARTED, W_REJECTED, W_PEAK, W_EGRESS, W_UNAUTH, W_RECLAIM, W_DHCP, W_QUOTA = range(200, 208)
NOT_RUN = ("latency", "pmu", "irq_off")
REQUIRED_ASSERTIONS = frozenset(range(1, 13))


def run_cmd(argv: list[str], env: dict | None = None, log: Path | None = None) -> int:
    proc = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800)
    if log is not None:
        log.write_text(proc.stdout + proc.stderr)
    return proc.returncode


class EchoPeer(threading.Thread):
    """Host TCP echo server reached by the guest at 10.0.2.2:<port>."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.server = socket.create_server(("127.0.0.1", 0))
        self.server.settimeout(0.5)
        self.port = self.server.getsockname()[1]
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.connections: list[dict] = []

    def run(self) -> None:
        while not self.stopping.is_set():
            try:
                conn, _ = self.server.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn: socket.socket) -> None:
        record = {"echoed": 0, "eof": False}
        with self.lock:
            self.connections.append(record)
        conn.settimeout(120)
        with conn:
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        with self.lock:
                            record["eof"] = True
                        break
                    conn.sendall(data)
                    with self.lock:
                        record["echoed"] += len(data)
            except OSError:
                pass

    def stop(self) -> None:
        self.stopping.set()
        self.server.close()
        self.join()

    def snapshot(self, start: int = 0) -> list[dict]:
        with self.lock:
            return [r.copy() for r in self.connections[start:]]


@dataclass
class Boot:
    name: str
    lines: list[str] = field(default_factory=list)
    words: dict[int, int] = field(default_factory=dict)
    completed: bool = False
    seconds: float = 0.0
    passive: list[dict] = field(default_factory=list)


def passive_client(qmp: Qmp, result: Boot) -> None:
    # QEMU binds an ephemeral loopback port atomically. Discover the actual
    # forwarding rule only after EL0 reports that bind/listen succeeded.
    listing = qmp.execute("human-monitor-command", {"command-line": "info usernet"})
    pattern = rf"TCP\[HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)\s+{re.escape(GUEST_IP)}\s+{LISTEN_PORT}\b"
    ports = re.findall(pattern, listing)
    if len(ports) != 1:
        result.passive.append({"error": "missing unique loopback forward", "usernet": listing})
        return
    for size in PASSIVE_LENGTHS:
        payload = os.urandom(size)
        record = {"sent_hex": payload.hex(), "host_port": int(ports[0]), "eof": False}
        result.passive.append(record)
        received = bytearray()
        try:
            end = time.monotonic() + 8
            with socket.create_connection(("127.0.0.1", int(ports[0])), timeout=8) as conn:
                conn.sendall(payload)
                conn.shutdown(socket.SHUT_WR)
                # One extra byte detects unexpected data; a successful read
                # through FIN proves that the accepted socket was shut down.
                while len(received) <= size:
                    remaining = end - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("host client deadline")
                    conn.settimeout(remaining)
                    data = conn.recv(size + 1 - len(received))
                    if not data:
                        record["eof"] = True
                        break
                    received.extend(data)
        except OSError as exc:
            record["error"] = str(exc)
        record["reply_hex"] = received.hex()
        if "error" in record:
            break


def qemu_args(binary: str, qmp: str, elf: Path, netdev: str) -> list[str]:
    return [binary, "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
            "-cpu", "cortex-a53", "-smp", "4", "-m", RAM, "-accel", "tcg,thread=multi",
            "-display", "none", "-monitor", "none",
            "-netdev", netdev, "-device", f"virtio-net-device,netdev=n0,mac={NATIVE_MAC}",
            "-global", "virtio-mmio.force-legacy=false",
            "-chardev", "ringbuf,id=cyxlog,size=1048576", "-serial", "chardev:cyxlog",
            "-qmp", f"unix:{qmp},server=on,wait=off", "-kernel", str(elf), "-no-reboot"]


def dhcp_pending_observed(decoded: bytes) -> bool:
    """Release the test link only after the first successful pending SHOW."""
    lines = decoded.splitlines()
    pending = b"netconfig: mode=dhcp dhcp=pending ipv4=0.0.0.0/0 gateway=0.0.0.0"
    configs = [i for i, line in enumerate(lines) if line.startswith(b"netconfig: mode=")]
    runs = [i for i, line in enumerate(lines) if line.startswith(RUN_MARKER.encode())]
    return (len(configs) == 1 and len(runs) == 1
            and lines[configs[0]] == pending
            and lines[runs[0]] == RUN_MARKER.encode() + b"a=1 b=0 c=0"
            and configs[0] < runs[0])


def boot(name: str, binary: str, elf: Path, out: Path, netdev: str, *, passive: bool = False) -> Boot:
    result = Boot(name)
    decoder = FrameDecoder()
    decoded = bytearray()
    started = time.monotonic()
    proc = qmp = None
    with tempfile.TemporaryDirectory(prefix="cyx-appnet-") as td, \
            (out / f"{name}-qemu-stderr.log").open("wb") as err:
        path = str(Path(td) / "q.sock")
        args = qemu_args(binary, path, elf, netdev)
        # A fast DHCP server may answer before the first SHOW. Control only
        # the positive test's link, leaving the real guest deadline intact.
        controlled = name == "dhcp"
        released = False
        if controlled:
            args[args.index("-device") + 1] += ",id=appnet-dhcp-nic"
            args.append("-S")
        (out / f"{name}-argv.json").write_text(json.dumps(args, indent=2) + "\n")
        try:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=err)
            end = started + RUN_TIMEOUT
            qmp = Qmp(connect_qmp(proc, path, end), deadline=end)
            qmp.receive(end)
            qmp.execute("qmp_capabilities")
            if controlled:
                qmp.execute("set_link", {"name": "appnet-dhcp-nic", "up": False})
                qmp.execute("cont")
            while time.monotonic() < end and proc.poll() is None:
                data = base64.b64decode(qmp.execute(
                    "ringbuf-read", {"device": "cyxlog", "size": 1048576, "format": "base64"}))
                for frame in decoder.feed(data):
                    decoded.extend(frame)
                if controlled and not released and dhcp_pending_observed(decoded):
                    qmp.execute("set_link", {"name": "appnet-dhcp-nic", "up": True})
                    released = True
                if passive and not result.passive and b"APPNET_LISTEN_READY\n" in decoded:
                    passive_client(qmp, result)
                if COMPLETION in decoded:
                    result.completed = True
                    break
                time.sleep(0.2)
            if controlled and not released:
                raise RuntimeError("controlled DHCP pending observation was not obtained")
            if result.completed:
                location = verify_smp.profile(elf.read_bytes())
                qmp.execute("stop")
                page_path = out / f"{name}-evidence-page.bin"
                qmp.execute("pmemsave", {"val": location["pa"], "size": 4096,
                                         "filename": str(page_path)})
                page = page_path.read_bytes()
                result.words = {w: struct.unpack_from("<Q", page, w * 8)[0]
                                for w in (W_DEVICE, *range(200, 208))}
        finally:
            (out / f"{name}-serial.log").write_bytes(bytes(decoded))
            try:
                if proc is not None:
                    shutdown(proc, qmp)
            finally:
                if qmp is not None:
                    try:
                        if controlled:
                            (out / "dhcp-gate-qmp.json").write_text(
                                json.dumps(qmp.transcript, indent=2) + "\n")
                    finally:
                        qmp.sock.close()
                if proc is not None:
                    (out / f"{name}-qemu-exit.json").write_text(
                        json.dumps({"returncode": proc.poll()}) + "\n")
    result.seconds = round(time.monotonic() - started, 1)
    result.lines = decoded.decode("ascii", "replace").splitlines()
    return result


class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def check(self, number: int, label: str, ok: bool, detail: str = "") -> None:
        self.rows.append({"assertion": number, "label": label, "pass": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {number:2d} {label} {detail}".rstrip())

    def status(self, skipped: set[int]) -> str:
        ran = sorted(r["assertion"] for r in self.rows)
        if ran != sorted(REQUIRED_ASSERTIONS - skipped) or not all(r["pass"] for r in self.rows):
            return "FAIL"
        return "PARTIAL" if skipped else "PASS"


def has(boot_: Boot, text: str) -> bool:
    return any(text in line for line in boot_.lines)


def profile_file(out: Path, name: str, args: list[str]) -> Path:
    path = out / f"{name}.bin"
    code = run_cmd(["python3", "tools/net_profile.py", *args, "--out", str(path)])
    verify_smp.require(code == 0 and path.stat().st_size == 64, f"profile {name} not generated")
    return path


def build_kernel(out: Path, name: str, profile: Path, target_dir: Path, guest: Path,
                 *, passive: bool = False) -> Path | None:
    env = {**os.environ, "CYXIA_NET_PROFILE_FILE": str(profile),
           "CYXIA_APP_NET_GUEST_ELF": str(guest)}
    env.pop("CYXIA_STARTUP_CATALOG_DIR", None)
    code = run_cmd(["cargo", "build", "--locked", "-p", "cyxia-kernel", "--target", TARGET,
                    "--features", "v0303-app-net-passive-probe" if passive else "v0303-app-net"],
                   env, out / f"{name}-build.log")
    if code != 0:
        return None
    elf = out / f"{name}-kernel.elf"
    shutil.copyfile(target_dir / TARGET / "debug" / "cyxia-kernel", elf)
    image = elf.read_bytes()
    verify_smp.require(guest.read_bytes() in image and profile.read_bytes() in image,
                       f"{name} kernel does not contain this run's EL0 image and profile")
    return elf


def static_checks(c: Checks, b: Boot, conns: list[dict], number_show: int, number_echo: int) -> None:
    c.check(number_show, f"{b.name}: netconfig show matches the build-staged static profile",
            has(b, "netconfig: mode=static ipv4=10.0.2.15/24 gateway=10.0.2.2"))
    full = [x for x in conns if x["echoed"] == ECHO_BYTES and x["eof"]]
    c.check(number_echo, f"{b.name}: TCP echo, half-close drained by the peer, close",
            has(b, f"APPNET_ECHO ok=1 value={ECHO_BYTES}") and len(full) == 2
            and has(b, "netconfig: set refused:"),
            f"peer_connections={conns}")


def passive_passed(b: Boot) -> bool:
    if len(b.passive) != len(PASSIVE_LENGTHS):
        return False
    for record, size in zip(b.passive, PASSIVE_LENGTHS):
        sent = bytes.fromhex(record.get("sent_hex", ""))
        if len(sent) != size or not record["eof"] or record.get("reply_hex") != sent[::-1].hex():
            return False
    return f"APPNET_PASSIVE ok=1 value={sum(PASSIVE_LENGTHS)}" in b.lines


def guest_runs(b: Boot) -> list[str]:
    return [line.removeprefix(RUN_MARKER) for line in b.lines if line.startswith(RUN_MARKER)]


def run_exits(b: Boot, expected: list[tuple[int, int]]) -> bool:
    return b.completed and guest_runs(b) == [f"a={kind} b={code} c=0" for kind, code in expected]


def boot_record(b: Boot, elf: Path, profile: Path, peers: list[dict]) -> dict:
    page = elf.parent / f"{b.name}-evidence-page.bin"
    return {"words": b.words, "seconds": b.seconds, "completed": b.completed, "guest_runs": guest_runs(b),
            "kernel_sha256": sha(elf), "profile_sha256": sha(profile),
            "serial_sha256": sha(elf.parent / f"{b.name}-serial.log"),
            "argv_sha256": sha(elf.parent / f"{b.name}-argv.json"),
            "evidence_page_sha256": sha(page) if page.is_file() else None,
            "host_echo": peers, "host_clients": b.passive}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--out", type=Path, default=ROOT / "artifacts" / "v0303-app-net-slice1")
    parser.add_argument("--skip-dhcp-negative", action="store_true",
                        help="omit assertion 10 (bounded ~60 s DHCP deadline)")
    ns = parser.parse_args()
    binary = shutil.which(ns.qemu)
    verify_smp.require(binary is not None, "qemu-system-aarch64 is missing")
    destination = ns.out.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=time.strftime("run-%Y%m%dT%H%M%S-"), dir=destination))
    report: dict = {"scope": "v0303-app-net-slice1 candidate (G1-pending)", "gate_claims": [],
                    "qemu": subprocess.check_output([binary, "--version"], text=True).splitlines()[0],
                    "not_run": {k: "NOT_RUN (stock QEMU is functional only)" for k in NOT_RUN}}
    c = Checks()
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"], cwd=ROOT)
    target_dir = Path(json.loads(metadata)["target_directory"])
    verify_smp.require(run_cmd(["cargo", "build", "--locked", "--release", "-p", "cyxia-net-user", "--features",
                                "guest", "--target", "aarch64-unknown-none"],
                               log=out / "guest-build.log") == 0, "guest build failed")
    guest = out / "netconfig.elf"
    shutil.copyfile(target_dir / "aarch64-unknown-none/release/netconfig", guest)
    report["guest_sha256"] = sha(guest)
    report["source_head"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report["source_dirty"] = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))
    peer = EchoPeer()
    peer.start()
    egress = ["--egress-ip", GATEWAY, "--egress-port", str(peer.port), "--active", str(ACTIVE_LIMIT)]
    user_net = "user,id=n0"
    try:
        # 1-5, 7, 11: static profile on the dhcpv4-capable kernel.
        static = profile_file(out, "static", ["--ip", GUEST_IP, "--prefix", "24",
                                               "--gateway", GATEWAY, "--buffer", "64", *egress])
        elf = build_kernel(out, "static", static, target_dir, guest, passive=True)
        verify_smp.require(elf is not None, "static kernel build failed")
        forward = f"{user_net},hostfwd=tcp:127.0.0.1:0-{GUEST_IP}:{LISTEN_PORT}"
        b = boot("static", binary, elf, out, forward, passive=True)
        conns = peer.snapshot()
        report["static"] = boot_record(b, elf, static, conns)
        static_checks(c, b, conns, 1, 2)
        c.check(3, "unauthorized SVC 0x46 refused, counted, nothing created",
                has(b, "APPNET_UNAUTHORIZED ok=1") and b.words.get(W_UNAUTH, 0) >= 2,
                f"word204={b.words.get(W_UNAUTH)}")
        c.check(4, "over-quota connect refused, existing stream keeps working",
                has(b, f"APPNET_QUOTA ok=1 value={ECHO_BYTES}")
                and b.words.get(W_QUOTA, 0) >= 1 and b.words.get(W_PEAK) == ACTIVE_LIMIT,
                f"word207={b.words.get(W_QUOTA)} peak={b.words.get(W_PEAK)}")
        c.check(5, "AF_INET6 / SOCK_DGRAM fail with real errno (97 / 93)",
                has(b, "APPNET_DOMAIN ok=1"))
        c.check(7, "connect outside the egress registration refused (EACCES) and counted",
                has(b, "APPNET_EGRESS ok=1") and b.words.get(W_EGRESS, 0) >= 1,
                f"word203={b.words.get(W_EGRESS)}")
        normal_exits = [(1, 0), (2, 2), (4, 0), (5, 0), (3, 0), (6, 0), (7, 0)]
        c.check(11, "static mode: all guest commands exit as expected and NIC reset completes",
                run_exits(b, [*normal_exits, (8, 0)])
                and b.words.get(W_STARTED) == 1 and b.words.get(W_DHCP) == 0
                and b.words.get(W_DEVICE) == 1 and has(b, "V0303_APP_NET_RESET_CUSTODY a=1 "))
        c.check(12, "EL0 bind/listen, accept two loopback host clients, replies after EOF and close",
                passive_passed(b) and b.words.get(W_RECLAIM) == 6
                and run_exits(b, [*normal_exits, (8, 0)]),
                f"clients={len(b.passive)} reclaims={b.words.get(W_RECLAIM)}")

        # 6: a wrong-size profile fails the build.
        short = out / "short.bin"
        short.write_bytes(static.read_bytes()[:63])
        failed = build_kernel(out, "short", short, target_dir, guest) is None
        c.check(6, "wrong-size net-profile.bin fails the kernel build",
                failed and "NetworkProfile must be a regular 64-byte file"
                in (out / "short-build.log").read_text())

        # 8: right size, corrupt magic: boot continues, no worker.
        corrupt = out / "corrupt.bin"
        corrupt.write_bytes(b"X" + static.read_bytes()[1:])
        elf = build_kernel(out, "corrupt", corrupt, target_dir, guest)
        verify_smp.require(elf is not None, "corrupt-profile kernel build failed")
        b = boot("corrupt", binary, elf, out, user_net)
        report["corrupt"] = boot_record(b, elf, corrupt, [])
        c.check(8, "corrupt-magic profile: boot continues, worker not started, rejection recorded",
                run_exits(b, []) and b.words.get(W_REJECTED) == 1 and b.words.get(W_STARTED) == 0
                and has(b, "V0303_APP_NET_PROFILE_REJECTED") and not has(b, "netconfig:"))

        # 9: DHCP positive through QEMU user-net.
        dhcp = profile_file(out, "dhcp", ["--dhcp", *egress])
        elf = build_kernel(out, "dhcp", dhcp, target_dir, guest)
        verify_smp.require(elf is not None, "dhcp kernel build failed")
        first_conn = len(peer.snapshot())
        b = boot("dhcp", binary, elf, out, user_net)
        conns = peer.snapshot(first_conn)
        report["dhcp"] = boot_record(b, elf, dhcp, conns)
        pending = "netconfig: mode=dhcp dhcp=pending ipv4=0.0.0.0/0 gateway=0.0.0.0"
        assigned = f"netconfig: mode=dhcp dhcp=assigned ipv4={GUEST_IP}/24 gateway={GATEWAY}"
        nc_lines = [s for s in b.lines if s.startswith("netconfig: mode=")]
        echo_ok = has(b, f"APPNET_ECHO ok=1 value={ECHO_BYTES}")
        ok9 = (nc_lines == [pending, assigned]
                and echo_ok and b.words.get(W_DHCP) == 2
                and b.words.get(W_RECLAIM) == 3 and run_exits(b, [(1, 0), *normal_exits])
                and has(b, "V0303_APP_NET_RESET_CUSTODY a=1 ")
                and sum(r["echoed"] == ECHO_BYTES and r["eof"] for r in conns) == 2)
        c.check(9, "DHCP assigns 10.0.2.15/24 gw 10.0.2.2, then the TCP echo passes", ok9,
                detail=f"netconfig={nc_lines} W_DHCP={b.words.get(W_DHCP)} "
                       f"W_RECLAIM={b.words.get(W_RECLAIM)} echo={echo_ok} conns={len(conns)} "
                       f"completed={b.completed} secs={b.seconds}")

        # 10: DHCP negative on an isolated netdev with no server.
        if ns.skip_dhcp_negative:
            report["dhcp_negative"] = "SKIPPED by --skip-dhcp-negative"
        else:
            lonely = "socket,id=n0,listen=127.0.0.1:0"
            b = boot("dhcp-isolated", binary, elf, out, lonely)
            report["dhcp_isolated"] = boot_record(b, elf, dhcp, [])
            c.check(10, "no DHCP server: bounded retry ends failed, connect refused, boot completes",
                    run_exits(b, [(1, 0), (1, 0), (2, 2), (4, 0), (5, 1), (3, 1), (6, 1), (7, 0)])
                    and b.words.get(W_DHCP) == 3 and b.words.get(W_RECLAIM) == 0
                    and has(b, "V0303_APP_NET_RESET_CUSTODY a=1 ")
                    and [s for s in b.lines if s.startswith("netconfig: mode=")] == [
                        pending, "netconfig: mode=dhcp dhcp=failed ipv4=0.0.0.0/0 gateway=0.0.0.0"]
                    and has(b, "APPNET_ECHO ok=0 stage=connect errno=101"))
    finally:
        peer.stop()
    report["required_assertions"] = sorted(REQUIRED_ASSERTIONS)
    report["assertions"] = sorted(c.rows, key=lambda row: row["assertion"])
    report["status"] = c.status({10} if ns.skip_dhcp_negative else set())
    (out / "summary.json").write_text(json.dumps(report, indent=2, default=str) + "\n")
    for key in NOT_RUN:
        print(f"[NOT_RUN] {key}")
    print(f"{report['status']}: {sum(r['pass'] for r in c.rows)}/{len(REQUIRED_ASSERTIONS)} -> {out}")
    return {"PASS": 0, "FAIL": 1, "PARTIAL": 2}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

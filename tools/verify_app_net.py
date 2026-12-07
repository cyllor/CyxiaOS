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
from v020_production_qemu import NATIVE_MAC, connect_qmp, free_port, sha, shutdown

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
KERNEL = ROOT / "target" / TARGET / "debug" / "cyxia-kernel"
COMPLETION = b"V020_PRODUCTION_SKELETON_PASS"
RAM = "1024M"  # prototype-memory topology
RUN_TIMEOUT = 300.0
GATEWAY = "10.0.2.2"
ECHO_BYTES = 30  # len(b"cyxia-app-net-echo-0123456789\n")
ACTIVE_LIMIT = 2
W_DEVICE = 138
W_STARTED, W_REJECTED, W_PEAK, W_EGRESS, W_UNAUTH, W_RECLAIM, W_DHCP, W_QUOTA = range(200, 208)
NOT_RUN = ("latency", "pmu", "irq_off")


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
                        record["eof"] = True  # peer half-closed and every byte was read
                        break
                    conn.sendall(data)
                    record["echoed"] += len(data)
            except OSError:
                pass

    def stop(self) -> None:
        self.stopping.set()
        self.server.close()


@dataclass
class Boot:
    name: str
    lines: list[str] = field(default_factory=list)
    words: dict[int, int] = field(default_factory=dict)
    completed: bool = False
    seconds: float = 0.0


def qemu_args(binary: str, qmp: str, elf: Path, netdev: str) -> list[str]:
    return [binary, "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
            "-cpu", "cortex-a53", "-smp", "4", "-m", RAM, "-accel", "tcg,thread=multi",
            "-display", "none", "-monitor", "none",
            "-netdev", netdev, "-device", f"virtio-net-device,netdev=n0,mac={NATIVE_MAC}",
            "-global", "virtio-mmio.force-legacy=false",
            "-chardev", "ringbuf,id=cyxlog,size=1048576", "-serial", "chardev:cyxlog",
            "-qmp", f"unix:{qmp},server=on,wait=off", "-kernel", str(elf), "-no-reboot"]


def boot(name: str, binary: str, elf: Path, out: Path, netdev: str) -> Boot:
    result = Boot(name)
    decoder = FrameDecoder()
    decoded = bytearray()
    started = time.monotonic()
    proc = qmp = None
    with tempfile.TemporaryDirectory(prefix="cyx-appnet-") as td, \
            (out / f"{name}-qemu-stderr.log").open("wb") as err:
        path = str(Path(td) / "q.sock")
        args = qemu_args(binary, path, elf, netdev)
        (out / f"{name}-argv.json").write_text(json.dumps(args, indent=2) + "\n")
        try:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=err)
            end = started + RUN_TIMEOUT
            qmp = Qmp(connect_qmp(proc, path, end))
            qmp.receive(end)
            qmp.execute("qmp_capabilities")
            while time.monotonic() < end and proc.poll() is None:
                data = base64.b64decode(qmp.execute(
                    "ringbuf-read", {"device": "cyxlog", "size": 1048576, "format": "base64"}))
                for frame in decoder.feed(data):
                    decoded.extend(frame)
                if COMPLETION in decoded:
                    result.completed = True
                    break
                time.sleep(0.2)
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
            shutdown(proc, qmp)
    result.seconds = round(time.monotonic() - started, 1)
    (out / f"{name}-serial.log").write_bytes(bytes(decoded))
    result.lines = decoded.decode("ascii", "replace").splitlines()
    return result


class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def check(self, number: int, label: str, ok: bool, detail: str = "") -> None:
        self.rows.append({"assertion": number, "label": label, "pass": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {number:2d} {label} {detail}".rstrip())

    @property
    def passed(self) -> bool:
        return bool(self.rows) and all(r["pass"] for r in self.rows)


def has(boot_: Boot, text: str) -> bool:
    return any(text in line for line in boot_.lines)


def profile_file(out: Path, name: str, args: list[str]) -> Path:
    path = out / f"{name}.bin"
    code = run_cmd(["python3", "tools/net_profile.py", *args, "--out", str(path)])
    verify_smp.require(code == 0 and path.stat().st_size == 64, f"profile {name} not generated")
    return path


def build_kernel(out: Path, name: str, profile: Path) -> Path | None:
    env = {**__import__("os").environ, "CYXIA_NET_PROFILE_FILE": str(profile)}
    env.pop("CYXIA_STARTUP_CATALOG_DIR", None)
    code = run_cmd(["cargo", "build", "-p", "cyxia-kernel", "--target", TARGET,
                    "--features", "v0303-app-net"], env, out / f"{name}-build.log")
    if code != 0:
        return None
    elf = out / f"{name}-kernel.elf"
    shutil.copyfile(KERNEL, elf)
    return elf


def static_checks(c: Checks, b: Boot, peer: EchoPeer, number_show: int, number_echo: int) -> None:
    c.check(number_show, f"{b.name}: netconfig show matches the signed static profile",
            has(b, "netconfig: mode=static ipv4=10.0.2.15/24 gateway=10.0.2.2"))
    with peer.lock:
        conns = list(peer.connections)
    full = [x for x in conns if x["echoed"] == ECHO_BYTES and x["eof"]]
    c.check(number_echo, f"{b.name}: TCP echo, half-close drained by the peer, close",
            has(b, f"APPNET_ECHO ok=1 value={ECHO_BYTES}") and len(full) >= 1
            and has(b, "netconfig: set refused:"),
            f"peer_connections={conns}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--out", type=Path, default=ROOT / "artifacts" / "v0303-app-net-slice1")
    parser.add_argument("--skip-dhcp-negative", action="store_true",
                        help="omit assertion 10 (bounded ~60 s DHCP deadline)")
    ns = parser.parse_args()
    binary = shutil.which(ns.qemu)
    verify_smp.require(binary is not None, "qemu-system-aarch64 is missing")
    out = ns.out.resolve() / time.strftime("run-%Y%m%dT%H%M%S")
    out.mkdir(parents=True)
    report: dict = {"scope": "v0303-app-net-slice1 candidate (G1-pending)", "gate_claims": [],
                    "qemu": subprocess.check_output([binary, "--version"], text=True).splitlines()[0],
                    "not_run": {k: "NOT_RUN (stock QEMU is functional only)" for k in NOT_RUN}}
    c = Checks()
    verify_smp.require(run_cmd(["cargo", "build", "--release", "-p", "cyxia-net-user", "--features",
                                "guest", "--target", "aarch64-unknown-none"],
                               log=out / "guest-build.log") == 0, "guest build failed")
    peer = EchoPeer()
    peer.start()
    egress = ["--egress-ip", GATEWAY, "--egress-port", str(peer.port), "--active", str(ACTIVE_LIMIT)]
    user_net = "user,id=n0"
    try:
        # 1-5, 7, 11: static profile on the dhcpv4-capable kernel.
        static = profile_file(out, "static", ["--ip", "10.0.2.15", "--prefix", "24",
                                               "--gateway", GATEWAY, *egress])
        elf = build_kernel(out, "static", static)
        verify_smp.require(elf is not None, "static kernel build failed")
        b = boot("static", binary, elf, out, user_net)
        report["static"] = {"words": b.words, "seconds": b.seconds, "completed": b.completed}
        static_checks(c, b, peer, 1, 2)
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
        c.check(11, "static mode on the dhcpv4 kernel: dhcp_state n/a, boot completes",
                b.completed and b.words.get(W_STARTED) == 1 and b.words.get(W_DHCP) == 0
                and b.words.get(W_DEVICE) == 1)

        # 6: a wrong-size profile fails the build.
        short = out / "short.bin"
        short.write_bytes(static.read_bytes()[:63])
        failed = build_kernel(out, "short", short) is None
        c.check(6, "wrong-size net-profile.bin fails the kernel build",
                failed and "NetworkProfile must be a regular 64-byte file"
                in (out / "short-build.log").read_text())

        # 8: right size, corrupt magic: boot continues, no worker.
        corrupt = out / "corrupt.bin"
        corrupt.write_bytes(b"X" + static.read_bytes()[1:])
        elf = build_kernel(out, "corrupt", corrupt)
        verify_smp.require(elf is not None, "corrupt-profile kernel build failed")
        b = boot("corrupt", binary, elf, out, user_net)
        report["corrupt"] = {"words": b.words, "seconds": b.seconds, "completed": b.completed}
        c.check(8, "corrupt-magic profile: boot continues, worker not started, rejection recorded",
                b.completed and b.words.get(W_REJECTED) == 1 and b.words.get(W_STARTED) == 0
                and has(b, "V0303_APP_NET_PROFILE_REJECTED") and not has(b, "netconfig:"))

        # 9: DHCP positive through QEMU user-net.
        dhcp = profile_file(out, "dhcp", ["--dhcp", *egress])
        elf = build_kernel(out, "dhcp", dhcp)
        verify_smp.require(elf is not None, "dhcp kernel build failed")
        b = boot("dhcp", binary, elf, out, user_net)
        report["dhcp"] = {"words": b.words, "seconds": b.seconds, "completed": b.completed}
        c.check(9, "DHCP assigns 10.0.2.15/24 gw 10.0.2.2, then the TCP echo passes",
                has(b, "netconfig: mode=dhcp dhcp=assigned ipv4=10.0.2.15/24 gateway=10.0.2.2")
                and has(b, f"APPNET_ECHO ok=1 value={ECHO_BYTES}") and b.words.get(W_DHCP) == 2)

        # 10: DHCP negative on an isolated netdev with no server.
        if ns.skip_dhcp_negative:
            report["dhcp_negative"] = "SKIPPED by --skip-dhcp-negative"
        else:
            lonely = f"socket,id=n0,listen=127.0.0.1:{free_port()}"
            b = boot("dhcp-isolated", binary, elf, out, lonely)
            report["dhcp_isolated"] = {"words": b.words, "seconds": b.seconds,
                                       "completed": b.completed}
            c.check(10, "no DHCP server: bounded retry ends failed, connect refused, boot completes",
                    b.completed and b.words.get(W_DHCP) == 3
                    and has(b, "netconfig: mode=dhcp dhcp=failed ipv4=0.0.0.0/0")
                    and has(b, "APPNET_ECHO ok=0 stage=connect errno=101"))
    finally:
        peer.stop()
    report["assertions"] = c.rows
    report["status"] = "PASS" if c.passed else "FAIL"
    (out / "summary.json").write_text(json.dumps(report, indent=2, default=str) + "\n")
    for key in NOT_RUN:
        print(f"[NOT_RUN] {key}")
    print(f"{report['status']}: {sum(r['pass'] for r in c.rows)}/{len(c.rows)} -> {out}")
    return 0 if c.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

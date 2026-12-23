#!/usr/bin/env python3
"""R409: capture only the original Multiboot header/map at the owned QEMU entry.

A separate diagnostic boot, not a product verdict or a same-boot late-page-table
capture. No debugger listener on TCP, guest memory write, or arbitrary dump.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time

MAGIC = 0x2BADB002
HEADER_BYTES = 88
MAX_MAP_BYTES = 4096
MAX_RECORDS = 64
RAM_BYTES = 256 * 1024 * 1024
SUPPORTED_FLAGS = 1 | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 6) | (1 << 9)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded(start, size, limit=RAM_BYTES):
    require(type(start) is int and type(size) is int and
            0 < start < limit and 0 < size <= limit - start, "physical range")
    return start + size


def overlap(a, ae, b, be):
    return a < be and b < ae


def map_location(header_pa, header):
    require(len(header) == HEADER_BYTES, "header length")
    header_end = bounded(header_pa, HEADER_BYTES)
    flags, lower, upper = struct.unpack_from("<III", header)
    require(flags & ~SUPPORTED_FLAGS == 0 and flags & (1 << 6), "loader flags")
    require(not flags & (1 << 3) or struct.unpack_from("<I", header, 20)[0] == 0,
            "unsupported modules")
    if flags & 1:
        require(lower <= 1024 and upper * 1024 + 0x100000 <= RAM_BYTES,
                "loader memory limit")
    length, address = struct.unpack_from("<II", header, 44)
    require(24 <= length <= MAX_MAP_BYTES, "map length")
    end = bounded(address, length)
    require(not overlap(header_pa, header_end, address, end), "header/map overlap")
    return address, length


def decode_map(raw):
    require(24 <= len(raw) <= MAX_MAP_BYTES, "map length")
    rows = []
    cursor = 0
    while cursor < len(raw):
        require(len(raw) - cursor >= 4, "trailing record size")
        size = struct.unpack_from("<I", raw, cursor)[0]
        end = cursor + 4 + size
        require(size >= 20 and end <= len(raw) and len(rows) < MAX_RECORDS,
                "record size/count")
        start, length, kind = struct.unpack_from("<QQI", raw, cursor + 4)
        stop = start + length
        require(length > 0 and kind > 0 and stop < (1 << 64), "record range/type")
        require(kind != 1 or stop <= RAM_BYTES, "usable range exceeds reference RAM")
        require(not any(overlap(start, stop, r["start"], r["end"]) for r in rows),
                "overlapping raw records")
        rows.append(dict(start=start, end=stop, type=kind, payload_bytes=size))
        cursor = end
    require(any(r["type"] == 1 for r in rows), "no usable RAM")
    return rows


def entry_address(elf, boot):
    require(len(elf) >= 64 and elf[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<H", elf, 18)[0] == 62, "ELF identity")
    entry = struct.unpack_from("<Q", elf, 24)[0]
    candidates = []
    for offset in range(0, min(len(boot), 8192) - 31, 4):
        magic, flags, checksum, *tail = struct.unpack_from("<8I", boot, offset)
        if magic == 0x1BADB002 and (magic + flags + checksum) & 0xFFFFFFFF == 0:
            candidates.append((flags, tail[-1]))
    require(candidates == [(0x10003, entry)] and 0x100000 <= entry < RAM_BYTES,
            "unique boot/ELF entry identity")
    return entry


def entry_registers(raw, entry):
    def reg(name):
        matches = re.findall(r"(?<!\w)" + name + r"\s*=\s*([0-9a-fA-F]{1,16})(?!\w)", raw)
        require(len(matches) == 1, "missing/ambiguous " + name)
        return int(matches[0], 16)
    pc = reg("EIP")
    eax, ebx, cr0 = reg("EAX"), reg("EBX"), reg("CR0")
    cs = re.findall(r"(?m)^\s*CS\s*=\s*[0-9a-fA-F]{1,4}\s+([0-9a-fA-F]{8,16})(?!\w)", raw)
    require(pc == entry and eax == MAGIC and cr0 & 1 and not cr0 & (1 << 31)
            and len(cs) == 1 and int(cs[0], 16) == 0, "not flat pre-paging Multiboot entry")
    bounded(ebx, HEADER_BYTES)
    return dict(pc=pc, magic=eax, header_pa=ebx, cr0=cr0)


class Rsp:
    """Small acknowledged, bounded RSP subset: status, hardware break, continue."""
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.transcript = []

    def byte(self):
        left = self.deadline - time.monotonic()
        require(left > 0, "debugger deadline")
        self.sock.settimeout(left)
        result = self.sock.recv(1)
        require(len(result) == 1, "debugger disconnected")
        return result

    def command(self, command):
        payload = command.encode("ascii")
        self.transcript.append(dict(send=command))
        self.sock.sendall(b"$" + payload + b"#" + ("%02x" % (sum(payload) & 255)).encode())
        require(self.byte() == b"+", "debugger acknowledgement")
        require(self.byte() == b"$", "debugger packet start")
        reply = bytearray()
        while True:
            byte = self.byte()
            if byte == b"#":
                break
            require(len(reply) < 4096 and byte not in (b"}", b"*"), "debugger packet encoding/size")
            reply.extend(byte)
        checksum = self.byte() + self.byte()
        require(checksum.lower() == ("%02x" % (sum(reply) & 255)).encode(), "debugger checksum")
        self.sock.sendall(b"+")
        value = reply.decode("ascii")
        self.transcript.append(dict(receive=value))
        return value


def capture(build, qemu, out):
    # Existing production build/launch and transport helpers; no new toolchain.
    import os_smoke
    import os_x86
    import x86_64 as pc
    from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
    from run_qemu import Qmp
    from storage import create_disk
    from verify_cdcf_pci_recovery import require_pinned_qemu_version, DISK_NODE

    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    receipt = dict(status="UNKNOWN", formal_verdict=False, permissions_verified=False,
                   tlb_verified=False, same_boot_as_late_capture=False,
                   source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                   source_tree=subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip(),
                   run_id=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                   ram_bytes=RAM_BYTES, expected_cpus=4, scope="early Multiboot input only")
    proc = qmp = rsp = qsock = gsock = None
    try:
        require(receipt["source_commit"] == os.environ["GITHUB_SHA"], "checkout identity")
        manifest = os_x86.validate_build(build)
        require(manifest["control_plane"] == "off" and "graphics" in manifest["features"], "build profile")
        qemu = Path(pc.executable(str(qemu))).resolve(strict=True)
        identity = pc.qemu_identity(str(qemu))
        require_pinned_qemu_version(identity["version"])
        elf, boot = (build / "kernel.elf").read_bytes(), (build / "boot.bin").read_bytes()
        entry = entry_address(elf, boot)
        receipt.update(entry=entry, elf_sha256=sha(elf), boot_sha256=sha(boot),
                       build_manifest_sha256=sha((build / "build-manifest.json").read_bytes()),
                       qemu=identity, qemu_sha256=sha(qemu.read_bytes()),
                       control_plane=manifest["control_plane"], features=manifest["features"])
        with native_lease(DEFAULT_NATIVE_LOCK), tempfile.TemporaryDirectory(prefix="r409-") as tmp:
            idle_native_host()
            root = Path(tmp)
            disk = create_disk(root / "blank.raw")
            argv = os_x86.launch_argv(str(qemu), build / "boot.bin", qmp=root / "q.sock",
                                      ram_mib=256)
            idx = argv.index("-serial")
            argv[idx:idx + 2] = ["-serial", "file:" + str(out / "serial.raw")]
            # Same PCI disk topology as the existing paused reference capture.
            for node in (dict(driver="file", filename=str(disk), **{"node-name": "cdcf-image"}),
                         dict(driver="raw", file="cdcf-image", **{"node-name": DISK_NODE})):
                argv += ["-blockdev", json.dumps(node)]
            argv += ["-device", "virtio-blk-pci,id=cdcf-pci,drive=" + DISK_NODE +
                     ",disable-legacy=on,rerror=report,werror=report,account-failed=on",
                     "-chardev", "socket,path=" + str(root / "g.sock") +
                     ",server=on,wait=off,id=gdb0", "-gdb", "chardev:gdb0", "-S"]
            (out / "argv.json").write_text(json.dumps(argv, indent=2) + "\n")
            with (out / "qemu-stderr.log").open("wb") as err:
                proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=err, env=pc.env())
                try:
                    deadline = time.monotonic() + 90
                    qsock = os_smoke.connect(root / "q.sock", proc)
                    qmp = Qmp(qsock, deadline=deadline)
                    require("QMP" in qmp.receive(deadline), "QMP greeting")
                    qmp.execute("qmp_capabilities")
                    require(qmp.execute("query-status")["running"] is False, "initial guest not stopped")
                    gsock = os_smoke.connect(root / "g.sock", proc)
                    rsp = Rsp(gsock, deadline)
                    require(rsp.command("?").startswith(("S", "T")), "debugger initial stop")
                    require(rsp.command("Z1,%x,1" % entry) == "OK", "hardware breakpoint")
                    require(rsp.command("c").startswith(("S05", "T05")), "entry breakpoint stop")

                    def observe():
                        status = qmp.execute("query-status")
                        require(status["running"] is False and status["status"] in ("debug", "paused"),
                                "guest not stopped")
                        cpus = sorted(qmp.execute("query-cpus-fast"), key=lambda c: c["cpu-index"])
                        require([c["cpu-index"] for c in cpus] == [0, 1, 2, 3], "CPU inventory")
                        raw = qmp.execute("human-monitor-command",
                                          {"command-line": "info registers", "cpu-index": 0})
                        return dict(status=status, cpus=cpus, raw=raw, registers=entry_registers(raw, entry))

                    def dump(name, address, size):
                        bounded(address, size)
                        dest = out / name
                        require(not dest.exists(), "duplicate dump")
                        qmp.execute("pmemsave", {"val": address, "size": size, "filename": str(dest)})
                        require(dest.is_file() and dest.stat().st_size == size, "incomplete dump")
                        return dest.read_bytes()

                    before = observe()
                    (out / "before.json").write_text(json.dumps(before, indent=2) + "\n")
                    header_pa = before["registers"]["header_pa"]
                    header = dump("multiboot-header.bin", header_pa, HEADER_BYTES)
                    map_pa, map_len = map_location(header_pa, header)
                    raw = dump("multiboot-map.bin", map_pa, map_len)
                    receipt.update(header_pa=header_pa, header_sha256=sha(header), map_pa=map_pa,
                                   map_bytes=map_len, map_sha256=sha(raw), raw_records=decode_map(raw))
                    require(dump("header-recheck.bin", header_pa, HEADER_BYTES) == header
                            and dump("map-recheck.bin", map_pa, map_len) == raw, "input changed")
                    after = observe()
                    (out / "after.json").write_text(json.dumps(after, indent=2) + "\n")
                    require(before == after, "entry state changed")
                finally:
                    # End the disposable guest without executing the entry instruction.
                    if proc.poll() is None:
                        try:
                            if qmp:
                                qmp.deadline = time.monotonic() + 5
                                qmp.execute("quit")
                        finally:
                            try:
                                proc.wait(timeout=3)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait(timeout=3)
                    if gsock:
                        gsock.close()
                    if qsock:
                        qsock.close()
                    receipt["qemu_exit"] = proc.returncode
        require(receipt["qemu_exit"] == 0, "QEMU termination")
        receipt["status"] = "CAPTURED"
    except Exception as exc:
        receipt.update(status="UNKNOWN", error=repr(exc))
        raise
    finally:
        if qmp:
            (out / "qmp.json").write_text(json.dumps(qmp.transcript, indent=2) + "\n")
        if rsp:
            (out / "rsp.json").write_text(json.dumps(rsp.transcript, indent=2) + "\n")
        (out / "capture-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--qemu", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    capture(a.build.resolve(strict=True), a.qemu, a.output)

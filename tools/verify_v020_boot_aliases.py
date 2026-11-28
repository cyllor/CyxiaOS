"""Read back the isolated AArch64 identity bootstrap on pinned QEMU."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time

from check_elf import boot_profile, inspect_elf, symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import connect_qmp, qemu_args, sha, shutdown


PAGE = 4096
DIRECT_MAP = 0xFFFFFFC000000000
PA_MASK = (1 << 40) - PAGE
NORMAL_RO_RX = 0x0040000000000783
NORMAL_RO_XN = 0x0060000000000783


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_tables(qmp, output, image):
    layout = inspect_elf(image)
    entry = layout["entry"]
    secondary = symbol(image, "cyxia_secondary_start")["pa"]
    require(entry <= secondary < entry + PAGE, "secondary entry is outside the bootstrap page")
    low = symbol(image, "low_l1")["pa"]
    high = symbol(image, "high_l1")["pa"]
    low_load, = (load for load in layout["loads"]
                 if load["pa"] <= low < load["pa"] + load["mem"])
    require(low_load["flags"] == 6, "boot page tables lack a writable non-executable ELF load")
    pages = {}

    def read(pa):
        require(pa % PAGE == 0 and low_load["pa"] <= pa
                and pa + PAGE <= low_load["pa"] + low_load["mem"],
                "descriptor points outside reserved boot tables")
        if pa not in pages:
            sample = output / f"table-{pa:x}.bin"
            qmp.execute("pmemsave", {"val": pa, "size": PAGE, "filename": str(sample.resolve())})
            pages[pa] = struct.unpack("<512Q", sample.read_bytes())
        return pages[pa]

    def leaf(root, va, levels, only_path=False):
        for shift in levels:
            entries = read(root)
            index = (va >> shift) & 511
            descriptor = entries[index]
            if only_path:
                require(sum(word != 0 for word in entries) == 1,
                        f"identity root exposes more than its one boot path at level {shift}")
            if shift != 12:
                root = descriptor & PA_MASK
                require(descriptor == root | 3, "unexpected boot table descriptor")
        return descriptor

    require(not any(read(low)), "identity root was not retired after all CPU acknowledgements")
    boot_l2 = symbol(image, "identity_l2")["pa"]
    ident = leaf(boot_l2, entry, (21, 12), only_path=True)
    direct = leaf(high, DIRECT_MAP + entry, (30, 21, 12))
    require(ident == entry | NORMAL_RO_RX, "identity bootstrap is not RO+RX")
    require(direct == entry | NORMAL_RO_XN, "higher bootstrap alias is not RO+XN")
    text = symbol(image, "__text_start")
    require(leaf(high, text["va"], (30, 21, 12)) == text["pa"] | NORMAL_RO_RX,
            "linked kernel text lost its legitimate RO+RX mapping")
    return {"entry_pa": entry, "secondary_entry_pa": secondary, "identity_pages": 1,
            "identity_root_retired": True, "identity_entry_descriptor": f"{ident:#x}",
            "direct_entry_descriptor": f"{direct:#x}",
            "kernel_text_va": text["va"]}


def verify(elf, qemu, qemu_digest, output, timeout):
    require(1 <= timeout <= 120, "invalid boot timeout")
    require(sha(qemu) == qemu_digest, "QEMU digest does not match the pinned executable")
    image = elf.read_bytes()
    profile = boot_profile(image)
    output.mkdir(parents=True, exist_ok=False)
    report = {"scope": "aarch64-bootstrap-aliases", "status": "FAIL",
              "elf_sha256": hashlib.sha256(image).hexdigest(), "qemu_sha256": qemu_digest}
    deadline = time.monotonic() + timeout
    serial = bytearray()
    decoder = FrameDecoder()
    with tempfile.TemporaryDirectory(prefix="cyx-boot-") as directory:
        socket_path = str(Path(directory) / "q")
        argv = qemu_args(str(qemu), socket_path, elf, 0, nic=False)
        argv[argv.index("-m") + 1] = f"{profile['ram_mib']}M"
        with (output / "qemu-stderr.log").open("wb") as stderr:
            process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stderr)
            sock = qmp = None
            try:
                sock = connect_qmp(process, socket_path, deadline)
                qmp = Qmp(sock)
                require("QMP" in qmp.receive(deadline), "missing QMP greeting")
                qmp.execute("qmp_capabilities")
                while b"V020_STARTUP " not in serial:
                    require(time.monotonic() < deadline, "resident boot deadline exceeded")
                    chunk = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536,
                                                         "format": "base64"})
                    for line in decoder.feed(base64.b64decode(chunk, validate=True)):
                        serial.extend(line + b"\n")
                    require(len(serial) <= 1024 * 1024, "boot log exceeded capture limit")
                    time.sleep(0.01)
                require(b"SMP_BOOT_OK a=4 b=15 c=0" in serial
                        and decoder.loss == decoder.corrupt == 0, "incomplete four-CPU startup")
                qmp.execute("stop")
                registers = qmp.execute("human-monitor-command", {"command-line": "info registers -a"})
                (output / "registers.txt").write_text(registers)
                pcs = [int(pc, 16) for pc in re.findall(r"\bPC=([0-9a-fA-F]+)\b", registers)]
                require(len(pcs) == 4 and all(pc >= DIRECT_MAP for pc in pcs),
                        "one or more CPUs did not leave the identity bootstrap")
                require(sha(elf) == report["elf_sha256"], "boot ELF changed during the capture")
                report.update(cpu_pcs=[f"{pc:#x}" for pc in pcs],
                              **validate_tables(qmp, output, image), status="PASS")
            except (OSError, RuntimeError, ValueError, struct.error) as error:
                report["error"] = str(error)
            finally:
                shutdown(process, qmp)
                if qmp is not None:
                    (output / "qmp.jsonl").write_text(
                        "".join(json.dumps(row) + "\n" for row in qmp.transcript))
                if sock is not None:
                    sock.close()
    (output / "serial.txt").write_bytes(serial)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=20)
    args = parser.parse_args()
    report = verify(args.elf.resolve(), args.qemu.resolve(), args.qemu_sha256,
                    args.output, args.timeout)
    print(json.dumps(report, indent=2))
    raise SystemExit(report["status"] != "PASS")

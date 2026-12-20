#!/usr/bin/env python3
"""Verify the explicit healthy resident terminal-stop fixture on Cortex-A53."""
import argparse
import base64
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib

from check_elf import boot_profile, symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_modes import rows as report_rows
from v020_production_qemu import connect_qmp, sha, shutdown
from verify_smp import require
from verify_v020_resident import RESIDENT_CPU_COUNTS, verify_boot_topology

MAGIC = 0x43595853544F5001
DMA_MAGIC = 0x435958444D415301
DMA_DEVICES = ((1, 3), (2, 1), (4, 1))  # (VirtIO device ID, registered queue mask)
SGI = 15
HEADER = 11
ROW = 6
CPU_CAPACITY = 8
UART = HEADER + ROW * CPU_CAPACITY
UART_STATUS = {1: "queued", 2: "fifo_full", 3: "unavailable", 4: "deadline", 5: "console_unconfirmed"}
SCRATCH_FATAL = 400
SOFTWARE_STOP_KIND = 16
PAGE = 4096
RAM_BASE = 0x40000000
GICD_TYPER = 0x0800_0004
GICD_ITARGETSR0 = 0x0800_0800
READONLY_RAM_PAGE = 0x0060000000000783


def stopped_cpus(qmp, park, cpus=4):
    registers = qmp.execute("human-monitor-command", {"command-line": "info registers -a"})
    blocks = re.split(r"CPU#(\d+)\b", registers)
    rows = {}
    for index, block in zip(blocks[1::2], blocks[2::2]):
        pc = re.search(r"\bPC=([0-9a-fA-F]+)\b", block)
        pstate = re.search(r"\bPSTATE=([0-9a-fA-F]+)\b", block)
        require(pc is not None and pstate is not None, "could not read parked CPU architectural state")
        pc, pstate = int(pc[1], 16), int(pstate[1], 16)
        # The entry masks DAIF and then has a WFE/backward-branch pair.
        require(park["va"] + 4 <= pc <= park["va"] + 8, f"CPU{index} left its terminal wait")
        require(pstate & 0x3DF == 0x3C5, f"CPU{index} is not masked EL1h")
        rows[int(index)] = {"pc": f"{pc:#x}", "pstate": f"{pstate:#x}"}
    require(set(rows) == set(range(cpus)), "could not enumerate all stop PCs")
    return rows


def validate_record(data, late_peer=False, cpus=4):
    require(cpus in RESIDENT_CPU_COUNTS and (cpus == 4 or not late_peer),
            "unsupported terminal-stop topology")
    require(len(data) == 4096, "incomplete protected stop record")
    words = struct.unpack_from("<" + "Q" * (HEADER + ROW * CPU_CAPACITY), data)
    magic, ready, token, expected, confirmed, unknown, result, began, ended, hz, sent = words[:HEADER]
    require((magic, ready) == (MAGIC, 1), "stop record was never armed after CPU registration")
    require(token == 0x101, "healthy CPU0 did not retain the first-owner generation")
    online = (1 << cpus) - 1
    expected_result = (15, 7, 8, 2) if late_peer else (online, online, 0, 1)
    require((expected, confirmed, unknown, result) == expected_result,
            "terminal classification differs from the expected ACK set")
    require(hz >= 10 and 0 < began <= ended, "invalid monotonic stop timer")
    cutoff = began + hz // 10
    require(late_peer or ended <= cutoff, "healthy stop exceeded the 100 ms monotonic budget")
    rows = []
    for slot in range(cpus):
        index = HEADER + slot * ROW
        affinity, target, ack, observed, ticks, irq = words[index:index + ROW]
        require((cpus == 1 and target == 0) or (0 < target <= 128 and target.bit_count() == 1),
                "invalid discovered GIC target bit")
        require(ack == token and affinity == observed, f"CPU{slot} acknowledgement has wrong custody")
        if late_peer and slot == 3:
            require(ticks > ended, "deferred peer acknowledged before the result was sealed")
        else:
            require(began <= ticks <= min(ended, cutoff), f"CPU{slot} ACK missed the deadline")
        rows.append({"slot": slot, "mpidr_affinity": affinity, "target_mask": target,
                     "owner_generation": ack >> 8, "ack_ticks": ticks, "irq_token": irq})
    require(not any(words[HEADER + cpus * ROW:]),
            "a CPU outside the verified topology carries stop evidence")
    require(len({row["target_mask"] for row in rows}) == cpus
            and len({row["mpidr_affinity"] for row in rows}) == cpus, "CPU target identities overlap")
    require(sent == sum(row["target_mask"] for row in rows[1:]), "hardware sends omitted a registered peer")
    require(rows[0]["irq_token"] == 1023, "healthy owner did not originate in its foreground path")
    source = rows[0]["target_mask"].bit_length() - 1
    require(all(row["irq_token"] & 0x3FF == SGI and row["irq_token"] >> 10 & 7 == source
                for row in rows[1:]), "remote ACKs lack the actual owner-sourced GIC SGI")
    return {"owner": 0, "generation": token >> 8, "expected_mask": expected,
            "confirmed_mask": confirmed, "unknown_mask": unknown, "frequency_hz": hz,
            "started_ticks": began, "finished_ticks": ended, "deadline_ticks": cutoff,
            "elapsed_ticks": ended - began, "late_peer": 3 if late_peer else None,
            "elapsed_ns": (ended - began) * 1_000_000_000 // hz,
            "sgi": SGI, "sent_hardware_targets": sent, "cpus": rows}


def uart_timing(elapsed, hz):
    """Measure the product's physical-counter 10 ms budget without rounding severity."""
    budget = hz // 100
    require(budget > 0 and elapsed >= 0, "invalid emergency UART timing")
    over = max(0, elapsed - budget)
    return {"status": "FAIL" if over else "PASS", "limit_ticks": budget,
            "elapsed_ticks": elapsed, "frequency_hz": hz,
            "excess_ticks": over, "excess_percent": over * 100 / budget,
            "severity": ("severe" if 2 * over >= budget else "general" if 5 * over >= budget else "record") if over else None,
            "blocking": False}


def validate_uart(data, wire, stop, *, split_timing=False):
    began, ended, sequence, written, status = struct.unpack_from("<5Q", data, UART * 8)
    require(status in UART_STATUS and stop["finished_ticks"] <= began <= ended,
            "owner UART outcome was not sealed after the ACK outcome")
    elapsed = ended - began
    timing = uart_timing(elapsed, stop["frequency_hz"])
    if not split_timing:
        require(timing["status"] == "PASS", "owner emergency UART exceeded 10 ms")
    expected = (f"PANIC_STOP g={stop['generation']:x} o={stop['owner']:x} "
                f"a={stop['confirmed_mask']:x} u={stop['unknown_mask']:x}\n").encode("ascii")
    frame_bytes = len(expected) + 28
    require(0 <= written <= frame_bytes and written <= len(wire), "invalid emergency UART byte count")
    require((status != 1 or written == frame_bytes) and (status != 2 or written < frame_bytes),
            "emergency UART outcome contradicts its write count")
    require((status not in (3, 5) or written == sequence == 0)
            and (status not in (1, 2) or sequence > 0), "invalid emergency UART sequence")
    if written:
        header = struct.pack("<4sBBHQQ", b"CYX1", 1, 0, len(expected), 1, sequence)
        frame = header + expected
        frame += struct.pack("<I", zlib.crc32(frame))
        require(wire[-written:] == frame[:written], "emergency UART bytes do not match the sealed owner result")
    ordinary = wire[:-written] if written else wire
    decoder = FrameDecoder()
    frames = decoder.feed(ordinary)
    require(not decoder.buffer and decoder.loss == decoder.corrupt == 0
            and not any(frame.startswith(b"FAIL") for frame in frames),
            "healthy resident startup lacked its original serial proof")
    lines = [frame.decode("ascii").rstrip("\n") for frame in frames]
    verify_boot_topology(lines, len(stop["cpus"]))
    require(report_rows(lines, "SMP_CPU_ON")
            == [(cpu["slot"], cpu["mpidr_affinity"], 0) for cpu in stop["cpus"][1:]],
            "terminal stop identities do not match the boot handshakes")
    require(sequence in (0, decoder.last + 1), "emergency UART reused an ordinary frame sequence")
    if status == 1:
        require(decoder.feed(wire[-written:]) == [expected], "complete emergency frame failed decoding")
        frames.append(expected)
    return {
        "status": UART_STATUS[status], "sequence": sequence, "written_bytes": written,
        "frame_bytes": frame_bytes, "started_ticks": began, "finished_ticks": ended,
        "elapsed_ns": elapsed * 1_000_000_000 // stop["frequency_hz"],
        **({"timing": timing} if split_timing else {}),
    }, b"".join(frames)


def validate_dma_record(data, stop, with_dma):
    require(len(data) == PAGE, "incomplete protected DMA stop record")
    magic, token, registered, confirmed, unknown, result, began, ended = struct.unpack_from("<8Q", data)
    require(magic == DMA_MAGIC and token == (stop["generation"] << 8) | (stop["owner"] + 1),
            "DMA stop is not bound to the CPU stop owner")
    requested = (1 << len(DMA_DEVICES)) - 1 if with_dma else 0
    all_cpus_stopped = stop["confirmed_mask"] == stop["expected_mask"]
    expected = (requested, 0, 1) if all_cpus_stopped else (0, requested, 3)
    require(registered == requested and (confirmed, unknown, result) == expected,
            "DMA reset classification disagrees with device registration and CPU ACKs")
    hz = stop["frequency_hz"]
    require(stop["finished_ticks"] <= began <= ended <= stop["owner_uart"]["started_ticks"],
            "DMA stop was not sealed between CPU ACKs and emergency UART")
    rows = []
    previous = began
    for index, (device_id, queues) in enumerate(DMA_DEVICES):
        row = struct.unpack_from("<8Q", data, (8 + index * 8) * 8)
        if not with_dma:
            require(not any(row), "unregistered device has DMA stop evidence")
            continue
        address, actual_id, actual_queues, status, start, finish, observed, error = row
        require(0x0A00_0000 <= address < 0x0A20_0000 and address % 4 == 0
                and (actual_id, actual_queues) == (device_id, queues), "invalid registered DMA identity")
        if all_cpus_stopped:
            require(status == 1 and error == 0 and previous <= start <= finish <= ended,
                    "missing ordered reset observation")
            require(finish - start <= hz // 10 and start * 1_000_000_000 // hz <= observed
                    <= finish * 1_000_000_000 // hz, "device reset observation missed its 100 ms bound")
            previous = finish
        else:
            require((status, start, finish, observed, error) == (0, 0, 0, 0, 0),
                    "a device was reset while a CPU remained unconfirmed")
        rows.append({"mmio_pa": address, "device_id": device_id, "queues": queues,
                     "reset_observed_ns": observed or None,
                     "elapsed_ns": (finish - start) * 1_000_000_000 // hz})
    require(len({row["mmio_pa"] for row in rows}) == len(rows), "registered device MMIO identities overlap")
    return {"registered_mask": registered, "confirmed_mask": confirmed, "unknown_mask": unknown,
            "complete": result == 1, "start_ticks": began, "finish_ticks": ended, "devices": rows}


def read_mmio32(qmp, address, *, observations=None):
    arguments = {"command-line": f"xp /1wx {address:#x}"}
    if observations is not None:
        observation = {"address": address, "command": "human-monitor-command",
                       "arguments": arguments, "response_received": False}
        observations.append(observation)
    reply = qmp.execute("human-monitor-command", arguments)
    if observations is not None:
        observation.update(response_received=True, response=reply)
    require(isinstance(reply, str), f"non-text device MMIO response at {address:#x}")
    value = re.fullmatch(r"([0-9a-f]+):\s+0x([0-9a-f]{8})\s*", reply, re.IGNORECASE)
    require(value is not None, f"failed to observe device MMIO register at {address:#x}")
    require(int(value[1], 16) == address, f"MMIO response address differs from request at {address:#x}")
    return int(value[2], 16)


def validate_device_registers(qmp, stop, rows):
    stopped = stop["confirmed_mask"] == stop["expected_mask"]
    observations = []
    stop["device_mmio_read_observations"] = observations
    for row in rows:
        address = row["mmio_pa"]
        device_id, status, ready = (read_mmio32(qmp, address + offset, observations=observations)
                                    for offset in (8, 0x70, 0x44))
        require(device_id == row["device_id"] and (status, ready) == ((0, 0) if stopped else (15, 1)),
                "QEMU MMIO disagrees with the kernel's device cessation witness")
        row.update(device_status=status, last_selected_queue_ready=ready)


def check_empty_root(raw, qmp, dump, *, root_dump=None):
    try:
        empty = symbol(raw, "empty_l1")["pa"]
    except ValueError as error:
        if str(error) == "missing symbol empty_l1":
            return None
        raise
    require(empty >= RAM_BASE and empty % PAGE == 0, "PAN root address is outside aligned RAM")
    # Legacy callers may use a scratch file. Native-window/retirement callers
    # explicitly supply separate durable paths; never overwrite an earlier read.
    root_path = dump if root_dump is None else root_dump
    if root_dump is not None:
        require(root_path.resolve() != dump.resolve(), "PAN evidence paths alias")
        require(all(not p.exists() and not p.is_symlink() for p in (root_path, dump)),
                "PAN evidence path already exists")
    qmp.execute("pmemsave", {"val": empty, "size": PAGE, "filename": str(root_path)})
    require(root_path.read_bytes() == bytes(PAGE), "live PAN L1 is not empty")
    leaf = symbol(raw, "ram_l3")["pa"] + (empty - RAM_BASE) // PAGE * 8
    qmp.execute("pmemsave", {"val": leaf, "size": 8, "filename": str(dump)})
    alias = dump.read_bytes()
    require(len(alias) == 8, "incomplete PAN RAM alias descriptor")
    descriptor, = struct.unpack("<Q", alias)
    require(descriptor == (empty | READONLY_RAM_PAGE), "PAN root has a writable or executable RAM alias")
    result = {"empty_root_pa": f"{empty:#x}", "root_bytes_zero": PAGE, "alias_leaf": f"{descriptor:#x}"}
    if root_dump is not None:
        result["raw_evidence"] = {
            "root": {"file": root_path.name, "pa": empty, "bytes": PAGE, "sha256": sha(root_path)},
            "alias": {"file": dump.name, "pa": leaf, "bytes": 8, "sha256": sha(dump)},
        }
    return result


def fixture_argv(binary, elf, ram_mib, path, cpus, dtb, disk, *, rng_event_idx=True):
    argv = [binary, "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
            "-cpu", "cortex-a53", "-smp", str(cpus), "-m", f"{ram_mib}M",
            "-accel", "tcg,thread=multi", "-display", "none", "-monitor", "none", "-nic", "none",
            "-chardev", "ringbuf,id=cyxlog,size=65536", "-serial", "chardev:cyxlog",
            "-qmp", f"unix:{path},server=on,wait=off", "-kernel", str(elf), "-no-reboot"]
    if dtb is not None:
        argv += ["-dtb", str(dtb)]
    if disk is not None:
        with disk.open("xb") as scratch_file:
            scratch_file.truncate(512 * 1024 * 1024)
        rng = "virtio-rng-device,rng=stoprng"
        argv += ["-global", "virtio-mmio.force-legacy=false",
                 "-drive", f"file={disk},if=none,id=scratch,format=raw,cache=none",
                 "-device", "virtio-blk-device,drive=scratch",
                 "-netdev", "hubport,id=stopnet,hubid=0",
                 "-device", "virtio-net-device,netdev=stopnet,mac=52:54:00:12:34:56",
                 "-object", "rng-random,id=stoprng,filename=/dev/urandom",
                 "-device", rng if rng_event_idx else rng + ",event_idx=off"]
    return argv


CDCF_TRACE_EVENTS = ("memory_region_ops_write", "virtio_rng_popped", "virtio_rng_pushed")


def cdcf_trace_argv(output, *, extra=()):
    args = []
    for event in (*CDCF_TRACE_EVENTS, *extra):
        args.extend(("-trace", f"enable={event}"))
    return [*args, "-D", str(output / "mmio-writes.log")]


def verify(elf, output, qemu_digest, timeout, late_peer=False, with_dma=False,
           cpus=4, dtb=None, *, mmio_trace=False, extra_trace=()):
    require(cpus in RESIDENT_CPU_COUNTS, "unsupported resident CPU count")
    require(cpus == 4 or not (late_peer or with_dma),
            "late-peer and DMA fixtures require their four-CPU profile")
    require(1 <= timeout <= 120, "invalid test deadline")
    raw = elf.read_bytes()
    symbol(raw, "cyxia_request_quiescent_stop")
    symbol(raw, "cyxia_terminal_stop")
    scratch = symbol(raw, "__exception_scratch")
    page, park = symbol(raw, "CYXIA_STOP_EVIDENCE"), symbol(raw, "cyxia_stop_park")
    dma_page = symbol(raw, "CYXIA_DMA_STOP_EVIDENCE")
    admission = symbol(raw, "EXCEPTION_ADMISSION_CLOSED")
    require(page["size"] == 4096 and page["pa"] % 4096 == 0 and park["size"] >= 12,
            "wrong stop evidence or terminal park layout")
    require(dma_page["size"] == PAGE and dma_page["pa"] % PAGE == 0 and dma_page["pa"] != page["pa"],
            "DMA stop evidence page layout is not independent of the CPU record")
    binary = shutil.which("qemu-system-aarch64")
    require(binary and sha(Path(binary)) == qemu_digest, "incorrect QEMU executable")
    version = subprocess.check_output([binary, "--version"], text=True, timeout=10).splitlines()[0]
    require(version.startswith("QEMU emulator version 10.2.2"), "unsupported QEMU version")
    output.mkdir(parents=True, exist_ok=False)
    scope = ("terminal-cpu-and-virtio-dma-stop" if with_dma else
             "healthy-boot-terminal-four-cpu-ack-subcheck" if cpus == 4 else
             "healthy-boot-terminal-resident-cpu-ack-subcheck")
    report = {"status": "FAIL", "scope": scope, "vcpu_count": cpus,
              "formal_verdict": False, "elf_sha256": sha(elf), "qemu_sha256": qemu_digest,
              "qemu_version": version, "proof_class": "RUNTIME_QEMU"}
    wire = bytearray()
    serial = b""
    with tempfile.TemporaryDirectory(prefix="cyx-stop-") as tmp, (output / "qemu-stderr.log").open("wb") as err:
        path, data = str(Path(tmp) / "q"), Path(tmp) / "evidence"
        argv = fixture_argv(binary, elf, boot_profile(raw)["ram_mib"], path, cpus, dtb,
                            Path(tmp) / "scratch.raw" if with_dma else None)
        if dtb is not None:
            report["dtb_sha256"] = sha(dtb)
        if mmio_trace:
            argv += cdcf_trace_argv(output, extra=extra_trace)
        report["argv"] = argv
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=err)
        qmp = None
        try:
            deadline = time.monotonic() + timeout
            with connect_qmp(proc, path, deadline) as sock:
                qmp = Qmp(sock)
                require("QMP" in qmp.receive(deadline), "QMP handshake failed")
                qmp.execute("qmp_capabilities")
                require(len(qmp.execute("query-cpus-fast")) == cpus, "wrong vCPU count")

                def read_record():
                    qmp.execute("pmemsave", {"val": page["pa"], "size": page["size"], "filename": str(data)})
                    snapshot = data.read_bytes()
                    require(len(snapshot) == page["size"], "short QMP memory snapshot")
                    return snapshot

                def read_uart():
                    payload = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536,
                                                           "format": "base64"})
                    wire.extend(base64.b64decode(payload, validate=True))
                    require(len(wire) <= 65536, "oversized terminal trace")

                while True:
                    require(time.monotonic() < deadline, "terminal stop was not sealed")
                    read_uart()
                    record = read_record()
                    if struct.unpack_from("<Q", record, (UART + 4) * 8)[0] != 0:
                        break
                    time.sleep(0.01)
                # The first live dump may overlap the release seal. Read the
                # now-stable owner fields before accepting any result.
                record = read_record()
                if late_peer:
                    sealed = record[:HEADER * 8]
                    peer_ack = (HEADER + 3 * ROW + 2) * 8
                    while struct.unpack_from("<Q", record, peer_ack)[0] == 0:
                        require(time.monotonic() < deadline, "deferred healthy CPU did not acknowledge")
                        time.sleep(0.01)
                        record = read_record()
                    require(record[:HEADER * 8] == sealed, "late acknowledgement rewrote owner result")
                (output / "native-stop-evidence.bin").write_bytes(record)
                report.update(validate_record(record, late_peer, cpus))
                if cpus == 1 and report["cpus"][0]["target_mask"] == 0:
                    qmp.execute("pmemsave", {"val": GICD_TYPER, "size": 4, "filename": str(data)})
                    typer, = struct.unpack("<I", data.read_bytes())
                    qmp.execute("pmemsave", {"val": GICD_ITARGETSR0, "size": 4, "filename": str(data)})
                    targets, = struct.unpack("<I", data.read_bytes())
                    require((typer >> 5) & 7 == 0 and targets == 0,
                            "zero GIC target lacks single-interface evidence")
                    report["gic_target_routing"] = "single-interface-no-sgi-target"
                    report["gic_cpu_interfaces"] = 1
                qmp.execute("pmemsave", {
                    "val": scratch["pa"] + report["owner"] * PAGE + SCRATCH_FATAL,
                    "size": 56, "filename": str(data),
                })
                state, kind, _, _, _, _, reason = struct.unpack("<7Q", data.read_bytes())
                require((state, kind, reason) == (2, SOFTWARE_STOP_KIND, 99 if late_peer else 0x5100),
                        "owner did not seal the expected software terminal origin")
                report["software_origin"] = {"kind": kind, "reason": reason,
                                               "entry": "rust_panic" if late_peer else "smp_fatal"}
                qmp.execute("pmemsave", {"val": admission["pa"], "size": 8, "filename": str(data)})
                require(data.read_bytes() == (1).to_bytes(8, "little"), "terminal admission latch is open")
                require(qmp.execute("query-status")["running"], "VM stopped before guest wait-state proof")
                # Read live guest state twice with no QMP pause or register edits.
                time.sleep(0.02)
                report["terminal_registers_first"] = stopped_cpus(qmp, park, cpus)
                time.sleep(0.02)
                report["terminal_registers_second"] = stopped_cpus(qmp, park, cpus)
                report["software_pan_root"] = check_empty_root(raw, qmp, data)
                read_uart()
                report["owner_uart"], serial = validate_uart(record, bytes(wire), report)
                qmp.execute("pmemsave", {"val": dma_page["pa"], "size": PAGE, "filename": str(data)})
                device_record = data.read_bytes()
                (output / "native-dma-stop-evidence.bin").write_bytes(device_record)
                report["dma"] = validate_dma_record(device_record, report, with_dma)
                if with_dma:
                    require(b"V020_SEC_D_STOP_FIXTURE a=1 b=1 c=1\n" in serial,
                            "the fixture never observed retained chains for all three devices")
                    validate_device_registers(qmp, report, report["dma"]["devices"])
                require(elf.read_bytes() == raw, "kernel ELF changed during the run")
                require(dtb is None or sha(dtb) == report["dtb_sha256"],
                        "DTB changed during the run")
                report["status"] = "PASS"
                shutdown(proc, qmp)
        except (OSError, TimeoutError, ValueError, RuntimeError) as error:
            report["error"] = str(error)
        finally:
            shutdown(proc, None)
    (output / "serial.txt").write_bytes(serial)
    (output / "serial-wire.bin").write_bytes(wire)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--cpus", type=int, choices=RESIDENT_CPU_COUNTS, default=4)
    parser.add_argument("--dtb", type=Path)
    parser.add_argument("--expect-late-peer", action="store_true")
    parser.add_argument("--with-dma", action="store_true")
    args = parser.parse_args()
    result = verify(args.elf, args.output, args.qemu_sha256, args.timeout, args.expect_late_peer,
                    args.with_dma, args.cpus, args.dtb)
    print(json.dumps(result, indent=2))
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

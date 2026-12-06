#!/usr/bin/env python3
"""Check native and Linux EVENT_IDX entropy on the four-CPU CDCF diagnostic image."""
import argparse
import base64
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from check_elf import boot_profile
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import connect_qmp, sha, shutdown
from verify_smp import require
from verify_v020_panic_stop import CDCF_TRACE_EVENTS, cdcf_trace_argv, fixture_argv, read_mmio32, verify as verify_stop
from verify_v020_resident import verify_boot_topology

EVENT_IDX = 1 << 29
UNSUPPORTED = b"CDCF_RING feature=EVENT_IDX result=unsupported"
BOUND = b"CDCF_BIND el0=denied direct=denied native=active"
REBOUND = b"CDCF_PORT stopped=observed old_read=denied reprobe=completed"
DRIVERS = {"native": "cyxia.virtio.rng", "linux-event-idx": "cyxia.virtio.rng.linux-event-idx",
           "port-rust-rng": "cyxia.virtio.rng.port-rust"}
QUEUE_ADDRESSES = {0x80, 0x84, 0x90, 0x94, 0xa0, 0xa4}
TRACE = re.compile(r"memory_region_ops_write cpu (-?\d+) mr 0x[0-9a-f]+ addr (0x[0-9a-f]+) "
                   r"value (0x[0-9a-f]+) size (\d+) name 'virtio-mmio'")
UART_TX = re.compile(r"memory_region_ops_write cpu 0 mr 0x[0-9a-f]+ addr 0x9000000 "
                     r"value (0x[0-9a-f]+) size 4 name 'pl011'")
RNG_POP = re.compile(r"virtio_rng_popped rng (0x[0-9a-f]+): elem popped")
RNG_PUSH = re.compile(r"virtio_rng_pushed rng (0x[0-9a-f]+): (\d+) bytes pushed")


def check_serial(serial, mode, *, rejected=False):
    lines = serial.splitlines()
    driver = b"CDCF_DRIVER id=" + DRIVERS[mode].encode("ascii")
    outcome = UNSUPPORTED if rejected else f"CDCF_RING mode={mode} entropy=completed".encode()
    require([line for line in lines if line.startswith(b"CDCF_DRIVER")] == [driver],
            "guest did not select exactly the expected RNG driver")
    require([line for line in lines if line.startswith(b"CDCF_RING")] == [outcome]
            and lines.index(driver) < lines.index(outcome), "missing or out-of-order CDCF ring result")
    require([line for line in lines if line.startswith(b"CDCF_BIND")] == ([] if rejected else [BOUND]),
            "unexpected cold-domain binding result")
    port = mode == "port-rust-rng" and not rejected
    require([line for line in lines if line.startswith(b"CDCF_PORT")] == ([REBOUND] if port else []),
            "unexpected port remove/reprobe result")
    if port:
        require(lines.index(driver) < lines.index(REBOUND) < lines.index(outcome),
                "reprobe proof outside its driver session")
    return driver.removeprefix(b"CDCF_DRIVER id=").decode("ascii")


def rng_writes(path, base, *, driver_id=None):
    require(path.stat().st_size <= 64 * 1024 * 1024, "oversized QEMU MMIO trace")
    writes = []
    uart = bytearray()
    with path.open(encoding="ascii") as stream:
        for line in stream:
            if driver_id and not writes and "name 'pl011'" in line:
                byte = UART_TX.search(line)
                if byte:
                    uart.append(int(byte[1], 16))
                    require(len(uart) <= 65536, "oversized UART before RNG setup")
            if "memory_region_ops_write " not in line or "name 'virtio-mmio'" not in line:
                continue
            row = TRACE.search(line)
            require(row, "unrecognized VirtIO MMIO trace format")
            cpu, address, value, length = row.groups()
            offset = int(address, 16) - base
            if 0 <= offset < 0x200:
                require(int(cpu) >= 0 and int(length) == 4 and offset % 4 == 0,
                        "RNG received a non-guest or malformed MMIO write")
                writes.append((offset, int(value, 16)))
    require(bool(writes), "QEMU did not trace the RNG's own register writes")
    if driver_id:
        # Board PL011 bytes and the first RNG write share the same QEMU trace.
        # Require a complete framed selection before any guest RNG mutation.
        decoder = FrameDecoder()
        lines = b"".join(decoder.feed(bytes(uart))).splitlines(keepends=True)
        require(decoder.corrupt == decoder.loss == 0 and
                [line for line in lines if line.startswith(b"CDCF_DRIVER")] ==
                [f"CDCF_DRIVER id={driver_id}\n".encode()],
                "driver identity was not observed on the UART before RNG configuration")
    return writes


def rng_completions(path, base, *, rejected, epoch_minimum=(1,)):
    # QEMU can deliver a doorbell through ioeventfd without calling the
    # MemoryRegion write callback. Observe descriptor consumption in the RNG
    # device model itself and bind it to the active guest MMIO interval.
    active = False
    pending = {}
    sources = set()
    returned = []
    counts = []
    with path.open(encoding="ascii") as stream:
        for line in stream:
            if "virtio_rng_popped " in line:
                pop = RNG_POP.search(line)
                require(pop and active and not rejected, "RNG popped outside its active queue")
                source = pop[1]
                sources.add(source)
                pending[source] = pending.get(source, 0) + 1
            elif "virtio_rng_pushed " in line:
                push = RNG_PUSH.search(line)
                require(push and active and not rejected, "RNG pushed outside its active queue")
                source, size = push.groups()
                require(pending.get(source, 0) > 0 and int(size) > 0, "RNG return lacks a matching pop")
                pending[source] -= 1
                returned.append(int(size))
                counts[-1] += 1
            elif "memory_region_ops_write " in line:
                row = TRACE.search(line)
                if row and int(row[2], 16) == base + 0x70:
                    enabled = int(row[3], 16) == 15
                    if enabled and not active:
                        counts.append(0)
                    if active and not enabled:
                        pending.clear()
                    active = enabled
    if not rejected:
        require(len(sources) == 1 and returned, "no positive-length entropy descriptor returned by QEMU")
        require(len(counts) == len(epoch_minimum) and all(n >= limit for n, limit in zip(counts, epoch_minimum)),
                "missing entropy completion in a driver activation")
    return returned


def check_rejected_ring(writes):
    states = [value for offset, value in writes if offset == 0x70]
    require(states == [0, 3, 0x83], f"wrong hardware reset, negotiation or failure history: {states}")
    require([value for offset, value in writes if offset == 0x14] == [1, 0],
            "guest did not select both advertised feature banks")
    for offset, value in writes:
        require(offset not in QUEUE_ADDRESSES | {0x38, 0x40, 0x50}
                and not (offset == 0x44 and value != 0),
                "RNG queue was configured, enabled or notified before feature rejection")


def check_accepted_ring(writes, mode):
    if mode == "port-rust-rng":
        resets = [i for i, write in enumerate(writes) if write == (0x70, 0)]
        require(len(resets) == 4, "port must stop its old instance before reprobe and terminal reset")
        check_accepted_ring(writes[:resets[2]], "native")
        check_accepted_ring(writes[resets[2]:], "native")
        return
    bank, low, high = None, [], []
    for offset, value in writes:
        if offset == 0x24:
            bank = value
        elif offset == 0x20:
            require(bank in (0, 1), "unselected driver feature bank")
            (low if bank == 0 else high).append(value)
    require(low == [EVENT_IDX if mode == "linux-event-idx" else 0] and high == [1],
            f"driver feature writes disagree with {mode}: low={low} high={high}")
    statuses = [value for offset, value in writes if offset == 0x70]
    require(statuses == [0, 3, 11, 15, 0], f"RNG did not negotiate, activate and reset: {statuses}")
    negotiation = writes.index((0x70, 3))
    features_ok = writes.index((0x70, 11))
    driver_ok = writes.index((0x70, 15))
    reset = next(index for index in range(driver_ok + 1, len(writes)) if writes[index] == (0x70, 0))
    setup = writes[features_ok + 1:driver_ok]
    # This diagnostic observes a single split-ring queue, not a general
    # transport policy. A queue-zero selection for reset readback is legal.
    config_offsets = QUEUE_ADDRESSES | {0x38, 0x44}
    for index, (offset, value) in enumerate(writes):
        if offset in (0x20, 0x24):
            require(negotiation < index < features_ok, "driver features written outside negotiation")
        elif offset in config_offsets:
            require(features_ok < index < driver_ok, "queue configuration outside setup")
        elif offset == 0x30:
            require(value == 0, "RNG selected a different queue")
        elif offset == 0x50:
            require(driver_ok < index < reset and value == 0,
                    "RNG notified outside its active queue")
    require([(offset, value) for offset, value in setup if offset == 0x30] == [(0x30, 0)]
            and setup[-1:] == [(0x44, 1)], "RNG queue zero was not selected and armed before DRIVER_OK")
    selection = setup.index((0x30, 0))
    require(not any(offset in config_offsets for offset, _ in setup[:selection]),
            "RNG programmed queue before selection")
    programmed = [(offset, value) for offset, value in setup[selection + 1:] if offset in config_offsets]
    require(len(programmed) == len(config_offsets) and {offset for offset, _ in programmed} == config_offsets,
            "RNG queue registers missing or repeated")
    registers = dict(programmed)
    require(all(0 <= word < 2**32 for word in registers.values()), "RNG register word out of range")
    size = registers[0x38]
    require(0 < size <= 32768 and size & (size - 1) == 0, "invalid split-ring size")
    addresses = [registers[lo] | (registers[lo + 4] << 32) for lo in (0x80, 0x90, 0xa0)]
    event_bytes = 2 if mode == "linux-event-idx" else 0
    lengths = (16 * size, 4 + 2 * size + event_bytes, 4 + 8 * size + event_bytes)
    require(all(address and address % align == 0 and address + length <= 2**64
                for address, align, length in zip(addresses, (16, 2, 4), lengths)),
            "invalid split-ring address, alignment or extent")
    ranges = sorted((address, address + length) for address, length in zip(addresses, lengths))
    require(all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:])),
            "RNG split-ring extents overlap")


def rng_address(qmp):
    tree = qmp.execute("human-monitor-command", {"command-line": "info mtree -f"})
    ranges = set(re.findall(r"^\s*([0-9a-f]+)-([0-9a-f]+) \(prio \d+, i/o\): virtio-mmio\s*$",
                            tree, flags=re.M))
    matches = []
    for lo, hi in sorted(ranges):
        base, last = int(lo, 16), int(hi, 16)
        require(base % 0x200 == 0 and last == base + 0x1ff, "invalid board MMIO aperture")
        if read_mmio32(qmp, base + 8) == 4:
            matches.append(base)
    require(len(matches) == 1, "expected exactly one mapped VirtIO entropy function")
    base, = matches
    require(read_mmio32(qmp, base) == 0x74726976 and read_mmio32(qmp, base + 4) == 2,
            "RNG is not modern VirtIO-MMIO")
    return base


def zero_queue(q):
    for field in ("queue-index", "inuse", "vring-desc", "vring-avail", "vring-used",
                  "last-avail-idx", "shadow-avail-idx", "used-idx"):
        require(type(q.get(field)) is int and q[field] == 0, f"RNG queue is not cold: {field}")


def observe_denial(elf, output, qemu_digest, timeout, report):
    binary = shutil.which("qemu-system-aarch64")
    require(binary and sha(Path(binary)) == qemu_digest, "incorrect QEMU executable")
    version = subprocess.check_output([binary, "--version"], text=True, timeout=10).splitlines()[0]
    require(version.startswith("QEMU emulator version 10.2.2"), "unsupported QEMU version")
    report.update(qemu_version=version)
    decoder, serial, wire = FrameDecoder(), bytearray(), bytearray()
    trace = output / "mmio-writes.log"
    with tempfile.TemporaryDirectory(prefix="cyx-cdcf-") as tmp, (output / "qemu-stderr.log").open("wb") as err:
        path = str(Path(tmp) / "q")
        argv = fixture_argv(binary, elf, boot_profile(elf.read_bytes())["ram_mib"], path, 4, None,
                            Path(tmp) / "scratch.raw", rng_event_idx=False)
        argv += ["-S", *cdcf_trace_argv(output)]
        report["argv"] = argv
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=err)
        qmp = None
        try:
            deadline = time.monotonic() + timeout
            with connect_qmp(proc, path, deadline) as sock:
                qmp = Qmp(sock, deadline=deadline)
                require("QMP" in qmp.receive(deadline), "QMP handshake failed")
                qmp.execute("qmp_capabilities")
                for event in CDCF_TRACE_EVENTS:
                    require(qmp.execute("trace-event-get-state", {"name": event}) ==
                            [{"name": event, "state": "enabled"}], f"missing hardware trace: {event}")
                require(len(qmp.execute("query-cpus-fast")) == 4 and not qmp.execute("query-status")["running"],
                        "cold inspection must precede the first guest instruction")
                devices = qmp.execute("x-query-virtio")
                rng = [d["path"] for d in devices if d["name"] == "virtio-rng"]
                require(sorted(d["name"] for d in devices) == ["virtio-blk", "virtio-net", "virtio-rng"],
                        "incorrect attached devices")
                src = {"path": rng[0]}
                cold = qmp.execute("x-query-virtio-status", src)
                features = [s.partition(":")[0] for s in cold["host-features"]["transports"]]
                require(cold["device-id"] == 4 and cold["num-vqs"] == 1 and "VIRTIO_F_VERSION_1" in features
                        and "VIRTIO_RING_F_EVENT_IDX" not in features and
                        qmp.execute("qom-get", {**src, "property": "event_idx"}) is False,
                        "EVENT_IDX must be absent from this modern RNG")
                base = rng_address(qmp)
                queue = {**src, "queue": 0}
                cold_queue = qmp.execute("x-query-virtio-queue-status", queue)
                zero_queue(cold_queue)
                require(read_mmio32(qmp, base + 0x44) == read_mmio32(qmp, base + 0x70) == 0,
                        "RNG was active before boot")
                qmp.execute("cont")
                while UNSUPPORTED not in serial.splitlines():
                    require(time.monotonic() < deadline, "guest did not report EVENT_IDX rejection")
                    chunk = base64.b64decode(qmp.execute("ringbuf-read", {
                        "device": "cyxlog", "size": 65536, "format": "base64"}), validate=True)
                    wire.extend(chunk)
                    require(len(wire) <= 65536, "oversized guest trace")
                    serial.extend(b"".join(decoder.feed(chunk)))
                    require(decoder.corrupt == decoder.loss == 0, "invalid guest serial frames")
                    if not chunk:
                        time.sleep(0.01)
                lines = bytes(serial).splitlines()
                verify_boot_topology([line.decode("ascii") for line in lines], 4)
                report["driver_id"] = check_serial(serial, "linux-event-idx", rejected=True)
                final = qmp.execute("x-query-virtio-status", src)
                final_queue = qmp.execute("x-query-virtio-queue-status", queue)
                zero_queue(final_queue)
                ready, status = read_mmio32(qmp, base + 0x44), read_mmio32(qmp, base + 0x70)
                require((ready, status) == (0, 0x83) and final["queue-sel"] == 0 and not final["started"],
                        "device did not reject negotiation with queue zero disabled")
                report.update(mmio_pa=base, queue_ready=ready, device_status=status, cold_device=cold,
                              cold_queue=cold_queue, final_device=final, final_queue=final_queue)
                shutdown(proc, qmp)
        finally:
            shutdown(proc, None)
            (output / "serial.txt").write_bytes(serial)
            (output / "serial-wire.bin").write_bytes(wire)
            if qmp:
                (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp.transcript))
    writes = rng_writes(trace, report["mmio_pa"], driver_id=report["driver_id"])
    report.update(rng_register_writes=writes, mmio_trace_sha256=sha(trace),
                  serial_sha256=sha(output / "serial.txt"))
    check_rejected_ring(writes)
    report["rng_backend_return_lengths"] = rng_completions(trace, report["mmio_pa"], rejected=True)
    report["queue_programmed"] = False


def verify(elf, output, qemu_digest, mode, without_event_idx=False, timeout=40):
    require(mode in DRIVERS and (not without_event_idx or mode == "linux-event-idx"),
            "feature rejection requires the Linux EVENT_IDX diagnostic")
    require(1 <= timeout <= 120, "invalid test deadline")
    output.mkdir(parents=True, exist_ok=False)
    report = {"status": "FAIL", "proof_class": "RUNTIME_QEMU", "formal_verdict": False, "mode": mode,
              "without_event_idx": without_event_idx, "vcpu_count": 4,
              "elf_sha256": sha(elf), "qemu_sha256": qemu_digest}
    try:
        if without_event_idx:
            observe_denial(elf, output, qemu_digest, timeout, report)
        else:
            terminal = output / "terminal"
            stop = verify_stop(elf, terminal, qemu_digest, timeout, with_dma=True, mmio_trace=True)
            require(stop["status"] == "PASS", f"terminal stop failed: {stop.get('error')}")
            report["driver_id"] = check_serial((terminal / "serial.txt").read_bytes(), mode)
            rng, = [d for d in stop["dma"]["devices"] if d["device_id"] == 4]
            trace = terminal / "mmio-writes.log"
            writes = rng_writes(trace, rng["mmio_pa"], driver_id=report["driver_id"])
            report.update(terminal="terminal/summary.json", confirmed_cpus=stop["confirmed_mask"],
                          confirmed_dma=stop["dma"]["confirmed_mask"], mmio_pa=rng["mmio_pa"],
                          qemu_version=stop["qemu_version"], rng_register_writes=writes,
                          mmio_trace_sha256=sha(trace), serial_sha256=sha(terminal / "serial.txt"))
            check_accepted_ring(writes, mode)
            port = mode == "port-rust-rng"
            lengths = rng_completions(trace, rng["mmio_pa"], rejected=False, epoch_minimum=(4, 1) if port else (1,))
            if port:
                require(all(n == 64 for n in lengths), "unexpected port descriptor length")
                report["observed_activations"] = 2
            report["rng_backend_return_lengths"] = lengths
        require(sha(elf) == report["elf_sha256"], "ELF changed during capture")
        report["status"] = "PASS"
    except (OSError, TimeoutError, ValueError, RuntimeError) as error:
        report["error"] = str(error)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--mode", choices=tuple(DRIVERS), required=True)
    parser.add_argument("--without-event-idx", action="store_true")
    parser.add_argument("--timeout", type=float, default=40)
    args = parser.parse_args()
    result = verify(args.elf, args.output, args.qemu_sha256, args.mode, args.without_event_idx, args.timeout)
    print(json.dumps(result, indent=2))
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

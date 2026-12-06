#!/usr/bin/env python3
"""Verify real VirtIO entropy IRQ delivery and migration on the four-CPU GICv2 board."""
import argparse
import json
from pathlib import Path
import re

from v020_production_qemu import sha
from verify_cdcf_devices import RNG_PUSH, TRACE, check_serial
from verify_smp import require
from verify_v020_panic_stop import verify as verify_stop


EVENTS = ("gic_acknowledge_irq", "gic_set_irq", "gic_cpu_write", "gic_dist_write", "gic_dist_read")
DIST = re.compile(r"gic_dist_(read|write) dist (?:read|write) at (0x\w+) size (\d+): (0x\w+)")
BUS = re.compile(r"gic_set_irq irq (\d+) level ([01]) cpumask 0x\w+ target (0x\w+)")
IAR = re.compile(r"gic_acknowledge_irq cpu (\d+) acknowledged irq (\d+)")
EOIR = re.compile(r"gic_cpu_write cpu (\d+) iface write at 0x00000010 (0x\w+)")
ROUTE = re.compile(rb"CDCF_SPI_ROUTE a=(\d+) b=(\d+) c=(\d+)")
ACK = re.compile(rb"CDCF_SPI_ACK a=(\d+) b=(\d+) c=(\d+)")


def check_trace(lines, irq, base, masks, *, boot_arrivals=1):
    """Pair actual model completions with GICD, receiving GICC and source ACK."""
    bit = 1 << (irq % 32)
    bank = (irq // 32) * 4
    observations = []
    for line in lines:
        if m := DIST.fullmatch(line):
            action, offset, width, value = m.groups()
            offset, width, value = int(offset, 16), int(width), int(value, 16)
            if offset == 0x800 + irq and width == 1:
                observations.append(("route" if action == "write" else "read", value))
            if action == "write" and width == 4 and value == bit:
                if offset in (0x100 + bank, 0x180 + bank):
                    observations.append(("enable" if offset == 0x100 + bank else "mask", 0))
            require(not (action == "write" and offset == 0x200 + bank and value & bit),
                    "device IRQ was software-pended")
        elif m := RNG_PUSH.fullmatch(line):
            require(int(m[2]) == 256, "unexpected entropy response size")
            observations.append(("rng_push", 0))
        elif (m := BUS.fullmatch(line)) and int(m[1]) == irq:
            observations.append(("level" + m[2], int(m[3], 16)))
        elif (m := IAR.fullmatch(line)) and int(m[2]) == irq:
            observations.append(("iar", int(m[1])))
        elif (m := EOIR.fullmatch(line)) and int(m[2], 16) & 1023 == irq:
            require(int(m[2], 16) == irq, "EOIR token differed from the SPI IAR")
            observations.append(("eoir", int(m[1])))
        elif (m := TRACE.fullmatch(line)) and int(m[2], 16) == base + 0x64 and int(m[3], 16) & 1:
            require(int(m[4]) == 4 and int(m[1]) == 0, "unexpected queue owner's source ACK")
            observations.append(("source_ack", 0))
    cpus = [0] * boot_arrivals + [1]
    for key, expected in (("route", masks), ("iar", cpus), ("eoir", cpus)):
        require([value for name, value in observations if name == key] == expected,
                f"unexpected hardware {key} sequence")
    boundaries = [i for i, item in enumerate(observations) if item[0] == "route"] + [len(observations)]
    for cpu, target in enumerate(masks):
        rows = observations[boundaries[cpu]:boundaries[cpu + 1]]
        wave = iter(rows)
        arrivals = boot_arrivals if cpu == 0 else 1
        require(rows.count(("enable", 0)) == arrivals and rows.count(("source_ack", 0)) >= 1,
                "unexpected hardware enable count or source ACK")
        required = [("route", target), ("read", target), ("enable", 0), ("rng_push", 0), ("level1", target)]
        for index in range(arrivals):
            if index:
                required.append(("enable", 0))
            required.extend((("iar", cpu), ("mask", 0), ("eoir", cpu)))
        required.extend((("source_ack", 0), ("level0", target)))
        if boot_arrivals != 1 and cpu == 0:
            levels = [row for row in rows if row[0].startswith("level")]
            require(levels == [("level1", target), ("level0", target)],
                    "storm lost the original asserted device level")
        for expected in required:
            require(any(observed == expected for observed in wave), f"missing or reordered {expected}")

def storm_records(lines, irq):
    def row(name):
        pattern = re.compile(rb"CDCF_SPI_" + name + rb" a=(\d+) b=(\d+) c=(\d+)")
        matches = [(index, tuple(map(int, match.groups()))) for index, line in enumerate(lines)
                   if (match := pattern.fullmatch(line))]
        require(len(matches) == 1, "missing or duplicate storm observation")
        return matches[0]

    stop, (actual_irq, arrivals, generation) = row(b"STORM")
    window, (first, last, count) = row(b"WINDOW")
    recovery, (quiet, before, after) = row(b"QUIET")
    require(actual_irq == irq and 1000 <= arrivals <= 16384 and count == 1000 and generation == 1
            and first <= last and first // 100 == last // 100, "invalid no-progress IRQ window")
    require(stop < window < recovery and quiet >= 1000 and before == after == generation,
            "storm reopened without quiet or with different route custody")
    return dict(boot_arrivals=arrivals, window_first_ms=first, window_last_ms=last,
                no_progress_count=count, quiet_ms=quiet)

def verify(elf, output, qemu_digest, timeout, *, storm=False):
    output.mkdir(parents=True, exist_ok=False)
    terminal = output / "terminal"
    report = {"scope": "registered-native-entropy-spi-four-cpu-gicv2", "proof_class": "RUNTIME_QEMU",
              "formal_verdict": False, "status": "FAIL", "elf_sha256": sha(elf), "qemu_sha256": qemu_digest}
    try:
        stop = verify_stop(elf, terminal, qemu_digest, timeout, with_dma=True, mmio_trace=True, extra_trace=EVENTS)
        require(stop["status"] == "PASS", stop.get("error", "terminal stop failed"))
        base, = [device["mmio_pa"] for device in stop["dma"]["devices"] if device["device_id"] == 4]
        masks = [row["target_mask"] for row in stop["cpus"][:2]]
        serial = (terminal / "serial.txt").read_bytes()
        check_serial(serial, "native")
        lines = serial.splitlines()
        routes = [tuple(map(int, m.groups())) for line in lines if (m := ROUTE.fullmatch(line))]
        require(len(routes) == 2, "expected two native route records")
        irq = routes[0][1]
        require(32 <= irq < 1020 and routes == [(base, irq, mask) for mask in masks], "route identity mismatch")
        acks = [tuple(map(int, m.groups())) for line in lines if (m := ACK.fullmatch(line))]
        require(acks == [(irq, 0, 1), (irq, 1, 2)], "incorrect IRQ receipt or generation")
        require(lines.count(b"CDCF_SPI draining=denied unhealthy=denied unregistered=denied stale=denied fixed=denied") == 1,
                "missing topology or fixed-line refusal")
        arrivals = 1
        if storm:
            report["storm"] = storm_records(lines, irq)
            arrivals = report["storm"]["boot_arrivals"]
        trace = terminal / "mmio-writes.log"
        require(trace.stat().st_size <= 64 * 1024 * 1024, "oversized QEMU trace")
        with trace.open(encoding="ascii") as stream:
            check_trace((line.rstrip("\n") for line in stream), irq, base, masks, boot_arrivals=arrivals)
        report.update(status="PASS", irq=irq, mmio_pa=base, cpu_slots=[0, 1], target_masks=masks,
                      route_generations=[1, 2], trace_sha256=sha(trace), serial_sha256=sha(terminal / "serial.txt"),
                      qemu_version=stop["qemu_version"], confirmed_dma_mask=stop["dma"]["confirmed_mask"])
    except (OSError, TimeoutError, ValueError, RuntimeError) as error:
        report["error"] = str(error)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--timeout", type=float, default=40)
    parser.add_argument("--storm", action="store_true", help="require real repeated delivery of one asserted device level")
    args = parser.parse_args()
    result = verify(args.elf, args.output, args.qemu_sha256, args.timeout, storm=args.storm)
    print(json.dumps(result, indent=2))
    raise SystemExit(result["status"] != "PASS")

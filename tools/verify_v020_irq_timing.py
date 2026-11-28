"""Read back dispatch and completion timing from the default resident image."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from check_elf import boot_profile, symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_qemu import connect_qmp, qemu_args, sha, shutdown
from verify_smp import require


LIMIT_NS = 25_000
CPU_ROWS = 8
BOOT_CPUS = 4
SCRATCH_PAGE = 4096
SCRATCH_ENTRY_OFFSET = 0x150
TIMING_ROWS = {row.size * CPU_ROWS: row for row in (struct.Struct("<16Q"), struct.Struct("<24Q"))}
TIMER_COUNTS = struct.Struct("<8Q")


def elapsed_upper_ns(ticks, frequency):
    # Independent integer conversion, rounded up by a tick and then to ns.
    return ((ticks + 1) * 1_000_000_000 + frequency - 1) // frequency


def read_phases(phases, row, entry, ack, done, compare, max_ack, max_handler, max_compare):
    (before, pre, iar, post, compare_ack, pre_overruns, iar_overruns, post_overruns) = phases
    require(entry <= before <= ack, "pre-IAR counter is outside the entry-to-IAR interval")
    require(before - entry <= pre <= max_ack and ack - before <= iar <= max_ack
            and done - ack <= post <= max_handler, "IRQ phase maxima lost a sample")
    require(max_ack <= pre + iar and max_handler <= max_ack + post, "IRQ phases do not cover total time")
    require(compare_ack <= max_compare and (compare == 0 or ack - compare <= compare_ack),
            "timer compare-to-IAR maximum lost a sample")
    for name, maximum, overruns, total_overruns in (
        ("entry_to_pre_iar", pre, pre_overruns, row["ack_overruns"]),
        ("iar_to_ordered_ack", iar, iar_overruns, row["ack_overruns"]),
        ("ack_to_completion", post, post_overruns, row["handler_overruns"]),
    ):
        upper = elapsed_upper_ns(maximum, row["frequency_hz"])
        require(0 <= overruns <= total_overruns and bool(overruns) == (upper > LIMIT_NS),
                f"{name} 25 us classification disagrees with the raw maximum")
        row[f"{name}_upper_ns"] = upper
        row[f"{name}_overruns"] = overruns
    row["latest_pre_iar_tick"] = before
    row["compare_to_ack_upper_ns"] = (elapsed_upper_ns(compare_ack, row["frequency_hz"])
                                      if row["timer_samples"] else None)


def read_rows(timing, counts, entry_scratch=None):
    layout = TIMING_ROWS.get(len(timing))
    require(layout is not None, "unknown IRQ evidence layout")
    require(entry_scratch is None or len(entry_scratch) == BOOT_CPUS * SCRATCH_PAGE,
            "unexpected IRQ scratch size")
    observed = []
    for slot, (row, seen_timers) in enumerate(zip(layout.iter_unpack(timing),
                                                TIMER_COUNTS.unpack(counts), strict=True)):
        (seq, hz, entry, ack, done, compare, irq, ack_overruns, handler_overruns,
         invalid, max_ack, max_handler, max_compare, timers, spis, lower_el) = row[:16]
        require(seq % 2 == 0 and timers == seen_timers, "in-flight sample")
        if entry_scratch is not None and slot < BOOT_CPUS:
            live, = struct.unpack_from("<Q", entry_scratch, slot * SCRATCH_PAGE + SCRATCH_ENTRY_OFFSET)
            require(live == entry, "in-flight sample")
        if seq == 0:
            require(not any(row), "unpublished CPU evidence")
            observed.append({"slot": slot, "samples": 0})
            continue
        require(slot < BOOT_CPUS, "evidence from outside the locked four-CPU machine")
        samples = seq // 2
        require(0 < hz <= 2**32 - 1 and 0 < entry <= ack <= done, "invalid IRQ counter sample")
        require(invalid == 0, "IRQ counter regressed or timer anchor was unavailable")
        require(timers + spis <= samples and lower_el <= samples, "invalid IRQ coverage counts")
        require(0 <= ack_overruns <= handler_overruns <= samples, "invalid IRQ overrun counts")
        require(ack - entry <= max_ack <= max_handler and done - entry <= max_handler,
                "IRQ maxima lost a recorded sample")
        ack_ns = elapsed_upper_ns(max_ack, hz)
        handler_ns = elapsed_upper_ns(max_handler, hz)
        require(bool(ack_overruns) == (ack_ns > LIMIT_NS)
                and bool(handler_overruns) == (handler_ns > LIMIT_NS),
                "25 us limit classification disagrees with raw counter maxima")
        if compare != 0:
            require(16 <= irq < 32 and compare <= entry and done - compare <= max_compare,
                    "invalid independent timer deadline anchor")
        parsed = {"slot": slot, "samples": samples, "timer_samples": timers,
                  "spi_samples": spis, "lower_el_samples": lower_el,
                  "frequency_hz": hz, "latest_ticks": [entry, ack, done, compare],
                  "latest_irq": irq, "ack_overruns": ack_overruns,
                  "handler_overruns": handler_overruns, "entry_to_ack_upper_ns": ack_ns,
                  "entry_to_completion_upper_ns": handler_ns,
                  "compare_to_completion_upper_ns": elapsed_upper_ns(max_compare, hz) if timers else None}
        if len(row) > 16:
            read_phases(row[16:], parsed, entry, ack, done, compare, max_ack, max_handler, max_compare)
        observed.append(parsed)
    return observed


def snapshot(qmp, image, output, deadline):
    timing = symbol(image, "V020_IRQ_TIMING")
    counts = symbol(image, "CYXIA_TIMER_IRQS")
    scratch = symbol(image, "__exception_scratch")["pa"]
    scratch_end = symbol(image, "__exception_scratch_end")["pa"]
    require(timing["size"] in TIMING_ROWS and counts["size"] == TIMER_COUNTS.size,
            "IRQ evidence ELF symbol size changed")
    require(scratch_end - scratch == BOOT_CPUS * SCRATCH_PAGE, "IRQ scratch ELF reservation changed")
    for index in range(5):
        require(time.monotonic() < deadline, "IRQ readback deadline exceeded")
        qmp.execute("stop")
        timing_path = output / f"timing-{index}.bin"
        counts_path = output / f"timer-counts-{index}.bin"
        scratch_path = output / f"scratch-{index}.bin"
        scratch_range = {"pa": scratch, "size": scratch_end - scratch}
        for location, path in ((timing, timing_path), (counts, counts_path), (scratch_range, scratch_path)):
            qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"],
                                     "filename": str(path.resolve())})
        try:
            return read_rows(timing_path.read_bytes(), counts_path.read_bytes(), scratch_path.read_bytes())
        except ValueError as error:
            if str(error) != "in-flight sample":
                raise
            qmp.execute("cont")
            time.sleep(0.02)
    raise ValueError("IRQ snapshot never reached a committed boundary")


def verify(elf, qemu, qemu_digest, output, timeout):
    require(1 <= timeout <= 120, "invalid run timeout")
    require(sha(qemu) == qemu_digest, "QEMU digest does not match the pinned executable")
    output.mkdir(parents=True, exist_ok=False)
    image = elf.read_bytes()
    profile = boot_profile(image)
    report = {"scope": "default-resident-gicv2-timer-irq", "status": "FAIL",
              "elf_sha256": hashlib.sha256(image).hexdigest(),
              "qemu_sha256": qemu_digest, "limit_ns": LIMIT_NS}
    deadline = time.monotonic() + timeout
    serial = bytearray()
    decoder = FrameDecoder()
    with tempfile.TemporaryDirectory(prefix="cyx-irq-") as directory:
        socket_path = str(Path(directory) / "q")
        argv = qemu_args(str(qemu), socket_path, elf, 0, nic=False)
        argv[argv.index("-m") + 1] = f"{profile['ram_mib']}M"
        report["argv"] = argv
        with (output / "qemu-stderr.log").open("wb") as stderr:
            process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stderr)
            sock = qmp = None
            try:
                sock = connect_qmp(process, socket_path, deadline)
                qmp = Qmp(sock)
                require("QMP" in qmp.receive(deadline), "missing QMP greeting")
                qmp.execute("qmp_capabilities")
                while b"V020_STARTUP state=SECURE_DEGRADED " not in serial:
                    require(time.monotonic() < deadline, "resident startup timed out")
                    data = qmp.execute("ringbuf-read", {"device": "cyxlog", "size": 65536,
                                                        "format": "base64"})
                    for line in decoder.feed(base64.b64decode(data, validate=True)):
                        serial.extend(line + b"\n")
                    require(len(serial) <= 1024 * 1024, "serial evidence exceeded capture limit")
                    time.sleep(0.01)
                require(b"SMP_BOOT_OK a=4 b=15 c=0" in serial and decoder.loss == decoder.corrupt == 0,
                        "incomplete four-CPU startup")
                time.sleep(0.5)
                observed = snapshot(qmp, image, output, deadline)
                require(sha(elf) == report["elf_sha256"], "ELF changed during the capture")
                require(observed[0]["samples"] >= 100 and observed[0]["timer_samples"] >= 100,
                        "too few architectural timer events")
                report["rows"] = observed
                active = [row for row in observed if row["samples"]]
                if any(row["handler_overruns"] for row in active):
                    report["status"] = "LIMIT_EXCEEDED"
                elif any(row["compare_to_completion_upper_ns"] > LIMIT_NS
                         for row in active if row["timer_samples"]):
                    report["status"] = "TIMER_UPPER_BOUND_UNPROVED"
                else:
                    report["status"] = "PASS"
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
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    report = verify(args.elf.resolve(), args.qemu.resolve(), args.qemu_sha256, args.output, args.timeout)
    print(json.dumps(report, indent=2))
    raise SystemExit(report["status"] != "PASS")

#!/usr/bin/env python3
"""Check CI-004 protected interval readback independently of D01 CPU charges."""

import argparse
import json
from pathlib import Path
import struct
import subprocess

from check_elf import symbol
from transport import FrameDecoder
from v020_production_modes import rows
from v020_production_qemu import sha
from v020_task_vm_fixture import toolchain_bin
from verify_smp import require
from verify_v020_role_recovery import IRQ_MASK, POLICY_LIMITS_NS, dump, irq_off_upper_bounds


MULTI_LOCK_TRACE = "V0301_SIGNED_MULTI_LOCK_INTERVAL"
MULTI_LOCK_REFUSAL = "V0301_SIGNED_MULTI_LOCK_REFUSAL"
MULTI_LOCK_LATCH = "native19multi_lock_interval17ADMISSIONS_CLOSED"
MULTI_LOCK_CLOSED = "V0301_SIGNED_MULTI_LOCK_CLOSED"
MULTI_LOCK_CLOCK = "V0301_SIGNED_MULTI_LOCK_CLOCK"
MAX_LOCKS = 8
RECORDS = 32
ROW = struct.Struct("<8Q")
REFUSAL_ROW = struct.Struct("<5Q")
EMPTY = (0,) * 8
UART_HEADER = struct.Struct("<4sBBHQQ")
REFUSAL_REASONS = {1: "BUSY", 2: "ACQUISITION_BUDGET_EXHAUSTED", 3: "CLOCK", 4: "INVALID"}


def decode_first_refusal(raw, failed):
    require(len(raw) == REFUSAL_ROW.size, "unexpected multi-lock refusal extent")
    reason, held, tick, before, after = REFUSAL_ROW.unpack(raw)
    if not any((reason, held, tick, before, after)):
        require(failed is None or failed[1], "missing acquisition refusal for failed interval")
        return None
    require(failed is not None and not failed[1] and [before, after] == [failed[4], failed[7]],
            "acquisition refusal does not bind to the first failed interval")
    width, frequency = failed[2:4]
    limit = frequency * POLICY_LIMITS_NS[1] // 1_000_000_000
    consistent = {
        1: 0 <= held < width and before <= tick <= before + limit and (held != 0 or tick == before),
        2: 1 <= held <= width and tick - before > limit,
        3: 1 <= held <= width and tick < before + limit,
        4: held == 0 and tick == before,
    }
    require(consistent.get(reason), "invalid multi-lock acquisition refusal reason or held prefix")
    if reason != 3:
        require(before <= tick <= after, "multi-lock acquisition tick is outside the measured interval")
    return dict(reason=REFUSAL_REASONS[reason], reason_code=reason, held_prefix=held,
                last_tick=tick, before_tick=before, after_tick=after)


def decode_multi_lock(raw, latch, lines, refusal=None):
    require(len(raw) == (RECORDS + 2) * ROW.size, "unexpected multi-lock evidence extent")
    require(latch in (b"\0", b"\1"), "invalid multi-lock admission latch")
    header, first_failure, *records = ROW.iter_unpack(raw)
    count = header[0]
    require(count <= RECORDS and not any(map(any, records[count:])), "incomplete multi-lock interval readback")
    recorded_failure = None if first_failure == EMPTY else first_failure
    first_refusal = None if refusal is None else decode_first_refusal(refusal, recorded_failure)
    acquisition_clock_invalid = first_refusal is not None and first_refusal["reason_code"] == 3
    ordered = []
    failed = None
    busy = masked = invalid = overruns = 0
    maxima = 0, 0, 0
    for index, raw_row in enumerate(records[:count]):
        daif, acquired, width, hz, before, start, end, after = raw_row
        require(failed is None, "interval recorded after multi-lock admission closed")
        require(daif & ~0x3c0 == 0 and acquired in (0, 1) and 1 <= width <= MAX_LOCKS and hz > 0,
                "invalid multi-lock interval identity")
        require(acquired or before == start == end, "failed multi-lock acquisition attributed work")
        timing = irq_off_upper_bounds(acquired, hz, before, start, end, after)
        # A later counter may recover before DAIF is restored. The protected
        # refusal and first-failure row identify the interval that lost time.
        if acquisition_clock_invalid and header[3] == 1 and index == count - 1 and raw_row == recorded_failure:
            timing = None
        busy += not acquired
        masked += bool(daif & IRQ_MASK)
        if timing is None:
            invalid += 1
            failed = raw_row
        else:
            maxima = tuple(map(max, zip(maxima, timing, strict=True)))
            if any(value > limit for value, limit in zip(timing, POLICY_LIMITS_NS, strict=True)):
                overruns += 1
                failed = raw_row
        ordered.append(dict(acquired=bool(acquired), lock_count=width, entry_daif=daif,
                            frequency_hz=hz, counter_ticks=[before, start, end, after], timing_ns=timing))

    require(header[1:] == (busy, masked, invalid, overruns, *maxima)
            and first_failure == (failed or EMPTY), "multi-lock aggregates disagree with the raw interval")
    closed_rows = rows(lines, MULTI_LOCK_CLOSED)
    clock_rows = rows(lines, MULTI_LOCK_CLOCK)
    if failed:
        expected = (failed[2], max(0, failed[-1] - failed[-4]), failed[3])
        require(closed_rows == [expected] and not clock_rows, "multi-lock closure disagrees with UART evidence")
    else:
        require(not closed_rows and clock_rows in ([], [(0, 0, 0)]), "unbound multi-lock UART closure")
    closed = latch == b"\1"
    require(closed == bool(failed or clock_rows), "multi-lock admission latch disagrees with the failed interval")

    # Older meters could count a recovered envelope as a duration before
    # reporting CLOCK. Keep its ticks, and exclude that ambiguous duration.
    legacy_clock = clock_rows and ordered and not ordered[-1]["acquired"]
    if acquisition_clock_invalid or legacy_clock:
        ordered[-1]["timing_ns"] = None
        timings = [sample["timing_ns"] for sample in ordered if sample["timing_ns"] is not None]
        maxima = tuple(map(max, zip(*timings, strict=True))) if timings else (0, 0, 0)
    if invalid or clock_rows or acquisition_clock_invalid:
        status = "CLOCK_UNMEASURED"
    elif overruns:
        status = "LIMIT_EXCEEDED"
    elif masked:
        status = "ENTERED_WITH_IRQ_MASKED"
    elif ordered and busy == count:
        status = "ONLY_NON_ACQUIRED_ATTEMPTS"
    elif ordered:
        status = "OBSERVED_WITHIN_LOCAL_LIMITS"
    else:
        status = "NOT_RUN"
    acquired_max = max((row["lock_count"] for row in ordered if row["acquired"]), default=0)
    evidence = dict(status=status, formal_status="NOT_RUN", interval_count=count,
                admission_closed=closed, entered_masked=masked, non_acquired=busy, invalid_clock=invalid,
                overruns=overruns, max_acquired_lock_count=acquired_max, samples=ordered,
                work_max_ns=maxima[0], overhead_max_ns=maxima[1], total_max_ns=maxima[2])
    if refusal is not None:
        evidence["first_acquisition_refusal"] = first_refusal
    return evidence


def multi_lock_latch(image, names):
    matches = [line.split()[0] for line in names if MULTI_LOCK_LATCH in line]
    require(len(matches) == 1, "missing unique CI-004 multi-lock admission latch")
    return symbol(image, matches[0])


def multi_lock_refusal(image, names):
    if not any(line.startswith(MULTI_LOCK_REFUSAL + " ") for line in names):
        return None
    region = symbol(image, MULTI_LOCK_REFUSAL)
    require(region["size"] == REFUSAL_ROW.size, "unexpected multi-lock refusal symbol extent")
    return region


def read_multi_lock(image, names, trace, qmp, output, lines):
    latch = multi_lock_latch(image, names)
    require(trace["size"] == (RECORDS + 2) * ROW.size and latch["size"] == 1,
            "unexpected CI-004 protected readback size")
    raw = dump(qmp, output / "multi-lock.bin", trace["pa"], trace["size"])
    state = dump(qmp, output / "multi-lock-latch.bin", latch["pa"], latch["size"])
    refusal = multi_lock_refusal(image, names)
    refusing = None if refusal is None else dump(
        qmp, output / "multi-lock-refusal.bin", refusal["pa"], refusal["size"])
    return decode_multi_lock(raw, state, lines, refusing)


def verify_stopped_readback(events, regions):
    waiting, readback = {}, set()
    stop_acknowledged = paused = False
    for row in events:
        event = row["message"]
        if row["direction"] == "send":
            operation = event["execute"]
            if operation in ("cont", "system_reset", "stop"):
                stop_acknowledged = paused = False
            name = None
            if operation == "pmemsave":
                arguments = event["arguments"]
                name = Path(arguments["filename"]).name
                if name in regions:
                    region = regions[name]
                    require(paused and name not in readback
                            and (arguments["val"], arguments["size"]) == (region["pa"], region["size"]),
                            "multi-lock physical readback does not match its stopped ELF region")
            waiting[event["id"]] = operation, name
        elif event.get("id") in waiting:
            operation, name = waiting.pop(event["id"])
            if operation == "stop":
                stop_acknowledged = event.get("return") == {}
            elif operation == "query-status":
                state = event.get("return", {})
                paused = stop_acknowledged and state.get("status") == "paused" and state.get("running") is False
            elif name in regions:
                require(event.get("return") == {} and paused and name not in readback,
                        "incomplete or repeated QMP multi-lock readback")
                readback.add(name)
    require(readback == regions.keys(), "missing stopped QMP multi-lock readback")


def stopped_uart_tail(decoder):
    """The final QMP stop can cut the next frame after a verified prefix."""
    tail = decoder.buffer
    if not tail:
        return 0
    length = tail[6] if len(tail) >= 7 else 0
    require(decoder.frames > 0 and length <= 96 and decoder.last < (1 << 64) - 1,
            "invalid partial frame after stopped UART prefix")
    header = UART_HEADER.pack(b"CYX1", 1, 0, length, decoder.session, decoder.last + 1)
    require(tail[:UART_HEADER.size] == header[:len(tail)] and len(tail) < UART_HEADER.size + length + 4,
            "invalid partial frame after stopped UART prefix")
    return len(tail)


def replay_capture(root, elf_override=None):
    report = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    argv = report["qemu_argv"]
    elf = elf_override if elf_override is not None else Path(argv[argv.index("-kernel") + 1])
    require(sha(elf) == report["elf_sha256"], "ELF hash disagrees with the capture")
    image = elf.read_bytes()
    names = subprocess.check_output([toolchain_bin() / "llvm-nm", "-P", "--defined-only", elf],
                                    text=True).splitlines()
    regions = {"multi-lock.bin": symbol(image, MULTI_LOCK_TRACE),
               "multi-lock-latch.bin": multi_lock_latch(image, names)}
    refusal = multi_lock_refusal(image, names)
    if refusal is not None:
        regions["multi-lock-refusal.bin"] = refusal
    with (root / "qmp.jsonl").open(encoding="utf-8") as replay:
        verify_stopped_readback(map(json.loads, replay), regions)
    decoder = FrameDecoder()
    lines = [frame.decode().rstrip() for frame in decoder.feed((root / "serial.bin").read_bytes())]
    require(not (decoder.loss or decoder.corrupt)
            and lines == (root / "serial.txt").read_text(encoding="utf-8").splitlines(),
            "multi-lock UART evidence is incomplete or differs from its frames")
    tail = stopped_uart_tail(decoder)
    transport = report["transport"]
    require(decoder.frames == transport["frames"]
            and not (transport["lost"] or transport["corrupt"])
            and transport.get("trailing_partial_bytes", tail) == tail,
            "multi-lock UART transport summary disagrees with its raw frames")
    rejection = None if refusal is None else (root / "multi-lock-refusal.bin").read_bytes()
    evidence = decode_multi_lock((root / "multi-lock.bin").read_bytes(),
                                 (root / "multi-lock-latch.bin").read_bytes(), lines, rejection)
    require(json.loads(json.dumps(evidence)) == report["group_multi_lock"],
            "multi-lock report disagrees with its raw evidence")
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="D01 startup tool's group-observation directory")
    parser.add_argument("--elf", type=Path, help="matching ELF if the capture's original path changed")
    options = parser.parse_args()
    try:
        evidence = replay_capture(options.capture, options.elf)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()

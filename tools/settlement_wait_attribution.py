"""Optional stopped read of existing CPU0 wait phases, not ledger receipts."""
from hashlib import sha256
import struct
import time
from elf64 import decode, require, symbol

SYMBOL = "V0303_SETTLEMENT_WAIT_ATTRIBUTION"
SIZE = 736
MAGIC = 0x4359585741545431
PHASES = ("timer_armed", "wfi_returned", "pre_unmask_or_timer_deasserted",
          "irqs_unmasked", "irqs_masked", "timer_disabled")


def discover(elf):
    """Exact single defined wait object, not a fixed address."""
    h = decode(elf)
    require(h["kind"] == 2 and h["machine"] == 183, "not an AArch64 kernel executable")
    off, size, count = h["section_offset"], h["section_size"], h["section_count"]
    require(size == 64 and 0 < count <= 1024 and off >= 64
            and off + count * size <= len(elf), "bad sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", elf, off + i * size) for i in range(count)]
    loads = [seg for seg in h["segments"] if seg["type"] == 1]
    matches = []
    for section in sections:
        if section[1] != 2:
            continue
        require(section[6] < count and section[9] == 24 and section[5] % 24 == 0
                and section[4] + section[5] <= len(elf), "bad symbol table")
        strings = sections[section[6]]
        require(strings[1] == 3 and strings[4] + strings[5] <= len(elf),
                "bad symbol strings")
        table = elf[strings[4]:strings[4] + strings[5]]
        for pos in range(section[4], section[4] + section[5], 24):
            name, info, _, index, va, extent = struct.unpack_from("<IBBHQQ", elf, pos)
            require(name < len(table), "invalid symbol name")
            end = table.find(b"\0", name)
            require(end >= 0, "unterminated symbol name")
            full = table[name:end]
            if full != SYMBOL.encode("ascii"):
                continue
            require(not matches, "ambiguous wait attribution symbol")
            require(info & 15 == 1 and 0 < index < count and extent == SIZE and va % 8 == 0,
                    "invalid wait attribution object")
            location = symbol(elf, full.decode("ascii"), loads)
            containing = [load for load in loads if load["va"] <= va
                          and va + extent <= load["va"] + load["mem"]]
            require(len(containing) == 1 and containing[0]["flags"] & 7 == 6
                    and location["size"] == SIZE and location["pa"] % 8 == 0,
                    "wait attribution object is not unique writable non-executable storage")
            # A differently mapped LOAD can still alias these physical bytes.
            # Exclude even partial overlaps before allowing stopped readback.
            pa = location["pa"]
            physical = [load for load in loads if load["mem"] > 0
                        and load["pa"] < pa + extent and pa < load["pa"] + load["mem"]]
            require(len(physical) == 1 and physical[0] is containing[0],
                    "wait attribution object has physical overlap")
            matches.append(location)
    return matches[0] if matches else None


def decode_record(row):
    deadline, wall, cpu, flags = row[:4]
    end_wall, end_cpu, actual, seq_before, seq_after, wake_delta, aborted, irqs = row[34:]
    require(flags & ~3 == 0 and aborted in (0, 1), "unknown wait flags")
    require(actual == (end_cpu - cpu if end_cpu >= cpu else (1 << 64) - 1),
            "inconsistent CPU delta")
    phases = {}
    uncertain = end_wall < wall or end_cpu < cpu
    previous_wall, previous_cpu = wall, cpu
    for i, name in enumerate(PHASES):
        before, tick, after, pc, irq = row[4 + i * 5:9 + i * 5]
        absent = not any((before, tick, after, pc, irq))
        if not absent:
            require(pc != 0, "missing PC for present wait phase")
            uncertain |= not (previous_wall <= before <= after <= end_wall
                              and previous_cpu <= tick <= end_cpu)
            previous_wall, previous_cpu = after, tick
        phases[name] = None if absent else dict(wall_before_ns=before, cpu_tick=tick,
                                               wall_after_ns=after, pc=pc, irq_count=irq)
    require(all(p is None for p in phases.values()) if aborted else
            all(p is not None for p in phases.values()), "incomplete phase layout")
    return dict(deadline_ns=deadline, start_wall_ns=wall, start_cpu_tick=cpu,
                quiescent_boot=bool(flags & 1), general_only_build=bool(flags & 2),
                end_wall_ns=end_wall, end_cpu_tick=end_cpu, actual_cpu_tick_delta=actual,
                clock_uncertain=bool(uncertain), aborted=bool(aborted), phases=phases,
                wake_seq_before=seq_before, wake_seq_after=seq_after,
                settlement_irq_delta=wake_delta, final_irq_count=irqs)


def decode_raw(raw):
    require(len(raw) == SIZE, "partial wait attribution")
    words = struct.unpack("<92Q", raw)
    if not any(words):
        return {"capture_status": "UNRECORDED_NOT_PROOF", "raw_words": list(words)}
    magic, version, seq, count, max_ordinal = words[:5]
    require(magic == MAGIC and version == 1 and not any(words[5:8]), "unknown wait attribution ABI")
    require(seq % 2 == 0 and count > 0 and seq == 2 * count and 1 <= max_ordinal <= count,
            "incomplete wait attribution publication")
    latest, maximum = decode_record(words[8:50]), decode_record(words[50:92])
    require(maximum["actual_cpu_tick_delta"] >= latest["actual_cpu_tick_delta"],
            "inconsistent maximum")
    if max_ordinal == count:
        require(words[8:50] == words[50:92], "maximum ordinal disagrees with latest")
    return dict(capture_status="PUBLISHED_NON_AUTHORITATIVE", sequence=seq, count=count,
                maximum_ordinal=max_ordinal, latest=latest, maximum=maximum, raw_words=list(words))


def capture_wait_attribution(elf, qmp, capture):
    result = dict(authoritative=False, capture_status="INCOMPLETE", ledger_split_proof=False,
                  source_layout="signed_business/settlement.rs:V0303_SETTLEMENT_WAIT_ATTRIBUTION",
                  elf_sha256=sha256(elf).hexdigest(), interpretation="STOPPED_WAIT_PHASES_NOT_LEDGER_RECEIPTS")
    errors = {}
    key = "allowance"
    try:
        deadline = qmp.deadline
        require(type(deadline) in (int, float) and 0 < deadline < float("inf"),
                "existing finite stopped allowance required")
        def remaining():
            require(qmp.deadline == deadline and time.monotonic() < deadline,
                    "wait attribution allowance exhausted")
        remaining()
        key = "symbol"
        location = discover(elf)
        if location is None:
            result["capture_status"] = "NOT_LINKED_IN_EXACT_ELF"
            return result, errors
        remaining()
        key = "query-status"
        status = qmp.execute("query-status")
        require(type(status) is dict and status.get("running") is False, "QMP not stopped")
        remaining()
        key = "capture"
        filename = "failure-settlement-wait-attribution.bin"
        raw = capture(filename, location)
        result["raw"] = dict(file=filename, location=location, bytes=len(raw),
                             sha256=sha256(raw).hexdigest(), complete=len(raw) == SIZE)
        remaining()
        key = "decode"
        result.update(decode_raw(raw))
    except (OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError,
            AttributeError, struct.error) as error:
        errors[key] = str(error)[:1024]
    return result, errors

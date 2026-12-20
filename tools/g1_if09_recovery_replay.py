"""Independent byte replay of the G1-IF-09 cold-boot v3 carrier fixture.

The input is the two physical pages after each successful FLUSH in
v3_durable_transitions_for_independent_replay. The event schedule and trusted
reader are fixed here, never inferred from the proof under examination.
This is a host vector, not a general disk verifier or evidence of physical stop.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into

PAGE = 8192
PAIR = 2 * PAGE
WRITERS = 160 + 8 * 256
EXT = WRITERS + 8 * 56
SPILL = EXT + 40
LAST_LOSS = SPILL + 16 * 168
STEPS = 32 + 24 + 16


def digest(raw):
    return sha256(raw).digest()


def proof(boot, cpu):
    writer_generation = 1 if cpu == 0 else 2
    thread = (0x104, 0x101, 0x102, 0x103, 0x105, 0x106, 0x107, 0x108)[cpu]
    event = digest(b"cpu-proof" + pack("<QIQ", boot, cpu, 1))
    chain = digest(b"CYX/RECOVERY/v2" + bytes(32) + event + pack("<Q", 1))
    prefix = pack("<IHHQII4QII4Q", 0x43595241, 2, 256, boot, cpu, 2,
                  writer_generation, 1, 1, 0, 0x24, 0, 0, 0, thread, boot)
    return prefix + event + chain + bytes(96)


def ack_digest(seq, record):
    boot = int.from_bytes(record[8:16], "little")
    cpu = int.from_bytes(record[16:20], "little")
    generation = int.from_bytes(record[24:32], "little")
    header = pack("<IHHQQ4H4Q", 0x43594155, 2, 128, boot, seq, 10, 1, 3, 65535,
                  0, generation, cpu, generation)
    return digest(b"CYX/AUDIT/v2" + header + digest(record))


def expected_transitions():
    """Reconstruct the independent FIFO, ownership floors and loss witness."""
    fifo = []
    floor = bytearray(8 * 56)
    deferred = {}
    retired = operations = lost = 0
    ack = bytes(48)
    prior = bytes(32)
    for step in range(1, STEPS + 1):
        boot = min(5, 1 + (step - 1) // 8)
        if step <= 32:
            cpu = (step - 1) % 8
            item = proof(boot, cpu)
            pack_into("<QQQ32s", floor, 56 * cpu, boot, 1 + int(cpu != 0), 1, item[128:160])
            if boot == 1:
                fifo.append(item)
                kind = "append"
            elif boot <= 3:
                operations += 1
                deferred[step] = (cpu * 2 + boot - 2, item)
                kind = "defer"
            else:
                operations += 1
                lost += 1
                kind = "saturate"
        elif step <= 64 and step % 2 == 0:
            _, item = deferred.pop(min(deferred))
            fifo.append(item)
            kind = "promote"
        else:
            retired += 1
            ack = pack("<QQ", boot, 4) + ack_digest(retired, fifo.pop(0))
            kind = "ack"

        raw = bytearray(PAGE)
        raw[:8] = b"CYXRPR04" if operations else b"CYXRPR03"
        raw[8:40] = bytes([9]) * 32  # fixed host fixture carrier identity
        pack_into("<QQQ", raw, 40, step, boot, retired)
        raw[64:112], raw[112:144] = ack, prior
        pack_into("<H", raw, 144, len(fifo))
        raw[160:160 + len(fifo) * 256] = b"".join(fifo)
        raw[WRITERS:EXT] = floor
        pack_into("<QQ", raw, EXT, operations, lost)
        if lost:
            pack_into("<QQI", raw, EXT + 16, 4, 4, (1 << lost) - 1)
            raw[LAST_LOSS:LAST_LOSS + 160] = proof(4, lost - 1)[:160]
        for stamp, (cell, item) in deferred.items():
            pack_into("<Q160s", raw, SPILL + cell * 168, stamp, item[:160])
        prior = digest(b"CYX/RECOVERY-PROOF-PAGE/v3" + raw[:-32])
        raw[-32:] = prior
        yield step, kind, raw


def replay(capture):
    if len(capture) != STEPS * PAIR:
        raise ValueError("expected one four-block carrier per durable transition")
    carrier = bytearray(PAIR)
    counts = {}
    for step, kind, expected in expected_transitions():
        offset = (step - 1) % 2 * PAGE
        carrier[offset:offset + PAGE] = expected
        actual = capture[(step - 1) * PAIR:step * PAIR]
        if actual != carrier:
            index = next(i for i, (a, b) in enumerate(zip(actual, carrier)) if a != b)
            raise ValueError(f"step {step} {kind}, page {index // PAGE}, offset {index % PAGE}")
        counts[kind] = counts.get(kind, 0) + 1
    return {"schema_kind": "candidate_validation_not_verdict", "formal_status": "NOT_RUN",
            "scope": "host_v3_fixture", "transitions": counts, "writers": 8,
            "capture_sha256": sha256(capture).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    print(json.dumps(replay(parser.parse_args().capture.read_bytes()), indent=2))

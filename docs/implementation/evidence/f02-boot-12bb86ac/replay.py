"""Reconcile four failed startup samples. Never validate an unsealed trace as a PASS."""
import base64
from hashlib import sha256
import json
from pathlib import Path
import zlib

from tools.v0199_budget_trace import (
    KERNEL_COORDINATION_LIMIT, SIGNED_HEADER, SIGNED_FRAME_SPAN, SIGNED_ROW,
    SIGNED_EARLY_CAPACITY, SIGNED_EARLY_TRACE_BYTES, WINDOW,
)
from tools.verify_v0303_realtime_default import FrameDecoder, decode_startup_wait


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unpack(item):
    data = zlib.decompress(base64.b64decode(item["zlib_base64"], validate=True))
    require(sha256(data).hexdigest() == item["sha256"], "observation digest")
    return data


def check(name, item):
    linux = name == "runtime-continuation"
    expected = ("2b1c0723780fdbdcae864a870403568cbcb4677e" if linux else
                "12bb86ac5427308374a8d2f86d2171941ac7965e")
    require(item["source_head"] == expected and item["original_status"] == "FAIL", "provenance")
    decoder = FrameDecoder()
    frames = [f.strip() for f in decoder.feed(unpack(item["serial"]))]
    require(not (decoder.loss or decoder.corrupt or decoder.buffer)
            and item["transport"] == dict(frames=len(frames), lost=0, corrupt=0, pending_bytes=0)
            and b"SMP_BOOT_OK a=4 b=15 c=0" in frames and b"SECURE_DEGRADED" in frames[-1]
            and not any(b"BUSINESS_READY" in f for f in frames), "UART boundary")
    data = unpack(item["budget"])
    require(len(data) == SIGNED_EARLY_TRACE_BYTES and data[:24] == bytes(24), "expected unsealed data")
    offset = SIGNED_HEADER.size + (SIGNED_FRAME_SPAN.size if linux else 0)
    slots = list(SIGNED_ROW.iter_unpack(data[offset:offset + SIGNED_EARLY_CAPACITY * SIGNED_ROW.size]))
    rows = [r for r in slots if any(r)]
    require(len(rows) >= 4 and rows == slots[:len(rows)]
            and all(0 < r[5] < r[0] and r[5] // WINDOW == r[0] // WINDOW for r in rows)
            and all(a[0] <= b[0] and a[1] <= b[1] for a, b in zip(rows, rows[1:])), "PMU prefix")
    wait = decode_startup_wait(unpack(item["wait"]), item["wait"]["sha256"])["latest"]
    endpoints = {r[0]: r[1] for r in rows}
    require(endpoints[wait["end_wall_ns"]] - endpoints[wait["start_wall_ns"]] == wait["cpu_ns"],
            "last wait delta")
    if name in ("periodic-on", "budget-off"):
        # The crossing amount is checked against both windows but charged once.
        start, arm, wake, end = rows[-4:]
        previous = arm[0] // WINDOW
        require(wait["gap_fault"] and end[0] == wait["end_wall_ns"]
                and rows[0][0] // WINDOW < previous == start[0] // WINDOW < wake[0] // WINDOW
                and start[0] == wait["start_wall_ns"] and all(r[2:5] == (0, 0, 0) for r in rows[-3:])
                and arm[1] - start[1] == wait["segments"][0]["cpu_ns"]
                and wake[1] - arm[1] == wait["segments"][1]["cpu_ns"], "wait brackets")
        # No role or console activity in this startup prefix. Scope 5 is Recovery.
        require(all(r[4] in (0, 5) for r in rows), "unexpected scope")
        before = sum(b[1] - a[1] for a, b in zip(rows, rows[1:-3])
                     if b[4] == 0 and (b[0] - 1) // WINDOW == previous)
        armed = before + arm[1] - start[1]
        bound = armed + wake[1] - arm[1]
        require(before <= KERNEL_COORDINATION_LIMIT < bound, "missing refusal")
        phase = "arm" if armed > KERNEL_COORDINATION_LIMIT else "crossing"
        detail = f"first={phase} before={before} armed={armed} upper={bound} ns"
        marker = f"V020_SIGNED_RESIDENT_COORD_OVERRUN a={wait['cpu_ns']} b={end[0]} c=1"
    else:
        last = rows[-1]
        used = last[1] - rows[-2][1]
        require(not wait["gap_fault"] and wait["end_wall_ns"] < last[0]
                and last[4] == 5 and used > last[2] == 8_000_000, "recovery debit")
        detail = f"recovery={used} ns"
        marker = f"V020_SIGNED_RESIDENT_OVERRUN a=0 b={used} c={last[2]}"
    require(frames.count(marker.encode()) == 1, "UART debit mismatch")
    print(name, "Guest FAIL", detail)


if __name__ == "__main__":
    raw = Path(__file__).with_name("captures.json").read_bytes()
    require(sha256(raw).hexdigest() == "f12c661a4a70ee76a79fedf7fd4fdb8f2e89a8523728b78c1182805ef8011175",
            "capture set digest")
    for case, record in json.loads(raw)["cases"].items():
        check(case, record)

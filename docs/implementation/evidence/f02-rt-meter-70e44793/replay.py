"""Replay one bounded failed boot set. Success here only authenticates internal consistency."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import tarfile

from tools.verify_v0303_realtime_default import FrameDecoder, decode_startup_wait

ARCHIVE = Path(__file__).with_name("captures.tar.xz")
DIGEST = "b37ee408e08563909a5de6c3c2fa5f79983108b01ed2e64299b10bf6b16a2cb3"
SOURCE = "70e4479307c4f36e9d5f204e50d350417bb8e41e"
WINDOW = 100_000_000
CASES = ("periodic-on", "periodic-off", "budget-off")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_case(case, raw, producer):
    folder = case + "/capture/"
    report = json.loads(raw[folder + "run.json"])
    build = json.loads(raw[case + "/build.json"])
    require(report["status"] == "FAIL" and report["guest_execution"] is True
            and report["formal_verdict"] is False and report["hardware_qualification"] is False
            and report["case"] + "-" + report["control_plane_contract"] == case
            and report["kernel_sha256"] == build["kernel_sha256"]
            and report["qemu_sha256"] == producer["qemu"]["binary_sha256"], "capture identity")

    def read(name, expected):
        data = raw[folder + name]
        require(sha256(data).hexdigest() == expected, name)
        return data

    read("qmp.jsonl", report["qmp_sha256"])
    for i in ("1", "2", "3"):
        read("probe-" + i + ".bin", report["probe_sha256"][i])
    decoder = FrameDecoder()
    frames = decoder.feed(read("serial.bin", report["serial_sha256"]))
    require(not (decoder.loss or decoder.corrupt or decoder.buffer)
            and len(frames) == report["transport"]["frames"], "incomplete UART")
    lines = [frame.strip() for frame in frames]
    require(lines.count(b"SMP_BOOT_OK a=4 b=15 c=0") == 1
            and any(b"SECURE_DEGRADED" in line for line in lines)
            and not any(b"V020_SIGNED_BUSINESS_READY" in line for line in lines), "boot boundary")
    reports = report["failure_observations"]["reports"]
    observations = {k: read(v["file"], v["sha256"]) for k, v in reports.items()}
    wait_key = "V020_SIGNED_STARTUP_WAIT_TRACE"
    wait = decode_startup_wait(observations[wait_key], reports[wait_key]["sha256"])["latest"]
    # The unsealed, non-dense startup buffer has a 20-word header. Only
    # examine its populated diagnostic prefix. No formal seal is inferred.
    trace = observations["V020_SIGNED_CPU_BUDGET_TRACE"]
    require(len(trace) == 266240 and trace[:16] == bytes(16), "unexpected trace format")
    slots = list(struct.iter_unpack("<8Q", trace[160:160 + 4096 * 64]))
    rows = [r for r in slots if any(r)]
    require(len(rows) >= 4 and rows == slots[:len(rows)], "noncontiguous trace")
    require(all(0 < r[5] < r[0] and r[5] // WINDOW == r[0] // WINDOW for r in rows)
            and all(a[0] <= b[0] and a[1] <= b[1] for a, b in zip(rows, rows[1:])),
            "PMU bracket or ordering")
    index = [i for i, r in enumerate(rows) if r[0] == wait["end_wall_ns"]]
    require(len(index) == 1 and index[0] >= 3, "wait end")
    i = index[0]
    start, arm, wake, end = rows[i-3:i+1]
    require(start[0] == wait["start_wall_ns"] and not any(r[2] for r in (arm, wake, end))
            and start[0] // WINDOW == arm[0] // WINDOW < wake[0] // WINDOW == end[0] // WINDOW
            and arm[1] - start[1] == wait["segments"][0]["cpu_ns"]
            and wake[1] - arm[1] == wait["segments"][1]["cpu_ns"]
            and end[1] - start[1] == wait["cpu_ns"], "independent wait measurements")
    if case == "periodic-off":
        # A crossing debit belongs to its ending window and is also tested
        # against the previous one. Never sum both sides as CPU consumption.
        previous = arm[0] // WINDOW
        require(rows[0][0] // WINDOW < previous and wait["gap_fault"] and i == len(rows) - 1,
                "incomplete previous window")
        old = sum(b[1] - a[1] for a, b in zip(rows[:i-2], rows[1:i-1])
                  if b[2] == 0 and (b[0] - 1) // WINDOW == previous)
        middle = wake[1] - arm[1]
        bound = old + middle
        require(old <= 2_000_000 < bound, "missing coordination refusal")
        message = f"V020_SIGNED_RESIDENT_COORD_OVERRUN a={wait['cpu_ns']} b={end[0]} c=1"
        detail = f"prior={old} crossing={middle} upper={bound} ns"
    else:
        last = rows[-1]
        used = last[1] - rows[-2][1]
        require(not wait["gap_fault"] and i < len(rows) - 1 and last[2] == 8_000_000
                and last[4] == 5 and used > last[2], "missing recovery overrun")
        message = f"V020_SIGNED_RESIDENT_OVERRUN a=0 b={used} c={last[2]}"
        detail = f"recovery={used} ns"
    require(lines.count(message.encode()) == 1, "UART disagreement")
    return f"{case} Guest FAIL, {detail}"


def main():
    require(sha256(ARCHIVE.read_bytes()).hexdigest() == DIGEST, "archive digest")
    with tarfile.open(ARCHIVE, "r:xz") as archive:
        raw = {m.name: archive.extractfile(m).read() for m in archive if m.isfile()}
    source, plan, producer = (json.loads(raw[name + ".json"]) for name in ("source", "plan", "producer"))
    require(source["head"] == SOURCE and not source["status"] and producer["status"] == "FAIL"
            and tuple(plan["cases"]) == CASES and plan["runs_per_case"] == 1
            and source["source_sha256"]["tools/verify_v0303_realtime_default.py"]
            == producer["judge_sha256"], "source or preregistration")
    for case in CASES:
        print(check_case(case, raw, producer))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Independent R1.2 SERIAL_V1 trace replay. QEMU never qualifies hardware."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path

if __package__:
    from . import verify_v0303_realtime as transport
else:
    import verify_v0303_realtime as transport

require = transport.require
STRICT_DRIVER = "kernel/src/arch/aarch64/production/strict_realtime.rs"
N = 10
LOW = N - 1
MS = 1_000_000
PERIOD = 1600 * MS
DEADLINE = 1300 * MS
PHASE = 14 * MS
JITTER = 80 * MS
LEASES = 12
Q = [35 * MS] * LOW + [250 * MS]
LEAD = [4 * MS] * LOW + [20 * MS]
WCET = [30 * MS] * LOW + [225 * MS]
COUNTS = [2] * LOW + [3]
TERMS = [120_000 + i * 10_000 for i in range(LOW)] + [22_000_000]
PROFILE = {
    "design_commit": "9277fc98139ba4196b86e775a112e63625ab9830",
    "scope": "SERIAL_V1 fixed CPU trial, no deployment qualification",
    "image": "aarch64-unknown-none-softfloat v0303-realtime-strict-selftest control_plane=off",
    "tasks": N, "period_ns": PERIOD, "deadline_ns": DEADLINE, "phase_ns": PHASE,
    "jitter_ns": JITTER, "leases": LEASES, "budget_ns": Q, "wcet_ns": WCET, "stop_lead_ns": LEAD,
    "releases": COUNTS, "terms": TERMS, "negative": "last job of lowest priority task",
    "stop_wall_ns": 30 * MS, "tail_per_lease_ns": MS, "dispatch_ns": MS,
    "blocking_ns": 5 * MS, "irq_and_maintenance_each_ns_per_100ms": MS,
    "counter_hz": 1_000_000_000,
}


def identity():
    files = transport.SOURCES + (
        "tools/verify_v0303_realtime.py",
        "crates/kernel-core/src/v0302/scheduling/realtime/strict.rs",
        "crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs",
        "crates/kernel-core/src/v0302/scheduling/realtime/strict/certificate.rs",
        "crates/kernel-core/src/v0302/scheduling/realtime/strict/production.rs",
        STRICT_DRIVER,
        "kernel/src/arch/aarch64/smp/realtime/strict.rs",
    )
    return dict(profile=PROFILE, formal_verdict=False, execution_source=STRICT_DRIVER,
                oracle_sha256=transport.digest(Path(__file__)),
                capture_sources_sha256={s: transport.digest(transport.ROOT / s) for s in files})


def bound(i):
    # All periods are equal and D+J<T. In a passing window each higher
    # priority task contributes exactly one envelope. Enumerate the possible
    # numbers of 100 ms overhead intervals rather than iterating the kernel RTA.
    base = 5 * MS + sum(q + 2 * MS * LEASES for q in Q[:i + 1])
    for count in range(1, DEADLINE // (100 * MS) + 1):
        w = base + 2 * MS * count
        if w <= count * 100 * MS:
            require(w + JITTER <= DEADLINE < PERIOD - JITTER, "unprovable profile")
            return w + JITTER
    raise ValueError("no response bound")


@dataclass
class Job:
    sequence: int
    nominal: int
    ready: int
    used: int = 0
    serial: int = 0


def check(rows):
    """Derive all arrivals, priorities, deadlines, counter charges and seals."""
    cursor = iter(rows)

    def take(name):
        row = next(cursor, None)
        require(row is not None and row[0] == name, f"expected {name}, got {row}")
        return row[1:]

    require(take("RT_STRICT") == (N, 2, 1), "expected ten-task cold OFF trial")
    require(take("RT_GATE") == (1, 1, 0), "missing evidence/overload rejection")
    anchor, period, phase = take("RT_BASE")
    require(period == PERIOD and phase == PHASE and 0 < anchor < 2**64 - 3 * PERIOD,
            "invalid cadence")
    bounds = [bound(i) for i in range(N)]
    for i in range(N):
        require(take("RT_BOUND") == (i, bounds[i], Q[i]), "incorrect response bound")

    arrivals = sorted((anchor + (0 if i == LOW else PHASE) + k * PERIOD, i, k + 1)
                      for i, count in enumerate(COUNTS) for k in range(count))
    active = {}
    completed = []
    previous_wall = previous_pmu = interrupted = events = 0
    injected = None
    while arrivals or active:
        if not active:
            require(arrivals, "missing next job")
            start, wake, end = take("RT_IDLE")
            require(previous_wall <= start < wake == arrivals[0][0] <= end, "false idle/release")
            previous_wall = end
            events += 1
        i, sequence, serial = take("RT_PICK")
        selected, alarm, reserved = take("RT_CLOCK")
        start, end, seal = take("RT_WALL")
        kind, before, after = take("RT_PMU")
        debit = take("RT_DEBIT")
        events += 1
        require(previous_wall <= selected <= start < end <= seal, "wall regression")
        require(previous_pmu <= before < after and after - before <= end - start,
                "invalid CPU interval")
        previous_wall, previous_pmu = seal, after
        while arrivals and arrivals[0][0] <= selected:
            nominal, index, number = arrivals.pop(0)
            require(index not in active and selected <= nominal + JITTER, "overlap or missed slot")
            active[index] = Job(number, nominal, selected)
        require(active and i == min(active), "wrong dispatch priority")
        job = active[i]
        job.serial += 1
        require(sequence == job.sequence and serial == job.serial <= LEASES, "stale ticket")
        require(reserved == Q[i] - job.used > 0, "credit reset")
        first = min([a.nominal + DEADLINE for a in active.values()] + [selected + reserved - LEAD[i]]
                    + [a[0] for a in arrivals[:1]])
        require(start < alarm == first and end <= alarm + PROFILE["stop_wall_ns"],
                "alarm/stop bound")
        job.used += after - before
        require(debit == (min(job.used, Q[i]), 0, max(0, Q[i] - job.used)), "F12 mismatch")
        if i == LOW and sequence == 3:
            require(not arrivals and len(active) == 1 and kind == 9 and serial == 1
                    and end >= alarm == selected + Q[i] - LEAD[i], "missing terminal budget IRQ")
            injected = job.used
            break
        require(job.used <= WCET[i] and seal <= job.nominal + bounds[i], "execution/response excess")
        if kind == 9:
            require(i == LOW and serial == 1 and end >= alarm == job.nominal + PHASE,
                    "wrong preemption")
            interrupted += 1
        else:
            require(kind == 8 and end <= selected + reserved - LEAD[i], "unexpected trap or budget stop")
            completed.append((i, active.pop(i), seal))
    require(len(completed) == 2 * N and interrupted > 0 and injected is not None,
            "incomplete preemption or job evidence")
    responses = []
    for i, job, seal in completed:
        value = i + (job.sequence - 1) * N + TERMS[i] * (TERMS[i] + 1) // 2
        require(take("RT_JOB") == (i + 1, job.sequence, value), "wrong output or job")
        require(take("RT_TIME") == (job.nominal, job.ready, seal), "wrong endpoint")
        responses.append(seal - job.nominal)
        require(take("RT_TOTAL") == (job.used, responses[-1], 0), "wrong totals")
    require(take("RT_ABORT") == (injected, 0, interrupted), "missing stop or truncated charge")
    require(take("RT_END") == (events, 2 * N, 0) and next(cursor, None) is None,
            "unclosed set or surplus frames")
    tail = max(0, injected - Q[LOW])
    require(tail <= PROFILE["tail_per_lease_ns"], "injected CPU stop exceeded the lease tail")
    return dict(formal_verdict=False, hardware_qualified=False, completed=len(completed),
                preemptions=interrupted, response_ns=responses, conditional_bounds_ns=bounds,
                injected_stop_cpu_ns=injected, injected_tail_ns=tail,
                injected_tail_exceeded=tail > PROFILE["tail_per_lease_ns"])


def replay(path):
    return transport.replay(path, identity_fn=identity, check_fn=check)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--elf", type=Path)
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--qemu-source", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.replay:
        result = replay(args.replay)
    elif args.output and args.qemu_source:
        result = transport.capture(args.elf.resolve(), args.qemu_source.resolve(), args.output,
                                   identity_fn=identity, check_fn=check, terminal=b"RT_END ")
    else:
        parser.error("--elf requires --qemu-source and a fresh --output directory")
    print(json.dumps(result, sort_keys=True))

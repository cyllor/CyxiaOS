#!/usr/bin/env python3
"""Replay the bounded R1.2 fork/join trial. No strict or hardware verdict."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time

if __package__:
    from .transport import FrameDecoder
else:
    from transport import FrameDecoder

MAX_BYTES = 64 * 1024
PERIOD = 500_000_000
NODE_Q = 100_000_000
TERMS = 8_000_000
Q = 3 * NODE_Q
ROOT = Path(__file__).resolve().parents[1]
PROFILE = {
    "design_commit": "9277fc98139ba4196b86e775a112e63625ab9830",
    "scope": "RT_SOFT closed EL0 selftest",
    "image": "aarch64-unknown-none-softfloat v0303-realtime-selftest control_plane=off",
    "grant_1": {"model": "PARALLEL_DAG_V1", "width": 2, "cpu": [0, 1, 0],
                "predecessors": [0, 0, 3], "node_q_ns": [NODE_Q] * 3},
    "grant_2": {"model": "SERIAL_V1", "width": 1, "cpu": [0],
                "predecessors": [0], "node_q_ns": [Q]},
    "period_ns": PERIOD, "deadline_ns": PERIOD, "jitter_ns": 100_000_000,
    "supply_ns": [0, PERIOD], "max_leases": 64, "tail_ns": 1_000_000,
    "stop_reserve_ns": 64_000_000, "quantum_ns": 4_000_000,
    "counter_hz": 1_000_000_000, "terms": TERMS,
}
TRIAL_SOURCE = "kernel/src/arch/aarch64/smp/realtime/trial.rs"
REALTIME_ENTRY = "kernel/src/arch/aarch64/smp/realtime.rs"
SOURCES = (
    "Cargo.lock", "crates/kernel-core/Cargo.toml", "kernel/Cargo.toml",
    "crates/kernel-core/src/v0302/budget.rs", "crates/kernel-core/src/v0302/budget/realtime.rs",
    "crates/kernel-core/src/v0302/scheduling.rs", "crates/kernel-core/src/v0302/scheduling/realtime.rs",
    "crates/kernel-core/src/v0302/scheduling/realtime/contract.rs",
    "crates/kernel-core/src/v0302/time.rs", "crates/kernel-core/src/v0302/topology.rs",
    "crates/arch-aarch64/src/timer.rs", "kernel/src/arch/aarch64/smp.rs",
    "kernel/src/composition/aarch64.rs", "kernel/src/main.rs", "kernel/build.rs",
    REALTIME_ENTRY, TRIAL_SOURCE, "kernel/src/arch/aarch64/smp_user.S",
    "tools/transport.py", "tools/verify_qemu_attestation.py", "tools/qemu/cyxia-per-vcpu-pmu.patch",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def decode(raw):
    require(len(raw) <= MAX_BYTES, "oversize UART")
    decoder = FrameDecoder()
    frames = decoder.feed(raw)
    require(not (decoder.buffer or decoder.loss or decoder.corrupt), "damaged UART")
    boot = b"SMP_BOOT_OK a=4 b=15 c=0\n"
    require(frames.count(boot) == 1, "missing or duplicate SMP boot")
    start = frames.index(boot) + 1
    require(not any(b"RT_" in f or b"PANIC" in f or b"FAIL" in f for f in frames[:start]),
            "invalid boot prefix")
    rows = []
    for frame in frames[start:]:
        match = re.fullmatch(rb"(RT_[A-Z]+) a=(\d{1,20}) b=(\d{1,20}) c=(\d{1,20})\n", frame)
        require(match is not None, "unexpected frame")
        name, *fields = match.groups()
        values = tuple(map(int, fields))
        require(max(values) < 2**64, "field overflow")
        rows.append((name.decode(), *values))
    return rows


def check(rows):
    """Rebuild three jobs in dispatch order, independently of guest totals."""
    cursor = iter(rows)

    def take(label):
        row = next(cursor, None)
        require(row is not None and row[0] == label, f"expected {label}, got {row}")
        return row[1:]

    require(take("RT_PROFILE") == (1, TERMS, Q), "expected the cold OFF graph")
    previous = [0, 0]
    last_wall = 0
    overlap = 0
    cpu_ns = []
    cpu0_aux_ns = []
    response_ns = {}
    preemptions = [0, 0, 0, 0]
    for job in (1, 2, 3):
        began, wake, irq = take("RT_WAKE")
        nominal, ready, deadline = take("RT_RELEASE")
        require(last_wall <= began < nominal <= wake <= ready <= nominal + 100_000_000
                and irq == 9 and deadline == nominal + PERIOD, "release/IRQ/deadline mismatch")
        prefix = job << 16
        cap = NODE_Q
        if job == 1:
            anchor = nominal
            serial = 0
            active = [0, 1]
        elif job == 2:
            require(nominal == anchor + PERIOD, "phase drift")
            require(take("RT_FENCE") == (1, 2, NODE_Q), "incomplete stop set or early return")
            closing, remote, held_at_close = take("RT_CLOSE")
            require(ready <= closing and remote == (prefix | 2) and held_at_close == 2 * NODE_Q,
                    "incorrect close snapshot")
            serial = 1  # first ticket cancelled with non-entry proof
            active = [1]
        else:
            prefix = (1 << 32) | (1 << 16)  # second grant, first release
            cap = Q
            serial = 0
            active = [0]
        spent = [0, 0, 0]
        prior_cpu0 = previous[0]
        first_cpu0 = None
        last_wall = ready
        while active:
            resume = []
            running = []
            held = sum(cap - spent[i] for i in active)
            for i in active:
                serial += 1
                key, node, reserved = take("RT_LEASE")
                cpu, start, end = take("RT_WALL")
                kind, before, after = take("RT_PMU")
                require(serial <= 64 and key == (prefix | serial) and i == node
                        and cpu == (0, 1, 0)[i], "stale or misrouted lease")
                require(last_wall <= start < end <= deadline, "invalid execution window")
                require(previous[cpu] <= before < after and kind in (8, 9), "invalid CPU sample")
                if cpu == 0 and first_cpu0 is None:
                    first_cpu0 = before
                previous[cpu] = after
                actual = after - before
                require(0 < actual <= min(end - start, reserved) and reserved == cap - spent[i],
                        "invalid CPU debit or refreshed reservation")
                spent[i] += actual
                held -= reserved
                require(take("RT_BALANCE") == (sum(spent), held, Q - held - sum(spent)),
                        "settled + outstanding + free differs from parent grant")
                running.append((start, end, actual))
                if job == 2:
                    require(kind == 9, "expected timer stop")
                elif kind == 9:
                    preemptions[3 if job == 3 else i] += 1
                    resume.append(i)

            last_wall = max(end for _, end, _ in running)
            if len(running) == 2:
                # Even if the two PMU intervals had all possible gaps, this
                # much execution did not fit serially inside their wall span.
                span = last_wall - min(start for start, _, _ in running)
                overlap = max(overlap, sum(cost for _, _, cost in running) - span)
            if job == 1 and not resume and active != [2]:
                resume = [2]
            active = resume

        base, finish, sealed = take("RT_SEAL")
        require(last_wall <= sealed <= deadline, "publication or stop outside deadline")
        require(prior_cpu0 <= base < finish and finish - base <= sealed - wake
                and (first_cpu0 is None or base <= first_cpu0)
                and previous[0] <= finish, "invalid owner interval")
        previous[0] = finish
        cpu0_aux_ns.append(finish - base - spent[0] - spent[2])
        last_wall = sealed
        cpu_ns.append(sum(spent))
        if job == 1:
            response_ns["dag"] = last_wall - nominal
            require(take("RT_JOIN") == (TERMS * (TERMS + 1) + 1, sum(spent), 0),
                    "wrong join or missing charge")
            require(overlap > 0 and all(preemptions[:2]), "missing concurrent CPU or IRQ evidence")
        elif job == 2:
            require(take("RT_STOP") == (sum(spent), 0, 0), "undischarged stop set")
            require(closing <= sealed, "stop acknowledgement before close")
            stop_ns = sealed - closing
        else:
            response_ns["serial"] = last_wall - nominal
            require(take("RT_SERIAL") == (TERMS * (TERMS + 1) + 1, sum(spent), 0)
                    and preemptions[3], "invalid serial control")
    require(next(cursor, None) is None, "extra event after serial control")
    return dict(cpu_ns=cpu_ns, response_ns=response_ns, preemptions=preemptions,
                cpu0_aux_ns=cpu0_aux_ns, stop_ns=stop_ns, overlap_lower_ns=overlap,
                released=3, completed=2, stopped=1, formal_verdict=False)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity():
    return dict(profile=PROFILE, formal_verdict=False, execution_source=TRIAL_SOURCE,
                oracle_sha256=digest(Path(__file__)),
                capture_sources_sha256={s: digest(ROOT / s) for s in SOURCES})


def replay(path, *, identity_fn=identity, check_fn=check):
    """Directory replay checks local provenance as well as the framed UART.

    Offline replay never grants a runtime verdict or runs a recorded command.
    """
    directory = path.is_dir()
    uart = path / "uart.bin" if directory else path
    with uart.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    result = check_fn(decode(raw))
    if directory:
        inputs = (path / "inputs.json").read_bytes()
        evidence = json.loads(inputs)
        require(isinstance(evidence, dict), "invalid trial identity")
        sources = evidence.get("capture_sources_sha256")
        if isinstance(sources, dict) and REALTIME_ENTRY in sources and TRIAL_SOURCE not in sources:
            raise ValueError("archived trial layout requires its matching checkout for directory replay")
        require(all(evidence.get(k) == v for k, v in identity_fn().items())
                and evidence.get("qemu_pmu_patch_attested") is True, "different trial identity")
        recorded = json.loads((path / "result.json").read_bytes())
        expected = dict(result, evidence_kind="QEMU_NATIVE",
                        uart_sha256=hashlib.sha256(raw).hexdigest(),
                        inputs_sha256=hashlib.sha256(inputs).hexdigest())
        require(json.dumps(recorded, sort_keys=True) == json.dumps(expected, sort_keys=True),
                "result does not match trace and inputs")
    return result


def capture(elf, source, output, *, identity_fn=identity, check_fn=check, terminal=b"RT_SERIAL "):
    from verify_qemu_attestation import attest_qemu

    binary = source / "build/qemu-system-aarch64"
    evidence = attest_qemu(binary, source)
    require(evidence["qemu_pmu_patch_attested"], "requires the translated-execution PMU patch")
    args = [str(binary), "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
            "-cpu", "cortex-a53", "-smp", "4", "-m", "256M", "-accel", "tcg,thread=multi",
            "-display", "none", "-monitor", "none", "-nic", "none", "-serial", "stdio",
            "-kernel", str(elf), "-no-reboot"]
    output.mkdir(parents=True, exist_ok=False)
    head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True)
    evidence.update(argv=args, elf_sha256=digest(elf), worktree_base=head.strip(), **identity_fn())
    (output / "inputs.json").write_text(json.dumps(evidence, indent=2) + "\n")
    uart = output / "uart.bin"
    decoder = FrameDecoder()
    with (output / "qemu.log").open("wb") as err, uart.open("wb") as log:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err) as proc:
            try:
                until = time.monotonic() + 12
                while time.monotonic() < until:
                    if not select.select([proc.stdout], [], [], 0.1)[0]:
                        continue
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    log.write(chunk)
                    require(log.tell() <= MAX_BYTES, "oversize UART")
                    if any(f.startswith((terminal, b"PANIC")) for f in decoder.feed(chunk)):
                        break
                else:
                    raise TimeoutError("guest deadline without terminal trace")
            finally:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
    require(digest(elf) == evidence["elf_sha256"], "ELF changed during run")
    result = check_fn(decode(uart.read_bytes()))
    result.update(evidence_kind="QEMU_NATIVE", uart_sha256=digest(uart),
                  inputs_sha256=digest(output / "inputs.json"))
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    replay(output, identity_fn=identity_fn, check_fn=check_fn)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--elf", type=Path)
    mode.add_argument("--replay", type=Path, help="capture directory or raw UART (semantics only)")
    parser.add_argument("--qemu-source", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.replay:
        result = replay(args.replay)
    elif args.output and args.qemu_source:
        result = capture(args.elf.resolve(), args.qemu_source.resolve(), args.output)
    else:
        parser.error("--elf requires --qemu-source and a fresh --output directory")
    print(json.dumps(result, sort_keys=True))

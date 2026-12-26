#!/usr/bin/env python3
"""Independent AArch64 signed-root observations for CPU0 RT_SOFT and migration.

Each workload has a fresh disposable public-test-key catalog, cold boot and
capture. The existing selector-2 RT suite keeps its own plan and verdict.
Only four-vCPU QEMU integration is in scope. A failed topology check leaves
the guest observations available but cannot produce a passing result.
"""

import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

if __package__:
    from . import qemu_darwin_threads
    from . import verify_v0303_realtime_default as rt
    from .elf64 import require
else:
    import qemu_darwin_threads
    import verify_v0303_realtime_default as rt
    from elf64 import require


CASES = ("cpu0-rt", "migration")
ROOTS = ("0", "1", "2", "3")
PROGRESS_SYMBOL = "V0303_SIGNED_POOL_PROGRESS"
TRANSFER_SYMBOL = "V040_SIGNED_POOL_TRANSFERS"
ROW = struct.Struct("<8Q")
TRANSFER = struct.Struct("<10Q")
PAIRS = tuple((a, b) for a in range(4) for b in range(4) if a != b)
PERIOD, PHASE, DEADLINE, BUDGET = 2_000_000_000, 1_000_000_000, 1_800_000_000, 30_000_000
TERMS = 16_384
SUM = TERMS * (TERMS + 1) // 2
RT_POLICY = {"selector": 0, "phase_ns": PHASE, "period_ns": PERIOD,
             "deadline_ns": DEADLINE, "budget_ns": BUDGET, "priority": rt.ANCHOR_PRIORITY}


def plan(cases, *, domain_budget_trial=False):
    if domain_budget_trial:
        require(tuple(cases) == ("migration",), "domain trial only supports mobile GENERAL roots")
    return {"kind": "SIGNED_DOMAIN_BUDGET_TRIAL" if domain_budget_trial else "SIGNED_CPU_POOL",
            "cases": list(cases), "runs_per_case": 1,
            "control_plane": "off", "profile": "REF-A53-QEMU-4", "terms": TERMS,
            "cpu0_rt": {"manifest_version": 2, "minimum_jobs": rt.MINIMUM_JOBS, **RT_POLICY},
            "migration": {"snapshots": 2, "roots": 4, "required_cpu_mask_per_root": 15,
                          "requires_bidirectional_cpu0": True, "directed_pairs": len(PAIRS)},
            "timeout_seconds": rt.TIMEOUT_SECONDS, "hardware_qualification": False,
            "formal_verdict": False}


def sign_policy(catalog, package_digest):
    from v0303_realtime_catalog import write_fixture
    return write_fixture(catalog, [{**RT_POLICY, "package_digest": package_digest}], version=2)


def compile_workload(rustc, output, case):
    if case == "cpu0-rt":
        return rt.compile_periodic_business(rustc, output, TERMS, PERIOD)
    require(case == "migration", "unknown CPU pool workload")
    # Check scalar and vector state, FP controls and flags across Yield.
    # Word 3 counts verified returns. A duplicate entry or a stale context
    # leaves a sticky error word before trapping.
    source = f'''#![no_std]
core::arch::global_asm!(r#"
.section .text
.arch_extension fp
.arch_extension simd
.global _start
_start:
    sub sp, sp, #64
    mov x19, sp
    ldr x20, ={rt.PROBE_MAGIC}
    str x20, [x19]
    mov x21, #0
    stp x21, x21, [x19, #8]
    str x21, [x19, #24]
    ldr x22, ={TERMS}
    str x22, [x19, #32]
    stp x21, x21, [x19, #40]
    str x21, [x19, #56]
    add x25, x19, #48
    mov x26, #1
1:
    ldaxr x27, [x25]
    cbnz x27, 3f
    stxr w28, x26, [x25]
    cbnz w28, 1b
    ldr x27, [x19, #8]
    cmp x21, x27
    b.ne 3f
    mov x23, #0
    mov x24, #1
2:
    add x23, x23, x24
    str x24, [x19, #40]
    add x24, x24, #1
    cmp x24, x22
    b.ls 2b
    str x23, [x19, #16]
    add x21, x21, #1
    str x21, [x19, #8]
    stlr xzr, [x25]
    mov v0.d[0], x21
    mvn x27, x21
    mov v31.d[1], x27
    and x27, x21, #3
    lsl x27, x27, #22
    msr fpcr, x27
    and x27, x21, #31
    msr fpsr, x27
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x8, #2
    svc #0
    mov x27, v0.d[0]
    cmp x27, x21
    b.ne 3f
    mov x27, v31.d[1]
    mvn x27, x27
    cmp x27, x21
    b.ne 3f
    mrs x27, fpcr
    and x28, x21, #3
    cmp x27, x28, lsl #22
    b.ne 3f
    mrs x27, fpsr
    and x28, x21, #31
    cmp x27, x28
    b.ne 3f
    str x21, [x19, #24]
    b 1b
3:
    str x26, [x19, #56]
    brk #1
.ltorg
"#);
'''
    return rt.assemble_business(rustc, output, source)


def probe_locations(kernel, case):
    locations = rt.root_probe_locations(kernel)
    if case == "migration":
        raw = kernel.read_bytes()
        loads = [item for item in rt.decode_elf(raw)["segments"] if item["type"] == 1]
        record = rt.symbol(raw, PROGRESS_SYMBOL, loads)
        require(record["size"] == len(ROOTS) * ROW.size and record["pa"] % 8 == 0,
                "invalid stopped scheduler witness extent")
        locations["progress"] = {"pa": record["pa"], "size": record["size"]}
        record = rt.symbol(raw, TRANSFER_SYMBOL, loads)
        require(record["size"] == len(PAIRS) * TRANSFER.size and record["pa"] % 8 == 0,
                "invalid settled CPU transfer extent")
        locations["transfers"] = {"pa": record["pa"], "size": record["size"]}
    intervals = sorted((loc["pa"], loc["pa"] + loc["size"]) for loc in locations.values())
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])),
            "probe addresses overlap")
    return locations


def computation(raw, migration):
    require(len(raw) == ROW.size, "truncated EL0 probe")
    magic, count, total, wake, terms, iteration, owner, error = ROW.unpack(raw)
    require((magic, terms, total) == (rt.PROBE_MAGIC, TERMS, SUM)
            and count > 0 and 0 < iteration <= TERMS and error == 0,
            "EL0 computation, saved context or reentry check failed")
    if migration:
        require(0 < wake <= count <= wake + 1 and owner in (0, 1),
                "invalid GENERAL probe lock or missing FP/SIMD return")
        return {"completed": count, "sum": total, "context_returns": wake,
                "iteration": iteration, "inside_checksum": bool(owner)}
    else:
        require(wake > 0 and owner == 0, "invalid periodic sleep evidence")
    return {"completed": count, "sum": total, "wake_ns": wake, "iteration": iteration,
            "inside_checksum": bool(owner)}


def check_rt(events, snapshot):
    """Replay all CPU0 releases without resynchronisation or lost events."""
    records = [row for row in events if row[0].startswith("RT_")]
    require(len(records) >= 3 and records[0] == ("RT_ADMIT", 0, 0x104, PERIOD)
            and records[1] == ("RT_LIMIT", 0, BUDGET, DEADLINE)
            and records[2][:2] == ("RT_ANCHOR", 0) and records[2][2] >= PHASE
            and records[2][3] == rt.ANCHOR_PRIORITY, "wrong CPU0 RT admission, limit or anchor")
    release = records[2][2]
    jobs = []
    current = None
    for label, slot, b, c in records[3:]:
        require(slot == 0, "unexpected RT owner")
        if label == "RT_RELEASE":
            require(current is None and b == release and c == release + DEADLINE,
                    "overlapping, skipped or rephased RT release")
            current = {"release": release, "deadline": c, "slices": 0, "cpu": 0}
        elif label == "RT_SETTLE":
            require(current is not None and 0 < b <= rt.NATIVE_TURN_NS
                    and c == current["cpu"] + b and c <= BUDGET,
                    "CPU0 RT debit differs from actual bounded execution")
            current.update(cpu=c, slices=current["slices"] + 1)
        elif label == "RT_COMPLETE":
            require(current is not None and current["slices"] > 0
                    and release + current["cpu"] <= b <= current["deadline"]
                    and c == release + PERIOD, "missing CPU0 settlement or late completion")
            jobs.append({**current, "completed_at_ns": b, "next_release_ns": c})
            release, current = c, None
        else:
            raise ValueError("unexpected or terminal CPU0 RT event " + label)
    require(current is None and len(jobs) >= rt.MINIMUM_JOBS, "incomplete CPU0 periodic trace")
    probes = {slot: computation(snapshot[slot], False) for slot in ROOTS}
    require(probes["0"]["completed"] >= len(jobs) and probes["0"]["wake_ns"] >= release,
            "CPU0 stack does not cover its completed jobs")
    return {"jobs": jobs, "completed_jobs": len(jobs), "probes": probes}


def pool_rows(raw, epoch):
    require(len(raw) == len(ROOTS) * ROW.size, "incomplete pool progress")
    result = []
    for turns, cpu_ns, mask, last, moves, seq, generation, errors in ROW.iter_unpack(raw):
        require(0 < turns <= seq and cpu_ns > 0 and generation == epoch and errors == 0,
                "missing CPU charge, stale generation or migration error")
        require(0 < mask <= 15 and last < 4 and mask & (1 << last)
                and mask.bit_count() - 1 <= moves < turns,
                "inconsistent physical CPU history")
        result.append({"turns": turns, "cpu_ns": cpu_ns, "cpu_mask": mask,
                       "last_cpu": last, "migrations": moves, "sequence": seq,
                       "generation": generation})
    require(len({row["sequence"] for row in result}) == len(ROOTS),
            "different roots claimed one dispatch")
    return result


def direct_transfers(snapshots, first, last, epoch):
    """Read only committed rows. A stop may interrupt an unpublished writer."""
    require(all(len(item["transfers"]) == len(PAIRS) * TRANSFER.size for item in snapshots),
            "truncated directed transfers")
    before, after = (TRANSFER.iter_unpack(item["transfers"]) for item in snapshots)
    result, incarnations, sources, destinations = [], {}, set(), set()
    counts = [0] * len(ROOTS)
    for pair, previous, record in zip(PAIRS, before, after):
        gen, root, src, dst, src_gen, dst_gen, old_seq, seq, cost, reserved = record
        require(gen == epoch and (src, dst) == pair and root < len(ROOTS),
                "missing direct transfer or wrong boot")
        for cpu, stamp in ((src, src_gen), (dst, dst_gen)):
            require(0 < stamp <= len(ROOTS) and incarnations.setdefault(cpu, stamp) == stamp,
                    "stale CPU incarnation")
        require(0 < old_seq < seq <= last[root]["sequence"] and old_seq not in sources
                and (seq != last[root]["sequence"] or dst == last[root]["last_cpu"])
                and seq not in destinations and 0 < cost <= reserved <= rt.NATIVE_TURN_NS
                and cost <= last[root]["cpu_ns"], "invalid source or target dispatch")
        sources.add(old_seq)
        destinations.add(seq)
        counts[root] += 1
        require(counts[root] <= last[root]["migrations"], "more direct moves than exchanges")
        if previous[0]:
            mask = (1 << src) | (1 << dst)
            require(record == previous and seq <= first[root]["sequence"]
                    and first[root]["cpu_mask"] & mask == mask,
                    "committed transfer changed or preceded its dispatch")
        result.append({"generation": gen, "root": root, "source": src, "target": dst,
                       "source_incarnation": src_gen, "target_incarnation": dst_gen,
                       "source_sequence": old_seq, "target_sequence": seq,
                       "cpu_ns": cost, "reserved_ns": reserved})
    require(len(set(incarnations.values())) == len(ROOTS), "aliased CPU incarnations")
    return result


def check_migration(snapshots, epoch):
    first, last = (pool_rows(snapshot["progress"], epoch) for snapshot in snapshots)
    for slot, (before, after) in enumerate(zip(first, last)):
        for row, snapshot in zip((before, after), snapshots):
            row["probe"] = computation(snapshot[str(slot)], True)
            # A final in-flight Yield may already have updated the EL0
            # counter, but the stopped owner cannot have two unsettled turns.
            require(row["probe"]["completed"] <= row["turns"] + 1, "duplicate EL0 execution")
        require(all(after[key] > before[key] for key in ("turns", "cpu_ns", "sequence"))
                and after["probe"]["completed"] > before["probe"]["completed"]
                and after["probe"]["context_returns"] > before["probe"]["context_returns"]
                and after["cpu_mask"] & before["cpu_mask"] == before["cpu_mask"]
                and after["migrations"] >= before["migrations"],
                "a GENERAL root stopped progressing or lost execution history")
        if after["last_cpu"] != before["last_cpu"] or after["cpu_mask"] != before["cpu_mask"]:
            require(after["migrations"] > before["migrations"], "missing migration counter")
    require(all(row["cpu_mask"] == 15 for row in last),
            "every logical root must settle on CPU0 and all three peers")
    require(any(end["migrations"] > start["migrations"] for start, end in zip(first, last)),
            "no migration between stopped samples")
    return {"initial": first, "roots": last,
            "transfers": direct_transfers(snapshots, first, last, epoch)}


def check_guest(case, events, snapshots):
    require(case in CASES, "unknown CPU pool case")
    require(all(isinstance(row, tuple) and len(row) == 4 and isinstance(row[0], str)
                and row[0] in rt.BOOT_LABELS | rt.RT_LABELS
                and all(type(cell) is int and 0 <= cell < 1 << 64 for cell in row[1:])
                for row in events), "invalid UART event")
    migration = case == "migration"
    keys = set(ROOTS) | ({"progress", "transfers"} if migration else set())
    require(len(snapshots) == (2 if migration else 1)
            and all(set(item) == keys for item in snapshots), "missing stopped guest evidence")

    def rows(name):
        return [row[1:] for row in events if row[0] == name]

    control = rows("CYXIA_CONTROL_PLANE")
    require(rows("SMP_BOOT_OK") == [(4, 15, 0)] and len(control) == 1 and control[0][:2] == (0, 0)
            and control[0][2] > 0 and not rows("V020_SIGNED_CONTROL_READY")
            and rows("V020_SIGNED_BUSINESS_READY") == [(control[0][2], 14, 0)],
            "expected four-CPU signed cold OFF boot")
    local = rows("V0303_CPU0_GENERAL_PROGRESS")
    other = rows("V0303_CPU0_RT_PROGRESS")
    if not migration:
        local, other = other, local
    require(local and not other and all(a > 0 and (b, c) == (3, 0) for a, b, c in local)
            and all(a <= b for a, b in zip(local, local[1:])), "wrong CPU0 class or progress")
    start = 0 if migration else next((i for i, row in enumerate(events) if row[0] == "RT_ANCHOR"),
                                     len(events))
    progress = [row[1:] for row in events[start:] if row[0] == "V020_SIGNED_BUSINESS_PROGRESS"]
    require(len(progress) >= 3 and all(a < b for a, b in zip(progress[0], progress[-1]))
            and all(all(a <= b for a, b in zip(left, right))
                    for left, right in zip(progress, progress[1:])), "missing GENERAL progress")
    if migration:
        require(not any(row[0].startswith("RT_") for row in events), "RT admission in GENERAL boot")
        return check_migration(snapshots, control[0][2])
    return check_rt(events, snapshots[0])


def periodic_boundary(events):
    trace = [row[0] for row in events if row[0].startswith("RT_")]
    if any(label in trace for label in ("RT_TAIL", "RT_STOP", "RT_TRACE_LOST", "RT_MISSED")):
        return True
    return (trace.count("RT_COMPLETE") >= rt.MINIMUM_JOBS and trace[-1] == "RT_COMPLETE"
            and sum(row[0] == "V020_SIGNED_BUSINESS_PROGRESS" for row in events) >= 3)


def migration_ready(raw, first, transfers):
    """An active read can request a stop but cannot replace a stopped sample."""
    require(len(raw) == ROW.size * len(ROOTS), "short active progress read")
    rows = list(ROW.iter_unpack(raw))
    if any(row[7] for row in rows):
        return True
    if first is None:
        return all(row[0] >= 2 for row in rows)
    require(len(transfers) == len(PAIRS) * TRANSFER.size, "short active transfer read")
    return (all(move[0] for move in TRANSFER.iter_unpack(transfers))
            and all(row[2] == 15 for row in rows)
            and any(row[4] > before[4] for row, before in zip(rows, ROW.iter_unpack(first)))
            and all(row[0] >= before[0] + 2
                    for row, before in zip(rows, ROW.iter_unpack(first))))


def observe(qmp, directory, locations, case, deadline, *, sample_host=None):
    """Keep all framed bytes and stop the same guest within a single deadline."""
    from v0303_linux_process_fixture import freeze_complete_capture

    decoder = rt.FrameDecoder()
    events, snapshots = [], []

    def dump(key, name):
        path = directory / name
        location = locations[key]
        qmp.execute("pmemsave", {"val": location["pa"], "size": location["size"],
                                  "filename": str(path)})
        raw = path.read_bytes()
        require(len(raw) == location["size"], "short stopped guest readback")
        return raw

    def snapshot():
        return {key: dump(key, f"sample-{len(snapshots)}-{key}.bin") for key in locations}

    with (directory / "serial.bin").open("wb") as serial, \
            (directory / "serial.txt").open("wb") as decoded:

        def read_serial():
            if sample_host is not None:
                sample_host(serial.tell(), len(qmp.transcript))
            chunk = base64.b64decode(qmp.execute("ringbuf-read", {
                "device": "cyxlog", "size": 1048576, "format": "base64"}), validate=True)
            serial.write(chunk)
            require(serial.tell() <= 8 * 1024 * 1024, "UART capture limit")
            for payload in decoder.feed(chunk):
                decoded.write(payload + b"\n")
                row = rt.payload_row(payload)
                if row is not None:
                    events.append(row)
            require(not decoder.loss and not decoder.corrupt, "lost or corrupt UART evidence")

        sampled = 0
        while time.monotonic() < deadline:
            read_serial()
            if case == "cpu0-rt":
                ready = periodic_boundary(events)
            else:
                reports = sum(row[0] == "V020_SIGNED_BUSINESS_PROGRESS" for row in events)
                ready = False
                if reports >= max(3, sampled + 1):
                    sampled = reports
                    ready = migration_ready(dump("progress", "active-progress.bin"),
                                            snapshots[0]["progress"] if snapshots else None,
                                            dump("transfers", "active-transfers.bin")
                                            if snapshots else None)
            if ready:
                sample = freeze_complete_capture(qmp, read_serial, decoder, snapshot, deadline,
                                                 running_serial_read=read_serial)
                if case == "cpu0-rt":
                    # A new RELEASE can arrive between readiness and stop.
                    if periodic_boundary(events):
                        return [sample]
                else:
                    snapshots.append(sample)
                    if len(snapshots) == 2:
                        return snapshots
                qmp.execute("cont")
            time.sleep(0.05)
        raise TimeoutError(f"{case} did not produce the required complete samples")


def deadline_context(serial):
    """Locate a deadline in the intact UART prefix even if the final frame is partial."""
    decoder = rt.FrameDecoder()
    ready = refused = False
    reads = []
    for offset in range(0, len(serial), 1 << 20):
        payloads = decoder.feed(serial[offset:offset + (1 << 20)])
        if decoder.loss or decoder.corrupt:
            return None
        for payload in payloads:
            row = rt.ROW.fullmatch(payload)
            if not row:
                continue
            name = row[1].decode("ascii")
            a, b, c = (int(row[i]) for i in (2, 3, 4))
            if name == "V020_SIGNED_BUSINESS_READY":
                ready = True
            elif name == "V020_SEC_D_BOOT_RECONCILE_REFUSED":
                refused = True
            elif name == "V020_SEC_D_BLOCK_RECOVERY_OP" and b == 1:
                reads.append(c)
            elif name == "V020_SIGNED_RESIDENT_DEADLINE" and b > c:
                phase = ("after-business-ready" if ready else
                         "startup-media-reconcile" if refused and reads else "unknown")
                return {"authoritative": False, "phase": phase, "reported_actor": a,
                        "ended_ns": b, "deadline_ns": c, "late_ns": b - c,
                        "retained_reads": reads, "frames": decoder.frames,
                        "trailing_bytes": len(decoder.buffer)}
    return None


def budget_location(kernel):
    raw = kernel.read_bytes()
    loads = [item for item in rt.decode_elf(raw)["segments"] if item["type"] == 1]
    loc = rt.symbol(raw, "V020_SIGNED_CPU_BUDGET_TRACE", loads)
    require(0 < loc["size"] <= 1 << 20 and loc["size"] % 8 == 0, "invalid startup trace extent")
    return {"pa": loc["pa"], "size": loc["size"]}


def stopped_inventory(transcript, serial, events, locations, case, *, darwin=None):
    """Bind receipts to real, distinct stops and UART to the QMP ring reads.

    The production topology checker authenticates the ordered request/reply
    IDs and the final stopped CPU inventory. Check the intervening reads too.
    """
    if darwin is None:
        topology = rt.reference_topology(transcript, events)
    else:
        require(case == "migration", "Darwin diagnostic only supports migration")
        cpus = rt.stopped_reference_cpus(transcript)
        tids = qemu_darwin_threads.verify(cpus, darwin)
        topology = rt.reference_roster(cpus, events)
    groups = [{f"sample-{index}-{name}.bin": loc for name, loc in locations.items()}
              for index in range(2 if case == "migration" else 1)]
    seen = {}
    data = bytearray()
    stopped, stop_id = False, 0
    command = None
    for row in transcript:
        msg = row["message"]
        if row["direction"] == "send":
            command = msg["execute"]
            if command == "pmemsave":
                args = msg["arguments"]
                name = Path(args["filename"]).name
                if name in ("active-progress.bin", "active-transfers.bin") and case == "migration":
                    continue
                loc = next((g[name] for g in groups if name in g), None)
                require(stopped and loc and args.get("val") == loc["pa"]
                        and args.get("size") == loc["size"], "snapshot was live or misaddressed")
                seen[name] = stop_id
        elif msg.get("event") in ("RESUME", "RESET"):
            stopped = False
        elif "return" in msg:
            if command == "stop":
                require(not stopped, "repeated stop without continued execution")
                stop_id += 1
                stopped = True
            elif command == "cont":
                stopped = False
            elif command == "ringbuf-read":
                data.extend(base64.b64decode(msg["return"], validate=True))
    require(data == serial, "QMP ring buffer and UART differ")
    previous = 0
    for group in groups:
        ids = {seen.get(name, 0) for name in group}
        require(len(ids) == 1 and min(ids) > previous, "missing or mixed stopped sample")
        previous = min(ids)
    require(previous == stop_id, "stale final sample")
    # The legacy inventory also reports its own CPU0 execution scope.
    # This producer judges execution separately from those roster fields.
    summary = {k: topology[k] for k in ("profile", "vcpu_indices", "online_mask", "boot_epoch")}
    if darwin is not None:
        summary["darwin_tcg_tids"] = tids
    return summary


def capture(qemu, source, kernel, fixture, directory, case, *, darwin_diagnostic=False):
    import v020_g1_genesis as genesis
    from qmp_stdio import PipeTransport
    from run_qemu import Qmp
    from v020_production_qemu import qemu_args, shutdown
    from verify_v13_storage_faults import copy_sparse
    from verify_smp import boot_ram_mib

    if darwin_diagnostic:
        require(sys.platform == "darwin" and case == "migration", "Darwin migration diagnostic only")
    directory.mkdir()
    locations = probe_locations(kernel, case)
    seed = fixture / "seed.raw"
    genesis.verify_image(seed, catalog=fixture / "catalog", public_key=fixture / "bootstrap-public.bin")
    disk = directory / "disposable.raw"
    copy_sparse(seed, disk)
    command = qemu_args(str(qemu), "", kernel, 0, scratch=disk, nic=False, rng=True, qmp_stdio=True)
    # QEMU 10.2.2 names per-thread comm only when debug-threads is enabled;
    # without it every /proc/<pid>/task/*/comm is the truncated process name.
    command += ["-name", "debug-threads=on"]
    command[command.index("-m") + 1] = str(boot_ram_mib(kernel.read_bytes())) + "M"
    command += ["-L", str(source / "pc-bios")]
    result = {"status": "FAIL", "case": case, "command": command, "probe_locations": locations,
              "kernel_sha256": rt.digest(kernel), "qemu_sha256": rt.digest(qemu),
              "guest_execution": False, "formal_verdict": False, "hardware_qualification": False}
    snapshots = None
    timeline = []
    if darwin_diagnostic:
        require(command[command.index("-accel") + 1] == "tcg,thread=multi", "expected MTTCG")
        result.update(darwin_diagnostic=True, linux_treatment="NOT_RUN")
        snapshots = []
        locations["startup-budget"] = budget_location(kernel)

    def sample_host(serial_offset, qmp_line):
        # Diagnostic host samples cannot be interpreted as guest CPU charges.
        entry = {"serial_offset": serial_offset, "qmp_line": qmp_line}
        try:
            entry.update(qemu_darwin_threads.snapshot(pid))
        except (OSError, ValueError) as error:
            entry.update(monotonic_ns=time.monotonic_ns(), error=str(error))
        timeline.append(entry)
    proc = qmp = transport = pid = None
    try:
        with (directory / "qemu-stderr.log").open("wb") as log:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=log, bufsize=0)
            pid = getattr(proc, "pid", None)
            result["qemu_popen_monotonic"] = time.monotonic()
        deadline = time.monotonic() + rt.TIMEOUT_SECONDS
        transport = PipeTransport(proc)
        qmp = Qmp(transport, deadline=deadline)
        require("QMP" in qmp.receive(deadline), "missing QMP greeting")
        if pid is not None and not darwin_diagnostic:
            result["qemu_thread_nice_after_greeting"] = rt.thread_nice_snapshot(pid)
        qmp.execute("qmp_capabilities")
        # From here on the vCPUs exist and the guest has been running; the
        # flag means the registered observation window was entered.
        result["guest_execution"] = True
        if darwin_diagnostic:
            snapshots.append(qemu_darwin_threads.snapshot(pid))
        elif pid is not None:
            result["qemu_capabilities_monotonic"] = time.monotonic()
            if not rt.renice_main_after_vcpu_ready(pid, result):
                raise rt.TreatmentInvalidFailure("main-only renice was not verified")
        options = {"sample_host": sample_host} if darwin_diagnostic else {}
        samples = observe(qmp, directory, locations, case, deadline, **options)
        if darwin_diagnostic:
            for sample in samples:
                sample.pop("startup-budget")
        qmp.execute("query-status")
        qmp.execute("query-cpus-fast")
        if darwin_diagnostic:
            snapshots.append(qemu_darwin_threads.snapshot(pid))
        serial = (directory / "serial.bin").read_bytes()
        events = rt.decode(serial)
        result["observations"] = check_guest(case, events, samples)
        result["topology"] = stopped_inventory(qmp.transcript, serial, events, locations, case,
                                               darwin=snapshots)
        result["status"] = "OBSERVED" if darwin_diagnostic else "PASS"
    except (OSError, RuntimeError, ValueError) as error:
        result["error"] = str(error)
        result["failure_class"] = rt.classify_failure(error)
        if qmp is not None and "observations" not in result:
            try:
                qmp.deadline = time.monotonic() + 5
                qmp.execute("stop")
                if darwin_diagnostic and len(snapshots) == 1:
                    try:
                        snapshots.append(qemu_darwin_threads.snapshot(pid))
                    except (OSError, ValueError) as diagnostic:
                        result["thread_error"] = str(diagnostic)
                for key, loc in locations.items():
                    if key == "startup-budget":  # captured by capture_failure_observations
                        continue
                    qmp.execute("pmemsave", {"val": loc["pa"], "size": loc["size"],
                                              "filename": str(directory / f"failure-{key}.bin")})
                result["diagnostics"] = rt.capture_failure_observations(qmp, kernel, directory)
            except (OSError, RuntimeError, ValueError) as diagnostic:
                result["diagnostic_error"] = str(diagnostic)
    finally:
        if qmp is not None:
            qmp.deadline = None
        if not darwin_diagnostic and pid is not None and proc is not None and proc.poll() is None:
            result["qemu_thread_nice_before_shutdown"] = rt.thread_nice_snapshot(pid)
        if proc is not None:
            shutdown(proc, qmp)
            result["qemu_exit"] = proc.returncode
        if transport is not None:
            transport.close()
        if darwin_diagnostic:
            rt.write_json(directory / "darwin-threads.json", snapshots)
            rt.write_json(directory / "host-timeline.json", timeline)
        if qmp is not None:
            (directory / "qmp.jsonl").write_text("".join(json.dumps(r) + "\n" for r in qmp.transcript))
        if result.get("qemu_exit") != 0:
            result["status"] = "FAIL"
            result.setdefault("error", "QEMU did not exit cleanly")
        if result["status"] == "FAIL" and (directory / "serial.bin").is_file():
            context = deadline_context((directory / "serial.bin").read_bytes())
            if context is not None:
                result["deadline_context"] = context
        result["sha256"] = {path.name: rt.digest(path) for path in sorted(directory.iterdir())
                            if path.is_file() and path != disk}
        rt.write_json(directory / "run.json", result)
    return result


def replay(work, *, darwin_diagnostic=False):
    """Recompute the result from UART, stopped QMP inventory and all root stacks."""
    directory = work / "capture"
    saved = json.loads((directory / "run.json").read_bytes())
    require(saved.get("darwin_diagnostic", False) is darwin_diagnostic,
            "CPU-pool replay mode differs from capture")
    case = saved["case"]
    require(case in CASES and saved["guest_execution"] and saved["qemu_exit"] == 0,
            "missing clean CPU-pool run")
    kernel = work / "kernel.elf"
    locations = probe_locations(kernel, case)
    if darwin_diagnostic and "startup-budget" in saved["probe_locations"]:
        locations["startup-budget"] = budget_location(kernel)
    require(saved["kernel_sha256"] == rt.digest(kernel) and saved["probe_locations"] == locations,
            "CPU-pool kernel or probe layout differs")

    def read(name):
        raw = (directory / name).read_bytes()
        require(sha256(raw).hexdigest() == saved["sha256"].get(name), "digest differs for " + name)
        return raw

    serial = read("serial.bin")
    events = rt.decode(serial)
    transcript = [json.loads(line) for line in read("qmp.jsonl").splitlines()]
    samples = [{key: read(f"sample-{index}-{key}.bin") for key in locations}
               for index in range(2 if case == "migration" else 1)]
    if "startup-budget" in locations:
        read("host-timeline.json")
        for sample in samples:
            require(len(sample.pop("startup-budget")) == locations["startup-budget"]["size"],
                    "partial startup trace")
    observations = check_guest(case, events, samples)
    snapshots = None
    if darwin_diagnostic:
        snapshots = json.loads(read("darwin-threads.json"))
        command = saved["command"]
        require(isinstance(snapshots, list) and saved.get("linux_treatment") == "NOT_RUN"
                and command[command.index("-accel") + 1:][:1] == ["tcg,thread=multi"]
                and command[command.index("-name") + 1:][:1] == ["debug-threads=on"],
                "missing diagnostic Darwin evidence")
    topology = stopped_inventory(transcript, serial, events, locations, case, darwin=snapshots)
    status = "OBSERVED" if darwin_diagnostic else "PASS"
    require(saved["status"] == status and saved["observations"] == observations
            and saved["topology"] == topology, "CPU-pool replay differs from capture")
    scope = {"darwin_diagnostic": True, "linux_treatment": "NOT_RUN"} if darwin_diagnostic else {}
    return {"status": status, "case": case, "observations": observations, "topology": topology, **scope,
            "formal_verdict": False, "hardware_qualification": False}


def run(args):
    cases = CASES if args.case == "all" else (args.case,)
    if args.domain_budget_trial:
        cases = ("migration",)
    selected = plan(cases, domain_budget_trial=args.domain_budget_trial)
    output = args.output.resolve()
    require(not output.is_relative_to(rt.ROOT), "evidence must be outside the source checkout")
    output.mkdir()
    inputs = rt.source_inputs()
    identity = {"head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=rt.ROOT, text=True).strip(),
                "status": subprocess.check_output(["git", "status", "--porcelain"], cwd=rt.ROOT, text=True),
                "source_sha256": inputs}
    rt.write_json(output / "source.json", identity)
    rt.write_json(output / "plan.json", selected)
    qemu, source = args.qemu.resolve(), args.qemu_source.resolve()
    result = {"status": "FAIL", "plan": selected, "cases": {}, "formal_verdict": False,
              "hardware_qualification": False, "judge_sha256": rt.digest(__file__)}
    try:
        result["qemu"] = rt.attest_production_qemu(qemu, source)
        for case in cases:
            require(rt.source_inputs() == inputs, "source changed before build")
            work = output / case
            work.mkdir()
            fixture = work / "fixture"
            prepared = rt.prepare_signed_fixture(fixture, args.rustc, case, "off", compile_workload,
                                                 sign_policy if case == "cpu0-rt" else None)
            kernel, built = rt.build_signed_fixture(work, fixture, args.cargo, args.rustc, "off",
                                                    realtime=case == "cpu0-rt",
                                                    domain_budget_trial=args.domain_budget_trial)
            services = {"cyxia_resident_net", "cyxia_file_owner_package", "cyxia_file_read_client"}
            require(all(("cyxia_mobile_roots" in built[stage]["cfgs"]) == (case == "migration")
                        and services.isdisjoint(built[stage]["cfgs"]) for stage in ("unsigned", "signed")),
                    "unexpected service, mobile-root or pinned-root build")
            require(all(rt.digest(fixture / "catalog" / name) == value
                        for name, value in prepared["catalog_sha256"].items()),
                    "signed inputs changed during kernel build")
            require(rt.source_inputs() == inputs and rt.digest(qemu) == result["qemu"]["binary_sha256"],
                    "source or QEMU changed before capture")
            observed = capture(qemu, source, kernel, fixture, work / "capture", case)
            result["cases"][case] = {"run": observed, "kernel_sha256": built["kernel_sha256"],
                                     "catalog_sha256": prepared["catalog_sha256"]}
            rt.write_json(output / "result.json", result)
            if observed["status"] == "PASS":
                replay(work)
        require(rt.source_inputs() == inputs, "source changed during capture")
        require(all(r["run"]["status"] == "PASS" for r in result["cases"].values()),
                "a registered CPU-pool case failed")
        result["status"] = "PASS"
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        result["error"] = str(error)
        result["failure_class"] = rt.run_failure_class(result, error)
    rt.write_json(output / "result.json", result)
    return result


def probe_darwin(args):
    """One local diagnostic boot with an existing signed migration fixture."""
    require(sys.platform == "darwin", "probe-darwin requires Darwin")
    source, work = args.qemu_source.resolve(), args.output.resolve()
    fixture = args.fixture.resolve()
    qemu = source / "build/qemu-system-aarch64"
    work.mkdir()
    kernel = work / "kernel.elf"
    shutil.copyfile(args.kernel, kernel)
    identity = rt.attest_production_qemu(qemu, source)
    rt.write_json(work / "plan.json", {**plan(("migration",)), "kind": "DARWIN_MIGRATION_DIAGNOSTIC",
                  "linux_treatment": "NOT_RUN", "qemu": identity, "kernel_sha256": rt.digest(kernel),
                  "seed_sha256": rt.digest(fixture / "seed.raw"),
                  "judge_sha256": {Path(m.__file__).name: rt.digest(m.__file__)
                                   for m in (sys.modules[__name__], rt, qemu_darwin_threads)}})
    result = capture(qemu, source, kernel, fixture, work / "capture", "migration",
                     darwin_diagnostic=True)
    if result["status"] == "OBSERVED":
        summary = replay(work, darwin_diagnostic=True)
        rt.write_json(work / "replay.json", summary)
        return summary
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    native = commands.add_parser("run")
    for name in ("qemu", "qemu-source", "output"):
        native.add_argument("--" + name, type=Path, required=True)
    for name in ("cargo", "rustc"):
        native.add_argument("--" + name, type=Path, default=Path(shutil.which(name) or name))
    selection = native.add_mutually_exclusive_group()
    selection.add_argument("--case", choices=("all", *CASES), default="all")
    selection.add_argument("--domain-budget-trial", action="store_true",
                           help="run the isolated four-way GENERAL migration trial")
    offline = commands.add_parser("replay")
    offline.add_argument("--input", type=Path, required=True, help="case directory with kernel.elf and capture")
    offline.add_argument("--darwin-diagnostic", action="store_true")
    probe = commands.add_parser("probe-darwin", help="one local diagnostic migration boot, never a PASS")
    for name in ("kernel", "fixture", "qemu-source", "output"):
        probe.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "run":
            result = run(args)
        elif args.command == "probe-darwin":
            result = probe_darwin(args)
        else:
            result = replay(args.input, darwin_diagnostic=args.darwin_diagnostic)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(result, indent=2))
    diagnostic = args.command == "probe-darwin" or getattr(args, "darwin_diagnostic", False)
    if result["status"] != ("OBSERVED" if diagnostic else "PASS"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

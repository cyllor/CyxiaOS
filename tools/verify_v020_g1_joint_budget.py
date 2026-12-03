#!/usr/bin/env python3
"""Replay the signed D01, FILE, audit and shared block I/O integration fixture."""

import argparse
import json
import os
from pathlib import Path
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from check_elf import symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v0199_budget_trace import RECOVERY, WINDOW, verify_signed_trace
from v020_production_modes import rows
from v020_production_qemu import connect_qmp, sha, shutdown
from verify_smp import require
from verify_v020_file_owner import verify_owner_generation, verify_write_disk
from verify_v020_role_recovery import dump, qemu_command
from verify_v020_sec_f import clone_raw
from verify_v020_sec_s import loaded_role_windows, saturated_windows
from verify_v020_signed_resident import PMU_PATCH, ROLES, TRACE_FILE, verify_disk


BOOT_EPOCH = 2
PAGE = 4096
ROLE_PAGES = 24
PROBE_PAGE = 15
AUDIT_QUOTA = "V020_SEC_S_RECOVERY_BUDGET"
FILE_QUOTA = "V020_G1_FILE_RUNTIME_BUDGET"
SNAPSHOT_QUOTA = "V020_G1_SNAPSHOT_RUNTIME_BUDGET"
RUNTIME_QUOTAS = {AUDIT_QUOTA, FILE_QUOTA, SNAPSHOT_QUOTA}
RECEIPT_ID = (1 << 56) | 1
ROLE_PROBE = struct.Struct("<16Q")
OPEN_LSN = 16
FSYNC_LSN = 39


def read_symbol(qmp, elf, output, name, filename):
    location = symbol(elf, name)
    return dump(qmp, output / filename, location["pa"], location["size"])


def role_probe(qmp, elf, output, role):
    backing = symbol(elf, "V020_SIGNED_ROLE_BACKING")
    require(backing["size"] == len(ROLES) * ROLE_PAGES * PAGE, "unexpected signed role backing extent")
    offset = (ROLES.index(role) * ROLE_PAGES + PROBE_PAGE) * PAGE
    return dump(qmp, output / f"role-{role}-probe.bin", backing["pa"] + offset, PAGE)


def verify_d01(raw, role, generation):
    (magic, epoch, actual_generation, selector, sibling_rejection, first, reads, last_seq,
     mask, retries, last_ns, error, *coverage) = ROLE_PROBE.unpack_from(raw)
    expected = (0x4359584A42554400 | role, BOOT_EPOCH, generation,
                (BOOT_EPOCH << 16) | (0xC000 + ROLES.index(role)), (1 << 64) - 1)
    require((magic, epoch, actual_generation, selector, sibling_rejection) == expected and error == 0,
            f"role {role} did not prove the signed D01 selector and peer-cap rejection")
    require(mask == (0x140 if role == 6 else 0x40) and first > 0 and reads > 0 and last_seq > 0,
            f"role {role} did not verify its authentic D01 fields")
    windows = [first + index * 64 + bit for index, word in enumerate(coverage)
               for bit in range(64) if word & (1 << bit)]
    require(windows and windows[0] == first and windows[-1] <= last_ns // WINDOW
            and reads >= len(windows), f"invalid role {role} D01 clock witness")
    return {"role": role, "signed_generation": generation, "last_snapshot_sequence": last_seq,
            "field_mask": mask, "successes": reads, "transient_results": retries, "windows": windows}


def shared_load_overlap(windows, audit, operations, d01_windows):
    budget_windows = {window["window"] for window in windows} & d01_windows
    open_windows = set(operations["open_writes"]["windows_with_io"])
    fsync = operations["file_fsync"]
    fsync_windows = set(fsync["windows_with_io"])
    terminal = fsync["last_ns"]
    full_audit = set(audit["holds"])
    audit_flushes = set(operations["audit"]["windows_with_flush"])
    return {
        "open_requalification_with_full_audit": sorted(budget_windows & full_audit & open_windows),
        "fsync_with_full_audit_and_held_dma": sorted(budget_windows & full_audit & fsync_windows),
        "fsync_terminal_before_first_audit_ack": sorted(budget_windows & {terminal // WINDOW})
        if audit["first_read_ns"] <= terminal < audit["first_ack_ns"] else [],
        "audit_drain_with_d01_and_held_dma": sorted(budget_windows & set(audit["drains"]) & audit_flushes),
    }


def verify_guest(args, disk, lines, elf, qmp, report):
    from v020_joint_resources import capture_joint_io

    read_symbol(qmp, elf, args.output, "V020_SIGNED_CPU_BUDGET_TRACE", TRACE_FILE)
    read_symbol(qmp, elf, args.output, "V020_G1_FILE_RUNTIME_RECEIPTS", "receipt-copyouts.bin")
    for role in (6, 7, 11):
        role_probe(qmp, elf, args.output, role)
    capture_joint_io(qmp, elf, args.output)
    verify_captured(args, args.output, disk, lines, elf, report)


def verify_captured(args, captured, disk, lines, elf, report):
    from v020_joint_audit import verify_joint_audit, verify_retained_open
    from v020_joint_resources import verify_joint_io

    trace = (captured / TRACE_FILE).read_bytes()
    copies = struct.unpack("<4Q", (captured / "receipt-copyouts.bin").read_bytes())
    probes = {role: (captured / f"role-{role}-probe.bin").read_bytes() for role in (6, 7, 11)}
    require(all(len(probe) == PAGE for probe in probes.values()), "incomplete stopped role pages")
    report["receipt_copyouts"] = copies
    report["overruns"] = rows(lines, "V020_SIGNED_RESIDENT_OVERRUN")
    roster = rows(lines, "V020_SIGNED_RESIDENT_ROLE")
    require(rows(lines, "SMP_BOOT_OK") == [(4, 15, 0)]
            and rows(lines, "V020_SIGNED_RESIDENT_BOOT") == [(BOOT_EPOCH, len(ROLES), 0)]
            and rows(lines, "V020_SIGNED_BUSINESS_READY") == [(BOOT_EPOCH, 14, 0)],
            "the fixed signed four-core partition did not enter production")
    require([actor for _, actor, _ in roster] == list(ROLES), "invalid signed startup roster")
    generation = roster[ROLES.index(11)][2]
    require(rows(lines, "V020_SIGNED_RESIDENT_EXIT") == [(11, generation, 0)]
            and not rows(lines, "V020_SIGNED_ROLE_STOP")
            and not rows(lines, "V020_SIGNED_RESIDENT_ROLE_FAULT"),
            "the Supervisor did not finish the joint workload and retire orderly")

    require(not report["overruns"], "a signed turn overran its reservation")
    require(rows(lines, "V020_G1_SNAPSHOT_WRITES_REQUALIFIED") == [(BOOT_EPOCH, 2, OPEN_LSN)]
            and not rows(lines, "V020_G1_SNAPSHOT_WRITES_OPEN")
            and copies == (RECEIPT_ID, RECEIPT_ID, RECEIPT_ID, 0),
            "OPEN requalification and durable cross-page FSYNC did not both complete")
    require(not rows(lines, "V020_G1_SNAPSHOT_RUNTIME_REFUSED"), "snapshot runtime failed during load")

    verify_disk(disk, BOOT_EPOCH, roster, expected_policy_envelope=(args.catalog / "offline-config.bin").read_bytes())
    verify_owner_generation(disk, 1)
    verify_write_disk(disk, BOOT_EPOCH, args.catalog, unified=True, cross_page=True,
                      requalified_open_lsn=OPEN_LSN)
    report["file_and_snapshot"] = {"open_requalified_lsn": OPEN_LSN, "fsync_commit_lsn": FSYNC_LSN,
                                   "media_readback": "PASS", "retained_open": verify_retained_open(disk, args.catalog)}

    startup = rows(lines, "V020_SIGNED_RESIDENT_RECOVERY")
    runtime = [(label, rows([line], label)[0]) for line in lines
               if (label := line.partition(" ")[0]) in RUNTIME_QUOTAS]
    media, = rows(lines, "V020_SIGNED_MEDIA_BUDGET")
    frame, = rows(lines, "V020_SIGNED_FRAME_META_BUDGET")
    entropy, = rows(lines, "V020_SIGNED_BUSINESS_ENTROPY")
    terminal, = rows(lines, "V020_SEC_S_TRACE_FINAL")
    replay = verify_signed_trace(trace, BOOT_EPOCH, roster, [used for _, used, _ in startup],
                                 rows(lines, "V020_SIGNED_RESIDENT_CPU"), media_budget=media,
                                 frame_budget=frame, business_entropy_budget=entropy,
                                 runtime_recovery=[entry for _, entry in runtime], sec_s_load=True,
                                 trace_final=terminal, native_snapshot=True, supervisor_audit=True,
                                 business_file_owner=True)
    report["accounting"] = {key: replay[key] for key in (
        "budget_intervals_replayed", "budget_grants_replayed", "budget_max_window_upper_ns",
        "budget_accounting_replayed")}
    report["runtime_recovery"] = [
        {"path": label, "debits": debit, "ranges_ns": ranges}
        for (label, debit), ranges in zip(runtime, replay["runtime_recovery_ranges_ns"], strict=True)
    ]
    require({label for label, _ in runtime} == RUNTIME_QUOTAS, "missing a foreground Recovery owner")

    report["d01"] = [verify_d01(probes[role], role, roster[ROLES.index(role)][2]) for role in (6, 7)]
    d01_windows = set(report["d01"][0]["windows"]) & set(report["d01"][1]["windows"])
    complete = set(replay["budget_complete_eight_role_windows"])
    report["audit"] = verify_joint_audit(lines, disk, args.catalog, probes[11], BOOT_EPOCH)
    raw_io = {"trace": (captured / "shared-io-trace.bin").read_bytes(),
              "queue": (captured / "shared-io-queue.bin").read_bytes(),
              "pa": symbol(elf, "V020_DMA_BLOCK_QUEUE")["pa"]}
    complete_rows = [row for row in replay["budget_window_replay"] if row["window"] in complete]
    report["block_io"] = verify_joint_io(raw_io, args.seed, BOOT_EPOCH, windows=complete_rows,
                                          requalified_open=True)
    audit = report["audit"]
    operations = report["block_io"]["operations"]
    report["load_windows"] = saturated_windows(replay)
    report["d01_validated_load_windows"] = sorted({w["window"] for w in report["load_windows"]} & d01_windows)
    overlap = shared_load_overlap(loaded_role_windows(replay), audit, operations, d01_windows)
    require(all(overlap.values()), "a joint phase lacked same-window D01, role load or DMA evidence")
    report["verified_overlap_windows"] = overlap
    begin = min(overlap["open_requalification_with_full_audit"])
    finish = min(overlap["audit_drain_with_d01_and_held_dma"])
    report["recovery_windows_without_role_dispatch"] = [
        row["window"] for row in replay["budget_window_replay"] if begin <= row["window"] <= finish
        and row["class_cpu_ns"][RECOVERY] > 0 and not any(row["role_turns"])
    ]


def verify_final_transport(report, decoder):
    # Record the actual captured extent even on rejection. A zero loss and CRC
    # count alone does not establish that the last frame was fully received.
    report["transport"] = dict(frames=decoder.frames, lost=decoder.loss,
                               corrupt=decoder.corrupt, pending_bytes=len(decoder.buffer))
    require(not decoder.loss and not decoder.corrupt and not decoder.buffer,
            "lost, corrupt or incomplete joint UART evidence")


def stop_and_drain(qmp, stdout, serial, decoder, lines, deadline):
    # Stop first so guest execution cannot produce a new suffix while reading
    # the already available pipe data. Never give the terminal drain a new
    # wait budget. The captured stream is evidence, not a physical delivery
    # guarantee for bytes that never reached the host.
    previous = qmp.deadline
    qmp.deadline = deadline if previous is None else min(previous, deadline)
    try:
        qmp.execute("stop")
        status = qmp.execute("query-status")
        require(status.get("running") is False and status.get("status") == "paused",
                "joint guest not stopped for final UART capture")
        while True:
            require(time.monotonic() < deadline, "joint UART final drain timed out")
            if not select.select([stdout], [], [], 0)[0]:
                break
            chunk = os.read(stdout.fileno(), 65536)
            if not chunk:
                break
            require(len(serial) + len(chunk) <= 2 << 20, "invalid joint guest serial extent")
            serial.extend(chunk)
            lines.extend(frame.decode("ascii").rstrip("\n") for frame in decoder.feed(chunk))
    finally:
        qmp.deadline = previous


def run(args, disk, report):
    deadline = time.monotonic() + args.timeout
    lines, serial = [], bytearray()
    decoder = FrameDecoder()
    elf = args.elf.read_bytes()
    with TemporaryDirectory(prefix="cyx-g1-joint-") as scratch, (args.output / "qemu-stderr.log").open("wb") as log:
        argv, _ = qemu_command(args, disk, Path(scratch) / "qmp.sock")
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=log)
        conn = qmp = None
        try:
            conn = connect_qmp(proc, str(Path(scratch) / "qmp.sock"), deadline)
            qmp = Qmp(conn)
            require("QMP" in qmp.receive(deadline), "missing QMP greeting")
            qmp.execute("qmp_capabilities")
            while not (rows(lines, "V020_SEC_S_TRACE_FINAL") and rows(lines, "V020_SIGNED_RESIDENT_EXIT")):
                require(not any(line.startswith("V020_STARTUP state=SECURE_DEGRADED") for line in lines),
                        "signed production fenced before the joint workload finished")
                wait = deadline - time.monotonic()
                require(wait > 0 and select.select([proc.stdout], [], [], wait)[0], "joint guest timed out")
                chunk = os.read(proc.stdout.fileno(), 65536)
                require(chunk and len(serial) + len(chunk) <= 2 << 20, "invalid joint guest serial extent")
                serial.extend(chunk)
                lines.extend(frame.decode("ascii").rstrip("\n") for frame in decoder.feed(chunk))
            stop_and_drain(qmp, proc.stdout, serial, decoder, lines, deadline)
            verify_final_transport(report, decoder)
            verify_guest(args, disk, lines, elf, qmp, report)
        except (OSError, ValueError, RuntimeError):
            if qmp is not None and not (args.output / TRACE_FILE).exists():
                try:
                    from v020_joint_resources import capture_joint_io

                    qmp.execute("stop")
                    for role in (6, 7, 11):
                        role_probe(qmp, elf, args.output, role)
                    read_symbol(qmp, elf, args.output, "V020_SIGNED_CPU_BUDGET_TRACE", TRACE_FILE)
                    capture_joint_io(qmp, elf, args.output)
                except (OSError, ValueError, RuntimeError) as capture_error:
                    report["partial_capture_error"] = str(capture_error)
            raise
        finally:
            if qmp is not None:
                (args.output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in qmp.transcript))
            shutdown(proc, qmp)
            if conn is not None:
                conn.close()
            proc.stdout.close()
            (args.output / "serial.bin").write_bytes(serial)
            (args.output / "serial.txt").write_text("\n".join(lines) + "\n")


def replay_capture(args, report):
    captured = args.replay.resolve()
    metadata = json.loads((captured / "verification.json").read_text())
    fingerprints = ("elf_sha256", "qemu_sha256", "patch_sha256", "signed_policy_sha256")
    require(all(metadata.get(key) == report[key] for key in fingerprints), "captured fixture identity differs")
    decoder = FrameDecoder()
    lines = [frame.decode("ascii").rstrip("\n") for frame in decoder.feed((captured / "serial.bin").read_bytes())]
    verify_final_transport(report, decoder)
    report["replayed_capture"] = str(captured)
    verify_captured(args, captured, captured / "scratch.raw", lines, args.elf.read_bytes(), report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "elf", "seed", "catalog", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--patch-sha256", required=True)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--replay", type=Path, help="independently check a stopped capture without starting QEMU")
    args = parser.parse_args()
    args.tls_server = None
    args.output = args.output.resolve()
    args.output.mkdir()
    report = {"status": "FAIL", "scope": "signed D01 snapshot, audit and physical block I/O under FILE load",
              "full_production_saturation": "OPEN"}
    try:
        require((sha(args.qemu), sha(PMU_PATCH)) == (args.qemu_sha256, args.patch_sha256),
                "the QEMU or PMU patch differs from the pinned input")
        report.update(elf_sha256=sha(args.elf), qemu_sha256=args.qemu_sha256, patch_sha256=args.patch_sha256,
                      signed_policy_sha256=sha(args.catalog / "offline-config.bin"))
        if args.replay is None:
            disk = args.output / "scratch.raw"
            clone_raw(args.seed, disk)
            run(args, disk, report)
        else:
            replay_capture(args, report)
        report["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, IndexError, struct.error) as error:
        report["error"] = str(error)
    finally:
        (args.output / "verification.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], report.get("error", report["scope"]))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

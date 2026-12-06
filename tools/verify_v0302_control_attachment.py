#!/usr/bin/env python3
"""Capture and replay AArch64 signed control attachment and optional role recovery."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from build_v020_role_recovery_fixture import TEST_TRUST_ANCHOR
from check_elf import symbol
from native_session import DEFAULT_NATIVE_LOCK, idle_native_host, native_lease
from run_qemu import Qmp
from transport import FrameDecoder
from v020_production_modes import rows
from v020_production_qemu import connect_qmp, sha, shutdown
from verify_smp import require
from verify_v020_role_recovery import (
    BUSINESS, BUSINESS_READY, CONTROL_READY, PROBE_MAGIC, PROBE_OFFSET, PROGRESS,
    RESTART, ROLE_BYTES, ROLES, WINDOW_NS,
    dump, qemu_command, role_rows,
)
from verify_v020_sec_f import clone_raw
from verify_v020_signed_resident import verify_disk
from verify_v0301_d01_startup import CONTROL_UNREADY, FATAL, LOCK_CLOSED, optional_symbol
from x86_64 import prepare_native_lock


MODE = {"on-attached": (1, 1), "on-unconfigured": (1, 0), "off": (0, 0)}
STATE = "CYXIA_CONTROL_PLANE"
BOOT = "V020_SIGNED_RESIDENT_BOOT"
ROLE = "V020_SIGNED_RESIDENT_ROLE"
MEDIA = "V020_W11_MEDIA_STEP"
SUPERVISOR_ROLE = 11
ROLE_STOP = "V020_SIGNED_ROLE_STOP"
AUDIT_DEGRADED = "V020_SEC_S_AUDIT_DEGRADED"
AUDIT_READER_OFFLINE = 1 << 1
TERMINAL = {label.split()[0] for label in (*FATAL, CONTROL_UNREADY, LOCK_CLOSED,
                                            "V020_SIGNED_CONTROL_FENCED")}
UART_LIMIT = 2 * 1024 * 1024
SUPERVISOR = 1 << ROLES.index(SUPERVISOR_ROLE)
SUPERVISOR_MASKS = SUPERVISOR | SUPERVISOR << 8
U64_MAX = (1 << 64) - 1


def label(line: str) -> str:
    return next(iter(line.split(maxsplit=1)), "")


def check_serial(lines: list[str], epoch: int, expect: str) -> dict:
    require(expect in MODE and 0 < epoch < 1 << 48, "invalid control expectation or BootEpoch")
    labels = [label(line) for line in lines]
    require(TERMINAL.isdisjoint(labels), "signed runtime fenced before attachment observation")

    def evidence(name):
        found = rows(lines, name)
        offsets = [index for index, tag in enumerate(labels) if tag == name]
        require(len(found) == len(offsets), f"malformed {name}")
        return found, offsets

    state, state_at = evidence(STATE)
    enabled, attached = MODE[expect]
    require(state == [(enabled, attached, epoch)], "control state disagrees with boot mode or epoch")
    media, media_at = evidence(MEDIA)
    pair = [(record, index) for record, index in zip(media, media_at, strict=True) if record[0] == 4]
    ready, ready_at = evidence(BUSINESS_READY)
    boot, boot_at = evidence(BOOT)
    roster, roster_at = evidence(ROLE)
    require(len(pair) == 1 and pair[0][0] == (4, 1, epoch)
            and ready == [(epoch, 14, 0)] and boot == [(epoch, len(ROLES), 0)]
            and tuple((index, role) for index, role, _ in roster) == tuple(enumerate(ROLES))
            and all(0 < generation <= U64_MAX for _, _, generation in roster)
            and pair[0][1] < ready_at[0] < state_at[0] < boot_at[0] < roster_at[0],
            "signed BootEpoch, business opening or role roster is missing or out of order")
    control, control_at = evidence(CONTROL_READY)
    if attached:
        require(len(control) == 1 and control[0][:2] == (epoch, 1) and 0 < control[0][2] <= U64_MAX
                and pair[0][1] < control_at[0] < ready_at[0], "missing same-boot control readiness")
    else:
        require(not control, "control readiness appeared without attachment")

    progress, progress_at = evidence(PROGRESS)
    business, business_at = evidence(BUSINESS)
    require(progress and business and roster_at[-1] < min(progress_at[0], business_at[0])
            and all(0 < window <= U64_MAX // WINDOW_NS and 0 <= b < 1 << 16 and 0 <= c < 1 << 16
                    for window, b, c in progress)
            and all(after[0] - before[0] >= 4 for before, after in zip(progress, progress[1:])),
            "signed role progress is missing, invalid or out of order")
    require(all(max(sample) <= U64_MAX for sample in business) and min(business[-1]) > 0
            and all(all(a <= b for a, b in zip(before, after, strict=True))
                    for before, after in zip(business, business[1:])),
            "business CPUs did not report monotonic cumulative progress")
    supervisor_observation = None
    if not enabled:
        require(all((b | c) & ~SUPERVISOR_MASKS == 0 for _, b, c in progress),
                "OFF dispatched a lifecycle role other than Supervisor")
        require(all(a < b for a, b in zip(business[0], business[-1], strict=True)),
                "OFF business CPUs must continue advancing after the first sample")
        stops, stop_at = evidence(ROLE_STOP)
        audit, audit_at = evidence(AUDIT_DEGRADED)
        generation = roster[ROLES.index(SUPERVISOR_ROLE)][2]
        if stops:
            require(len(stops) == 1 and stops[0][:2] == (SUPERVISOR_ROLE, generation)
                    and stops[0][2] in (1, 2)
                    and any(boot == epoch and reasons & AUDIT_READER_OFFLINE
                            and roster_at[-1] < index < stop_at[0] < business_at[-1]
                            for (boot, reasons, _), index in zip(audit, audit_at, strict=True)),
                    "OFF Supervisor stop lacks a same-boot audit fence followed by business progress")
            supervisor_observation = "fail-closed-observed"
        else:
            require(any(b & SUPERVISOR_MASKS for _, b, _ in progress),
                    "OFF requires Supervisor clock/yield activity or a recorded audit fence")
            supervisor_observation = "activity-observed"
    return {"boot_epoch": epoch, "control_plane": "on" if enabled else "off",
            "control_attached": bool(attached), "control_readiness": control,
            "signed_roster": roster, "role_activity_windows": len(progress),
            "supervisor_observation": supervisor_observation,
            "first_business_progress": business[0], "last_business_progress": business[-1]}


def decode_serial(path: Path) -> list[str]:
    with path.open("rb") as stream:
        raw = stream.read(UART_LIMIT + 1)
    require(len(raw) <= UART_LIMIT, "native UART trace exceeds its bound")
    decoder = FrameDecoder()
    lines = [frame.decode("ascii").rstrip("\n") for frame in decoder.feed(raw)]
    require(decoder.loss == decoder.corrupt == 0 and not decoder.buffer,
            "lost, corrupt or incomplete framed UART")
    return lines


def check_rotation(lines, backing, epoch, role):
    """Join stopped EL0 probes to the optional source's signed lifecycle."""
    require(role in (6, 7) and len(backing) == len(ROLES) * ROLE_BYTES,
            "invalid signed source role or protected backing extent")
    states = rows(lines, STATE)
    require(len(states) == 1 and states[0][0] == 1, "optional source requires enabled control")
    boot = check_serial(lines, epoch, "on-attached" if states[0][1] else "on-unconfigured")
    index = ROLES.index(role)
    generation = boot["signed_roster"][index][2]
    names = ("V0302_SIGNED_SOURCE_DETACHED", ROLE_STOP, "V0302_SIGNED_SOURCE_REATTACHED", RESTART)
    roster_end = max(i for i, line in enumerate(lines) if label(line) == ROLE)
    events = []
    for i, line in enumerate(lines):
        name = label(line)
        if name in names:
            event = rows([line], name)
            require(len(event) == 1, "malformed signed lifecycle event")
            if event[0][0] == role:
                require(i > roster_end, "optional source rotation predates the signed role roster")
                events.append((name, *event[0][1:]))
    require(tuple(event[0] for event in events) == names, "missing or reordered source rotation")
    retired, stopped, restored, live = events
    first = (epoch << 16) | (0xc000 + index)
    require(retired[1:] == (generation, first) and stopped[1] == generation and stopped[2] in (1, 2)
            and restored[1] == live[1] == generation + 1 and 0x50 <= live[2] < 0x80
            and restored[2] >> 16 == epoch and (restored[2] & 0xffff) >= 0xc000 + len(ROLES),
            "source identity, fresh endpoint or recovery ASID differs")
    probe = struct.unpack_from("<16Q", backing, index * ROLE_BYTES + PROBE_OFFSET)
    require(probe[:4] == (PROBE_MAGIC | role, epoch, generation + 1, restored[2])
            and probe[4] == 3 and probe[5] > 0 and 0 < probe[6] <= probe[7] < 1 << 63
            and probe[13] in (2**64 - 1, 2**64 - 4) and probe[15] == 0,
            "replacement did not reject the old selector and read a fresh native snapshot")
    return {"formal_status": "NOT_RUN", "boot_epoch": epoch, "role": role,
            "retired_generation": generation, "replacement_generation": generation + 1,
            "retired_selector": first, "replacement_selector": restored[2],
            "old_selector_errno": probe[13] - 2**64, "snapshot_sequence": probe[5]}


def capture_native(args, report: dict) -> None:
    require(0 < args.timeout <= 90 and 0 < args.epoch < 1 << 48,
            "invalid capture timeout or BootEpoch")
    require((args.catalog / "offline-ed25519-pubkey.bin").read_bytes() == TEST_TRUST_ANCHOR,
            "the signed fixture requires the public test trust anchor")
    require(sha(args.qemu) == args.qemu_sha256, "unexpected QEMU executable")
    report.update(elf_sha256=sha(args.elf), qemu_sha256=args.qemu_sha256)
    elf = args.elf.read_bytes()
    backing = symbol(elf, "V020_SIGNED_ROLE_BACKING")
    disk = args.output / "disk.raw"
    clone_raw(args.seed, disk)
    report.update(seed_sha256=sha(disk), source_grant_sha256=sha(args.catalog / "role-services.bin"))
    args.tls_server = None
    deadline = time.monotonic() + args.timeout
    stream, lines, decoder = bytearray(), [], FrameDecoder()
    serial_path = args.output / "serial.bin"
    rotation = args.command == "capture-rotation"
    probe_at = 0.0
    with TemporaryDirectory(prefix="cyx-control-") as tmp, (args.output / "stderr.txt").open("wb") as stderr:
        socket = Path(tmp) / "q"
        argv, _ = qemu_command(args, disk, socket)
        report["qemu_argv"] = argv
        guest = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr)
        connection = machine = None

        def receive(timeout):
            if select.select([guest.stdout], [], [], timeout)[0]:
                chunk = os.read(guest.stdout.fileno(), 65536)
                require(chunk and len(stream) + len(chunk) <= UART_LIMIT, "guest left without bounded evidence")
                stream.extend(chunk)
                lines.extend(frame.decode("ascii").rstrip("\n") for frame in decoder.feed(chunk))

        try:
            connection = connect_qmp(guest, str(socket), deadline)
            machine = Qmp(connection)
            require("QMP" in machine.receive(deadline), "missing QMP greeting")
            machine.execute("qmp_capabilities")
            while time.monotonic() < deadline:
                receive(0.1)
                complete = any(label(line) in TERMINAL for line in lines)
                if rotation and not complete:
                    restarted = any(role == args.role for role, _, _ in rows(lines, RESTART))
                    if restarted and not decoder.buffer and time.monotonic() >= probe_at:
                        probe_at = time.monotonic() + 0.2
                        probe = role_rows(machine, args.output, backing)[args.role]
                        complete = probe[4] == 3 and bool(probe[13])
                elif not rotation:
                    complete |= len(rows(lines, BUSINESS)) >= 3
                if complete:
                    machine.execute("stop")
                    while select.select([guest.stdout], [], [], 0)[0]:
                        receive(0)
                    if not decoder.buffer:
                        break
                    # QMP may pause a multi-byte UART frame halfway through.
                    # Resume its writer, retaining every byte for replay.
                    machine.execute("cont")
            else:
                machine.execute("stop")
            require(machine.execute("query-status")["status"] == "paused", "QEMU did not stop for readback")
            while select.select([guest.stdout], [], [], 0)[0]:
                receive(0)
            require(decoder.loss == decoder.corrupt == 0 and not decoder.buffer,
                    "lost, corrupt or incomplete framed UART")
            probes = role_rows(machine, args.output, backing)
            if rotation:
                raw = (args.output / "role-backing.bin").read_bytes()
                report.update(check_rotation(lines, raw, args.epoch, args.role))
                boot = rows(lines, ROLE)
                report["boot_policy_sha256"] = verify_disk(
                    disk, args.epoch, boot, expected_policy_envelope=(args.catalog / "offline-config.bin").read_bytes())
                return
            report.update(check_serial(lines, args.epoch, "off"))
            report["controller_publisher_probes"] = {role: probes[role] for role in (2, 8)}
            require(not any(value for role in (2, 8) for value in probes[role]),
                    "OFF controller or publisher wrote its protected fixture probe")
            totals = optional_symbol(elf, "V0301_SIGNED_DECISION_TOTALS")
            if totals is not None:
                require(totals["size"] == 112, "invalid ordinary Decision totals extent")
                raw = dump(machine, args.output / "decision-totals.bin", totals["pa"], totals["size"])
                require(not any(raw), "OFF guest recorded ordinary Decision execution")
            report["decision_totals_read_back"] = totals is not None
            report["boot_policy_sha256"] = verify_disk(
                disk, args.epoch, report["signed_roster"],
                expected_policy_envelope=(args.catalog / "offline-config.bin").read_bytes(),
            )
        finally:
            shutdown(guest, machine)
            guest.stdout.close()
            if connection is not None:
                connection.close()
            if machine is not None:
                (args.output / "qmp.jsonl").write_text(
                    "".join(json.dumps(row) + "\n" for row in machine.transcript)
                )
            serial_path.write_bytes(stream)
            (args.output / "serial.txt").write_text("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    variants = parser.add_subparsers(dest="command", required=True)
    serial = variants.add_parser("serial", help="check framed UART from an existing signed native capture")
    serial.add_argument("capture", type=Path)
    serial.add_argument("--epoch", type=int, required=True)
    serial.add_argument("--expect", choices=MODE, required=True)
    rotation = variants.add_parser("rotation", help="verify a signed optional source's captured rotation")
    rotation.add_argument("capture", type=Path, help="framed serial.bin")
    rotation.add_argument("backing", type=Path, help="stopped role-backing.bin read by QMP")
    rotation.add_argument("--epoch", type=int, required=True)
    rotation.add_argument("--role", type=int, choices=(6, 7), required=True)
    off = variants.add_parser("capture-off", help="run the disposable signed D01 fixture with control OFF")
    rotate = variants.add_parser("capture-rotation", help="capture a real optional source restart in pinned QEMU")
    rotate.add_argument("--role", type=int, choices=(6, 7), required=True)
    for native in (off, rotate):
        for name in ("qemu", "elf", "seed", "catalog", "output"):
            native.add_argument(f"--{name}", type=lambda value: Path(value).resolve(), required=True)
        native.add_argument("--qemu-sha256", required=True)
        native.add_argument("--epoch", type=int, required=True)
        native.add_argument("--timeout", type=float, default=45)
    args = parser.parse_args()
    try:
        if args.command == "serial":
            print(json.dumps(check_serial(decode_serial(args.capture), args.epoch, args.expect), indent=2))
            return
        if args.command == "rotation":
            with args.backing.open("rb") as file:
                backing = file.read(ROLE_BYTES * len(ROLES) + 1)
            print(json.dumps(check_rotation(decode_serial(args.capture), backing, args.epoch, args.role), indent=2))
            return
        report = {"status": "FAILED", "formal_status": "NOT_RUN"}
        with native_lease(prepare_native_lock(DEFAULT_NATIVE_LOCK)):
            idle_native_host()
            args.output.mkdir(mode=0o700)
            try:
                capture_native(args, report)
                report["status"] = "VERIFIED_FIXTURE"
            except (OSError, ValueError, EOFError, RuntimeError) as error:
                report["error"] = str(error)
                raise
            finally:
                (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
        print(args.output / "summary.json")
    except (OSError, ValueError, EOFError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify the ABI3 role12 deployment and FILE_AUTH transport in pinned QEMU."""

import argparse
from hashlib import sha256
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
from v020_production_media import BLOCK_BYTES, REDO_HEADER_BYTES, SECURITY_REDO
from v020_production_modes import rows
from v020_production_qemu import connect_qmp, sha, shutdown
from v020_g1_genesis import ACL, ROOT, SNAPSHOT_HEADS
from v020_snapshot_envelopes import BITMAP_START, DATA_START, INODE_START, crc32c_zeroed
from verify_smp import require
from verify_v020_audit_full import parse_page
from verify_v020_g1_file_budget import verify_file_owner_budget
from verify_v020_role_recovery import dump, qemu_command
from verify_v020_sec_f import HISTORY, LIVE, append_redo, clone_raw, seal
from verify_v020_signed_resident import PMU_PATCH, ROLES, verify_disk

BUSINESS_PROOF = "V020_SEC_S_RECOVERY_BUSINESS_DURABLE"
READ_CASES = 6
WRITTEN_BYTES = b"G1 writeckpoint bytes\n"
GC_REUSE_RESTORE_LSN = 95
GC_REUSE_OPEN_LSN = 107
GC_REUSE_FSYNC_LSN = 125
SAME_BOOT_RESTORE_LSN = 46
SAME_BOOT_OPEN_LSN = 54
SAME_BOOT_FSYNC_LSN = 73


def verify_same_boot_snapshot_prefix(page, config, cold):
    import v020_g1_snapshot_wire as wire
    from verify_v020_snapshot_authority import restore_fixture

    seed, _, groups = restore_fixture(config, multi_page=True, writable=True)
    restored = dict(groups[-1])
    header = SNAPSHOT_HEADS["request"]
    row_home = header + 8
    protection = SNAPSHOT_HEADS["protection"]
    prior_reply = restored[row_home][:512]
    uuid = config[16:32]
    generation, = struct.unpack_from("<Q", config, 504)
    body = struct.pack("<Q", 1) + prior_reply[16:52] + bytes(4)
    key = struct.pack("<16sIQQ", uuid, 15, generation, 2)
    request = wire.read_request(wire.frame(0x29, 2, body, key, 2), 9)
    pending = (prior_reply + wire.record(request, state=1)).ljust(BLOCK_BYTES, b"\0")
    terminal = wire.record(request, state=2, new_view=2, log=1, txid=6,
                           lsn=SAME_BOOT_OPEN_LSN, payload=struct.pack("<QII", 2, 1, 0))
    opened = bytearray(restored[protection])
    struct.pack_into("<Q", opened, 24, 5)
    struct.pack_into("<Q", opened, 48, 2)
    opened[136:138] = bytes((1, 0))
    opened[144:176] = terminal[184:216]
    opened[176:208] = bytes(32)
    header_page = wire.header({15: (generation, 2)}, uuid=uuid, generation=3)
    open_groups = (
        ((header, header_page), (row_home, pending)),
        ((row_home, (prior_reply + terminal).ljust(BLOCK_BYTES, b"\0")),
         (protection, seal(opened, 32))),
    )
    expected = seed
    if cold:
        expected = {**seed, **restored, **dict(open_groups[0]), **dict(open_groups[1])}
    else:
        redo = {}
        first, begin_lsn = 8, 5
        for txid, images in enumerate((*groups, *open_groups), 2):
            append_redo(redo, first, begin_lsn, txid, images, epoch=1)
            first += 2 + 2 * len(images)
            begin_lsn += 2 + len(images)
        require(begin_lsn - 1 == SAME_BOOT_OPEN_LSN
                and all(page(home) == data for home, data in redo.items()),
                "RESTORE and same-boot OPEN redo differ from the independent exact images")
    for home in (*range(SNAPSHOT_HEADS["catalog"], protection + 1),
                 *range(ACL, ACL + 4), *range(INODE_START + 1, INODE_START + 14),
                 *range(ROOT, ROOT + 6)):
        require(page(home) == expected.get(home, bytes(BLOCK_BYTES)),
                f"same-boot restore changed protected custody at home {home}")


def verify_write_disk(disk: Path, epoch: int, catalog: Path, unified: bool = False,
                      cross_page: bool = False, *, gc_reuse: bool = False,
                      same_boot_restore: bool = False, requalified_open_lsn: int | None = None) -> None:
    require(not cross_page or unified, "cross-page verification requires the signed unified fixture")
    require(not gc_reuse or unified and not cross_page, "GC reuse requires a one-page unified write")
    require(not same_boot_restore or unified and cross_page and not gc_reuse and epoch in (1, 2),
            "same-boot restore uses the signed cross-page cold pair")
    first_epoch = 5 if gc_reuse else 2 if unified and not same_boot_restore else 1
    require(requalified_open_lsn is None or (requalified_open_lsn > 0 and unified and cross_page
                                             and epoch == first_epoch and not same_boot_restore),
            "OPEN requalification is the warm signed unified CoW profile")
    old_home = ROOT + 3 if unified else ROOT + 1
    file_home = ROOT + 4 if gc_reuse else ROOT if unified else old_home
    if cross_page:
        written_bytes = HISTORY.ljust(BLOCK_BYTES - 4, b"\0") + b"G1 write"
    else:
        written_bytes = b"G1 write" + HISTORY[8:] if unified else WRITTEN_BYTES
    logical_pages = tuple(written_bytes[at:at + BLOCK_BYTES].ljust(BLOCK_BYTES, b"\0")
                          for at in range(0, len(written_bytes), BLOCK_BYTES))
    if cross_page:
        effect = sha256(b"CYX/FILE-FSYNC-DIRTY/v1" +
                        struct.pack("<QQ", len(HISTORY), len(written_bytes)))
        for index, contents in enumerate(logical_pages):
            effect.update(struct.pack("<I", index) + contents)
        output_digest = effect.digest()
    else:
        output_digest = sha256(logical_pages[0]).digest()
    receipt_home = DATA_START + 1
    with disk.open("rb") as source:
        def page(block):
            source.seek(block * BLOCK_BYTES)
            raw = source.read(BLOCK_BYTES)
            require(len(raw) == BLOCK_BYTES, "short read from signed fixture")
            return raw

        def data_homes(inode):
            if not cross_page:
                return (file_home,)
            runs, = struct.unpack_from("<H", inode, 256 + 32)
            require(runs in (1, 2), "invalid extent count for a two-page file")
            homes = []
            for at in range(runs):
                logical, physical, count = struct.unpack_from("<3I", inode, 256 + 48 + at * 12)
                require(logical == len(homes) and 1 <= count <= 2, "invalid two-page live extent")
                homes.extend(range(physical, physical + count))
            require(len(homes) == len(set(homes)) == 2 and old_home not in homes,
                    "cross-page FSYNC did not publish both independent data homes")
            return tuple(homes)

        if unified:
            require(page(old_home) == HISTORY.ljust(BLOCK_BYTES, b"\0"),
                    "the history-owned page changed during ordinary FSYNC or replay")
        if same_boot_restore:
            verify_same_boot_snapshot_prefix(
                page, (catalog / "offline-config.bin").read_bytes(), epoch != first_epoch)
        if epoch == first_epoch:
            require(page(old_home).startswith(HISTORY if unified else LIVE),
                    "live FSYNC overwrote the checkpoint before replay")
            at, transactions, after = 2, [], {}
            while any(begin := page(at)):
                magic, version, kind = struct.unpack_from("<IHH", begin)
                require((magic, version, kind) == (0x43594c47, 1, 1)
                        and at < (128 if same_boot_restore else 64),
                        "unexpected signed FSYNC journal header")
                txid, lsn, log_epoch = struct.unpack_from("<3Q", begin, 16)
                count, = struct.unpack_from("<I", begin, 64)
                maximum = 17 if same_boot_restore and 1 <= len(transactions) <= 3 else (
                    5 + int(cross_page) if unified else 4)
                require(1 <= count <= maximum,
                        "unexpected signed FSYNC journal size")
                digest = sha256()
                homes = set()
                for index in range(count):
                    entry = page(at + 1 + index * 2) + page(at + 2 + index * 2)
                    home = struct.unpack_from("<Q", entry, 40)[0]
                    require(struct.unpack_from("<IHH", entry) == (0x43594c47, 1, 2)
                            and struct.unpack_from("<3Q", entry, 16) == (txid, lsn + index + 1, log_epoch)
                            and struct.unpack_from("<2I", entry, 48) == (index, count),
                            "signed FSYNC REDO disagrees with BEGIN")
                    contents = entry[64:64 + BLOCK_BYTES]
                    digest.update(struct.pack("<Q", home) + contents)
                    after[home] = contents
                    homes.add(home)
                commit = page(at + 1 + count * 2)
                require(struct.unpack_from("<IHH", commit) == (0x43594c47, 1, 3)
                        and struct.unpack_from("<3Q", commit, 16) == (txid, lsn + count + 1, log_epoch)
                        and commit[96:128] == digest.digest(), "signed FSYNC COMMIT failed digest readback")
                transactions.append((txid, lsn + count + 1, log_epoch, homes))
                at += 2 + 2 * count
            group_count = 10 if same_boot_restore else 7 if unified and requalified_open_lsn is None else 5
            require(len(transactions) == group_count,
                    "unexpected BootEpoch, OPEN_WRITES and FILE transaction chain")
            inode, receipt = (after[home] for home in (INODE_START, receipt_home))
            live_homes = data_homes(inode)
            data = tuple(after[home] for home in live_homes)
            txid, lsn, log_epoch, homes = transactions[-1]
            require(struct.unpack_from("<3Q", receipt, 64) == (log_epoch, txid, lsn),
                    "terminal receipt does not identify its exact COMMIT")
            if same_boot_restore:
                require(lsn == SAME_BOOT_FSYNC_LSN, "exact same-boot FILE terminal LSN differs")
            if unified:
                if requalified_open_lsn is None:
                    require(transactions[5 if same_boot_restore else 2][3] == {4260, 4268},
                            "OPEN_WRITES did not precede the exact CoW redo closure")
                else:
                    require(transactions[0][1] == requalified_open_lsn + 4
                            and lsn == requalified_open_lsn + 23 and not {4252, 4260, 4268} & after.keys(),
                            "OPEN requalification must retain the prior proof without another redo group")
                require(homes == {*live_homes, INODE_START, BITMAP_START, receipt_home, receipt_home + 6}
                        and old_home not in after,
                        "cross-page CoW changed a home outside the exact effect closure")
                bitmap = bytearray(page(BITMAP_START))
                for home in live_homes:
                    byte, bit = divmod(home, 8)
                    require(bitmap[byte] & (1 << bit) == 0, "CoW selected an allocated checkpoint home")
                    bitmap[byte] |= 1 << bit
                require(after[BITMAP_START] == bitmap, "CoW changed unrelated allocation bits")
        else:
            inode, receipt = (page(home) for home in (INODE_START, receipt_home))
            live_homes = data_homes(inode)
            data = tuple(page(home) for home in live_homes)
            if unified:
                selected = max(struct.unpack_from("<3Q", page(home), 32) for home in (0, 1))
                terminal_lsn, = struct.unpack_from("<Q", receipt, 80)
                require(selected == (epoch, terminal_lsn, epoch),
                        "cold checkpoint does not cover the exact final FSYNC")
        if unified:
            bitmap = after[BITMAP_START] if epoch == first_epoch else page(BITMAP_START)
            require(all(bitmap[home // 8] & (1 << (home % 8)) for home in (*live_homes, old_home))
                    and (cross_page or struct.unpack_from("<3I", inode, 256 + 48) == (0, file_home, 1)),
                    "the live inode or allocation bitmap lost the historical or replacement home")
        raw = receipt[:192]
        require(data == logical_pages and struct.unpack_from("<2Q", inode, 256 + 16) == (len(written_bytes), 1)
                and raw[8:24] == (catalog / "offline-config.bin").read_bytes()[16:32]
                and struct.unpack_from("<Q", raw, 24) == (first_epoch,)
                and struct.unpack_from("<QHHII", raw, 88) == (1, 3, 0, 0, len(written_bytes))
                and raw[140:172] == output_digest
                and struct.unpack_from("<I", raw, 188)[0] == crc32c_zeroed(raw, 188),
                "normalized terminal receipt, inode and data readback differ")


def verify_owner_generation(disk: Path, generation: int) -> None:
    slot = 12 - 1
    with disk.open("rb") as source:
        source.seek(SECURITY_REDO * BLOCK_BYTES + REDO_HEADER_BYTES)
        state = source.read(BLOCK_BYTES)
    require(len(state) == BLOCK_BYTES
            and struct.unpack_from("<I", state, 72)[0] == crc32c_zeroed(state, 72)
            and struct.unpack_from("<Q", state, 120 + slot * 8)[0] == generation
            and struct.unpack_from("<Q", state, 56)[0] & (1 << slot) == 0,
            "role12 identity does not match the confirmed SecurityState")


def verify_fault(disk: Path, catalog: Path, output: Path, epoch: int, generation: int) -> None:
    locator = (catalog / "recovery-store.bin").read_bytes()
    require(len(locator) == 104, "missing signed recovery carrier locator")
    first, = struct.unpack_from("<I", locator, 60)
    with disk.open("rb") as source:
        source.seek(first * BLOCK_BYTES)
        raw = tuple(source.read(BLOCK_BYTES) for _ in range(2))
    pages = [parse_page(page, locator, slot) for slot, page in enumerate(raw) if any(page)]
    require(pages, "no sealed audit page on disk")
    current = max(pages, key=lambda page: page.generation)
    require(len(current.proofs) == 1, "expected a single retained stopped-writer proof")
    proof = current.proofs[0]
    event = sha256(struct.pack("<QQIQQ", 0xf2000000, 0, 3, 12, generation)).digest()
    chain = sha256(b"CYX/RECOVERY/v2" + bytes(32) + event + struct.pack("<Q", 1)).digest()
    require(struct.unpack_from("<QII4QI", proof, 8) == (epoch, 3, 2, 2, 1, 1, 0, 0x3c)
            and struct.unpack_from("<2Q", proof, 80) == (12, generation)
            and proof[96:160] == event + chain, "durable fault proof differs from role12 BRK evidence")
    (output / "role12-recovery-proof.bin").write_bytes(proof)


def run(args, disk, sock, *, gc_reuse=False, same_boot_restore=False, verify_online_gc=None,
        verify_namespace=None):
    verify_media = verify_online_gc or verify_namespace
    elf = args.elf.read_bytes()
    witness = symbol(elf, "V020_SIGNED_FILE_OWNER_EVIDENCE")
    copy_slot = symbol(elf, "__copy_secondary_l3")["pa"] + 2 * BLOCK_BYTES
    require(witness["size"] == 9 * 8, "unexpected file owner evidence size")
    data, lines = bytearray(), []
    decoder = FrameDecoder()
    deadline = time.monotonic() + args.timeout
    with (args.output / "qemu-stderr.log").open("wb") as stderr:
        argv, _ = qemu_command(args, disk, sock)
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=stderr)
        conn = qmp = None
        try:
            conn = connect_qmp(proc, str(sock), deadline)
            qmp = Qmp(conn)
            require("QMP" in qmp.receive(deadline), "missing QMP greeting")
            qmp.execute("qmp_capabilities")
            readback = args.output / "owner-readback.bin"
            next_read = 0
            retired_at = None
            while time.monotonic() < deadline:
                if select.select([proc.stdout], [], [], 0.05)[0]:
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    require(chunk and len(data) + len(chunk) <= 2 << 20, "guest left without bounded evidence")
                    data.extend(chunk)
                    lines.extend(frame.decode("ascii").rstrip("\n") for frame in decoder.feed(chunk))
                require(not any(line.startswith("V020_STARTUP state=SECURE_DEGRADED") for line in lines),
                        "signed resident fenced before file owner verification")
                roster = rows(lines, "V020_SIGNED_RESIDENT_ROLE")
                if len(roster) != len(ROLES) or time.monotonic() < next_read:
                    continue
                next_read = time.monotonic() + 0.20
                record = struct.unpack("<9Q", dump(qmp, readback, witness["pa"], witness["size"]))
                progress = rows(lines, "V020_SIGNED_BUSINESS_PROGRESS")
                if record[8] != 0:
                    if retired_at is None:
                        retired_at = progress[-1][2] if progress else 0
                    elif (progress and progress[-1][2] > retired_at
                          and (not args.fault or rows(lines, BUSINESS_PROOF))):
                        break
            else:
                raise ValueError("signed file owner did not complete and retire before timeout")
            qmp.execute("stop")
            record = struct.unpack("<9Q", dump(qmp, readback, witness["pa"], witness["size"]))
            epoch, role, generation, root, asid, admits, completes, exit_status, retired = record
            unified = args.positive_unified_write or args.positive_unified_cross_page
            writing = args.positive_write or unified
            positive = args.positive_read or writing
            first_write_epoch = 5 if gc_reuse else 2 if unified and not same_boot_restore else 1
            transport = (0, 0) if positive else (1, 1)
            good_owner = ((epoch, role, generation, asid, admits, completes, exit_status, retired)
                          == (args.epoch, 12, args.generation, 0xb5, *transport, int(not args.fault), 1)
                          and root != 0 and root % 4096 == 0)
            if not good_owner and verify_namespace is not None:
                for name, label in (("read-custody", "V020_SIGNED_FILE_READ_CUSTODY"),
                                    ("receipt-copyouts", "V020_G1_FILE_RUNTIME_RECEIPTS"),
                                    ("business-retired", "V020_SIGNED_BUSINESS_RETIRED")):
                    member = symbol(elf, label)
                    dump(qmp, args.output / f"{name}.bin", member["pa"], member["size"])
            require(good_owner, f"file owner readback {record} differs")
            require(dump(qmp, args.output / "retired-root.bin", root, 4096) == bytes(4096),
                    "role12 still has a usable translation root")
            require(dump(qmp, args.output / "closed-copy-slot.bin", copy_slot, BLOCK_BYTES)
                    == bytes(BLOCK_BYTES), "CPU3 left an open PAN copy slot")
            require(decoder.loss == decoder.corrupt == 0, "lost or corrupt native serial frame")
            require(roster == [(i, role, 1) for i, role in enumerate(ROLES)]
                    and rows(lines, "V020_SIGNED_RESIDENT_BOOT") == [(epoch, 8, 0)]
                    and rows(lines, "V020_SIGNED_BUSINESS_READY") == [(epoch, 14, 0)],
                    "the fixed control roster or business CPU mask changed")
            if verify_media is None:
                verify_disk(disk, epoch, roster,
                            expected_policy_envelope=(args.catalog / "offline-config.bin").read_bytes())
                verify_owner_generation(disk, generation)
            custody = None
            if positive:
                reports = {}
                for name, label in [("custody", "V020_SIGNED_FILE_READ_CUSTODY"),
                                    ("cpu_ns", "V020_SIGNED_FILE_READ_CPU_NS")]:
                    member = symbol(elf, label)
                    require(member["size"] == 32, f"unexpected {label} record length")
                    reports[name] = struct.unpack("<4Q", dump(qmp, args.output / f"read-{name}.bin",
                                                            member["pa"], member["size"]))
                custody = reports["custody"]
                expected = (READ_CASES,) * 4 if args.positive_read else (
                    (2, 2, 2, 1) if args.epoch == first_write_epoch else (1, 1, 1, 1))
                if verify_namespace is not None:
                    expected = (6, 6, 6, 0) if args.epoch == first_write_epoch else (3, 3, 3, 1)
                require(custody == expected, "FILE_AUTH custody counts differ")
                require(all(0 < value < 500_000 for value in reports["cpu_ns"]),
                        "file syscall did not fit the existing CPU3 exit margin")
                (args.output / "file-read.json").write_text(json.dumps(reports, indent=2) + "\n")
            if not args.fault:
                try:
                    symbol(elf, "V020_G1_FILE_OWNER_BUDGET")
                except ValueError as error:
                    if positive or str(error) != "missing symbol V020_G1_FILE_OWNER_BUDGET":
                        raise
                else:
                    verify_file_owner_budget(qmp, elf, args.output, epoch, generation, args.catalog,
                                             2 if args.positive_read else 0, custody)
            if writing:
                if unified and verify_media is None:
                    allocator = rows(lines, "V020_SEC_F_ALLOCATOR_CHECKPOINT")
                    opened = rows(lines, "V020_G1_SNAPSHOT_WRITES_OPEN")
                    open_lsn = (GC_REUSE_OPEN_LSN if gc_reuse else
                                SAME_BOOT_OPEN_LSN if same_boot_restore else 16)
                    if epoch == first_write_epoch:
                        checkpoint = (epoch, GC_REUSE_RESTORE_LSN, 2) if gc_reuse else (epoch, 4, 0)
                        if same_boot_restore:
                            checkpoint = (1, 0, 3)
                            require(rows(lines, "V020_G1_SNAPSHOT_RESTORED_FROZEN")
                                    == [(1, 2, SAME_BOOT_RESTORE_LSN)],
                                    "missing same-boot multi-page RESTORE")
                        sequence = 3 if gc_reuse else 2
                        require(allocator == [checkpoint] and opened == [(epoch, 2, open_lsn)]
                                and rows(lines, "V020_G1_SNAPSHOT_PROTECTION_TERMINAL")
                                == [(epoch, sequence, open_lsn)],
                                "the unified allocator or signed OPEN_WRITES did not qualify")
                    else:
                        checkpoint = ((epoch, GC_REUSE_FSYNC_LSN, 3) if gc_reuse else
                                      (epoch, 34 + int(args.positive_unified_cross_page), 1))
                        if same_boot_restore:
                            checkpoint = (2, SAME_BOOT_FSYNC_LSN, 4)
                            require(rows(lines, "V020_SEC_F_SNAPSHOT_RESTORE_REPLAY")
                                    == [(1, SAME_BOOT_RESTORE_LSN, 2)]
                                    and not rows(lines, "V020_G1_SNAPSHOT_WRITES_REQUALIFIED"),
                                    "mixed replay lost RESTORE or republished write authority")
                        require(allocator == [checkpoint] and not opened
                                and rows(lines, "V020_SEC_F_SNAPSHOT_OPEN_REPLAY")
                                == [(first_write_epoch, open_lsn, epoch)],
                                "the cold allocator or exact OPEN_WRITES replay did not verify")
                witness = symbol(elf, "V020_G1_FILE_RUNTIME_RECEIPTS")
                require(witness["size"] == 32, "unexpected durable ABI witness length")
                copies = struct.unpack("<4Q", dump(qmp, args.output / "receipt-copyouts.bin",
                                                   witness["pa"], witness["size"]))
                receipt_id = (1 << 56) | (4 if verify_namespace is not None else 1)
                require(copies == ((receipt_id, receipt_id, receipt_id, 0) if epoch == first_write_epoch
                                   else (0, 0, receipt_id, 0)), "exact durable reply was not copied out")
                if verify_media is None:
                    verify_write_disk(disk, epoch, args.catalog, unified, args.positive_unified_cross_page,
                                      gc_reuse=gc_reuse, same_boot_restore=same_boot_restore)
                else:
                    verify_media(disk, lines, role_generation=generation)
            if args.fault:
                require(rows(lines, BUSINESS_PROOF) == [(epoch, 3, 2)],
                        "CPU0 did not commit CPU3's stopped-writer proof")
                verify_fault(disk, args.catalog, args.output, epoch, generation)
            return epoch, generation
        finally:
            shutdown(proc, qmp)
            if (same_boot_restore or verify_media is not None) and qmp is not None:
                (args.output / "qmp.jsonl").write_text(
                    "".join(json.dumps(row) + "\n" for row in qmp.transcript))
            if conn is not None:
                conn.close()
            (args.output / "serial.bin").write_bytes(data)
            (args.output / "serial.txt").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "elf", "seed", "catalog", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--patch-sha256", help="pinned PMU patch for same-boot restore")
    parser.add_argument("--epoch", type=int, help="required outside the two-boot namespace fixture")
    parser.add_argument("--generation", default=1, type=int)
    parser.add_argument("--timeout", default=45, type=float)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--fault", action="store_true",
                       help="check the BRK fixture and the stopped CPU3 writer's durable proof")
    modes.add_argument("--positive-read", action="store_true",
                       help="check the signed client's protected mounted reads across aligned windows")
    modes.add_argument("--positive-write", action="store_true",
                       help="check signed WRITE, durable FSYNC and the cold retained receipt")
    modes.add_argument("--positive-unified-write", action="store_true",
                       help="check signed OPEN_WRITES, ordinary CoW FSYNC and cold readback")
    modes.add_argument("--positive-unified-cross-page", action="store_true",
                       help="check signed cross-page CoW, extension, FSYNC and cold readback")
    modes.add_argument("--same-boot-restore", action="store_true",
                       help="check signed same-boot reissue and cross-page FSYNC in epochs 1 and 2")
    modes.add_argument("--native-namespace", action="store_true",
                       help="check signed namespace effects and original receipts across a cold boot")
    args = parser.parse_args()
    args.tls_server = None
    args.positive_unified_cross_page |= args.same_boot_restore
    try:
        require(sha(args.qemu) == args.qemu_sha256, "unexpected QEMU executable")
        if args.native_namespace:
            from verify_v020_file_namespace import run_namespace
            require(args.epoch in (None, 2) and sha(PMU_PATCH) == args.patch_sha256,
                    "namespace validation requires the pinned PMU patch and warm BootEpoch 2")
            args.positive_unified_write = True
            run_namespace(args)
            print("signed FILE namespace integration PASS, BootEpochs 2 and 3")
            return
        require(args.epoch is not None, "the requested FILE mode needs --epoch")
        if args.same_boot_restore:
            require(sha(PMU_PATCH) == args.patch_sha256 and args.epoch in (1, 2),
                    "same-boot restore requires the pinned PMU patch and an epoch in 1..2")
        args.output.mkdir()
        disk = args.output / "scratch.raw"
        clone_raw(args.seed, disk)
        with TemporaryDirectory(prefix="cyx-file-owner-") as transport:
            epoch, generation = run(args, disk, Path(transport) / "qmp.sock",
                                    same_boot_restore=args.same_boot_restore)
        if args.same_boot_restore:
            (args.output / "verification.json").write_text(json.dumps({
                "status": "PASS",
                "scope": "same-boot multi-page restore and selector reissue",
                "boot_epoch": epoch,
                "file_service_generation": generation,
                "restore_lsn": SAME_BOOT_RESTORE_LSN,
                "open_lsn": SAME_BOOT_OPEN_LSN,
                "fsync_lsn": SAME_BOOT_FSYNC_LSN,
                "revoked_selector_refused": True if epoch == 1 else None,
                "cold_gate_closed": True if epoch == 2 else None,
                "elf_sha256": sha(args.elf),
                "qemu_sha256": args.qemu_sha256,
                "patch_sha256": args.patch_sha256,
            }, indent=2) + "\n")
    except (EOFError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"signed file owner: {error}\n")
    case = ("same-boot restore and FILE authority reissue" if args.same_boot_restore else
            "fault proof" if args.fault else "mounted read" if args.positive_read else
            "unified cross-page CoW FSYNC" if args.positive_unified_cross_page else
            "unified CoW FSYNC" if args.positive_unified_write else
            "durable FSYNC" if args.positive_write else "clean exit")
    print(f"signed FILE_SERVICE role12 {case} PASS, BootEpoch {epoch}, generation {generation}")


if __name__ == "__main__":
    main()

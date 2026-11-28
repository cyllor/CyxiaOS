#!/usr/bin/env python3
"""Verify signed snapshot protection settlement with the scratch trust anchor."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from build_v020_role_recovery_fixture import (
    CATALOG_FILES, TARGET, TEST_TRUST_ANCHOR, build_kernel, compile_roles,
)
from package_v020_snapshot_authority import prepare, prepare_restore
from test_v020_signed_scratch_vector import sign_scratch_fixture
import v020_g1_snapshot_wire as wire
from v020_snapshot_envelopes import BITMAP_START, INODE_BYTES
import v020_snapshot_slot_vectors as slot
from v020_snapshot_catalog_vectors import Catalog, Entry, encode as encode_catalog
from v020_g1_genesis import ACL, BOOT, ROOT, SECURITY, SNAPSHOT_HEADS
from verify_v020_sec_f import (
    BLOCK_BYTES, HISTORY, INODE_START, append_redo, at, create_raw, nonempty_pages,
    opening_pages, restored_pages, seal, write_pages,
)
from verify_v020_signed_resident import PMU_PATCH, RECOVERY_NS, boot, require, rows, sha


def build(output, source, open_writes=False, *, supervisor_probe=True, restore=False, multi_page=False):
    output.mkdir()
    catalog, roles, target = (output / name for name in ("catalog", "roles", "target"))
    catalog.mkdir()
    roles.mkdir()
    for name in (*CATALOG_FILES, "file-volume.bin", "file-volume.sig"):
        shutil.copyfile(source / name, catalog / name)
    require((catalog / "offline-ed25519-pubkey.bin").read_bytes() == TEST_TRUST_ANCHOR,
            "expected the public scratch fixture trust anchor")
    config = (catalog / "offline-config.bin").read_bytes()
    volume = output / "volume-id.bin"
    volume.write_bytes(config[16:32])
    principal = output / "recovery-principal-generation.bin"
    principal.write_bytes(config[504:512])
    environment = os.environ.copy()
    for name in ("CYXIA_TLS_SIGNER_KEY_FILE", "CYXIA_PREDECESSOR_STARTUP_CATALOG_DIR"):
        environment.pop(name, None)
    environment.update(CYXIA_STARTUP_CATALOG_DIR=str(catalog),
                       CYXIA_STARTUP_ROLE_PACKAGES_DIR=str(roles), CARGO_TARGET_DIR=str(target),
                       CYX_SNAPSHOT_AUTHORITY_TEST_VOLUME=str(volume),
                       CYX_SNAPSHOT_AUTHORITY_TEST_PRINCIPAL_GENERATION=str(principal))
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_OPEN_WRITES", None)
    environment.pop("CYX_SNAPSHOT_AUTHORITY_TEST_ALLOCATOR_ONLY", None)
    if open_writes:
        environment["CYX_SNAPSHOT_AUTHORITY_TEST_OPEN_WRITES"] = "1"
    if not supervisor_probe or restore or multi_page:
        environment["CYX_SNAPSHOT_AUTHORITY_TEST_ALLOCATOR_ONLY"] = "1"
    compile_roles(roles, environment, lambda role: (
        "snapshot_authority_fixture.rs" if role == 11 else "main.rs", []))
    build_kernel(output / "prepare.log", environment, False)
    inputs = tuple((target / TARGET / "release/build").glob(
        "cyxia-kernel-*/out/startup-catalog/lifecycle-packages-to-sign.bin"))
    require(len(inputs) == 1, "expected the compiled protected lifecycle roster")
    roster = inputs[0].read_bytes()
    authority, message = prepare(config, (catalog / "file-volume.bin").read_bytes(), roster)
    with TemporaryDirectory(prefix="cyx-snapshot-authority-sign-") as directory:
        def sign(data):
            return sign_scratch_fixture(Path(directory), data)

        (catalog / "lifecycle-packages.sig").write_bytes(sign(roster))
        (catalog / "snapshot-authority.bin").write_bytes(authority)
        (catalog / "snapshot-authority.sig").write_bytes(sign(message))
        if restore or multi_page:
            _, request, _ = restore_fixture(config, multi_page=multi_page)
            intent, signed = prepare_restore(config, message, request, 1, 1)
            (catalog / "snapshot-restore.bin").write_bytes(intent)
            (catalog / "snapshot-restore.sig").write_bytes(sign(signed))
    build_kernel(output / "build.log", environment, False)
    shutil.copyfile(target / TARGET / "release/cyxia-kernel", output / "kernel.elf")


def verify(args):
    require(sha(args.qemu) == args.qemu_sha256 and sha(PMU_PATCH) == args.patch_sha256,
            "expected the pinned per-vCPU PMU simulator and patch")
    config = (args.output / "catalog/offline-config.bin").read_bytes()
    if args.open_writes:
        verify_live_open(args, config)
        return
    if args.restore or args.restore_multi or args.restore_legacy_replay:
        verify_live_restore(args, config, multi_page=args.restore_multi, legacy_replay=args.restore_legacy_replay)
        return
    pages = nonempty_pages(config)
    uuid = config[16:32]
    generation, = struct.unpack_from("<Q", config, 504)
    pages[4252] = wire.header({15: (generation, 0)}, uuid=uuid, generation=1)
    key = struct.pack("<16sIQQ", uuid, 15, generation, 1)
    request = wire.read_request(wire.frame(0x27, 1, struct.pack("<QII", 1, 1, 0), key), 1)
    pending = wire.record(request, state=1).ljust(BLOCK_BYTES, b"\0")
    terminal = wire.record(request, state=2, log=1, txid=3, lsn=12, payload=struct.pack("<QII", 2, 1, 1))
    settled = terminal.ljust(BLOCK_BYTES, b"\0")
    header = wire.header({15: (generation, 1)}, uuid=uuid, generation=2)
    protection = bytearray(pages[4268])
    struct.pack_into("<Q", protection, 24, 3)
    struct.pack_into("<Q", protection, 48, 2)
    protection[138] = 1
    protection = seal(protection, 32)
    redo = {}
    append_redo(redo, 8, 5, 2, ((4252, header), (4260, pending)), epoch=1)
    append_redo(redo, 14, 9, 3, ((4260, settled), (4268, protection)), epoch=1)
    disk = args.output / "scratch.raw"
    with create_raw(disk) as raw:
        write_pages(raw, pages)

    def verify_boot(name, epoch):
        output = args.output / name
        result = boot(str(args.qemu), args.output / "kernel.elf", output, args.timeout, disk, epoch,
                      expected_policy_envelope=config)
        require(result["status"] == "PASS", f"{name}: {result.get('error')}")
        lines = (output / "serial.txt").read_text().splitlines()
        require(rows(lines, "V020_G1_SNAPSHOT_PROTECTION_AUTH") == [(epoch, 1, 0x27)]
                and rows(lines, "V020_G1_SNAPSHOT_PROTECTION_TERMINAL") == [(epoch, 1, 12)]
                and not rows(lines, "V020_G1_SNAPSHOT_RUNTIME_REFUSED"),
                f"{name}: the Supervisor did not retrieve the exact terminal outcome")
        replay = [] if epoch == 1 else [(1, 12, 2)]
        require(rows(lines, "V020_SEC_F_SNAPSHOT_FREEZE_REPLAY") == replay,
                f"{name}: protection replay disagrees with the selected BootPair")
        budget = rows(lines, "V020_G1_SNAPSHOT_RUNTIME_BUDGET")
        require(len(budget) == 1 and all(0 < used <= batches * quota and quota == RECOVERY_NS
                                         for batches, used, quota in budget),
                f"{name}: the protection work did not settle within paid CPU0 batches")
        result["protection_budget"] = budget[0]
        return result

    result = verify_boot("qemu", 1)
    with disk.open("rb") as raw:
        require(all(at(raw, number) == block for number, block in redo.items())
                and at(raw, 20) == bytes(BLOCK_BYTES), "live protection redo differs from its exact two groups")
        expected = b"".join(pages.get(block, bytes(BLOCK_BYTES)) for block in range(4131, 4269))
        require(at(raw, 4131, len(expected)) == expected, "live protection modified an uncheckpointed home")

    cold = verify_boot("qemu-reopen", 2)
    pages.update({4252: header, 4260: settled, 4268: protection})
    expected = b"".join(pages.get(block, bytes(BLOCK_BYTES)) for block in range(4131, 4269))
    with disk.open("rb") as raw:
        checkpoint = max(struct.unpack_from("<3Q", at(raw, index), 32) for index in (0, 1))
        protected = at(raw, 4131, len(expected))
        require(checkpoint == (2, 12, 2) and protected == expected
                and at(raw, 8, 12 * BLOCK_BYTES) == bytes(12 * BLOCK_BYTES)
                and at(raw, BITMAP_START) == pages[BITMAP_START],
                "cold checkpoint or retained protection receipt differs")
    result.update(protected_homes_sha256=sha256(protected).hexdigest(), checkpoint=checkpoint,
                  reopened=cold,
                  qemu_sha256=args.qemu_sha256, patch_sha256=args.patch_sha256,
                  scope="signed FREEZE_SET, cold checkpoint and exact terminal replay")
    (args.output / "verification.json").write_text(json.dumps(result, indent=2) + "\n")


def restore_fixture(config, *, multi_page=False, writable=False, legacy_replay=False):
    """Build a frozen live tree, its target, and a retained mirror of the live blocks."""
    require(not (legacy_replay and multi_page), "legacy RESTORE replay covers a single changed inode page")
    pages = nonempty_pages(config)
    uuid = config[16:32]
    generation, = struct.unpack_from("<Q", config, 504)
    key = struct.pack("<16sIQQ", uuid, 15, generation, 1)
    snapshot = struct.pack("<16sQIIQ", uuid, 1, 0, 0, 1)
    request = wire.frame(0x23, 1, snapshot + struct.pack("<II", 2, 0), key, 1)
    target = slot.Identity(uuid, 1, 0, 1, 1, 0, 10)
    predecessor = slot.Identity(uuid, 2, 3, 1, 1, 0, 10)
    inodes = range(INODE_START, INODE_START + slot.MIRROR_PAGES)
    live = [bytearray(pages[home]) for home in inodes]
    historic = [bytearray(pages[target.block() + 1 + index]) for index in range(len(live))]
    files = [(1, ROOT + 1, ROOT + 3, b"X" * len(HISTORY), HISTORY, 0 if writable else 1)]
    if multi_page:
        # Exercise the final business inode page, far from the root and first file.
        distant = 211
        body = b"retained distant inode bytes\n"
        files.append((distant, ROOT + 4, ROOT + 5, b"Y" * len(body), body, 7))
        name = b"distant.txt"
        entry = struct.pack("<IHHQ", distant, len(name), 0, 1) + name
        for root, inode_page in ((ROOT, live[0]), (ROOT + 2, historic[0])):
            inode_page[:INODE_BYTES] = slot.inode(2, 1, 256, root)
            directory = bytearray(pages[root])
            directory[128:256] = seal(bytearray(entry.ljust(128, b"\0")), 124)
            pages[root] = bytes(directory)
        bitmap = bytearray(pages[BITMAP_START])
        for block in (ROOT + 4, ROOT + 5):
            bitmap[block // 8] |= 1 << (block % 8)
        pages[BITMAP_START] = bytes(bitmap)
        acl_home, acl_offset = divmod(distant * 64, BLOCK_BYTES)
        acl = bytearray(pages[ACL + acl_home])
        principal = struct.unpack_from("<QQ", config, 256)
        row = struct.pack("<II3QIIQI", distant, 1, 1, *principal, 1 << 8, 0, 1, 0)
        acl[acl_offset:acl_offset + 64] = seal(bytearray(row.ljust(64, b"\0")), 60)
        pages[ACL + acl_home] = bytes(acl)
    if writable:
        acl = bytearray(pages[ACL])
        row = bytearray(acl[64:128])
        struct.pack_into("<I", row, 32, (1 << 8) | (1 << 9) | (1 << 13))
        acl[64:128] = seal(row, 60)
        pages[ACL] = bytes(acl)

    for inode, live_home, historical_home, current_body, historical_body, sequence in files:
        index, offset = divmod(inode * INODE_BYTES, BLOCK_BYTES)
        row = bytearray(slot.inode(1, 1, len(current_body), live_home))
        struct.pack_into("<Q", row, 24, sequence)
        live[index][offset:offset + INODE_BYTES] = seal(row, 252)
        historic[index][offset:offset + INODE_BYTES] = slot.inode(1, 1, len(historical_body), historical_home)
        pages[live_home] = current_body.ljust(BLOCK_BYTES, b"\0")
        pages[historical_home] = historical_body.ljust(BLOCK_BYTES, b"\0")
    pages.update(zip(inodes, map(bytes, live), strict=True))
    entries = [Entry()] * 8
    for identity, mirror, store in ((target, historic, 1), (predecessor, live, None)):
        home = identity.block()
        descriptor = slot.encode(identity, store, sha256(b"".join(mirror)).digest())
        pages[home] = descriptor
        pages.update((home + 1 + index, bytes(page)) for index, page in enumerate(mirror))
        entries[identity.slot] = Entry(identity.generation, identity, sha256(descriptor).digest())

    catalog_home = SNAPSHOT_HEADS["catalog"]
    protection_home = SNAPSHOT_HEADS["protection"]
    header_home = SNAPSHOT_HEADS["request"]
    record_home = header_home + 8
    pages[catalog_home] = encode_catalog(Catalog(uuid, 3, 3, tuple(entries)))
    pages[header_home] = wire.header({15: (generation, 0)}, uuid=uuid, generation=1)
    pages[record_home] = bytes(BLOCK_BYTES)
    prior = bytearray(pages[protection_home])
    prior[138] = 1
    struct.pack_into("<Q", prior, 72 + 3 * 8, 86_400_000_000_000)
    pages[protection_home] = seal(prior, 32)

    parsed = wire.read_request(request, 1)
    pending = wire.record(parsed, state=1, snapshot=snapshot)
    outcome = snapshot + struct.pack("<QQ16sQQII", 1, 2, uuid, 1, 4, 1, 0)
    witnessed = (INODE_START,) if legacy_replay else inodes
    commit_lsn = 4 + sum(count + 2 for count in (3 + len(witnessed), 3, 2 + len(witnessed)))
    terminal = wire.record(parsed, state=2, snapshot=snapshot, new_view=2, log=1, txid=4,
                           payload=outcome, lsn=commit_lsn)
    header = wire.header({15: (generation, 1)}, uuid=uuid, generation=2)
    prepared = bytearray(prior)
    struct.pack_into("<Q", prepared, 24, 3)
    prepared[137] = 1
    prepared[176:208] = pending[52:84]
    settled = bytearray(prior)
    struct.pack_into("<Q", settled, 24, 4)
    struct.pack_into("<Q", settled, 56, 2)
    settled[137] = 2
    settled[176:208] = terminal[184:216]
    restored = [bytearray(page) for page in historic]
    for inode, _, _, _, _, sequence in files:
        index, offset = divmod(inode * INODE_BYTES, BLOCK_BYTES)
        struct.pack_into("<Q", restored[index], offset + 24, sequence)
        row = restored[index][offset:offset + INODE_BYTES]
        restored[index][offset:offset + INODE_BYTES] = seal(row, 252)
    groups = (
        tuple((home, pages[home]) for home in (protection_home, header_home, record_home, *witnessed)),
        ((header_home, header), (record_home, pending.ljust(BLOCK_BYTES, b"\0")),
         (protection_home, seal(prepared, 32))),
        ((record_home, terminal.ljust(BLOCK_BYTES, b"\0")), (protection_home, seal(settled, 32)),
         *((home, bytes(restored[home - INODE_START])) for home in witnessed)),
    )
    return pages, request, groups


def verify_live_restore(args, config, *, multi_page=False, legacy_replay=False):
    pages, _, groups = restore_fixture(config, multi_page=multi_page, legacy_replay=legacy_replay)
    restored_inodes = [home for home, image in groups[2][2:] if pages[home] != image]
    expected_inodes = [INODE_START, INODE_START + 13] if multi_page else [INODE_START]
    require(restored_inodes == expected_inodes, "fixture must change the intended business inode pages")
    redo = {}
    first, lsn = 8, 5
    for transaction, images in enumerate(groups, start=2):
        append_redo(redo, first, lsn, transaction, images, epoch=1)
        first += 2 * len(images) + 2
        lsn += len(images) + 2
    commit_lsn = lsn - 1
    disk = args.output / ("scratch-restore-legacy.raw" if legacy_replay else "scratch-restore.raw")
    if legacy_replay:
        epoch_one = restored_pages(config)
        append_redo(redo, 2, 1, 1, ((SECURITY, epoch_one[SECURITY]), (BOOT, epoch_one[BOOT])), epoch=1)
    with create_raw(disk) as raw:
        write_pages(raw, {**pages, **redo} if legacy_replay else pages)

    def run(name, epoch):
        output = args.output / name
        restored = [(1, 2, commit_lsn)] if epoch == 1 else []
        replay = [] if epoch == 1 else [(1, commit_lsn, 2)]
        boundary = (("V020_G1_SNAPSHOT_RESTORED_FROZEN", restored[0]) if epoch == 1
                    else ("V020_SEC_F_SNAPSHOT_RESTORE_REPLAY", replay[0]))
        result = boot(str(args.qemu), args.output / "kernel.elf", output, args.timeout, disk,
                      epoch, expected_policy_envelope=config, snapshot_boundary=boundary)
        require(result["status"] == "PASS", f"{name}: {result.get('error')}")
        lines = (output / "serial.txt").read_text().splitlines()
        require(rows(lines, "V020_G1_SNAPSHOT_RESTORED_FROZEN") == restored
                and rows(lines, "V020_SEC_F_SNAPSHOT_RESTORE_REPLAY") == replay
                and not rows(lines, "V020_G1_SNAPSHOT_WRITES_OPEN")
                and not rows(lines, "V020_G1_SNAPSHOT_WRITES_REQUALIFIED")
                and not rows(lines, "V020_G1_SNAPSHOT_RUNTIME_REFUSED"),
                f"{name}: restore producer or exact replay did not succeed")
        return result

    home_images = {home: image for home, image in pages.items()
                   if home >= BITMAP_START and home not in (BOOT, SECURITY)}
    empty = bytes(BLOCK_BYTES)
    home_images.update((home, pages.get(home, empty)) for home in range(BITMAP_START, BITMAP_START + 4))
    if legacy_replay:
        result = run("qemu-restore-legacy-reopen", 2)
    else:
        result = run("qemu-restore", 1)
        with disk.open("rb") as raw:
            require(all(at(raw, home) == block for home, block in redo.items())
                    and at(raw, first) == empty
                    and all(at(raw, home) == image for home, image in home_images.items()),
                    "online RESTORE redo or predecessor readback differs")
        result["reopened"] = run("qemu-restore-reopen", 2)
    home_images.update(groups[1] + groups[2])
    retired_log = bytes((first - 8) * BLOCK_BYTES)
    with disk.open("rb") as raw:
        checkpoint = max(struct.unpack_from("<3Q", at(raw, index), 32) for index in (0, 1))
        require(checkpoint == (2, commit_lsn, 2)
                and at(raw, 8, len(retired_log)) == retired_log
                and all(at(raw, home) == image for home, image in home_images.items()),
                "RESTORE altered retained allocations or failed exact cold replay")
    scope = ("signed compact RESTORE checkpoint replay" if legacy_replay
             else "signed EL1 RESTORE and exact checkpoint replay")
    result.update(checkpoint=checkpoint, qemu_sha256=args.qemu_sha256,
                  patch_sha256=args.patch_sha256, scope=scope,
                  restored_inode_homes=restored_inodes, restore_redo_images=list(map(len, groups)))
    report = "restore-legacy-verification.json" if legacy_replay else "restore-verification.json"
    (args.output / report).write_text(json.dumps(result, indent=2) + "\n")


def verify_live_open(args, config):
    expected, header, (settled, protection) = opening_pages(config)
    pages = {number: page for number, page in expected.items() if not 2 <= number < 20}
    disk = args.output / "scratch.raw"
    with create_raw(disk) as raw:
        write_pages(raw, pages)

    def verify_boot(name, epoch, live):
        output = args.output / name
        result = boot(str(args.qemu), args.output / "kernel.elf", output, args.timeout, disk,
                      epoch, expected_policy_envelope=config)
        require(result["status"] == "PASS", f"{name}: {result.get('error')}")
        lines = (output / "serial.txt").read_text().splitlines()
        require(rows(lines, "V020_G1_SNAPSHOT_PROTECTION_AUTH") == [(epoch, 1, 0x29)]
                and rows(lines, "V020_G1_SNAPSHOT_PROTECTION_TERMINAL") == [(epoch, 2, 16)]
                and not rows(lines, "V020_G1_SNAPSHOT_RUNTIME_REFUSED"),
                f"{name}: the signed Supervisor did not settle the exact OPEN_WRITES")
        require(rows(lines, "V020_G1_SNAPSHOT_WRITES_OPEN") == ([(2, 2, 16)] if live else [])
                and rows(lines, "V020_G1_SNAPSHOT_WRITES_REQUALIFIED") == ([] if live else [(3, 2, 16)])
                and rows(lines, "V020_SEC_F_SNAPSHOT_OPEN_REPLAY") == ([] if live else [(2, 16, 3)]),
                f"{name}: write qualification crossed the wrong authorization boundary")
        budget = rows(lines, "V020_G1_SNAPSHOT_RUNTIME_BUDGET")
        require(len(budget) == 1 and all(0 < used <= batches * quota and quota == RECOVERY_NS
                                         for batches, used, quota in budget),
                f"{name}: the protection work did not settle within paid CPU0 batches")
        result["protection_budget"] = budget[0]
        return result

    result = verify_boot("qemu", 2, True)
    with disk.open("rb") as raw:
        require(all(at(raw, number) == expected[number] for number in range(8, 20))
                and (at(raw, 4252), at(raw, 4260), at(raw, 4268))
                == (pages[4252], pages[4260], pages[4268]),
                "online OPEN_WRITES differs from the exact admission and settlement groups")

    cold = verify_boot("qemu-reopen", 3, False)
    pages.update({4252: header, 4260: settled, 4268: protection})
    expected_protected = b"".join(pages.get(block, bytes(BLOCK_BYTES)) for block in range(4131, 4269))
    with disk.open("rb") as raw:
        checkpoint = max(struct.unpack_from("<3Q", at(raw, index), 32) for index in (0, 1))
        protected = at(raw, 4131, len(expected_protected))
        require(checkpoint == (3, 16, 3) and protected == expected_protected
                and at(raw, BITMAP_START) == pages[BITMAP_START],
                "cold checkpoint changed unrelated protected custody")
    result.update(protected_homes_sha256=sha256(protected).hexdigest(), checkpoint=checkpoint,
                  reopened=cold, qemu_sha256=args.qemu_sha256, patch_sha256=args.patch_sha256,
                  scope="signed online OPEN_WRITES from an exact checkpointed RESTORE")
    (args.output / "verification.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, help="build with this signed scratch volume catalog")
    parser.add_argument("--qemu", type=Path, help="verify an already built fixture in this QEMU")
    parser.add_argument("--qemu-sha256")
    parser.add_argument("--patch-sha256")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--open-writes", action="store_true",
                        help="exercise OPEN_WRITES from a signed nonempty restored volume")
    modes.add_argument("--restore", action="store_true", help="exercise a signed EL1 RESTORE intent")
    modes.add_argument("--restore-multi", action="store_true",
                       help="exercise a signed EL1 RESTORE that changes two nonadjacent inode pages")
    modes.add_argument("--restore-legacy-replay", action="store_true",
                       help="verify cold replay of the earlier signed single-page redo shape")
    parser.add_argument("--timeout", type=float, default=180)
    args = parser.parse_args()
    if not args.catalog and not args.qemu:
        parser.error("supply --catalog to build or --qemu to verify")
    args.output = args.output.resolve()
    try:
        if args.catalog:
            build(args.output, args.catalog, args.open_writes, restore=args.restore or args.restore_legacy_replay,
                  multi_page=args.restore_multi)
        if args.qemu:
            verify(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

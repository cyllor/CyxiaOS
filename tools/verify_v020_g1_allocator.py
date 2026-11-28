#!/usr/bin/env python3
"""Verify timed native expiry, allocator handoff, and reuse of reclaimed blocks."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import v020_g1_snapshot_wire as wire
from build_v020_file_read_fixture import (
    build as build_file_fixture, enable_file_write, unified_writable_pages,
)
from v020_g1_genesis import ACL, BOOT, INDEX, ROOT, SECURITY, SNAPSHOT_HEADS
from v020_snapshot_catalog_vectors import Entry, decode as decode_catalog, encode as encode_catalog
from v020_snapshot_envelopes import BITMAP_START, BLOCK_BYTES, INODE_BYTES, INODE_START, crc32c_zeroed
import v020_snapshot_slot_vectors as slot
from verify_v020_file_owner import GC_REUSE_FSYNC_LSN, GC_REUSE_RESTORE_LSN, run as run_file_owner
from verify_v020_sec_f import HISTORY, append_redo, at, clone_raw, create_raw, nonempty_pages, rejected, seal, write_pages
from verify_v020_signed_resident import PMU_PATCH, boot, require, rows, sha
from verify_v020_snapshot_authority import build


CATALOG = SNAPSHOT_HEADS["catalog"]
PROTECTION = SNAPSHOT_HEADS["protection"]
REQUEST_STORE = SNAPSHOT_HEADS["request"]
MAINTENANCE_SLOT = 14
DELETE_HOME = REQUEST_STORE + 1 + 48 // 8
DELETE_LSN = 12
GC_LSN = DELETE_LSN + 6 + 2
RETIRED_SLOT = 6
RELEASED = (ROOT + 4, ROOT + 5)
ONLINE_QUANTUM_NS = 60 * 10**9
ONLINE_DEADLINE_NS = 3600 * 10**9
ONLINE_AGE = "V020_G1_ONLINE_AGE"
ONLINE_DELETE = "V020_G1_ONLINE_DELETE"
ONLINE_GC = "V020_G1_ONLINE_GC"
ONLINE_EPOCH = 2
ONLINE_PROTECTION_LSN = 16
ONLINE_PROTECTION_TXID = 4
RECOVERY_ROW = REQUEST_STORE + 8
ONLINE_AGE_LSN = ONLINE_PROTECTION_LSN + 4 + 6
ONLINE_DELETE_LSN = ONLINE_AGE_LSN + 4 + 5 + 4 + 4
ONLINE_GC_LSN = ONLINE_DELETE_LSN + 4 + 8 + 8
ONLINE_FSYNC_LSN = ONLINE_GC_LSN + 4 + 18
ONLINE_WINDOW_NS = 100_000_000


def online_expiration_pages(config):
    """An active on-demand root expires only after the first paid online-age increment."""
    pages = unified_writable_pages(config)
    prior_live = nonempty_pages(config)
    expiring_seed = gc_checkpoint_pages(config, active=True)
    catalog = decode_catalog(CATALOG, pages[CATALOG])
    long_root = catalog.entries[3].capture
    expiring = decode_catalog(CATALOG, expiring_seed[CATALOG]).entries[RETIRED_SLOT].capture
    expiring = replace(expiring, snapshot_id=catalog.next_snapshot_id)
    entries = list(catalog.entries)
    for root, source, first in (
        (long_root, prior_live, INODE_START),
        (expiring, expiring_seed, expiring.block() + 1),
    ):
        mirror = b"".join(source[first + i] for i in range(slot.MIRROR_PAGES))
        home = root.block()
        descriptor = slot.encode(root, None, sha256(mirror).digest())
        pages[home] = descriptor
        for i in range(slot.MIRROR_PAGES):
            pages[home + i + 1] = mirror[i * BLOCK_BYTES:(i + 1) * BLOCK_BYTES]
        entries[root.slot] = Entry(root.generation, root, sha256(descriptor).digest())
    pages[CATALOG] = encode_catalog(replace(catalog, generation=catalog.generation + 1,
                                           next_snapshot_id=expiring.snapshot_id + 1,
                                           entries=tuple(entries)))
    for source, homes in ((prior_live, (ROOT, ROOT + 1)), (expiring_seed, RELEASED)):
        for home in homes:
            pages[home] = source[home]
            with_allocation(pages, home, True)

    protection = bytearray(pages[PROTECTION])
    age = ONLINE_DEADLINE_NS - ONLINE_QUANTUM_NS // 2
    struct.pack_into("<Q", protection, 64, age)
    # The sole short-periodic root reaches the same deadline and is still
    # protected by the per-tier minimum. Only slot 6 may retire here.
    struct.pack_into("<Q", protection, 72, ONLINE_DEADLINE_NS)
    struct.pack_into("<Q", protection, 72 + 3 * 8, 144 * 3600 * 10**9)
    struct.pack_into("<Q", protection, 72 + RETIRED_SLOT * 8, ONLINE_DEADLINE_NS)
    # The independently authored RestoreFrozen checkpoint keeps cleanup
    # allowed. The live write gate still needs the signed Supervisor's OPEN.
    protection[138] = 0
    pages[PROTECTION] = seal(protection, 32)
    maintenance, = struct.unpack_from("<Q", config, 256 + MAINTENANCE_SLOT * 16 + 8)
    recovery, = struct.unpack_from("<Q", config, 504)
    pages[REQUEST_STORE] = wire.header({MAINTENANCE_SLOT: (maintenance, 0), 15: (recovery, 1)},
                                       uuid=catalog.uuid, generation=2)
    return pages


def online_expected_homes(config, seed, age, drop_lsn, drop_txid, drop_epoch):
    """Independent expiry and collection projection of a single frozen root census."""
    pages = dict(seed)
    catalog = decode_catalog(CATALOG, pages[CATALOG])
    retired = catalog.entries[RETIRED_SLOT].capture
    require(retired is not None, "timed fixture starts without its active on-demand root")
    entries = list(catalog.entries)
    entries[RETIRED_SLOT] = Entry(retired.generation)
    pages[CATALOG] = encode_catalog(replace(catalog, generation=catalog.generation + 2,
                                           entries=tuple(entries)))
    protection = bytearray(seed[PROTECTION])
    generation, protection_generation, view, initial_age = struct.unpack_from("<Q16x3Q", protection, 24)
    require(initial_age < ONLINE_DEADLINE_NS <= age == initial_age + ONLINE_QUANTUM_NS,
            "online age did not cross only the first complete quantum")
    maintenance, = struct.unpack_from("<Q", config, 256 + MAINTENANCE_SLOT * 16 + 8)
    recovery, = struct.unpack_from("<Q", config, 504)
    key = struct.pack("<16sIQQ", catalog.uuid, MAINTENANCE_SLOT, maintenance, 1)
    source = struct.pack("<16sQIIQ", catalog.uuid, retired.snapshot_id, retired.slot, 0,
                         retired.generation)
    delete = wire.read_request(wire.frame(0x22, 1, source, key=key), 1)
    done = wire.record(delete, state=2, snapshot=source, log=drop_epoch, txid=drop_txid,
                       lsn=drop_lsn, payload=source + struct.pack("<QII", drop_lsn, 1, 0))
    pages[DELETE_HOME] = done.ljust(BLOCK_BYTES, b"\0")
    pages[REQUEST_STORE] = wire.header({MAINTENANCE_SLOT: (maintenance, 1), 15: (recovery, 2)},
                                       uuid=catalog.uuid, generation=4)

    key = struct.pack("<16sIQQ", catalog.uuid, 15, recovery, 2)
    restore = seed[RECOVERY_ROW][:512]
    body = struct.pack("<Q", protection_generation) + restore[16:52] + bytes(4)
    open_request = wire.read_request(wire.frame(0x29, 2, body, key, view), 1)
    opened = wire.record(open_request, state=2, new_view=view, log=2, txid=ONLINE_PROTECTION_TXID,
                         lsn=ONLINE_PROTECTION_LSN,
                         payload=struct.pack("<QII", protection_generation + 1, 0, 0))
    pages[RECOVERY_ROW] = (restore + opened).ljust(BLOCK_BYTES, b"\0")
    struct.pack_into("<Q", protection, 24, generation + 3)
    struct.pack_into("<Q", protection, 48, protection_generation + 1)
    struct.pack_into("<Q", protection, 64, age)
    struct.pack_into("<Q", protection, 72 + RETIRED_SLOT * 8, 0)
    protection[136:138] = bytes((1, 0))
    protection[144:176] = opened[184:216]
    protection[176:208] = bytes(32)
    pages[PROTECTION] = seal(protection, 32)
    for home in RELEASED:
        with_allocation(pages, home, False)
    return pages


def read_current_redo(disk, checkpoint, *, extent_limit=64):
    """Re-encode every current record from the independent wire reference."""
    generation, lsn, log_epoch = checkpoint
    groups = []
    cursor = 2
    while any(begin := at(disk, cursor)):
        count, = struct.unpack_from("<I", begin, 64)
        require(1 <= count <= 6 and cursor + 2 + 2 * count < extent_limit,
                "unexpected extent in the signed FILE journal")
        expected = {}
        images = []
        for index in range(count):
            redo = at(disk, cursor + 1 + 2 * index, 2 * BLOCK_BYTES)
            home, = struct.unpack_from("<Q", redo, 40)
            images.append((home, redo[64:64 + BLOCK_BYTES]))
        require(len(dict(images)) == count, "duplicate redo home")
        txid = generation + len(groups)
        append_redo(expected, cursor, lsn + 1, txid, images, epoch=log_epoch)
        require(all(at(disk, home) == raw for home, raw in expected.items()),
                "current journal differs from its canonical complete redo")
        lsn += 2 + count
        groups.append((txid, lsn, dict(images)))
        cursor += 2 + 2 * count
    return groups


def read_checkpoint_pair(disk, genesis):
    copies = [at(disk, home) for home in (0, 1)]
    require(all(raw[:32] == genesis[:32] and raw[56:76] == genesis[56:76] and raw[80:] == genesis[80:]
                and seal(bytearray(raw), 76) == raw for raw in copies),
            "untrusted superblock copy after online maintenance")
    prior, selected = sorted(struct.unpack_from("<3Q", raw, 32) for raw in copies)
    require(prior[0] + 1 == selected[0] == selected[2] == prior[2] + 1
            and prior[1] < selected[1]
            and struct.unpack_from("<3Q", copies[(selected[0] + 1) % 2], 32) == selected,
            "online checkpoint did not alternate to the next selected generation")
    return prior, selected


def verify_security_pair(boot_page, security, config, epoch, role_generation):
    prefix = struct.pack("<IHH16sQ", 0x43594245, 1, 40, config[16:32], epoch)
    require(boot_page[:32] == prefix and seal(bytearray(boot_page), 32) == boot_page,
            "maintenance changed the durable BootEpoch authority")
    require(security[:4] == b"SSYC" and security[8:24] == config[16:32]
            and seal(bytearray(security), 72) == security
            and struct.unpack_from("<Q", security, 64) == (epoch,)
            and struct.unpack_from("<3Q", security, 32) == struct.unpack_from("<3Q", config, 40)
            and struct.unpack_from("<Q", security, 80) == struct.unpack_from("<Q", config, 32)
            and security[88:120] == sha256(config).digest()
            and struct.unpack_from("<8Q", security, 120) == (1,) * 8
            and struct.unpack_from("<Q", security, 120 + 11 * 8) == (role_generation,)
            and not struct.unpack_from("<Q", security, 56)[0] & (1 << 11),
            "runtime roles were detached from their authenticated security pair")


def verify_online_file_receipt(initial_inode, inode, data, receipt, bitmap, fsync):
    contents = (b"G1 write" + HISTORY[8:]).ljust(BLOCK_BYTES, b"\0")
    reused, spare = RELEASED
    expected_inode = bytearray(initial_inode)
    file_row = bytearray(expected_inode[INODE_BYTES:2 * INODE_BYTES])
    struct.pack_into("<Q", file_row, 24, 1)
    struct.pack_into("<I", file_row, 52, reused)
    expected_inode[INODE_BYTES:2 * INODE_BYTES] = seal(file_row, 252)
    require(data == contents and inode == expected_inode,
            "FSYNC did not publish the reclaimed physical block in the live inode")
    terminal = receipt[:192]
    require(struct.unpack_from("<3Q", terminal, 64) == fsync
            and struct.unpack_from("<Q", terminal, 24) == (ONLINE_EPOCH,)
            and struct.unpack_from("<QHHII", terminal, 88) == (1, 3, 0, 0, len(HISTORY))
            and terminal[140:172] == sha256(contents).digest()
            and struct.unpack_from("<I", terminal, 188)[0] == crc32c_zeroed(terminal, 188),
            "FSYNC lost its exact persistent receipt at the online allocator boundary")
    require(bitmap[reused // 8] & (1 << (reused % 8)) and not bitmap[spare // 8] & (1 << (spare % 8)),
            "online FILE allocated the wrong bitmap ownership")
    return sha256(terminal).hexdigest()


def verify_online_media(image, lines, config, seed, role_generation, before=None):
    age = ONLINE_DEADLINE_NS + ONLINE_QUANTUM_NS // 2
    expected = online_expected_homes(config, seed, age, ONLINE_DELETE_LSN, 7, 4)
    deletion_generation = decode_catalog(CATALOG, seed[CATALOG]).generation + 1
    as_open = (ONLINE_EPOCH, 2, ONLINE_PROTECTION_LSN)
    if before is None:
        boundaries = (
            ("V020_SIGNED_RESIDENT_BOOT", (ONLINE_EPOCH, 8, 0)),
            ("V020_G1_SNAPSHOT_WRITES_OPEN", as_open),
            (ONLINE_AGE, (ONLINE_EPOCH, age, ONLINE_AGE_LSN)),
            (ONLINE_DELETE, (ONLINE_EPOCH, ONLINE_DELETE_LSN, deletion_generation)),
            (ONLINE_GC, (ONLINE_EPOCH, ONLINE_GC_LSN, len(RELEASED))),
        )
        positions = []
        for label, values in boundaries:
            require(rows(lines, label) == [values], f"missing or repeated {label}: {rows(lines, label)}")
            positions.append(next(i for i, line in enumerate(lines) if line.startswith(label + " ")))
        require(positions == sorted(positions), "online timer or checkpoints ran before their predecessors")
        progress = rows(lines[positions[0]:positions[2]], "V020_SIGNED_RESIDENT_PROGRESS")
        # These independent role reports are sampled every four 100ms
        # windows, so they can witness slightly less than the full quantum.
        sampled_online_ns = (progress[-1][0] - progress[0][0]) * ONLINE_WINDOW_NS if progress else 0
        require(sampled_online_ns >= ONLINE_QUANTUM_NS - 10 * ONLINE_WINDOW_NS,
                "expiry began before the running guest had passed its online age interval")
        budget = rows(lines, "V020_G1_SNAPSHOT_RUNTIME_BUDGET")
        require(budget and all(0 < used <= batches * quota and quota == 8_000_000
                               for batches, used, quota in budget),
                "online snapshot work did not fit paid recovery batches")
    else:
        require(not any(rows(lines, label) for label in (ONLINE_AGE, ONLINE_DELETE, ONLINE_GC,
                    "V020_G1_SNAPSHOT_WRITES_OPEN", "V020_G1_SNAPSHOT_WRITES_REQUALIFIED")),
                "cold reopen repeated maintenance or reopened writes without independent authority")

    with image.open("rb") as raw:
        previous, checkpoint = read_checkpoint_pair(raw, seed[0])
        boot_page, security = at(raw, BOOT), at(raw, SECURITY)
        verify_security_pair(boot_page, security, config, ONLINE_EPOCH, role_generation)
        for home in (CATALOG, PROTECTION, REQUEST_STORE, DELETE_HOME, RECOVERY_ROW,
                     *range(ACL, ACL + 4), *range(ROOT, ROOT + 4),
                     *range(SNAPSHOT_HEADS["slot"], REQUEST_STORE)):
            require(at(raw, home) == expected.get(home, bytes(BLOCK_BYTES)),
                    f"online maintenance changed an unexpected retained home {home}")
        receipt_home = BOOT + 1
        groups = read_current_redo(raw, checkpoint)
        if before is None:
            require(previous == (5, ONLINE_DELETE_LSN, 5) and checkpoint == (6, ONLINE_GC_LSN, 6),
                    "on-demand root retirement and GC were not separately checkpointed")
            require(groups and list(groups[0][2]) == [BOOT, SECURITY]
                    and groups[0][2] == {BOOT: boot_page, SECURITY: security},
                    "new log did not anchor the same durable BootEpoch")
            require(len(groups) == 5 and groups[-1][1] == ONLINE_FSYNC_LSN,
                    "expected four ordinary FILE groups after the anchored GC checkpoint")
            txid, lsn, images = groups[-1]
            require(images.keys() == {RELEASED[0], INODE_START, BITMAP_START, receipt_home, INDEX}
                    and images[receipt_home][8:24] == config[16:32],
                    "online FSYNC after-images have an incorrect closure or volume")
            for bit in range(4):
                home = BITMAP_START + bit
                require(at(raw, home) == expected.get(home, bytes(BLOCK_BYTES)),
                        "GC handoff bitmap differs from the independent exact census")
            require(at(raw, INODE_START) == expected[INODE_START]
                    and at(raw, RELEASED[0]) == expected[RELEASED[0]],
                    "native FSYNC overwrote checkpointed homes or reused a block too early")
            with_allocation(expected, RELEASED[0], True)
            require(images[BITMAP_START] == expected[BITMAP_START],
                    "FSYNC changed unrelated allocation bits after GC")
            receipt = verify_online_file_receipt(expected[INODE_START], images[INODE_START], images[RELEASED[0]],
                                               images[receipt_home], images[BITMAP_START],
                                               (checkpoint[2], txid, lsn))
            return {"boot_epoch": ONLINE_EPOCH, "gc_checkpoint": checkpoint,
                    "age_ns": age, "sampled_online_ns": sampled_online_ns,
                    "age_checkpoint_lsn": ONLINE_AGE_LSN,
                    "delete_checkpoint_lsn": ONLINE_DELETE_LSN, "released_blocks": list(RELEASED),
                    "fsync": [checkpoint[2], txid, lsn], "first_reused_block": RELEASED[0],
                    "receipt_sha256": receipt, "snapshot_runtime_budget": budget}
        require(previous == tuple(before["gc_checkpoint"]) and checkpoint == (7, before["fsync"][2], 7),
                "cold startup checkpoint failed to cover the exact online FSYNC")
        require(len(groups) == 1 and groups[0][2].keys() == {BOOT, SECURITY},
                "cold startup emitted work other than the new durable BootEpoch pair")
        verify_security_pair(groups[0][2][BOOT], groups[0][2][SECURITY], config,
                             ONLINE_EPOCH + 1, role_generation)
        with_allocation(expected, RELEASED[0], True)
        for bit in range(4):
            home = BITMAP_START + bit
            require(at(raw, home) == expected.get(home, bytes(BLOCK_BYTES)),
                    "cold bitmap lost exact prior GC or FSYNC publication")
        require(at(raw, receipt_home)[8:24] == config[16:32], "cold FSYNC receipt belongs to another volume")
        receipt = verify_online_file_receipt(expected[INODE_START], at(raw, INODE_START), at(raw, RELEASED[0]),
                                            at(raw, receipt_home), at(raw, BITMAP_START),
                                            tuple(before["fsync"]))
        require(receipt == before["receipt_sha256"], "cold reopen changed the published FILE receipt")
        return {"boot_epoch": ONLINE_EPOCH + 1, "checkpoint": checkpoint, "receipt_sha256": receipt,
                "writes_closed": True}


def verify_native_online(args, config):
    seed = online_expiration_pages(config)
    args.output.mkdir()
    warm = args.output / "native-online.raw"
    with create_raw(warm) as disk:
        write_pages(disk, seed)
    cases = {}
    for name, epoch in (("online", ONLINE_EPOCH), ("cold", ONLINE_EPOCH + 1)):
        output = args.output / name
        output.mkdir()
        image = warm
        if epoch != ONLINE_EPOCH:
            image = output / "scratch.raw"
            clone_raw(warm, image)
        owner = argparse.Namespace(qemu=args.qemu, elf=args.elf, catalog=args.catalog, epoch=epoch,
                                   output=output, timeout=args.timeout, generation=1,
                                   tls_server=None, fault=False, positive_read=False, positive_write=False,
                                   positive_unified_write=True, positive_unified_cross_page=False)

        def verify(image, lines, *, role_generation):
            cases[name] = verify_online_media(image, lines, config, seed, role_generation,
                                             before=cases.get("online"))

        with TemporaryDirectory(prefix="cyx-online-file-") as transport:
            run_file_owner(owner, image, Path(transport) / "qmp.sock", verify_online_gc=verify)
    report = {"status": "PASS", "scope": "native_online_timed_gc_and_fsync_reuse",
              "qemu_sha256": args.qemu_sha256, "patch_sha256": args.patch_sha256,
              "elf_sha256": sha(args.elf), "cases": cases}
    (args.output / "verification.json").write_text(json.dumps(report, indent=2) + "\n")


def with_allocation(pages, block, allocated):
    bits_per_page = 8 * BLOCK_BYTES
    home = BITMAP_START + block // bits_per_page
    raw = bytearray(pages.get(home, bytes(BLOCK_BYTES)))
    offset = block % bits_per_page
    if allocated:
        raw[offset // 8] |= 1 << (offset % 8)
    else:
        raw[offset // 8] &= ~(1 << (offset % 8))
    pages[home] = bytes(raw)


def gc_checkpoint_pages(config, *, active=False, delete_txid=3, delete_lsn=DELETE_LSN):
    """Independently form the exact homes following DELETE and six-image GC."""
    previous = nonempty_pages(config)
    catalog = decode_catalog(CATALOG, previous[CATALOG])
    original = catalog.entries[0].capture
    retired = replace(original, snapshot_id=catalog.next_snapshot_id, slot=RETIRED_SLOT)
    descriptor = retired.block()
    mirror = bytearray(b"".join(previous[original.block() + 1 + n] for n in range(slot.MIRROR_PAGES)))
    for inode, home in enumerate(RELEASED):
        start = inode * INODE_BYTES
        raw = bytearray(mirror[start:start + INODE_BYTES])
        struct.pack_into("<I", raw, 52, home)
        mirror[start:start + INODE_BYTES] = seal(raw, 252)
        previous[home] = previous[ROOT + 2 + inode]
        with_allocation(previous, home, True)
    previous[descriptor] = slot.encode(retired, None, sha256(mirror).digest())
    for offset in range(slot.MIRROR_PAGES):
        previous[descriptor + 1 + offset] = bytes(mirror[offset * BLOCK_BYTES:(offset + 1) * BLOCK_BYTES])

    entries = list(catalog.entries)
    entries[RETIRED_SLOT] = Entry(retired.generation, retired, sha256(previous[descriptor]).digest(),
                                  None if active else delete_lsn)
    deleting = replace(catalog, generation=catalog.generation + 2, next_snapshot_id=retired.snapshot_id + 1,
                       entries=tuple(entries))
    previous[CATALOG] = encode_catalog(replace(deleting, generation=deleting.generation - 1) if active else deleting)
    protection = bytearray(previous[PROTECTION])
    expired_at = 3600 * 10**9
    struct.pack_into("<Q", protection, 24, 3)
    struct.pack_into("<Q", protection, 64, expired_at + 60 * 10**9)
    struct.pack_into("<Q", protection, 72 + RETIRED_SLOT * 8, expired_at)
    previous[PROTECTION] = seal(protection, 32)

    principal_generation, = struct.unpack_from("<Q", config, 256 + MAINTENANCE_SLOT * 16 + 8)
    if active:
        previous[REQUEST_STORE] = wire.header({MAINTENANCE_SLOT: (principal_generation, 0)}, uuid=catalog.uuid,
                                              generation=1)
        return previous
    request_key = struct.pack("<16sIQQ", catalog.uuid, MAINTENANCE_SLOT, principal_generation, 1)
    target = struct.pack("<16sQIIQ", catalog.uuid, retired.snapshot_id, retired.slot, 0, retired.generation)
    request = wire.read_request(wire.frame(0x22, 1, target, key=request_key), 1)
    outcome = target + struct.pack("<QII", delete_lsn, 1, 0)
    terminal = wire.record(request, state=2, snapshot=target, log=1, txid=delete_txid, lsn=delete_lsn, payload=outcome)
    previous[REQUEST_STORE] = wire.header({MAINTENANCE_SLOT: (principal_generation, 1)}, uuid=catalog.uuid,
                                          generation=2)
    previous[DELETE_HOME] = terminal.ljust(BLOCK_BYTES, b"\0")

    published = dict(previous)
    entries[RETIRED_SLOT] = Entry(retired.generation)
    published[CATALOG] = encode_catalog(replace(deleting, generation=deleting.generation + 1, entries=tuple(entries)))
    for home in RELEASED:
        with_allocation(published, home, False)
    struct.pack_into("<Q", protection, 24, 4)
    struct.pack_into("<Q", protection, 72 + RETIRED_SLOT * 8, 0)
    published[PROTECTION] = seal(protection, 32)

    # The generated checkpoint represents one completed boot epoch. The
    # previous copy is the formatter's generation 1 checkpoint.
    superblock = bytearray(previous[1])
    struct.pack_into("<3Q", superblock, 32, 2, GC_LSN, 2)
    published[1] = seal(superblock, 76)
    boot_page = bytearray(previous[BOOT])
    struct.pack_into("<Q", boot_page, 24, 1)
    published[BOOT] = seal(boot_page, 32)
    security = bytearray(previous[SECURITY])
    struct.pack_into("<Q", security, 24, 2)
    struct.pack_into("<Q", security, 64, 1)
    published[SECURITY] = seal(security, 72)

    changed = []
    for home in range(BITMAP_START, BITMAP_START + 4):
        old = previous.get(home, bytes(BLOCK_BYTES))
        new = published.get(home, bytes(BLOCK_BYTES))
        for offset, (left, right) in enumerate(zip(old, new)):
            require(not (right & ~left), "GC added unexpected allocation")
            changed.extend((home - BITMAP_START) * BLOCK_BYTES * 8 + offset * 8 + bit
                           for bit in range(8) if (left ^ right) & (1 << bit))
    require(tuple(changed) == RELEASED, "GC fixture removed the wrong ownership bits")
    return published


def readback(image, pages, expected_checkpoint, *, delete_txid=3, delete_lsn=DELETE_LSN):
    with image.open("rb") as disk:
        copies = [at(disk, copy) for copy in (0, 1)]
        require(all(struct.unpack_from("<I", raw, 76)[0] == crc32c_zeroed(raw, 76) for raw in copies),
                "superblock readback CRC differs")
        checkpoint = max(struct.unpack_from("<3Q", raw, 32) for raw in copies)
        require(checkpoint == expected_checkpoint, "verified checkpoint generation or LSN differs")
        catalog_page = at(disk, CATALOG)
        catalog = decode_catalog(CATALOG, catalog_page)
        require(catalog_page == pages[CATALOG] and catalog.entries[RETIRED_SLOT] == Entry(1)
                and catalog.entries[0].capture is not None,
                "handoff changed the retired generation or retained snapshot")
        request_page = at(disk, DELETE_HOME)
        key, state, code, epoch, txid, commit, _, digest = wire.read_record(request_page[:512])
        require(request_page == pages[DELETE_HOME] and key[1] == MAINTENANCE_SLOT
                and (state, code, epoch, txid, commit) == (2, 0, 1, delete_txid, delete_lsn),
                "handoff changed the retained DELETE terminal")
        for home in (REQUEST_STORE, PROTECTION, INODE_START, ROOT, ROOT + 1, ROOT + 2, ROOT + 3):
            require(at(disk, home) == pages[home], f"handoff changed retained custody at block {home}")
        bitmap = at(disk, BITMAP_START, 4 * BLOCK_BYTES)
        expected_bitmap = b"".join(pages.get(home, bytes(BLOCK_BYTES))
                                   for home in range(BITMAP_START, BITMAP_START + 4))
        require(bitmap == expected_bitmap, "committed allocation bitmap differs after boot")
    return {"checkpoint_generation": checkpoint[0], "checkpoint_lsn": checkpoint[1],
            "bitmap_sha256": sha256(bitmap).hexdigest(), "delete_lsn": commit, "delete_digest": digest.hex()}


def run(args):
    require(sha(args.qemu) == args.qemu_sha256 and sha(PMU_PATCH) == args.patch_sha256,
            "wrong per-vCPU PMU QEMU or patch")
    config = (args.catalog / "offline-config.bin").read_bytes()
    if args.native_online:
        return verify_native_online(args, config)
    if args.native_lifecycle or args.native_reuse:
        return verify_native_lifecycle(args, config)
    pages = gc_checkpoint_pages(config)
    args.output.mkdir()
    image = args.output / "checkpointed-gc.raw"
    with create_raw(image) as disk:
        write_pages(disk, pages)

    evidence = {"status": "PASS", "scope": "checkpointed_gc_allocator_takeover",
                "qemu_sha256": args.qemu_sha256, "patch_sha256": args.patch_sha256,
                "elf_sha256": sha(args.elf), "released_blocks": RELEASED, "cases": {}}
    for name, epoch, checkpoint in (("checkpointed-gc", 2, (2, GC_LSN, 2)),
                                    ("cold-reopen", 3, (3, GC_LSN + 4, 3))):
        output = args.output / name
        result = boot(str(args.qemu), args.elf, output, args.timeout, image, epoch,
                      expected_policy_envelope=config, allocator_checkpoint=(checkpoint[0], checkpoint[1], 2))
        require(result["status"] == "PASS", f"{name}: {result.get('error')}")
        lines = (output / "serial.txt").read_text().splitlines()
        require(rows(lines, "V020_SEC_F_ALLOCATOR_CHECKPOINT") == [(checkpoint[0], checkpoint[1], 2)]
                and rows(lines, "V020_SEC_F_SNAPSHOT_MOUNT") == [(epoch - 1, 2, 0)],
                f"{name}: native allocator did not take the expected checkpoint")
        evidence["cases"][name] = {"boot_epoch": epoch, **readback(image, pages, checkpoint)}

    for name, block, allocated in (("released-bit-still-allocated", RELEASED[0], True),
                                   ("retained-history-bit-missing", ROOT + 3, False)):
        corrupt = dict(pages)
        with_allocation(corrupt, block, allocated)
        image = args.output / f"{name}.raw"
        with create_raw(image) as disk:
            write_pages(disk, corrupt)
        evidence["cases"][name] = rejected(args, args.elf, name, image)
        lines = (args.output / name / "serial.txt").read_text().splitlines()
        require(not rows(lines, "V020_SEC_F_ALLOCATOR_CHECKPOINT"), "refused volume reached the allocator")
    (args.output / "verification.json").write_text(json.dumps(evidence, indent=2) + "\n")


def restore_request(config):
    uuid = config[16:32]
    generation, = struct.unpack_from("<Q", config, 504)
    key = struct.pack("<16sIQQ", uuid, 15, generation, 2)
    target = struct.pack("<16sQIIQ", uuid, 1, 0, 0, 1)
    return wire.frame(0x23, 2, target + struct.pack("<II", 2, 0), key, 1)


def add_reuse_history(pages, config, *, after_gc):
    """Keep the original live blocks under a second periodic root across RESTORE."""
    live = bytearray(pages[INODE_START])
    live[INODE_BYTES:2 * INODE_BYTES] = slot.inode(1, 1, len(HISTORY), ROOT + 1)
    pages[INODE_START] = bytes(live)
    pages[ROOT + 1] = b"X" * len(HISTORY) + bytes(BLOCK_BYTES - len(HISTORY))
    enable_file_write(pages)

    catalog = decode_catalog(CATALOG, pages[CATALOG])
    retained = replace(catalog.entries[0].capture, snapshot_id=catalog.next_snapshot_id, slot=3)
    mirror = b"".join(pages[INODE_START + index] for index in range(slot.MIRROR_PAGES))
    home = retained.block()
    pages[home] = slot.encode(retained, None, sha256(mirror).digest())
    for index in range(slot.MIRROR_PAGES):
        pages[home + 1 + index] = mirror[index * BLOCK_BYTES:(index + 1) * BLOCK_BYTES]
    entries = list(catalog.entries)
    entries[3] = Entry(retained.generation, retained, sha256(pages[home]).digest())
    pages[CATALOG] = encode_catalog(replace(catalog, generation=catalog.generation + 1,
                                           next_snapshot_id=retained.snapshot_id + 1, entries=tuple(entries)))
    protection = bytearray(pages[PROTECTION])
    generation, = struct.unpack_from("<Q", protection, 24)
    struct.pack_into("<Q", protection, 24, generation + 1)
    struct.pack_into("<Q", protection, 72 + 3 * 8, 144 * 3600 * 10**9)
    pages[PROTECTION] = seal(protection, 32)
    maintenance, = struct.unpack_from("<Q", config, 256 + MAINTENANCE_SLOT * 16 + 8)
    recovery, = struct.unpack_from("<Q", config, 504)
    pages[REQUEST_STORE] = wire.header({14: (maintenance, int(after_gc)), 15: (recovery, 0)},
                                       uuid=config[16:32], generation=1 + int(after_gc))


def verify_native_lifecycle(args, config):
    active = gc_checkpoint_pages(config, active=True)
    # The first BootPair commits at 4. DELETE appends a three-image witness
    # and two two-image groups. GC appends two six-image groups in epoch 2.
    delete_txid = 4
    delete_lsn = 4 + 5 + 4 + 4
    gc_lsn = delete_lsn + 4 + 8 + 8
    finished = gc_checkpoint_pages(config, delete_txid=delete_txid, delete_lsn=delete_lsn)
    if args.native_reuse:
        add_reuse_history(active, config, after_gc=False)
        add_reuse_history(finished, config, after_gc=True)
    args.output.mkdir()
    image = args.output / "native-lifecycle.raw"
    with create_raw(image) as disk:
        write_pages(disk, active)
    cases = {}
    for name, epoch, lsn, retained in (
        ("active", 1, 0, 4),
        ("expired", 2, delete_lsn, 4),
        ("reclaimed", 3, gc_lsn, 2),
    ):
        output = args.output / name
        completion = {"allocator_checkpoint": (epoch, lsn, retained)}
        if args.native_reuse and epoch == 3:
            completion = {"snapshot_boundary": ("V020_G1_SNAPSHOT_PROTECTION_TERMINAL", (3, 1, 49))}
        result = boot(str(args.qemu), args.elf, output, args.timeout, image, epoch,
                      expected_policy_envelope=config, expect_business=args.native_reuse, **completion)
        require(result["status"] == "PASS", f"{name}: {result.get('error')}")
        lines = (output / "serial.txt").read_text().splitlines()
        require(rows(lines, "V020_SEC_F_SNAPSHOT_DELETE_REPLAY") == ([(1, delete_lsn, 2)] if epoch == 2 else []),
                f"{name}: native DELETE was not published exactly once")
        require(rows(lines, "V020_SEC_F_SNAPSHOT_GC_REPLAY") == ([(2, gc_lsn, 3)] if epoch == 3 else []),
                f"{name}: native GC was not published exactly once")
        require(rows(lines, "V020_SEC_F_ALLOCATOR_CHECKPOINT") == [(epoch, lsn, retained)],
                f"{name}: allocator did not take the exact selected state")
        if epoch < 3:
            with image.open("rb") as raw:
                catalog = decode_catalog(CATALOG, at(raw, CATALOG))
                entry = catalog.entries[RETIRED_SLOT]
                require(entry.capture is not None and entry.root_drop_lsn == (delete_lsn if epoch == 2 else None),
                        f"{name}: invalid custody of the expired root")
                require(at(raw, BITMAP_START) == active[BITMAP_START],
                        f"{name}: a block was released before garbage collection")
                if epoch == 2:
                    require(at(raw, DELETE_HOME) == finished[DELETE_HOME], "DELETE terminal differs")
            cases[name] = {"boot_epoch": epoch, "checkpoint_lsn": lsn, "retained_blocks": retained}
        else:
            cases[name] = {"boot_epoch": epoch, **readback(
                image, finished, (epoch, lsn, epoch), delete_txid=delete_txid, delete_lsn=delete_lsn
            )}
    report = {"status": "PASS", "scope": "native_cold_delete_gc_checkpoint_handoff",
              "qemu_sha256": args.qemu_sha256, "patch_sha256": args.patch_sha256,
              "elf_sha256": sha(args.elf), "released_blocks": RELEASED, "cases": cases}
    if args.native_reuse:
        verify_reuse(args, config, image, finished, cases)
        report["scope"] = "native_cold_delete_gc_checkpoint_handoff_and_fsync_reuse"
    (args.output / "verification.json").write_text(json.dumps(report, indent=2) + "\n")


def verify_reuse(args, config, image, checkpointed, cases):
    output = args.output / "restored"
    result = boot(str(args.qemu), args.elf, output, args.timeout, image, 4, expected_policy_envelope=config,
                  expect_business=True,
                  snapshot_boundary=("V020_G1_SNAPSHOT_RESTORED_FROZEN", (4, 2, GC_REUSE_RESTORE_LSN)))
    require(result["status"] == "PASS", f"restored: {result.get('error')}")
    lines = (output / "serial.txt").read_text().splitlines()
    require(rows(lines, "V020_SEC_F_SNAPSHOT_FREEZE_REPLAY") == [(3, 49, 4)]
            and rows(lines, "V020_SEC_F_ALLOCATOR_CHECKPOINT") == [(4, 49, 2)],
            "RESTORE did not follow the exact committed FREEZE_SET and GC checkpoint")
    cases["restored"] = {"boot_epoch": 4, "restore_lsn": GC_REUSE_RESTORE_LSN}

    for name, epoch in (("reuse", 5), ("reuse-cold", 6)):
        output = args.output / name
        output.mkdir()
        owner = argparse.Namespace(qemu=args.qemu, elf=args.elf, catalog=args.catalog,
                                   output=output, timeout=args.timeout, generation=1, epoch=epoch,
                                   tls_server=None, fault=False, positive_read=False, positive_write=False,
                                   positive_unified_write=True, positive_unified_cross_page=False)
        with TemporaryDirectory(prefix="cyx-gc-file-owner-") as transport:
            run_file_owner(owner, image, Path(transport) / "qmp.sock", gc_reuse=True)
        with image.open("rb") as raw:
            require(at(raw, DELETE_HOME) == checkpointed[DELETE_HOME] and at(raw, CATALOG) == checkpointed[CATALOG],
                    f"{name}: original GC receipt or retained roots changed")
            for home in range(ROOT, ROOT + 4):
                require(at(raw, home) == checkpointed[home], f"{name}: retained root block changed at {home}")
        cases[name] = {"boot_epoch": epoch, "first_reused_block": RELEASED[0], "fsync_lsn": GC_REUSE_FSYNC_LSN}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("qemu", "catalog", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--elf", type=Path, help="reuse a signed allocator fixture ELF with snapshot authority")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--native-lifecycle", action="store_true",
                       help="boot from ACTIVE and execute DELETE then GC in the native owner")
    modes.add_argument("--native-reuse", action="store_true",
                       help="continue native GC through authorized RESTORE, OPEN and actual block reuse")
    modes.add_argument("--native-online", action="store_true",
                       help="expire a root by the running guest timer, collect and reuse its block in the same boot")
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--patch-sha256", required=True)
    parser.add_argument("--timeout", type=float, default=180)
    args = parser.parse_args()
    try:
        if args.elf is None:
            args.output = args.output.resolve()
            args.output.mkdir()
            fixture = args.output / "fixture"
            if args.native_reuse:
                request = restore_request((args.catalog / "offline-config.bin").read_bytes())
                build_file_fixture(args.catalog, fixture, writable=True, unified_open=True, write_epoch=5,
                                   gc_reuse_restore=request)
            elif args.native_online:
                build_file_fixture(args.catalog, fixture, writable=True, unified_open=True,
                                   write_epoch=ONLINE_EPOCH, online_gc=True)
            else:
                build(fixture, args.catalog, supervisor_probe=False)
            args.elf = fixture / "kernel.elf"
            args.catalog = fixture / "catalog"
            args.output /= "native"
        run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

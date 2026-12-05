"""Rebuild and verify a fresh v1 candidate from a signed, supported v2 export."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZipFile

import check_v2_filesystem as legacy
from v020_g1_export_v2 import logical_tree_digest
from v020_g1_genesis import ACL, BOOT, CAPACITY, ROOT, SECURITY, SNAPSHOT_HEADS, _genesis_blocks, _seal
from v020_g1_migration_authority import ACL_ROW_BYTES, read_zip_member, trust_key, verify_open_archive
from v020_g1_snapshot_wire import header as encode_request_header, read_header
from v020_snapshot_catalog_vectors import Catalog, Entry, decode as decode_catalog, encode as encode_catalog
from v020_snapshot_envelopes import (BITMAP_START, BLOCK_BYTES, BLOCK_COUNT, INODE_BYTES,
                                     INODE_START, encode_envelope)
import v020_snapshot_slot_vectors as slot_wire
from verify_smp import require


def payload(archive, name, size, digest):
    raw = read_zip_member(archive, name, size)
    require(len(raw) == size and sha256(raw).hexdigest() == digest, f"changed input member {name}")
    return raw


def source_projection(archive, manifest):
    def metadata(name):
        member = f"legacy/{name}.bin"
        description = manifest["legacy_members"][member]
        return payload(archive, member, description["bytes"], description["sha256"])

    raw = metadata("superblocks")
    old, new = sorted((legacy.superblock(raw[:BLOCK_BYTES]), legacy.superblock(raw[BLOCK_BYTES:])),
                      key=lambda sb: sb["generation"])
    require(old["uuid"] == new["uuid"] and (old == new or (
            new["generation"] == old["generation"] + 1 and new["epoch"] == old["epoch"] + 1
            and new["checkpoint"] >= old["checkpoint"])), "inconsistent old superblock pair")
    uuid = new["uuid"]
    volume = manifest["volume"]
    require((volume["uuid"], volume["generation"], volume["checkpoint_lsn"], volume["log_epoch"])
            == (uuid.hex(), new["generation"], new["checkpoint"], new["epoch"]),
            "signed volume metadata differs from the old superblock pair")
    boot = metadata("boot")
    epoch = legacy.u64(boot, 24)
    require(boot[:24] == b"CYXBOOT1" + uuid and not any(boot[36:])
            and legacy.u32(boot, 32) == legacy.crc32c(boot[:32]) and epoch == manifest["boot_epoch"],
            "signed BootEpoch differs from the archived object")
    lineage = None
    if epoch:
        require((old["generation"], new["generation"], old["epoch"], new["epoch"])
                == (epoch, epoch + 1, epoch, epoch + 1)
                and all(sb["checkpoint"] >= 4 * (sb["generation"] - 1) for sb in (old, new))
                and new["checkpoint"] - old["checkpoint"] >= 4
                and volume["last_commit_lsn"] == new["checkpoint"]
                and volume["committed_transactions"] == 0 and not volume["discarded_tail"],
                "nonzero legacy BootEpoch requires an authenticated, fully checkpointed lineage")
        lineage = (old, new)
    ctl = legacy.control(metadata("control"), uuid)
    require(ctl == manifest["control"], "signed control differs from the archived object")
    require(not any(ctl[name] for name in ("restore_phase", "gc_phase", "gc_generation",
                                         "gc_base_checkpoint_generation", "short_last_auto_age_ns",
                                         "long_last_auto_age_ns")), "legacy control state requires a migration proof")
    # Each v2 age checkpoint advanced the encompassing control generation and
    # credited at least one minute. The v1 protection object keeps that
    # control generation and the accumulated age used to evaluate deadlines.
    age_generation, online_age = ctl["age_generation"], ctl["online_age_ns"]
    require(bool(age_generation) == bool(online_age)
            and age_generation < ctl["control_generation"]
            and age_generation <= online_age // (60 * legacy.SECOND),
            "legacy online age counters do not describe completed checkpoints")

    catalog = metadata("catalog")
    legacy.header(catalog, 0x43595343, 2, 512, 40)
    catalog_generation = legacy.u64(catalog, 32)
    require(catalog[16:32] == uuid and legacy.unpack("HHI", catalog, 8) == (448, 8, 0)
            and catalog_generation > 0 and not any(catalog[44:512]), "invalid legacy catalog header")
    retained = {row["slot"]: row for row in manifest["snapshots"]}
    views = {0: (manifest["live"], metadata("inodes"))}
    slots = []
    for slot in range(8):
        row = catalog[512 + slot * 448:960 + slot * 448]
        state, kind = legacy.unpack("II", row)
        require(kind == (1 if slot < 6 else 2), "invalid legacy catalog slot class")
        slots.append(legacy.u64(row, 16))
        signed = retained.pop(slot, None)
        if state == 0:
            require(signed is None and not any(row[8:16] + row[24:]), "nonempty legacy free slot")
            continue
        require(state == 1 and signed is not None, "legacy deleting or unproven root needs an import proof")
        raw = metadata(f"snapshots/{slot}")
        descriptor, mirror = raw[:BLOCK_BYTES], raw[BLOCK_BYTES:]
        expected = legacy.snapshot_metadata(row, slot, uuid, ctl, volume["last_commit_lsn"], descriptor, mirror)
        require(all(signed[key] == value for key, value in expected.items())
                and signed["retain_until_ns"] > signed["created_online_age_ns"],
                "signed snapshot identity or retention differs from the archived root")
        # The legacy v2 on-demand writer enforces a one-hour minimum at
        # capture and EXTEND can only increase the deadline. This is an old
        # media contract, not a default or limit for future ProtectionProfiles.
        if kind == 2:
            require(expected["retain_until_ns"] - expected["created_online_age_ns"]
                    >= 3600 * legacy.SECOND,
                    "legacy on-demand retention below historical minimum")
        else:
            # The v2 writer binds slots 0..2 to 18h and 3..5 to 144h at
            # capture; later EXTEND cannot shorten the committed deadline.
            minimum = (18 if slot < 3 else 144) * 3600 * legacy.SECOND
            require(expected["retain_until_ns"] - expected["created_online_age_ns"] >= minimum,
                    "legacy periodic retention below historical minimum")
        views[slot + 1] = (signed, mirror)
    require(not retained, "signed legacy snapshot is absent from the archived catalog")
    require(slots == manifest["slot_generations"], "signed slot generations differ from the archived catalog")
    requests = metadata("requests")

    def request_page(block):
        offset = (block - legacy.REQUEST_START) * BLOCK_BYTES
        return requests[offset:offset + BLOCK_BYTES]

    require(not legacy.requests(request_page, uuid) and not manifest["request_records"],
            "retained legacy requests require a terminal-receipt mapping")
    marks = [{"slot": slot, "generation": legacy.u64(requests, 528 + 128 * slot),
              "issued_hi": legacy.u64(requests, 536 + 128 * slot)} for slot in range(16)]
    require(marks == manifest["request_watermarks"], "signed request watermarks differ from the archived store")

    table = views[0][1]
    bitmap = metadata("bitmap")

    def extent(block):
        require(f"legacy/extents/{block}.bin" in manifest["legacy_members"],
                "legacy indirect extents require their archived extent pages")
        return metadata(f"extents/{block}")

    def decode_inode(inode, image):
        return legacy.inode(inode, image[inode * INODE_BYTES:(inode + 1) * INODE_BYTES], extent)

    boot_inode = decode_inode(legacy.BOOT_INODE, table)
    require((boot_inode["kind"], boot_inode["generation"], boot_inode["size"], boot_inode["durable_write_seq"],
             boot_inode["extents"]) == (1, 1, 64, epoch, [(0, legacy.DATA_START + 1, 1)]),
            "legacy BootEpoch object and inode disagree")
    for inode in (226, 227):
        cluster = decode_inode(inode, table)
        require(cluster["size"] == cluster["durable_write_seq"] == 0,
                "legacy cluster records require their migration ledger")
    views = {view: (tree, checked_tree(
        [decode_inode(inode, image) for inode in range(legacy.SYSTEM_ROOT)], tree, bitmap,
    )) for view, (tree, image) in views.items()}
    return uuid, ctl, Catalog(uuid, catalog_generation, ctl["next_snapshot_id"], tuple(map(Entry, slots))), marks, views, lineage


def checked_tree(nodes, tree, bitmap):
    files, directories = tree["files"], tree["directories"]
    require(not (files.keys() & directories.keys()), "duplicate path in the signed tree")
    by_id = {node["inode"]: node for node in (files | directories).values()}
    require(len(by_id) == len(files) + len(directories), "duplicate inode in the signed tree")
    allocated = set()
    for node in nodes:
        signed = by_id.pop(node["inode"], None)
        if node["kind"] == 0:
            require(signed is None, "signed tree refers to a free inode")
            continue
        require(signed is not None and signed == {**node, "extents": [list(run) for run in node["extents"]],
                                                   "sha256": signed["sha256"]},
                "signed inode differs from the archived inode table")
        node["sha256"] = signed["sha256"]
        claims = [(first, count) for _, first, count in node["extents"]]
        if node["ext_block"]:
            claims.append((node["ext_block"], 1))
        for first, count in claims:
            for block in range(first, first + count):
                require(block not in allocated and bitmap[block // 8] & (1 << (block % 8)),
                        "archived allocation aliases or is missing a block")
                allocated.add(block)
    require(not by_id, "signed tree contains inodes outside the business reserve")
    return nodes


def write_at(image, block, raw):
    image.seek(block * BLOCK_BYTES)
    require(image.write(raw) == len(raw), f"short write to target block {block}")


def read_at(image, block):
    image.seek(block * BLOCK_BYTES)
    raw = image.read(BLOCK_BYTES)
    require(len(raw) == BLOCK_BYTES, f"short read at target block {block}")
    return raw


def write_target(image, archive, source, members):
    uuid, ctl, catalog, marks, views, lineage = source
    config = members["offline-config.bin"]
    authority = members["file-acl-views.bin"]
    blocks = _genesis_blocks(config)
    old_security = members["security-state.bin"]
    security = blocks[SECURITY]
    if lineage:
        epoch = lineage[0]["generation"]
        role_generations = struct.unpack_from("<8Q", old_security, 120)
        require(all(role_generations), "invalid old role generation")
        state_generation = epoch + 1 + sum(generation - 1 for generation in role_generations)
        expected = bytearray(security)
        struct.pack_into("<Q", expected, 24, state_generation)
        struct.pack_into("<Q", expected, 64, epoch)
        struct.pack_into("<8Q", expected, 120, *role_generations)
        security = _seal(expected, BLOCK_BYTES, 72)
    require(security == old_security,
            "legacy security state needs an authenticated native initialization transition")
    blocks.pop(ROOT)
    directory = SNAPSHOT_HEADS["catalog"]
    requests = SNAPSHOT_HEADS["request"]
    protection = SNAPSHOT_HEADS["protection"]
    expected_marks = {row["slot"]: (row["generation"], row["issued_hi"]) for row in marks}
    blocks[requests] = encode_request_header(expected_marks, uuid, generation=1)
    control = bytearray(encode_envelope("protection", uuid, ctl["control_generation"]))
    struct.pack_into("<HH4x3Q", control, 40, 1, 168, ctl["protection_generation"],
                     ctl["live_view_epoch"], ctl["online_age_ns"])
    control[138] = ctl["cleanup_freeze"]

    table = bytearray().join(blocks[INODE_START + page] for page in range(16))
    acls = bytearray().join(blocks[ACL + page] for page in range(4))
    bitmap = bytearray(blocks[BITMAP_START] + bytes(3 * BLOCK_BYTES))
    bitmap[ROOT // 8] &= ~(1 << (ROOT % 8))
    old_acls = {(legacy.u32(authority, offset), legacy.u32(authority, offset + 8)):
                authority[offset + 8:offset + ACL_ROW_BYTES]
                for offset in range(0, len(authority), ACL_ROW_BYTES)}
    require(all(legacy.u32(acl, 36) == 0 for acl in old_acls.values()),
            "legacy delegated ACL authority is unavailable to the native ordinary tree")
    require(all(view == 0 or acl == old_acls.get((0, inode)) for (view, inode), acl in old_acls.items()),
            "legacy historical ACL cannot be projected to the single native ACL store")
    current = views[0][1]
    require(all(old["generation"] <= live["generation"] for _, nodes in views.values()
                for old, live in zip(nodes, current)), "legacy historical inode generation exceeds the live view")
    image.truncate(CAPACITY)
    first = ROOT
    placed = {}

    def encode_tree(nodes):
        nonlocal first
        rows = bytearray()
        for node in nodes:
            inode, kind, generation = node["inode"], node["kind"], node["generation"]
            size = node["size"]
            count = (size + BLOCK_BYTES - 1) // BLOCK_BYTES
            head = struct.pack("<IHH3QHHIQ", 0x4359494e, kind, 0, generation, size,
                               node["durable_write_seq"], int(count > 0), 0,
                               node["parent"], node["parent_generation"])
            if count:
                digest = node["sha256"]
                instance = inode, size, digest
                if instance not in placed:
                    require(first + count <= BLOCK_COUNT, "legacy trees do not fit the target volume")
                    raw = payload(archive, f"objects/{digest}", size, digest)
                    write_at(image, first, raw.ljust(count * BLOCK_BYTES, b"\0"))
                    for block in range(first, first + count):
                        bitmap[block // 8] |= 1 << (block % 8)
                    placed[instance] = first
                    first += count
                head += struct.pack("<3I", 0, placed[instance], count)
            rows.extend(_seal(head, INODE_BYTES, 252))
        return rows

    table[:legacy.SYSTEM_ROOT * INODE_BYTES] = encode_tree(current)
    for node in current:
        inode = node["inode"]
        acls[inode * 64:(inode + 1) * 64] = (old_acls[0, inode] if node["kind"] else
                                             _seal(struct.pack("<IIQ", inode, 2, node["generation"]), 64, 60))
    entries = list(catalog.entries)
    for view, (tree, nodes) in views.items():
        if view == 0:
            continue
        slot = view - 1
        mirror = encode_tree(nodes)
        # The archive retains the old capture LSN. The imported root belongs
        # to the initial checkpoint of the newly formatted v1 journal.
        capture_lsn = tree["capture_commit_lsn"] if lineage else 0
        capture = slot_wire.Identity(uuid, tree["snapshot_id"], slot, tree["slot_generation"],
                                     tree["captured_live_view_epoch"], capture_lsn, tree["created_online_age_ns"])
        descriptor = slot_wire.encode(capture, 1 if slot == 0 else None, sha256(mirror).digest())
        home = capture.block()
        blocks[home] = descriptor
        for page in range(slot_wire.MIRROR_PAGES):
            blocks[home + 1 + page] = bytes(mirror[page * BLOCK_BYTES:(page + 1) * BLOCK_BYTES])
        entries[slot] = Entry(capture.generation, capture, sha256(descriptor).digest())
        struct.pack_into("<Q", control, 72 + slot * 8, tree["retain_until_ns"])
    catalog = replace(catalog, entries=tuple(entries))
    blocks[directory] = encode_catalog(catalog)
    blocks[protection] = _seal(control, BLOCK_BYTES, 32)
    for start, raw in ((INODE_START, table), (ACL, acls), (BITMAP_START, bitmap)):
        for offset in range(0, len(raw), BLOCK_BYTES):
            blocks[start + offset // BLOCK_BYTES] = bytes(raw[offset:offset + BLOCK_BYTES])

    for block, raw in sorted(blocks.items()):
        if block >= 2:
            write_at(image, block, raw)
    image.flush()
    os.fsync(image.fileno())
    # The exclusive new file was zero-filled by truncate. Check the untouched
    # redo area before publishing either copy of its initial checkpoint.
    image.seek(2 * BLOCK_BYTES)
    clean_redo = bytes((BITMAP_START - 2) * BLOCK_BYTES)
    require(image.read(len(clean_redo)) == clean_redo, "target redo area is not zero")
    os.fsync(image.fileno())
    for block in (0, 1):
        write_at(image, block, blocks[block])
        image.flush()
        os.fsync(image.fileno())
    if lineage:
        boot = bytearray(blocks[BOOT])
        struct.pack_into("<Q", boot, 24, epoch)
        blocks[BOOT] = _seal(boot, BLOCK_BYTES, 32)
        blocks[SECURITY] = security
        for block in (BOOT, SECURITY):
            write_at(image, block, blocks[block])
        image.flush()
        os.fsync(image.fileno())
        genesis = blocks[0]
        for sb in lineage:
            # Preserve the authenticated v2 cursor and place each copy in
            # the position required by the v1 alternating checkpoint rule.
            block = 1 - (sb["generation"] & 1)
            raw = bytearray(genesis)
            struct.pack_into("<3Q", raw, 32, sb["generation"], sb["checkpoint"], sb["epoch"])
            blocks[block] = _seal(raw, BLOCK_BYTES, 76)
            write_at(image, block, blocks[block])
            image.flush()
            os.fsync(image.fileno())
    return blocks, first, catalog


def verify_target(image, blocks, end, source, catalog):
    uuid, ctl, _, marks, views, lineage = source

    def read(block):
        return read_at(image, block)

    zero = bytes(BLOCK_BYTES)
    for block in range(ROOT):
        require(read(block) == blocks.get(block, zero), f"target metadata differs at block {block}")
    if lineage:
        copies = sorted(struct.unpack_from("<3Q", read(block), 32) for block in (0, 1))
        require(copies == [(sb["generation"], sb["checkpoint"], sb["epoch"]) for sb in lineage]
                and legacy.u64(read(BOOT), 24) == lineage[0]["generation"],
                "read-back differs from the authenticated import lineage")
    require(decode_catalog(SNAPSHOT_HEADS["catalog"], read(SNAPSHOT_HEADS["catalog"])) == catalog,
            "target snapshot counters differ")
    found_uuid, _, found_marks = read_header(read(SNAPSHOT_HEADS["request"]))
    require(found_uuid == uuid and found_marks == [(row["generation"], row["issued_hi"]) for row in marks],
            "target request counters differ")
    protection = read(SNAPSHOT_HEADS["protection"])
    require(legacy.u64(protection, 24) == ctl["control_generation"]
            and struct.unpack_from("<3Q", protection, 48)
            == (ctl["protection_generation"], ctl["live_view_epoch"], ctl["online_age_ns"]),
            "target protection generation, live view or age differs")
    deadlines = {view - 1: tree["retain_until_ns"] for view, (tree, _) in views.items() if view}
    require(struct.unpack_from("<8Q", protection, 72) == tuple(deadlines.get(slot, 0) for slot in range(8))
            and protection[136] == 0 and protection[138] == ctl["cleanup_freeze"],
            "target retention or protection state differs")
    bitmap = b"".join(read(block) for block in range(BITMAP_START, BITMAP_START + 4))
    owned = set()
    for view, (tree, nodes) in views.items():
        if view == 0:
            table = b"".join(read(block) for block in range(INODE_START, INODE_START + slot_wire.MIRROR_PAGES))
        else:
            row = catalog.entries[view - 1]
            home = row.capture.block()
            table = b"".join(read(home + 1 + page) for page in range(slot_wire.MIRROR_PAGES))
            slot_wire.verify(row.capture, 1 if view == 1 else None, row.digest, read(home), table)
        target = [legacy.inode(inode, table[inode * INODE_BYTES:(inode + 1) * INODE_BYTES], read,
                               business_start=ROOT) for inode in range(legacy.SYSTEM_ROOT)]
        for before, after in zip(nodes, target):
            require(all(before[key] == after[key] for key in ("kind", "generation", "size", "durable_write_seq",
                                                             "parent", "parent_generation")),
                    "target inode identity or sequence differs")
        files, directories, used = legacy.validate_view(target, 0, bitmap, read)
        owned.update(used)
        require(logical_tree_digest(files, directories) == tree["logical_tree_sha256"], "target tree differs")
        for name, actual in (("files", files), ("directories", directories)):
            require({path: inode["inode"] for path, inode in actual.items()}
                    == {path: inode["inode"] for path, inode in tree[name].items()}, "target path and inode bindings differ")
        for path, directory in directories.items():
            raw = b"".join(legacy.content(directory, read))
            require(sha256(raw).hexdigest() == tree["directories"][path]["sha256"], "target directory bytes differ")
    require(owned == set(range(ROOT, end)), "target live and historical allocation union differs")

    digest = sha256()
    image.seek(0)
    used = end * BLOCK_BYTES
    span = 1024 * 1024
    zero_span = bytes(span)
    require(os.fstat(image.fileno()).st_size == CAPACITY, "wrong target capacity")
    for offset in range(0, CAPACITY, span):
        raw = image.read(span)
        free_offset = min(span, max(0, used - offset))
        require(len(raw) == span and raw[free_offset:] == zero_span[free_offset:], "nonzero free target space")
        digest.update(raw)
    return digest.hexdigest()


def rebuild(archive_path, key_path, destination):
    """Publish only a freshly rebuilt, independently read-back target candidate."""
    require(not os.path.lexists(destination), "target already exists")
    with ZipFile(archive_path) as archive:
        manifest, members, authority = verify_open_archive(archive, trust_key(key_path))
        source = source_projection(archive, manifest)
        with TemporaryDirectory(prefix=".cyx-g1-rebuild-", dir=destination.parent) as temporary:
            staged = Path(temporary) / "target.raw"
            with staged.open("xb+") as image:
                blocks, end, catalog = write_target(image, archive, source, members)
                digest = verify_target(image, blocks, end, source, catalog)
            os.link(staged, destination)
    return {"status": "VERIFIED_TARGET_CANDIDATE", "target_sha256": digest,
            "target_bytes": CAPACITY, "source_authority": authority, "boot_epoch": manifest["boot_epoch"],
            "business_writes_open": False, "live_tree_sha256": manifest["live"]["logical_tree_sha256"],
            "retained_snapshots": len(manifest["snapshots"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--trusted-old-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = rebuild(args.archive, args.trusted_old_key, args.output)
    except (BadZipFile, KeyError, OSError, OverflowError, TypeError, ValueError, struct.error) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

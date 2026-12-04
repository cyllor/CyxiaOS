#!/usr/bin/env python3
"""Export a verified legacy v2 volume for offline G1 migration."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import struct
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import check_v2_filesystem as legacy
import v020_g1_migration_authority as authority
from verify_smp import require


def source_stamp(info):
    require(stat.S_ISREG(info.st_mode) and info.st_size == legacy.BLOCK * legacy.COUNT,
            "offline source must be a regular 512 MiB volume image")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check_source(source):
    digest = sha256()
    source.seek(0)
    pages = [source.read(legacy.BLOCK) for _ in range(2)]
    try:
        old, new = sorted(map(legacy.superblock, pages), key=lambda row: row["generation"])
    except ValueError as error:
        raise ValueError(f"invalid v2 superblock pair ({error})") from error
    # Match the independently checked lineage at source_projection:
    # each completed checkpoint advances generation and log epoch together.
    # Never publish a normal export for an unproven checkpoint relation.
    require(old["uuid"] == new["uuid"] and (old == new or (
            new["generation"] == old["generation"] + 1
            and new["epoch"] == old["epoch"] + 1
            and new["checkpoint"] >= old["checkpoint"])),
            "v2 superblock pair has conflicting identities or discontinuous lineage")
    digest.update(b"".join(pages))
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
    return digest.hexdigest(), pages


def logical_tree_digest(files, directories):
    digest = sha256(b"CYX/G1-MIGRATION-TREE/v1")
    for path in sorted(files.keys() | directories.keys(), key=lambda name: name.encode("utf-8")):
        encoded = path.encode("utf-8")
        node = files.get(path)
        digest.update(struct.pack("<BI", 1 if node is not None else 2, len(encoded)))
        digest.update(encoded)
        if node is not None:
            digest.update(struct.pack("<Q", node["size"]))
            digest.update(bytes.fromhex(node["sha256"]))
    return digest.hexdigest()


def export_tree(archive, current, view, written):
    files = view["files"]
    for node in files.values():
        expected = node["sha256"]
        if expected in written:
            continue
        digest, size = sha256(), 0
        with archive.open(f"objects/{expected}", "w") as out:
            for chunk in legacy.content(node, current):
                out.write(chunk)
                digest.update(chunk)
                size += len(chunk)
        require(size == node["size"] and digest.hexdigest() == expected,
                "business payload changed during export")
        written.add(expected)

    directories = {}
    for name, node in view["directories"].items():
        payload = b"".join(legacy.content(node, current))
        require(len(payload) == node["size"], "short exported directory")
        digest = sha256(payload).hexdigest()
        if digest not in written:
            archive.writestr(f"objects/{digest}", payload)
            written.add(digest)
        directories[name] = {**node, "sha256": digest}
    return {"files": files, "directories": directories,
            "logical_tree_sha256": logical_tree_digest(files, directories)}


def export_committed(archive, current, source, digest, superblocks):
    verified = legacy.inspect_committed(current, source)
    written = set()
    live = export_tree(archive, current, verified, written)
    snapshots = [{**row, **export_tree(archive, current, row, written)} for row in verified["snapshots"]]
    catalog = current(legacy.CATALOG_START)
    header = current(legacy.REQUEST_START)
    watermarks = [
        {"slot": slot, "generation": legacy.u64(header, 512 + 128 * slot + 16),
         "issued_hi": legacy.u64(header, 512 + 128 * slot + 24)}
        for slot in range(16)
    ]
    slots = [legacy.u64(catalog, 512 + 448 * slot + 16) for slot in range(8)]
    members = {}

    def store(name, payload):
        archive.writestr(name, payload)
        members[name] = {"bytes": len(payload), "sha256": sha256(payload).hexdigest()}

    store("legacy/superblocks.bin", b"".join(superblocks))
    for name, start, count in (
        ("bitmap", legacy.BITMAP_START, 4),
        ("inodes", legacy.INODE_START, 16),
        ("control", legacy.CONTROL_START, 1),
        ("catalog", legacy.CATALOG_START, 1),
        ("boot", legacy.DATA_START + 1, 1),
        ("requests", legacy.REQUEST_START, 16),
    ):
        store(f"legacy/{name}.bin", b"".join(current(start + page) for page in range(count)))
    for snapshot in snapshots:
        slot = snapshot["slot"]
        first = legacy.SNAPSHOT_START + slot * 15
        store(f"legacy/snapshots/{slot}.bin", b"".join(current(first + page) for page in range(15)))
    indirect = {node["ext_block"] for view in (live, *snapshots)
                for namespace in ("files", "directories") for node in view[namespace].values()
                if node["ext_block"]}
    for block in sorted(indirect):
        store(f"legacy/extents/{block}.bin", current(block))

    manifest = {
        "schema": "cyxia-g1-v2-export/v1",
        "source_sha256": digest,
        "volume": source,
        "boot_epoch": verified["boot_epoch"],
        "control": verified["control"],
        "slot_generations": slots,
        "request_watermarks": watermarks,
        "request_records": verified["request_records"],
        "live": live,
        "snapshots": snapshots,
        "legacy_members": members,
    }
    return manifest, len(written)


def export_volume(source, destination, *, authority_dir=None, trusted_old_key=None,
                  prepare_authority_message=False):
    """Publish the archived committed view only after a complete read-only check."""
    require((authority_dir is None) == (trusted_old_key is None)
            and (not prepare_authority_message or authority_dir is not None),
            "source authority requires both evidence and an external trusted key")
    if os.path.lexists(destination):
        raise FileExistsError(f"export path already exists: {destination}")
    before = source_stamp(source.stat())
    # Bind hashing, superblock validation and redo/payload reads to one open
    # object. A transient path substitution cannot mix two source identities.
    with source.open("rb") as disk, TemporaryDirectory(
            prefix=".cyx-g1-export-", dir=destination.parent) as temporary:
        require(source_stamp(os.fstat(disk.fileno())) == before,
                "legacy source changed before export")
        digest, superblocks = check_source(disk)
        staged = Path(temporary) / "export.zip"
        selected = staged
        with staged.open("xb") as out:
            with legacy.committed_volume(source, require_epoch_custody=True, disk=disk) as (current, volume):
                with ZipFile(out, "w", compression=ZIP_DEFLATED, compresslevel=1) as archive:
                    manifest, objects = export_committed(archive, current, volume, digest, superblocks)
                    manifest_wire = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
                    archive.writestr("manifest.json", manifest_wire)
                    report = {"status": "EXPORTED", "source_sha256": digest, "fs_uuid": volume["uuid"],
                              "boot_epoch": manifest["boot_epoch"], "snapshots": len(manifest["snapshots"]),
                              "objects": objects}
                    if authority_dir is not None:
                        public, signing_message, rows, members = authority.prepare(
                            authority_dir, trusted_old_key, manifest, manifest_wire)
                        if prepare_authority_message:
                            selected = Path(temporary) / "legacy-authority-to-sign.bin"
                            with selected.open("xb") as message:
                                message.write(signing_message)
                                message.flush()
                                os.fsync(message.fileno())
                            report["status"] = "AUTHORITY_MESSAGE_PREPARED"
                        else:
                            report["source_authority"] = authority.attach(
                                archive, authority_dir, public, signing_message, rows, members)
            out.flush()
            os.fsync(out.fileno())
        require(source_stamp(os.fstat(disk.fileno())) == before
                and source_stamp(source.stat()) == before,
                "legacy source changed during export")
        os.link(selected, destination)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--authority-dir", type=Path, help="old signed configuration, security state and ACL views")
    parser.add_argument("--trusted-old-key", type=Path, help="externally confirmed raw 32-byte Ed25519 public key")
    parser.add_argument("--prepare-authority-message", action="store_true",
                        help="publish the exact detached message instead of the checked archive")
    args = parser.parse_args()
    try:
        report = export_volume(args.source, args.output, authority_dir=args.authority_dir,
                               trusted_old_key=args.trusted_old_key,
                               prepare_authority_message=args.prepare_authority_message)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

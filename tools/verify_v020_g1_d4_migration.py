#!/usr/bin/env python3
"""Rebuild an authenticated v2 archive and verify its signed native mount on a copy."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
from zipfile import BadZipFile, ZipFile

import check_v2_filesystem as media
from build_v020_role_recovery_fixture import TEST_TRUST_ANCHOR
from v020_g1_genesis import BOOT, CAPACITY, ROOT, SECURITY, SNAPSHOT_HEADS
from v020_g1_migration_authority import CONFIG_MAX, read_zip_member
from v020_g1_rebuild_v2 import rebuild
from v020_snapshot_catalog_vectors import decode as decode_catalog
from v020_snapshot_envelopes import BLOCK_BYTES, INODE_BYTES, INODE_START, encode_envelope
from verify_v020_sec_f import append_redo, at, clone_raw, seal
from verify_v020_signed_resident import PMU_PATCH, ROLES, boot, require, rows, sha


def historical_only_blocks(image):
    def read(home):
        return at(image, home)

    def homes(start):
        table = at(image, start, media.SYSTEM_ROOT * INODE_BYTES)
        owned = set()
        for inode_id in range(media.SYSTEM_ROOT):
            offset = inode_id * INODE_BYTES
            inode = media.inode(inode_id, table[offset:offset + INODE_BYTES], read, business_start=ROOT)
            for _, physical, length in inode["extents"]:
                owned.update(range(physical, physical + length))
        return owned

    catalog_home = SNAPSHOT_HEADS["catalog"]
    catalog_page = read(catalog_home)
    if catalog_page == encode_envelope("catalog", read(0)[16:32]):
        return None
    catalog = decode_catalog(catalog_home, catalog_page)
    history = set()
    for entry in catalog.entries:
        if entry.capture is not None and entry.root_drop_lsn is None:
            history.update(homes(entry.capture.block() + 1))
    return len(history - homes(INODE_START))


def expected_boot_pair(image, configuration, source_epoch, checkpoint):
    """Encode the only changes allowed during the tested startup boundary."""
    before_boot = bytearray(at(image, BOOT))
    before_security = bytearray(at(image, SECURITY))
    require(before_boot[8:24] == before_security[8:24] == configuration[16:32]
            and struct.unpack_from("<Q", before_boot, 24) == (source_epoch,)
            and struct.unpack_from("<Q", before_security, 64) == (source_epoch,)
            and before_security[88:120] == sha256(configuration).digest(),
            "candidate BootEpoch or signed configuration binding differs")
    generation, source_lsn, log_epoch = checkpoint
    state_generation, = struct.unpack_from("<Q", before_security, 24)
    role_generations = struct.unpack_from("<8Q", before_security, 120)
    struct.pack_into("<Q", before_boot, 24, source_epoch + 1)
    struct.pack_into("<Q", before_security, 24, state_generation + 1)
    struct.pack_into("<Q", before_security, 64, source_epoch + 1)
    expected = {}
    append_redo(expected, 2, source_lsn + 1, generation,
                ((SECURITY, seal(before_security, 72)), (BOOT, seal(before_boot, 32))), epoch=log_epoch)
    return expected, list(zip(range(len(ROLES)), ROLES, role_generations, strict=True))


def verify_boot_copy(candidate, reopened, expected):
    """Keep the original image immutable and compare every byte after the native boot."""
    first = min(expected)
    last = max(expected) + 1
    require(sorted(expected) == list(range(first, last)), "noncontiguous expected BootPair")
    prefix_length = last * BLOCK_BYTES
    with candidate.open("rb") as before, reopened.open("rb") as after:
        require(candidate.stat().st_size == reopened.stat().st_size == CAPACITY,
                "the imported volume is not a complete canonical image")
        prefix = before.read(prefix_length)
        require(len(prefix) == prefix_length and not any(prefix[first * BLOCK_BYTES:]),
                "candidate redo is already occupied")
        wanted = prefix[:first * BLOCK_BYTES] + b"".join(expected[block] for block in range(first, last))
        require(after.read(prefix_length) == wanted, "native BootPair differs from the exact monotonic transition")
        for offset in range(prefix_length, CAPACITY, 1 << 20):
            size = min(1 << 20, CAPACITY - offset)
            raw = before.read(size)
            require(len(raw) == size and after.read(size) == raw,
                    f"native startup changed imported bytes at offset {offset}")


def verify_native_handoff(qemu, elf, candidate, configuration, source_epoch, output, timeout):
    """Stop the pinned native run once the mount and signed roles are admitted."""
    with candidate.open("rb") as image:
        checkpoint = max(struct.unpack_from("<3Q", at(image, home), 32) for home in (0, 1))
        retained = historical_only_blocks(image)
        expected, roster = expected_boot_pair(image, configuration, source_epoch, checkpoint)
        protection = at(image, SNAPSHOT_HEADS["protection"])
        require(protection[136] == 0, "the candidate write gate is open")
        online_age, *deadlines = struct.unpack_from("<9Q", protection, 64)

    def verify_media(disk, roles):
        require(roles == roster, "native role authorities differ from imported SecurityState")
        verify_boot_copy(candidate, disk, expected)
        return sha256(configuration).hexdigest()

    reopened = output / "native.raw"
    clone_raw(candidate, reopened)
    boundary = ({"snapshot_boundary": ("V020_SEC_F_SNAPSHOT_MOUNT", (0, 0, 0))} if retained is None else
                {"allocator_checkpoint": (checkpoint[0], checkpoint[1], retained)})
    result = boot(str(qemu), elf, output / "boot", timeout, reopened, source_epoch + 1,
                  verify_startup_disk=verify_media, **boundary)
    require(result["status"] == "PASS", result.get("error", "native startup failed"))
    lines = (output / "boot/serial.txt").read_text().splitlines()
    require(not any(rows(lines, label) for label in ("V020_G1_SNAPSHOT_WRITES_OPEN",
                                                   "V020_G1_SNAPSHOT_WRITES_REQUALIFIED")),
            "the native import handoff unexpectedly opened business writes")
    return {**result, "source_boot_epoch": source_epoch, "checkpoint": checkpoint,
            "boot_pair_commit_lsn": checkpoint[1] + 4, "historical_only_blocks": retained or 0,
            "online_age_ns": online_age, "retention_deadlines_ns": deadlines,
            "original_homes_preserved": True, "business_writes_open": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "trusted-old-key", "elf", "qemu", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--qemu-sha256", required=True)
    parser.add_argument("--patch-sha256", required=True)
    parser.add_argument("--timeout", type=float, default=90)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700)
    report = {"status": "FAIL", "scope": "native handoff from an authenticated v2 export"}
    try:
        require((sha(args.qemu), sha(PMU_PATCH)) == (args.qemu_sha256, args.patch_sha256),
                "unexpected QEMU executable or PMU patch")
        report.update(qemu_sha256=args.qemu_sha256, patch_sha256=args.patch_sha256)
        candidate = args.output / "rebuilt.raw"
        imported = rebuild(args.archive, args.trusted_old_key, candidate)
        report["import"] = imported
        fixture_key = imported["source_authority"]["trust_key_sha256"] == sha256(TEST_TRUST_ANCHOR).hexdigest()
        report["source_key_kind"] = "published_fixture_key" if fixture_key else "supplied_old_key"
        if fixture_key:
            report["actual_legacy_migration"] = "NOT_RUN"
        with ZipFile(args.archive) as archive:
            configuration = read_zip_member(archive, "authority/offline-config.bin", CONFIG_MAX)
        report["native"] = verify_native_handoff(args.qemu, args.elf, candidate, configuration,
                                                 imported["boot_epoch"], args.output, args.timeout)
        report["status"] = "PASS"
    except (BadZipFile, KeyError, OSError, OverflowError, TypeError, ValueError, struct.error) as error:
        report["error"] = str(error)
    finally:
        (args.output / "verification.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], report.get("error", report["scope"]))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

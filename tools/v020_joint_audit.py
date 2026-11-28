"""Seed and independently verify the signed audit workload in the G1 joint run."""

from hashlib import sha256
from pathlib import Path
import struct

from check_elf import symbol
from package_v020_recovery_store import prepare as prepare_carrier
from v020_g1_genesis import ACL, ROOT, SNAPSHOT_HEADS, _inode
from v020_snapshot_envelopes import BITMAP_START, BLOCK_BYTES, INODE_BYTES, INODE_START
from verify_smp import require
from verify_v020_audit_full import (
    ACKED, AUDIT_SLOTS, DEFERRED, DEGRADED, PROBE_OFFSET, PROMOTED, RESUMED,
    audit_record, exact_rows, read_pages, seed_pages,
)
from verify_v020_role_recovery import dump
from verify_v020_sec_f import at, opening_pages, seal
from v020_production_modes import rows


CARRIER_INODE = 2
LIVE_ROOT = ROOT + 8
CARRIER_BLOCK = LIVE_ROOT + 1
OPEN_LSN = 16
OPEN_LOG_EPOCH = 2
OPEN_TXID = 4
OPEN_CHECKPOINT = (3, OPEN_LSN, 3)
OPEN_REQUEST = SNAPSHOT_HEADS["request"]
OPEN_RECEIPT = OPEN_REQUEST + 8
OPEN_PROTECTION = SNAPSHOT_HEADS["protection"]
PROBE_MAGIC = 0x4359584A41554431
PROBE_HEADER = struct.Struct("<12Q2q2Q")
PROBE_ROW = struct.Struct("<4Q128s")
PROBE_SIZE = PROBE_HEADER.size + AUDIT_SLOTS * PROBE_ROW.size
WINDOW_NS = 100_000_000


def add_carrier(pages, config):
    """Add a live-only carrier to a checkpoint with an earlier completed OPEN."""
    pages = dict(pages)
    require(all(home < 2 or home >= BITMAP_START for home in pages), "joint seed contains active redo")
    # A previously valid, checkpointed OPEN permits later changes in the
    # live tree. Requalify that proof under the next boot's independent
    # authority. The audit carrier is never in the historical inode image.
    canonical, header, (receipts, protection) = opening_pages(config)
    checkpoint = bytearray(pages[1])
    require(struct.unpack_from("<3Q", checkpoint, 32) == (2, 4, 2), "wrong prior RESTORE checkpoint")
    struct.pack_into("<3Q", checkpoint, 32, *OPEN_CHECKPOINT)
    pages.update({0: seal(checkpoint, 76), OPEN_REQUEST: header,
                  OPEN_RECEIPT: receipts, OPEN_PROTECTION: protection})
    require(all(pages.get(block) == canonical.get(block)
                for block in range(SNAPSHOT_HEADS["catalog"], OPEN_REQUEST)),
            "joint seed started with different immutable snapshot roots")
    inodes, acls, bitmap = (bytearray(pages[home]) for home in (INODE_START, ACL, BITMAP_START))
    require(struct.unpack_from("<HHQQ", inodes, 4) == (2, 0, 1, 128)
            and struct.unpack_from("<3I", inodes, 48) == (0, ROOT + 2, 1),
            "a joint audit fixture needs the restored shared root")
    start = CARRIER_INODE * INODE_BYTES
    require(inodes[start:start + INODE_BYTES] == _inode(), "audit carrier inode is already in use")
    for home in (LIVE_ROOT, CARRIER_BLOCK, CARRIER_BLOCK + 1):
        byte, bit = divmod(home, 8)
        require(bitmap[byte] & (1 << bit) == 0 and home not in pages,
                "joint audit carrier would overlap an allocated block")
        bitmap[byte] |= 1 << bit
    root = bytearray(pages[ROOT + 2])
    require(struct.unpack_from("<I", root, 128)[0] == 0xffffffff,
            "audit carrier needs a free root directory entry")
    name = b"audit.carrier"
    dentry = struct.pack("<IHHQ", CARRIER_INODE, len(name), 0, 1) + name
    root[128:256] = seal(bytearray(dentry.ljust(128, b"\0")), 124)
    inodes[:INODE_BYTES] = _inode(2, 256, LIVE_ROOT, 1)
    inodes[start:start + INODE_BYTES] = _inode(1, 2 * BLOCK_BYTES, CARRIER_BLOCK, 2)
    principal = struct.unpack_from("<QQ", config, 256)
    acl = struct.pack("<II3QIIQ", CARRIER_INODE, 1, 1, *principal, 0, 0, 1)
    acls[CARRIER_INODE * 64:(CARRIER_INODE + 1) * 64] = seal(bytearray(acl.ljust(64, b"\0")), 60)
    pages[LIVE_ROOT] = bytes(root)
    pages[INODE_START] = bytes(inodes)
    pages[ACL] = bytes(acls)
    pages[BITMAP_START] = bytes(bitmap)
    return pages


def verify_retained_open(image, catalog):
    """Verify the historical snapshot trees and exact old OPEN receipt on disk."""
    config = (catalog / "offline-config.bin").read_bytes()
    canonical, header, (receipts, protection) = opening_pages(config)
    with image.open("rb") as disk:
        checkpoint = bytearray(canonical[1])
        struct.pack_into("<3Q", checkpoint, 32, *OPEN_CHECKPOINT)
        require((at(disk, 0), at(disk, 1)) == (seal(checkpoint, 76), canonical[1]),
                "joint requalification modified the earlier checkpoint pair")
        require((at(disk, OPEN_REQUEST), at(disk, OPEN_RECEIPT), at(disk, OPEN_PROTECTION))
                == (header, receipts, protection), "joint requalification modified the older OPEN proof")
        for home in (*range(SNAPSHOT_HEADS["catalog"], OPEN_REQUEST), ROOT + 2, ROOT + 3):
            require(at(disk, home) == canonical.get(home, bytes(BLOCK_BYTES)),
                    f"audit or FILE work changed historical home {home}")
    return {"checkpoint": OPEN_CHECKPOINT, "lsn": OPEN_LSN, "log_epoch": OPEN_LOG_EPOCH,
            "txid": OPEN_TXID, "receipt_page_sha256": sha256(receipts).hexdigest()}


def install_carrier(catalog, image, config, sign):
    """Write the two sealed seed pages and sign the exact ordinary inode locator."""
    with image.open("r+b") as disk:
        locator, message = prepare_carrier(config, disk, CARRIER_INODE)
        require(struct.unpack_from("<I", locator, 60) == (CARRIER_BLOCK,), "wrong joint carrier extent")
        offset = CARRIER_BLOCK * BLOCK_BYTES
        disk.seek(offset)
        require(disk.read(2 * BLOCK_BYTES) == bytes(2 * BLOCK_BYTES), "audit seed already present")
        pages, _ = seed_pages(locator)
        disk.seek(offset)
        disk.write(b"".join(pages))
    (catalog / "recovery-store.bin").write_bytes(locator)
    (catalog / "recovery-store.sig").write_bytes(sign(message))


def capture_joint_audit(qmp, output: Path, elf: bytes):
    backing = symbol(elf, "V020_SIGNED_ROLE_BACKING")
    return dump(qmp, output / "joint-audit-role.bin", backing["pa"] + PROBE_OFFSET, PROBE_SIZE)


def full_windows(start, end):
    return list(range((start + WINDOW_NS - 1) // WINDOW_NS, end // WINDOW_NS))


def verify_joint_audit(lines, image, catalog, raw_probe, epoch):
    """Tie native delivery and ACK epochs to the original records and sealed media."""
    require(epoch == 2 and len(raw_probe) in (PROBE_SIZE, BLOCK_BYTES) and not any(raw_probe[PROBE_SIZE:]),
            "unexpected joint audit boot or probe size")
    raw_probe = raw_probe[:PROBE_SIZE]
    (magic, boot, generation, cap, stage, entered, first_read, requested, opened, drained,
     reads, acks, bad_cap, stale_gen, ended, error) = PROBE_HEADER.unpack_from(raw_probe)
    require((magic, boot, generation, cap, stage, reads, acks, bad_cap, stale_gen, error)
            == (PROBE_MAGIC, epoch, 1, (epoch << 16) | 0xc007, 4, AUDIT_SLOTS, AUDIT_SLOTS, -1, -4, 0),
            f"signed role11 did not finish joint audit (stage {stage}, reads {reads}, ACKs {acks}, code {error})")
    require(0 < entered < first_read <= requested < opened < drained <= ended
            and len(full_windows(entered, ended)) >= 8, "signed audit timeline is incomplete")
    carrier = (catalog / "recovery-store.bin").read_bytes()
    _, originals = seed_pages(carrier)
    expected_records = tuple(audit_record(seq, proof) for seq, proof in enumerate(originals, 1))
    observed = list(PROBE_ROW.iter_unpack(raw_probe[PROBE_HEADER.size:]))
    require(tuple(record for _, _, _, _, record in observed) == expected_records,
            "copyout of one or more original audit records differs")
    require(observed[0][0] == first_read and all(
        opened < ack_start and read <= ack_start < ack_end < drained and retries > 0
        for read, ack_start, ack_end, retries, _ in observed
    ) and all(left[2] <= right[0] for left, right in zip(observed, observed[1:])),
        "audit did not read/ACK in order with asynchronous durable backpressure")
    held = full_windows(first_read, observed[0][1])
    draining = full_windows(observed[0][1], observed[-1][2])
    require(held and draining, "no complete aligned window for full or draining audit custody")

    full = exact_rows(lines, DEGRADED)
    resumed = exact_rows(lines, RESUMED)
    native_acks = exact_rows(lines, ACKED)
    require(rows(lines, "V020_SEC_S_RECOVERY_STORE") == [(epoch - 1, AUDIT_SLOTS, 0)]
            and len(full) == len(resumed) == 1 and full[0][1:] == (epoch, 1, AUDIT_SLOTS)
            and resumed[0][1:] == (epoch, AUDIT_SLOTS - 1, 1),
            "retained audit full/backlog admission boundary differs")
    require([ack[1:] for ack in native_acks] == [(epoch, i, 0) for i in range(1, AUDIT_SLOTS + 1)]
            and full[0][0] < native_acks[0][0] < resumed[0][0] < native_acks[1][0]
            and not rows(lines, DEFERRED) and not rows(lines, PROMOTED),
            "durable delivery order or overflow state differs")

    config = (catalog / "offline-config.bin").read_bytes()
    with image.open("rb") as disk:
        exact_carrier, _ = prepare_carrier(config, disk, CARRIER_INODE)
    require(exact_carrier == carrier, "joint transactions changed the protected carrier inode or ACL")
    prior, current = read_pages(image, carrier)
    require((prior.generation, prior.retired, prior.proofs) == (2 * AUDIT_SLOTS - 1, AUDIT_SLOTS - 1,
                                                               originals[-1:])
            and (current.generation, current.boot, current.retired, current.ack_boot, current.ack_generation)
            == (2 * AUDIT_SLOTS, epoch, AUDIT_SLOTS, epoch, generation)
            and current.raw[80:112] == expected_records[-1][96:]
            and not current.proofs and not current.spill and not current.saturated,
            "final audit carrier does not durably retire all original records")
    return {
        "scope": "prefilled signed carrier and live durable consumer",
        "carrier_blocks": [CARRIER_BLOCK, CARRIER_BLOCK + 1],
        "original_record_hashes": [sha256(record).hexdigest() for record in expected_records],
        "carrier_seal": current.seal.hex(),
        "retired": current.retired,
        "holds": held,
        "drains": draining,
        "open_requested_ns": requested,
        "open_verified_ns": opened,
        "started_ns": entered,
        "first_read_ns": first_read,
        "first_ack_ns": observed[0][1],
        "finished_ns": ended,
        "acks": [dict(audit_seq=seq, read_ns=read, ack_submit_ns=start, ack_copyout_ns=end, retries=retries)
                 for seq, (read, start, end, retries, _) in enumerate(observed, 1)],
    }

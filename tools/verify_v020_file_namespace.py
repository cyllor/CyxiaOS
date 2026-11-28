"""Independent signed FILE namespace oracle for the warm and reopened volumes."""

from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from build_v020_file_read_fixture import NAMESPACE_DIR_RIGHTS, NAMESPACE_FILE_RIGHTS, namespace_pages
from v020_g1_genesis import ACL, BOOT, INDEX, ROOT, SECURITY, SNAPSHOT_HEADS
from v020_snapshot_envelopes import BITMAP_START, BLOCK_BYTES, INODE_BYTES, INODE_START
from verify_v020_file_owner import run
from verify_v020_g1_allocator import read_checkpoint_pair, read_current_redo, verify_security_pair
from verify_v020_sec_f import at, clone_raw, opening_pages, seal
from verify_v020_signed_resident import require, rows, sha

WARM = 2
RECEIPT = BOOT + 1
RECEIPT_BYTES = 192
CHECKPOINT = (2, 4, 2)
TERMINALS = (35, 51, 66, 81)
ROOT_IMAGE = ROOT
PROJECT_IMAGE = ROOT + 1
HISTORY_ROOT = ROOT + 2


def inode(kind, size, home, parent):
    raw = bytearray(INODE_BYTES)
    struct.pack_into("<IHH3QHHIQ", raw, 0, 0x4359494E, kind, 0, 1, size, 0,
                     int(bool(home)), 0, parent, int(bool(kind)))
    if home:
        struct.pack_into("<3I", raw, 48, 0, home, 1)
    return seal(raw, 252)


def dentry(child, name=b""):
    raw = bytearray(128)
    struct.pack_into("<IHHQ", raw, 0, child, len(name), 0, int(bool(name)))
    raw[16:16 + len(name)] = name
    return seal(raw, 124)


def child_acl(child, principal, rights, parent, *, removed=False):
    raw = bytearray(64)
    struct.pack_into("<II3QIIQI", raw, 0, child, 2 if removed else 1, 1, *principal,
                     rights, 0, 2 if removed else 1, parent)
    return seal(raw, 60)


def namespace_images(seed, config):
    """Project each inode, ACL, bitmap and directory effect before reading actual redo."""
    principal = struct.unpack_from("<QQ", config, 256)
    inodes, acls = bytearray(seed[INODE_START]), bytearray(seed[ACL])
    bitmap = bytearray(seed[BITMAP_START])
    root = bytearray(seed[HISTORY_ROOT])
    project = bytearray(dentry(0xFFFFFFFF) * (BLOCK_BYTES // 128))
    steps = []
    for seq, child, kind, rights, parent, label, directory, position, home in (
        (1, 2, 2, NAMESPACE_DIR_RIGHTS, 0, b"project", root, 1, ROOT_IMAGE),
        (2, 3, 1, NAMESPACE_FILE_RIGHTS, 2, b"notes.txt", project, 0, PROJECT_IMAGE),
        (3, 4, 1, NAMESPACE_FILE_RIGHTS, 0, b"discard.txt", root, 2, ROOT_IMAGE),
        (4, 4, 0, 0, 0, b"", root, 2, ROOT_IMAGE),
    ):
        if kind:
            page_count = position + 1
            inodes[parent * INODE_BYTES:(parent + 1) * INODE_BYTES] = inode(
                2, 128 * page_count, home, 0)
        inodes[child * INODE_BYTES:(child + 1) * INODE_BYTES] = inode(kind, 0, 0, parent)
        acls[child * 64:(child + 1) * 64] = child_acl(child, principal, rights, parent, removed=not kind)
        directory[position * 128:(position + 1) * 128] = dentry(child if kind else 0xFFFFFFFF, label)
        images = {INODE_START: bytes(inodes), ACL: bytes(acls), home: bytes(directory)}
        if seq <= 2:
            byte, bit = divmod(home, 8)
            bitmap[byte] |= 1 << bit
            images[BITMAP_START] = bytes(bitmap)
        steps.append((child, 2 if not kind else 1, images))
    return steps


def receipt(config, seq, state, *, position=(0, 0, 0), operation=bytes(32), output=bytes(32)):
    raw = bytearray(RECEIPT_BYTES)
    struct.pack_into("<IHH16sQII", raw, 0, 0x43595243, 4, RECEIPT_BYTES, config[16:32], WARM, 0, 1)
    struct.pack_into("<7Q", raw, 40, 0, 1, seq, *position, 0)
    struct.pack_into("<H", raw, 96, state)
    raw[108:140] = operation
    raw[140:172] = output
    struct.pack_into("<2Q", raw, 172, (1 << 56) | seq, struct.unpack_from("<Q", config, 256)[0])
    return seal(raw, 188)


def expected_admission(seq):
    """Reconstruct the exact EL0 FILE frame and independently admitted proposal."""
    op, name, target, context, requested = (
        (7, b"project", 0, 1, NAMESPACE_DIR_RIGHTS),
        (1, b"notes.txt", 2, 3, NAMESPACE_FILE_RIGHTS),
        (1, b"discard.txt", 0, 4, NAMESPACE_FILE_RIGHTS),
        (9, b"discard.txt", 4, 5, 0),
    )[seq - 1]
    payload = struct.pack("<H", len(name)) + name
    payload += struct.pack("<I", 0) if op == 9 else struct.pack("<II", requested, 0)
    frame = struct.pack("<IHHHHIQQ", 0x43594651, 4, 32, op, 0, len(payload), (1 << 56) | seq, 0) + payload
    required = (1 << 14) | (1 << (11 if op == 9 else 10))
    proposal = struct.pack("<6Q", target, 1, required, seq, context, 1) + bytes(32)
    return sha256(b"CYX/FILE-ADMIT/v3" + struct.pack("<2Q", WARM, context)
                  + sha256(frame).digest() + proposal).digest()


def verify_namespace_transactions(disk, config, seed):
    journal = read_current_redo(disk, CHECKPOINT, extent_limit=256)
    canonical_open, _, _ = opening_pages(config)
    require(len(journal) == 16 and all(at(disk, block) == canonical_open[block]
                                       for block in range(2, 20)),
            "namespace journal did not follow an exact signed BootPair and OPEN chain")
    index = bytearray(seed[INDEX])
    struct.pack_into("<Q", index, 32, 2)
    struct.pack_into("<IIQ", index, 64, 1, 1, WARM)
    struct.pack_into("<II", index, 448, 1, 1)
    require(journal[3] == (5, 19, {INDEX: seal(index, 4092)}), "initial ticket stream binding differs")
    receipts = bytearray(BLOCK_BYTES)
    final = {}
    proofs = []
    for seq, (child, acl_generation, projection) in enumerate(namespace_images(seed, config), 1):
        issued, bound, finished = journal[4 + 3 * (seq - 1):7 + 3 * (seq - 1)]
        at_row = (seq - 1) * RECEIPT_BYTES
        row = slice(at_row, at_row + RECEIPT_BYTES)
        struct.pack_into("<Q", index, 32, 2 + seq)
        struct.pack_into("<Q", index, 456, seq)
        index_page = seal(index, 4092)
        receipts[row] = receipt(config, seq, 1)
        require(issued[2] == {RECEIPT: bytes(receipts), INDEX: index_page},
                f"request {seq} did not first issue its exact unbound ticket")
        operation = expected_admission(seq)
        receipts[row] = receipt(config, seq, 2, position=(2, *bound[:2]), operation=operation)
        require(bound[2] == {RECEIPT: bytes(receipts), INDEX: index_page},
                f"request {seq} BOUND changed any non-receipt home")
        output = sha256(b"CYX/FILE-NAMESPACE/v1" + operation
                        + struct.pack("<HQQ", child, 1, acl_generation)).digest()
        receipts[row] = receipt(config, seq, 3, position=(2, *finished[:2]), operation=operation, output=output)
        expect = {RECEIPT: bytes(receipts), INDEX: index_page, **projection}
        require(finished[1] == TERMINALS[seq - 1] and finished[2] == expect,
                f"request {seq} terminal does not atomically publish its exact namespace projection")
        final.update(expect)
        proofs.append({"request_seq": seq, "inode": child, "inode_generation": 1,
                       "acl_generation": acl_generation, "commit_lsn": finished[1],
                       "receipt_sha256": sha256(receipts[row]).hexdigest()})
    return final, proofs


def verify_namespace_media(image, lines, config, seed, role_generation, warm=None):
    _, _, (recovery, opened) = opening_pages(config)
    history = range(SNAPSHOT_HEADS["catalog"], SNAPSHOT_HEADS["request"])
    with image.open("rb") as disk:
        previous, checkpoint = read_checkpoint_pair(disk, seed[0])
        for home in (*history, HISTORY_ROOT, HISTORY_ROOT + 1):
            require(at(disk, home) == seed.get(home, bytes(BLOCK_BYTES)),
                    f"namespace changed retained historical home {home}")
        if warm is None:
            require(checkpoint == CHECKPOINT and rows(lines, "V020_G1_SNAPSHOT_WRITES_OPEN") == [(2, 2, 16)],
                    "the independent warm authorization or selected checkpoint differs")
            final, receipts = verify_namespace_transactions(disk, config, seed)
            for home in final:
                require(at(disk, home) == seed.get(home, bytes(BLOCK_BYTES)),
                        f"warm namespace bypassed redo at home {home}")
            boot_page = at(disk, 5, 2 * BLOCK_BYTES)[64:64 + BLOCK_BYTES]
            security = at(disk, 3, 2 * BLOCK_BYTES)[64:64 + BLOCK_BYTES]
            verify_security_pair(boot_page, security, config, WARM, role_generation)
            return final, receipts
        final, receipts = warm
        require(previous == CHECKPOINT and checkpoint == (3, TERMINALS[-1], 3),
                "cold checkpoint does not cover the full namespace journal")
        require(not rows(lines, "V020_G1_SNAPSHOT_WRITES_OPEN")
                and not rows(lines, "V020_G1_SNAPSHOT_WRITES_REQUALIFIED")
                and rows(lines, "V020_SEC_F_SNAPSHOT_OPEN_REPLAY") == [(2, 16, 3)],
                "cold startup did not preserve the independent write gate policy")
        require(at(disk, 4260) == recovery and at(disk, 4268) == opened,
                "cold namespace replay changed the retained OPEN proof")
        for home, expected in final.items():
            require(at(disk, home) == expected, f"cold namespace lost exact committed home {home}")
        verify_security_pair(at(disk, BOOT), at(disk, SECURITY), config, WARM, role_generation)
        replay = read_current_redo(disk, checkpoint)
        require(len(replay) == 1 and replay[0][2].keys() == {BOOT, SECURITY},
                "cold verification unexpectedly mutated a namespace or receipt")
        verify_security_pair(replay[0][2][BOOT], replay[0][2][SECURITY], config, WARM + 1, role_generation)
        return {"boot_epoch": WARM + 1, "checkpoint": checkpoint, "terminal_receipts": receipts,
                "original_query_and_nested_open_read_ack": True, "writes_closed": True}


def run_namespace(args):
    args.output.mkdir()
    config = (args.catalog / "offline-config.bin").read_bytes()
    seed = namespace_pages(config)
    warm_output = args.output / "warm"
    warm_output.mkdir()
    warm_image = warm_output / "scratch.raw"
    clone_raw(args.seed, warm_image)
    warm = None

    def verify_warm(image, lines, *, role_generation):
        nonlocal warm
        warm = verify_namespace_media(image, lines, config, seed, role_generation)

    cold = None

    def verify_cold(image, lines, *, role_generation):
        nonlocal cold
        cold = verify_namespace_media(image, lines, config, seed, role_generation, warm)

    first_args = type(args)(**vars(args))
    first_args.output, first_args.epoch = warm_output, WARM
    with TemporaryDirectory(prefix="cyx-namespace-file-") as transport:
        run(first_args, warm_image, Path(transport) / "qmp.sock", verify_namespace=verify_warm)
    cold_output = args.output / "cold"
    cold_output.mkdir()
    cold_image = cold_output / "scratch.raw"
    clone_raw(warm_image, cold_image)
    cold_args = type(args)(**vars(args))
    cold_args.output, cold_args.epoch = cold_output, WARM + 1
    with TemporaryDirectory(prefix="cyx-namespace-file-") as transport:
        run(cold_args, cold_image, Path(transport) / "qmp.sock", verify_namespace=verify_cold)
    report = {"status": "PASS", "scope": "native_namespace_cow_and_original_receipt_replay",
              "elf_sha256": sha(args.elf), "qemu_sha256": args.qemu_sha256, "patch_sha256": args.patch_sha256,
              "warm": {"boot_epoch": WARM, "terminals": warm[1], "live_root": ROOT_IMAGE,
                       "nested_directory_page": PROJECT_IMAGE, "retained_root": HISTORY_ROOT,
                       "acl_denied": True, "wrong_parent_type_denied": True,
                       "open_handle_blocks_unlink": True},
              "cold": cold}
    (args.output / "verification.json").write_text(json.dumps(report, indent=2) + "\n")

"""Generate or verify a fresh 512 MiB G1 unified volume."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

if __package__:
    from .v020_snapshot_envelopes import (
        BITMAP_START, BLOCK_BYTES, BLOCK_COUNT, DATA_START, INODE_BYTES, INODE_START,
        STAGING_UUID, crc32c_zeroed, encode_envelope,
    )
else:
    from v020_snapshot_envelopes import (
        BITMAP_START, BLOCK_BYTES, BLOCK_COUNT, DATA_START, INODE_BYTES, INODE_START,
        STAGING_UUID, crc32c_zeroed, encode_envelope,
    )


CAPACITY = BLOCK_BYTES * BLOCK_COUNT
ROOT = 4269
BOOT = 4118
INDEX = 4125
ACL = 4126
SECURITY = 4130
BLOCKS_PER_READ = 256
BUILTIN_CONFIG = (
    Path(__file__).resolve().parents[1] / "tests/fixtures/v020-signed-scratch/config.bin"
)
CONFIG_SHA256 = "ffff2c6b9fde3b5311c4df1c871ff6b3830817fd1d76e0a1fb4bc07aaa369bcf"
IMAGE_SHA256 = Path(__file__).parent / "fixtures/v020-g1-genesis.sha256"
SNAPSHOT_HEADS = {"catalog": 4131, "slot": 4132, "request": 4252, "protection": 4268}
SYSTEM_EXTENTS = {
    224: (4131, 1), 225: (BOOT, 1), 226: (4132, 120), 227: (4268, 1),
    228: (4252, 16), 229: (4119, 7), 230: (ACL, 4), 231: (SECURITY, 1),
}


def _seal(prefix, size, crc_offset):
    raw = bytearray(prefix.ljust(size, b"\0"))
    struct.pack_into("<I", raw, crc_offset, crc32c_zeroed(raw, crc_offset))
    return bytes(raw)


def _superblock(uuid):
    head = struct.pack("<IHHII16s3Q5I", 0x43594653, 1, 80, BLOCK_BYTES, BLOCK_COUNT,
                       uuid, 1, 0, 1, BITMAP_START, INODE_START, DATA_START, 256, 0)
    return _seal(head, BLOCK_BYTES, 76)


def _inode(kind=0, size=0, first=0, blocks=0):
    live = int(kind != 0)
    head = struct.pack("<IHH3QHHIQ", 0x4359494E, kind, 0, live, size, 0, live, 0, 0, live)
    return _seal(head + struct.pack("<3I", 0, first, blocks), INODE_BYTES, 252)


def _acl(inode, principal):
    live = int(inode == 0 or inode in SYSTEM_EXTENTS)
    owner_rights = (1 << 14) if inode == 0 else 0
    system_rights = 0x2300 if inode in SYSTEM_EXTENTS else 0
    owner = principal if live else (0, 0)
    head = struct.pack("<II3QIIQ", inode, live, live, *owner, owner_rights, system_rights, live)
    return _seal(head, 64, 60)


def _stream_index(uuid, principals):
    head = struct.pack("<IHH16s2Q", 0x43595349, 4, 64, uuid, 0, 1)
    groups = b"".join(struct.pack("<IIQQ", 0, 0, 0, principal) for principal, _ in principals)
    return _seal(head.ljust(64, b"\0") + groups, BLOCK_BYTES, 4092)


def _security_state(config):
    generation, rule, security, key = struct.unpack_from("<4Q", config, 32)
    head = struct.pack("<IHH16s6Q8xQ32s16Q", 0x43595353, 2, 248, config[16:32],
                       1, rule, security, key, 0, 0, generation, sha256(config).digest(), *([1] * 16))
    return _seal(head, BLOCK_BYTES, 72)


def _genesis_blocks(config=None, *, root_owner=None):
    if config is None:
        config = BUILTIN_CONFIG.read_bytes()
        if sha256(config).hexdigest() != CONFIG_SHA256 or config[16:32] != STAGING_UUID:
            raise ValueError("signed scratch configuration differs from the pinned fixture")
    uuid = config[16:32]
    principals = tuple(struct.iter_unpack("<QQ", config[256:512]))
    if root_owner is None:
        root_owner = principals[0]
    bitmap = bytearray(BLOCK_COUNT // 8)
    extents = {0: (ROOT, 1), **SYSTEM_EXTENTS}
    allocated = set(range(DATA_START))
    for first, count in extents.values():
        allocated.update(range(first, first + count))
    for block in allocated:
        bitmap[block // 8] |= 1 << (block % 8)

    inodes = [_inode()] * 256
    inodes[0] = _inode(2, 128, ROOT, 1)
    for inode, (first, count) in SYSTEM_EXTENTS.items():
        inodes[inode] = _inode(1, count * BLOCK_BYTES, first, count)

    boot = struct.pack("<IHH16sQ", 0x43594245, 1, 40, uuid, 0)
    areas = {
        0: _superblock(uuid) * 2,
        BITMAP_START: bytes(bitmap),
        INODE_START: b"".join(inodes),
        BOOT: _seal(boot, BLOCK_BYTES, 32),
        INDEX: _stream_index(uuid, principals),
        ACL: b"".join(_acl(inode, root_owner if inode == 0 else principals[0]) for inode in range(256)),
        SECURITY: _security_state(config),
        ROOT: _seal(b"\xff" * 4, 128, 124) * (BLOCK_BYTES // 128),
    }
    for kind, first in SNAPSHOT_HEADS.items():
        areas[first] = encode_envelope(kind, uuid)
    return {
        first + offset // BLOCK_BYTES: raw[offset:offset + BLOCK_BYTES]
        for first, raw in areas.items()
        for offset in range(0, len(raw), BLOCK_BYTES)
        if any(raw[offset:offset + BLOCK_BYTES])
    }


def _genesis_inputs(catalog, public_key):
    if catalog is None and public_key is None:
        return _genesis_blocks(), {
            "candidate": "g1-v1-signed-scratch-genesis",
            "golden_vector_pending": False,
            "signed_config_sha256": CONFIG_SHA256,
        }
    if catalog is None or public_key is None:
        raise ValueError("fresh signed genesis requires both --catalog and --public-key")

    # Reuse D4's bounded, independently anchored Ed25519 envelope verifier.
    from package_v020_file_volume import prepare
    from v020_g1_migration_authority import CONFIG_MAX, old_policy, read_bounded, trust_key, verify_signature

    public = trust_key(public_key)
    if read_bounded(catalog / "offline-ed25519-pubkey.bin", 32) != public:
        raise ValueError("startup catalog public key differs from the independent trust anchor")
    config = read_bounded(catalog / "offline-config.bin", CONFIG_MAX)
    fs_uuid = config[16:32]
    generations, _ = old_policy(config, public, fs_uuid)
    if not any(fs_uuid) or any(config[192:202]):
        raise ValueError("fresh volume needs a nonzero identity and a normal startup policy")
    for name, offset, min_bytes, max_bytes in (
        ("rule-profile.bin", 64, 32, 65_536),
        ("security-profile.bin", 96, 256, 256),
        ("key-manifest.bin", 128, 1, 65_536),
    ):
        wire = read_bounded(catalog / name, max_bytes)
        if len(wire) < min_bytes or sha256(wire).digest() != config[offset:offset + 32]:
            raise ValueError(f"startup catalog asset differs from the signed policy: {name}")
    if int(read_bounded(catalog / "key-generation.txt", 32)) != generations[3]:
        raise ValueError("startup catalog key generation differs from the signed policy")
    manifest = read_bounded(catalog / "file-volume.bin", 168)
    if len(manifest) != 168:
        raise ValueError("invalid signed file volume length")
    owner = struct.unpack_from("<QQ", manifest, 24)
    expected, message = prepare(config, owner)
    if manifest != expected:
        raise ValueError("signed file volume differs from the configured UUID, root owner or object map")
    verify_signature(public, message, read_bounded(catalog / "file-volume.sig", 64))
    return _genesis_blocks(config, root_owner=owner), {
        "candidate": "g1-v1-independent-signed-genesis",
        "legacy_continuity": "NOT_RUN",
        "fs_uuid": fs_uuid.hex(),
        "boot_epoch": 0,
        "security_state_generation": 1,
        "root_principal": dict(id=owner[0], generation=owner[1]),
        "writes_open": False,
        "signed_config_sha256": sha256(config).hexdigest(),
        "file_volume_sha256": sha256(manifest).hexdigest(),
        "public_key_sha256": sha256(public).hexdigest(),
    }


def _verify_image(path, blocks, report):
    digest = sha256()
    chunk_bytes = BLOCKS_PER_READ * BLOCK_BYTES
    with path.open("rb") as image:
        if os.fstat(image.fileno()).st_size != CAPACITY:
            raise ValueError("genesis candidate must occupy exactly 512 MiB")
        for first in range(0, BLOCK_COUNT, BLOCKS_PER_READ):
            actual = image.read(chunk_bytes)
            expected = bytearray(chunk_bytes)
            for block in range(first, first + BLOCKS_PER_READ):
                if block in blocks:
                    offset = (block - first) * BLOCK_BYTES
                    expected[offset:offset + BLOCK_BYTES] = blocks[block]
            if actual != expected:
                for offset in range(0, len(expected), BLOCK_BYTES):
                    if actual[offset:offset + BLOCK_BYTES] != expected[offset:offset + BLOCK_BYTES]:
                        raise ValueError(
                            f"genesis candidate differs at block {first + offset // BLOCK_BYTES}"
                        )
            digest.update(actual)

    image_hash = digest.hexdigest()
    if "golden_vector_pending" in report and image_hash != IMAGE_SHA256.read_text(encoding="ascii").strip():
        raise ValueError("genesis candidate SHA-256 differs from the pinned fixture")
    return dict(report, image_bytes=CAPACITY, image_sha256=image_hash, nonzero_blocks=len(blocks))


def verify_image(path, *, catalog=None, public_key=None):
    """Check every byte, including the zero journal, object tails, and free data."""
    blocks, report = _genesis_inputs(catalog, public_key)
    return _verify_image(path, blocks, report)


def generate_image(path, *, catalog=None, public_key=None):
    """Publish a new verified sparse candidate without overwriting an existing path."""
    blocks, report = _genesis_inputs(catalog, public_key)
    with TemporaryDirectory(prefix=".cyx-g1-", dir=path.parent) as temporary:
        staged = Path(temporary) / "genesis.raw"
        with staged.open("xb") as image:
            image.truncate(CAPACITY)
            for block, raw in sorted(blocks.items()):
                if block < 2:
                    continue
                image.seek(block * BLOCK_BYTES)
                image.write(raw)
            image.flush()
            os.fsync(image.fileno())
            # The fresh file's journal is zero before either superblock is published.
            image.seek(0)
            image.write(blocks[0] + blocks[1])
            image.flush()
            os.fsync(image.fileno())
        result = _verify_image(staged, blocks, report)
        os.link(staged, path)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "verify"))
    parser.add_argument("image", type=Path)
    parser.add_argument("--catalog", type=Path, help="startup catalog with an independently signed fresh volume")
    parser.add_argument("--public-key", type=Path, help="independently supplied 32-byte Ed25519 trust anchor")
    args = parser.parse_args()
    try:
        action = generate_image if args.action == "generate" else verify_image
        report = action(args.image, catalog=args.catalog, public_key=args.public_key)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

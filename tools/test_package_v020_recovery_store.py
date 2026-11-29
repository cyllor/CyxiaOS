"""Check the recovery carrier signing message against raw v1 metadata."""

from hashlib import sha256
import struct
from tempfile import TemporaryFile
import unittest

if __package__:
    from .package_v020_recovery_store import prepare
    from .v020_g1_genesis import ACL, BUILTIN_CONFIG, CAPACITY, ROOT, _inode, _seal, _superblock
    from .v020_snapshot_envelopes import BLOCK_BYTES, INODE_BYTES, INODE_START
    from .test_v020_snapshot_envelopes import checkpoint_pair_cases
else:
    from package_v020_recovery_store import prepare
    from v020_g1_genesis import ACL, BUILTIN_CONFIG, CAPACITY, ROOT, _inode, _seal, _superblock
    from v020_snapshot_envelopes import BLOCK_BYTES, INODE_BYTES, INODE_START
    from test_v020_snapshot_envelopes import checkpoint_pair_cases


class RecoveryStorePackageTest(unittest.TestCase):
    def test_locator_binds_denied_file_metadata_and_complete_config(self):
        config = BUILTIN_CONFIG.read_bytes()
        inode_id, home = 1, ROOT + 1
        inode = _inode(1, 2 * BLOCK_BYTES, home, 2)
        acl = _seal(struct.pack("<II3QIIQ", inode_id, 1, 1, 1, 1, 0, 0, 1), 64, 60)
        acl_offset = ACL * BLOCK_BYTES + inode_id * 64
        with TemporaryFile() as disk:
            disk.truncate(CAPACITY)
            disk.write(_superblock(config[16:32]) * 2)
            disk.seek(INODE_START * BLOCK_BYTES + inode_id * INODE_BYTES)
            disk.write(inode)
            disk.seek(acl_offset)
            disk.write(acl)
            wire, message = prepare(config, disk, inode_id)
            self.assertEqual(wire, struct.pack("<8s16s32sIIQ32s", b"CYXRPF01",
                                               config[16:32], sha256(config).digest(), inode_id,
                                               home, 1, sha256(inode + acl).digest()))
            self.assertEqual(message, b"CYX/RECOVERY-STORE/v1" + wire)

            wrong_uuid = config[:16] + bytes(16) + config[32:]
            with self.assertRaisesRegex(ValueError, "identity differ"):
                prepare(wrong_uuid, disk, inode_id)

            writable_acl = bytearray(acl[:60])
            struct.pack_into("<I", writable_acl, 32, 1 << 9)
            disk.seek(acl_offset)
            disk.write(_seal(writable_acl, 64, 60))
            with self.assertRaisesRegex(ValueError, "without EL0 rights"):
                prepare(config, disk, inode_id)

    def test_strict_checkpoint_pair_before_signing(self):
        config = BUILTIN_CONFIG.read_bytes()
        base = _superblock(config[16:32])

        def changed(offset, fmt, value):
            data = bytearray(base)
            struct.pack_into(fmt, data, offset, value)
            return _seal(data, BLOCK_BYTES, 76)

        newer = bytearray(base)
        struct.pack_into("<3Q", newer, 32, 2, 4, 2)
        newer = _seal(newer, BLOCK_BYTES, 76)
        bad_transition = bytearray(newer)
        struct.pack_into("<Q", bad_transition, 48, 3)
        bad_transition = _seal(bad_transition, BLOCK_BYTES, 76)
        inode = _inode(1, 2 * BLOCK_BYTES, ROOT + 1, 2)
        acl = _seal(struct.pack("<II3QIIQ", 1, 1, 1, 1, 1, 0, 0, 1), 64, 60)
        with TemporaryFile() as disk:
            disk.truncate(CAPACITY)
            disk.seek(INODE_START * BLOCK_BYTES + INODE_BYTES)
            disk.write(inode)
            disk.seek(ACL * BLOCK_BYTES + 64)
            disk.write(acl)
            for pair in ((base, base), (base, newer)):
                disk.seek(0)
                disk.write(b"".join(pair))
                wire, message = prepare(config, disk, 1)
                self.assertEqual(message, b"CYX/RECOVERY-STORE/v1" + wire)
            for name, pair in (
                ("same-generation conflict", (base, changed(40, "<Q", 1))),
                ("generation gap", (base, changed(32, "<Q", 3))),
                ("epoch gap", (base, bad_transition)),
                ("zero generation", (base, changed(32, "<Q", 0))),
                ("zero epoch", (base, changed(48, "<Q", 0))),
                ("bitmap geometry", (base, changed(56, "<I", 4099))),
                ("root identity", (base, changed(72, "<I", 1))),
                ("nonzero tail", (base, changed(80, "<B", 1))),
                ("regressed LSN", (changed(40, "<Q", 5), newer)),
                ("reversed positions", (newer, base)),
                ("CRC", (base, base[:80] + b"\x01" + base[81:])),
            ):
                with self.subTest(name=name):
                    disk.seek(0)
                    disk.write(b"".join(pair))
                    with self.assertRaises(ValueError):
                        prepare(config, disk, 1)

    def test_checkpoint_pair_consumer_matches_native_common_header_gate(self):
        config = BUILTIN_CONFIG.read_bytes()
        inode = _inode(1, 2 * BLOCK_BYTES, ROOT + 1, 2)
        acl = _seal(struct.pack("<II3QIIQ", 1, 1, 1, 1, 1, 0, 0, 1), 64, 60)
        with TemporaryFile() as disk:
            disk.truncate(CAPACITY)
            disk.seek(INODE_START * BLOCK_BYTES + INODE_BYTES)
            disk.write(inode)
            disk.seek(ACL * BLOCK_BYTES + 64)
            disk.write(acl)
            for name, pair, expected in checkpoint_pair_cases(config[16:32]):
                with self.subTest(name=name):
                    disk.seek(0)
                    disk.write(b"".join(pair))
                    if expected is None:
                        with self.assertRaises(ValueError):
                            prepare(config, disk, 1)
                    else:
                        wire, message = prepare(config, disk, 1)
                        self.assertEqual(message, b"CYX/RECOVERY-STORE/v1" + wire)
                    disk.seek(0)
                    self.assertEqual(disk.read(2 * BLOCK_BYTES), b"".join(pair))


if __name__ == "__main__":
    unittest.main()

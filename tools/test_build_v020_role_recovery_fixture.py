"""Exercise recovery carrier allocation boundaries on sparse disposable v1 media."""
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from build_v020_role_recovery_fixture import provision_disk
from package_v020_recovery_store import prepare
from v020_g1_genesis import ACL, BUILTIN_CONFIG, CAPACITY, ROOT, _genesis_blocks, _inode, _seal
from v020_snapshot_envelopes import BITMAP_START, BLOCK_BYTES, BLOCK_COUNT, INODE_BYTES, INODE_START


class CarrierBitmapTest(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.config = BUILTIN_CONFIG.read_bytes()
        self.seed = self.root / 'seed.raw'
        self.donor = self.root / 'donor.raw'
        self.output = self.root / 'output.raw'
        pages = _genesis_blocks(self.config)
        for path in (self.seed, self.donor):
            with path.open('xb') as disk:
                disk.truncate(CAPACITY)
                for block, raw in pages.items():
                    disk.seek(block * BLOCK_BYTES)
                    disk.write(raw)

    @staticmethod
    def read(path, block, length=BLOCK_BYTES):
        with path.open('rb') as disk:
            disk.seek(block * BLOCK_BYTES)
            return disk.read(length)

    @staticmethod
    def write(path, offset, data):
        with path.open('r+b') as disk:
            disk.seek(offset)
            disk.write(data)

    def bitmap(self, path):
        return self.read(path, BITMAP_START, BLOCK_COUNT // 8)

    def setbit(self, path, block, value=True):
        bitmap = bytearray(self.bitmap(path))
        if value:
            bitmap[block // 8] |= 1 << (block % 8)
        else:
            bitmap[block // 8] &= ~(1 << (block % 8))
        self.write(path, BITMAP_START * BLOCK_BYTES, bitmap)

    def carrier(self, first):
        self.setbit(self.donor, first)
        self.setbit(self.donor, first + 1)
        self.write(self.donor, INODE_START * BLOCK_BYTES + INODE_BYTES,
                   _inode(1, 2 * BLOCK_BYTES, first, 2))
        self.write(self.donor, ACL * BLOCK_BYTES + 64,
                   _seal(struct.pack('<II3QIIQ', 1, 1, 1, 1, 1, 0, 0, 1), 64, 60))
        name = b'recovery.bin'
        self.write(self.donor, ROOT * BLOCK_BYTES,
                   _seal(struct.pack('<IHHQ', 1, len(name), 0, 1) + name, 128, 124))

    def accepted(self, first):
        self.carrier(first)
        seed_bitmap, donor_bitmap = self.bitmap(self.seed), self.bitmap(self.donor)
        with self.donor.open('rb') as disk:
            locator = prepare(self.config, disk, 1)
        provision_disk(self.seed, self.donor, self.output, self.config)
        self.assertEqual(self.bitmap(self.output), donor_bitmap)
        self.assertEqual(self.bitmap(self.seed), seed_bitmap)
        self.assertEqual(self.bitmap(self.donor), donor_bitmap)
        self.assertEqual(self.read(self.output, 0, 2 * BLOCK_BYTES),
                         self.read(self.seed, 0, 2 * BLOCK_BYTES))
        with self.output.open('rb') as disk:
            self.assertEqual(prepare(self.config, disk, 1), locator)

    def test_low(self):
        self.accepted(ROOT + 1)

    def test_last_pair_in_first_bitmap_page(self):
        self.accepted(32766)

    def test_cross_bitmap_page(self):
        self.accepted(32767)

    def test_second_bitmap_page(self):
        self.accepted(32768)

    def test_last_pair_on_disk(self):
        self.accepted(BLOCK_COUNT - 2)

    def rejected(self):
        with self.assertRaises(ValueError):
            provision_disk(self.seed, self.donor, self.output, self.config)
        self.assertFalse(self.output.exists())

    def test_reused_seed_extent_is_zeroed(self):
        first = 32767
        self.carrier(first)
        self.write(self.seed, first * BLOCK_BYTES, b"S" * (2 * BLOCK_BYTES))
        self.write(self.seed, (first + 2) * BLOCK_BYTES, b"N" * BLOCK_BYTES)
        provision_disk(self.seed, self.donor, self.output, self.config)
        self.assertEqual(self.read(self.output, first, 2 * BLOCK_BYTES), bytes(2 * BLOCK_BYTES))
        self.assertEqual(self.read(self.seed, first, 2 * BLOCK_BYTES), b"S" * (2 * BLOCK_BYTES))
        self.assertEqual(self.read(self.output, first + 2), b"N" * BLOCK_BYTES)

    def test_nonempty_donor_carrier_rejected(self):
        self.carrier(ROOT + 1)
        self.write(self.donor, (ROOT + 2) * BLOCK_BYTES + BLOCK_BYTES - 1, b"X")
        self.rejected()

    def test_noncanonical_carrier_names_rejected(self):
        self.carrier(ROOT + 1)
        for name in (b".", b"..", b"a" * 64, b"a" * 108,
                     b"\xc0\xaf", b"\xed\xa0\x80", b"\x80", b"\xf4\x90\x80\x80", b"\xe2\x82"):
            with self.subTest(name=name):
                self.write(self.donor, ROOT * BLOCK_BYTES,
                           _seal(struct.pack('<IHHQ', 1, len(name), 0, 1) + name, 128, 124))
                try:
                    self.rejected()
                finally:
                    self.output.unlink(missing_ok=True)

    def test_canonical_multibyte_carrier_name(self):
        self.carrier(ROOT + 1)
        name = "文".encode("utf-8") * 21
        self.write(self.donor, ROOT * BLOCK_BYTES,
                   _seal(struct.pack('<IHHQ', 1, len(name), 0, 1) + name, 128, 124))
        provision_disk(self.seed, self.donor, self.output, self.config)
        self.assertEqual(self.read(self.output, ROOT, 128), self.read(self.donor, ROOT, 128))

    def test_missing_donor_bit(self):
        self.carrier(32767)
        self.setbit(self.donor, 32768, False)
        self.rejected()

    def test_unrelated_donor_bit(self):
        self.carrier(ROOT + 1)
        self.setbit(self.donor, 65536)
        self.rejected()

    def test_seed_already_owns_extent(self):
        self.carrier(ROOT + 1)
        self.setbit(self.seed, ROOT + 1)
        self.rejected()

    def test_donor_unrelated_inode_change(self):
        self.carrier(ROOT + 1)
        self.write(self.donor, INODE_START * BLOCK_BYTES + 2 * INODE_BYTES,
                   _inode(1, BLOCK_BYTES, ROOT, 1))
        self.rejected()

    def test_donor_unrelated_acl_change(self):
        self.carrier(ROOT + 1)
        self.write(self.donor, ACL * BLOCK_BYTES + 2 * 64,
                   _seal(struct.pack('<II3QIIQ', 2, 1, 1, 1, 1, 0, 0, 1), 64, 60))
        self.rejected()

    def test_donor_unrelated_directory_change(self):
        self.carrier(ROOT + 1)
        name = b'other.bin'
        self.write(self.donor, ROOT * BLOCK_BYTES + 128,
                   _seal(struct.pack('<IHHQ', 2, len(name), 0, 1) + name, 128, 124))
        self.rejected()

    def test_donor_missing_carrier_directory_entry(self):
        self.carrier(ROOT + 1)
        self.write(self.donor, ROOT * BLOCK_BYTES, self.read(self.seed, ROOT, 128))
        self.rejected()

    def test_donor_wrong_carrier_directory_generation(self):
        self.carrier(ROOT + 1)
        name = b'recovery.bin'
        self.write(self.donor, ROOT * BLOCK_BYTES,
                   _seal(struct.pack('<IHHQ', 1, len(name), 0, 2) + name, 128, 124))
        self.rejected()

    def test_donor_invalid_directory_crc(self):
        self.carrier(ROOT + 1)
        entry = bytearray(self.read(self.donor, ROOT, 128))
        entry[124] ^= 1
        self.write(self.donor, ROOT * BLOCK_BYTES, entry)
        self.rejected()

    def test_seed_carrier_inode_not_free(self):
        self.carrier(ROOT + 1)
        self.write(self.seed, INODE_START * BLOCK_BYTES + INODE_BYTES,
                   _inode(1, BLOCK_BYTES, ROOT, 1))
        self.rejected()

    def test_seed_carrier_acl_not_free(self):
        self.carrier(ROOT + 1)
        self.write(self.seed, ACL * BLOCK_BYTES + 64,
                   _seal(struct.pack('<II3QIIQ', 1, 1, 1, 1, 1, 0, 0, 1), 64, 60))
        self.rejected()

    def test_moved_root_with_stale_directory_rejected(self):
        self.carrier(32767)
        moved = 32770
        for path in (self.seed, self.donor):
            self.write(path, moved * BLOCK_BYTES, self.read(path, ROOT))
            self.write(path, INODE_START * BLOCK_BYTES,
                       _inode(2, BLOCK_BYTES, moved, 1))
            self.setbit(path, ROOT, False)
            self.setbit(path, moved)
        self.rejected()

    def test_unallocated_fixed_root_rejected(self):
        self.carrier(32767)
        for path in (self.seed, self.donor):
            self.setbit(path, ROOT, False)
        self.rejected()

    def test_noncanonical_root_extent_rejected(self):
        self.carrier(32767)
        for extent_count, logical, physical, blocks in (
                (0, 0, ROOT, 1), (2, 0, ROOT, 1),
                (1, 1, ROOT, 1), (1, 0, ROOT, 2)):
            with self.subTest(extent=(extent_count, logical, physical, blocks)):
                record = bytearray(_inode(2, BLOCK_BYTES, physical, blocks))
                struct.pack_into('<H', record, 32, extent_count)
                struct.pack_into('<I', record, 48, logical)
                for path in (self.seed, self.donor):
                    self.write(path, INODE_START * BLOCK_BYTES, _seal(record[:252], 256, 252))
                try:
                    self.rejected()
                finally:
                    self.output.unlink(missing_ok=True)

    def test_donor_clears_seed_allocation(self):
        self.carrier(ROOT + 1)
        self.setbit(self.donor, ROOT, False)
        self.rejected()


if __name__ == '__main__':
    unittest.main()

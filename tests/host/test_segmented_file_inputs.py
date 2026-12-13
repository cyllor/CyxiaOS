"""Independent CYXFCL04 grants and deterministic G1 segmented file seeding."""
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from tests.host.test_native_dynamic_sdk_fixture import bootstrap, catalog, fixture as sdk

genesis = sdk.genesis
PAGE = sdk.PAGE_BYTES
PART = sdk.MAX_CONTAINER_BYTES


def compile_fixture(_rustc, output, *, browser_image=False):
    # This fixture models only the original non-browser owner image.
    if browser_image is not False:
        raise AssertionError("segmented file fixture requires non-browser owner")
    Path(output).write_bytes(bootstrap())
    return {"test_owner": True}


class SegmentedFileTests(unittest.TestCase):
    def test_independent_grants(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sdk, "compile_file_owner", compile_fixture
        ):
            path = catalog(temporary)
            sdk.prepare_file_inputs(path, None, parts=3)
            config = (path / "offline-config.bin").read_bytes()
            _, _, grant, message = sdk.file_grants(config, bootstrap(), bootstrap())
            grants = (path / "file-client.bin").read_bytes()
            signatures = (path / "file-client.sig").read_bytes()
            self.assertEqual((len(grants), len(signatures)), (192, 192))
            for index in range(3):
                expected = grant[:24] + struct.pack("<I", index + 1) + grant[28:]
                start = index * 64
                self.assertEqual(grants[start:start+64], expected)
                sdk.verify_signature(sdk.PUBLIC_KEY, message[:-64] + expected, signatures[start:start+64])

    def test_short_tail(self):
        source = genesis._genesis_blocks()
        blob = bytes(PART) + b"t" * PAGE
        blocks = sdk.segmented_file_pages(source, blob)
        self.assertEqual(blocks[genesis.INODE_START][:256], genesis._inode(2, 256, genesis.ROOT, 1))
        self.assertEqual(blocks[genesis.INODE_START][512:768],
                         genesis._inode(1, PAGE, sdk.FILE_FIRST_BLOCK + PART // PAGE, 1))
        self.assertEqual(blocks[sdk.FILE_FIRST_BLOCK + PART // PAGE], b"t" * PAGE)
        self.assertNotIn(sdk.FILE_FIRST_BLOCK, source)

    def test_default_output_is_the_original_single_file_wire(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sdk, "compile_file_owner", compile_fixture
        ):
            path = catalog(temporary)
            config = (path / "offline-config.bin").read_bytes()
            owner, owner_message, grant, message = sdk.file_grants(config, bootstrap(), bootstrap())
            info = sdk.prepare_file_inputs(path, None)
            self.assertEqual(info["inode"], 1)
            self.assertNotIn("parts", info)
            self.assertEqual((path / "file-owner.bin").read_bytes(), owner)
            self.assertEqual((path / "file-owner.sig").read_bytes(), sdk.sign_scratch_fixture(path, owner_message))
            self.assertEqual((path / "file-client.bin").read_bytes(), grant)
            self.assertEqual((path / "file-client.sig").read_bytes(), sdk.sign_scratch_fixture(path, message))
            self.assertEqual(sdk.verify_file_inputs(path), sdk.verify_file_inputs(path, parts=1))
            with self.assertRaises(ValueError):
                sdk.verify_file_inputs(path, parts=2)

    def test_every_record_is_required_once_and_in_order(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sdk, "compile_file_owner", compile_fixture
        ):
            path = catalog(temporary)
            sdk.prepare_file_inputs(path, None, parts=3)
            files = [path / name for name in ("file-client.bin", "file-client.sig")]
            valid = [file.read_bytes() for file in files]
            for count in (1, 2, 4):
                with self.subTest(count=count), self.assertRaises(ValueError):
                    sdk.verify_file_inputs(path, parts=count)
            for order in ((0, 1), (0, 1, 2, 0), (0, 0, 2), (2, 0, 1)):
                for file, raw in zip(files, valid, strict=True):
                    file.write_bytes(b"".join(raw[i * 64:(i + 1) * 64] for i in order))
                with self.subTest(order=order), self.assertRaises(ValueError):
                    sdk.verify_file_inputs(path, parts=3)
            for file, raw in zip(files, valid, strict=True):
                file.write_bytes(raw)
            for file, raw in zip(files, valid, strict=True):
                for bad in (raw[1:], raw + b"x", raw[:128] + raw[:64],
                            raw[:127] + bytes((raw[127] ^ 1,)) + raw[128:]):
                    file.write_bytes(bad)
                    with self.subTest(file=file.name, size=len(bad)), self.assertRaises(ValueError):
                        sdk.verify_file_inputs(path, parts=3)
                file.write_bytes(raw)
            self.assertEqual(sdk.verify_file_inputs(path, parts=3)["inodes"], [1, 2, 3])

    def test_parts_bounds_apply_before_compilation_or_catalog_io(self):
        for count in (0, -1, 33, True, 1.0, "2", None):
            with self.subTest(count=count), self.assertRaises(ValueError):
                sdk.prepare_file_inputs(None, None, parts=count)
            with self.subTest(count=count), self.assertRaises(ValueError):
                sdk.verify_file_inputs(None, parts=count)

    def test_upper_grant_bound_checks_the_last_signature(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sdk, "compile_file_owner", compile_fixture
        ):
            path = catalog(temporary)
            info = sdk.prepare_file_inputs(path, None, parts=32)
            self.assertEqual(info["inodes"], list(range(1, 33)))
            self.assertEqual((path / "file-client.bin").stat().st_size, 32 * 64)
            file = path / "file-client.sig"
            signatures = file.read_bytes()
            self.assertEqual(len(signatures), 32 * 64)
            file.write_bytes(signatures[:-64] + signatures[:64])
            with self.assertRaises(ValueError):
                sdk.verify_file_inputs(path, parts=32)

    def test_count_size_and_alignment(self):
        source = genesis._genesis_blocks()
        for size in (0, PAGE, PART, PART + 1, 32 * PART + PAGE):
            with self.subTest(size=size), self.assertRaises(ValueError):
                sdk.segmented_file_pages(source, bytes(size))
        with self.assertRaises(ValueError):
            sdk.segmented_file_pages(source, bytearray(PART + PAGE))

    def test_full_root_crosses_inode_and_sparse_bitmap_pages(self):
        source = genesis._genesis_blocks()
        self.assertNotIn(genesis.BITMAP_START + 1, source)
        self.assertNotIn(genesis.BITMAP_START + 2, source)
        original = dict(source)
        blocks = sdk.segmented_file_pages(source, bytes(PART * 32))
        self.assertEqual(source, original)
        self.assertEqual(blocks[genesis.INODE_START][:256], genesis._inode(2, PAGE, genesis.ROOT, 1))
        for inode in range(1, 33):
            first = sdk.FILE_FIRST_BLOCK + (inode - 1) * (PART // PAGE)
            home, offset = divmod(inode * 256, PAGE)
            row = blocks[genesis.INODE_START + home][offset:offset + 256]
            self.assertEqual(row, genesis._inode(1, PART, first, PART // PAGE))
            name = f"browser.{inode:02d}.bundle".encode("ascii")
            entry = blocks[genesis.ROOT][(inode - 1) * 128:inode * 128]
            self.assertEqual(entry, genesis._seal(struct.pack("<IHHQ", inode, len(name), 0, 1) + name, 128, 124))
            acl = blocks[genesis.ACL][inode * 64:(inode + 1) * 64]
            self.assertEqual(acl, genesis._seal(struct.pack("<II3QIIQ", inode, 1, 1, 2, 1, 1 << 8, 0, 1),
                                                64, 60))
        self.assertEqual(blocks[genesis.ACL][:64], source[genesis.ACL][:64])
        self.assertEqual(blocks[genesis.ACL][33 * 64:], source[genesis.ACL][33 * 64:])
        bitmap = b"".join(blocks.get(i, bytes(PAGE)) for i in range(genesis.BITMAP_START, genesis.INODE_START))
        end = sdk.FILE_FIRST_BLOCK + 32 * (PART // PAGE)
        for block in range(sdk.FILE_FIRST_BLOCK, end):
            self.assertIn(block, blocks)
            self.assertTrue(bitmap[block // 8] & (1 << (block % 8)))
        self.assertNotIn(end, blocks)
        self.assertFalse(bitmap[end // 8] & (1 << (end % 8)))

    def test_late_collision_preserves_the_original(self):
        source = genesis._genesis_blocks()
        blob = bytes(PART + PAGE)
        last = sdk.FILE_FIRST_BLOCK + PART // PAGE
        for home, offset in ((genesis.INODE_START, 0), (genesis.INODE_START, 512),
                             (genesis.ROOT, 128), (genesis.ACL, 128)):
            damaged = bytearray(source[home])
            damaged[offset] ^= 1
            changed = {**source, home: bytes(damaged)}
            before = dict(changed)
            with self.subTest(home=home, offset=offset), self.assertRaises(ValueError):
                sdk.segmented_file_pages(changed, blob)
            self.assertEqual(changed, before)
        bitmap = bytearray(source[genesis.BITMAP_START])
        bitmap[last // 8] |= 1 << (last % 8)
        for changed in ({**source, last: bytes(PAGE)}, {**source, genesis.BITMAP_START: bytes(bitmap)}):
            before = dict(changed)
            with self.assertRaises(ValueError):
                sdk.segmented_file_pages(changed, blob)
            self.assertEqual(changed, before)


if __name__ == "__main__":
    unittest.main()

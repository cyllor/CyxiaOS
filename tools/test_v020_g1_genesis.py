"""Verify the independent 512 MiB G1 image and the zero-payload boundary."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from . import v020_g1_genesis as genesis
    from .package_v020_file_volume import prepare as prepare_volume
    from .test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
    from .v020_snapshot_envelopes import crc32c_zeroed, verify_envelopes
else:
    import v020_g1_genesis as genesis
    from package_v020_file_volume import prepare as prepare_volume
    from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
    from v020_snapshot_envelopes import crc32c_zeroed, verify_envelopes


class GenesisTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "genesis.raw"

    def test_sparse_image_matches_pinned_vector_and_independent_structure_reader(self):
        produced = genesis.generate_image(self.path)
        self.assertEqual(genesis.verify_image(self.path), produced)
        self.assertFalse(produced["golden_vector_pending"])
        self.assertEqual(produced["nonzero_blocks"], 31)
        stat = self.path.stat()
        self.assertEqual(stat.st_size, 512 * 1024 * 1024)
        if hasattr(stat, "st_blocks"):
            self.assertLess(stat.st_blocks * 512, stat.st_size)
        envelope = verify_envelopes(self.path, unified=True, snapshot_read=True)
        self.assertEqual(envelope["superblock_generation"], 1)
        self.assertEqual(envelope["system_inodes"], 8)
        self.assertEqual((envelope["system_blocks"], envelope["data_blocks"]), (151, 152))

    def test_zero_fill_must_cover_redo_object_tails_and_free_data(self):
        genesis.generate_image(self.path)
        for block in (4097, 4267, 131071):
            with self.subTest(block=block):
                with self.path.open("r+b") as image:
                    image.seek(block * genesis.BLOCK_BYTES)
                    image.write(b"\x01")
                with self.assertRaisesRegex(ValueError, f"differs at block {block}"):
                    genesis.verify_image(self.path)
                with self.path.open("r+b") as image:
                    image.seek(block * genesis.BLOCK_BYTES)
                    image.write(b"\x00")

    def test_crc_cannot_admit_an_unfrozen_payload(self):
        genesis.generate_image(self.path)
        with self.path.open("r+b") as image:
            offset = 4131 * genesis.BLOCK_BYTES
            image.seek(offset)
            catalog = bytearray(image.read(genesis.BLOCK_BYTES))
            catalog[40] = 1
            struct.pack_into("<I", catalog, 32, crc32c_zeroed(catalog, 32))
            image.seek(offset)
            image.write(catalog)
        with self.assertRaisesRegex(ValueError, "differs at block 4131"):
            genesis.verify_image(self.path)
        with self.assertRaisesRegex(ValueError, "nonzero candidate payload"):
            verify_envelopes(self.path, unified=True)

    def test_existing_destination_is_preserved_and_short_image_rejected(self):
        self.path.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            genesis.generate_image(self.path)
        self.assertEqual(self.path.read_bytes(), b"existing")
        with self.assertRaisesRegex(ValueError, "exactly 512 MiB"):
            genesis.verify_image(self.path)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for signed genesis")
class SignedGenesisTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.catalog = root / "catalog"
        self.catalog.mkdir()
        self.trust = root / "bootstrap-public.bin"
        self.trust.write_bytes(bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
        (self.catalog / "offline-ed25519-pubkey.bin").write_bytes(self.trust.read_bytes())
        self.image = root / "fresh.raw"
        self.uuid = bytes.fromhex("a91c64eff4c35e0b9d3d58ffb774e9ff")
        config = bytearray(unsigned_bytes(self.uuid))
        for (name, asset), offset in zip((
            ("rule-profile.bin", b"rule profile test vector".ljust(32, b"\0")),
            ("security-profile.bin", b"security profile test vector".ljust(256, b"\0")),
            ("key-manifest.bin", b"key manifest test vector"),
        ), (64, 96, 128), strict=True):
            (self.catalog / name).write_bytes(asset)
            config[offset:offset + 32] = sha256(asset).digest()
        (self.catalog / "key-generation.txt").write_text("1\n", encoding="ascii")
        with TemporaryDirectory(dir=root) as scratch:
            def sign(data):
                return sign_scratch_fixture(Path(scratch), data)

            self.config = bytes(config) + sign(LABEL + config)
            (self.catalog / "offline-config.bin").write_bytes(self.config)
            manifest, message = prepare_volume(self.config, (2, 1))
            (self.catalog / "file-volume.bin").write_bytes(manifest)
            (self.catalog / "file-volume.sig").write_bytes(sign(message))

    def command(self, action):
        return subprocess.run([
            sys.executable, "-B", str(Path(genesis.__file__)), action, str(self.image),
            "--catalog", str(self.catalog), "--public-key", str(self.trust),
        ], capture_output=True, text=True, timeout=30)

    def test_fresh_identity_binds_config_and_owner_and_starts_with_closed_writes(self):
        generated = self.command("generate")
        self.assertEqual(generated.returncode, 0, generated.stderr)
        report = json.loads(generated.stdout)
        self.assertEqual((report["fs_uuid"], report["boot_epoch"], report["legacy_continuity"]),
                         (self.uuid.hex(), 0, "NOT_RUN"))
        self.assertEqual(report["root_principal"], {"id": 2, "generation": 1})
        self.assertFalse(report["writes_open"])
        verified = self.command("verify")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout), report)
        with self.image.open("rb") as raw:
            raw.seek(genesis.ACL * genesis.BLOCK_BYTES + 16)
            self.assertEqual(struct.unpack("<QQ", raw.read(16)), (2, 1))
            raw.seek(genesis.ACL * genesis.BLOCK_BYTES + 224 * 64 + 16)
            self.assertEqual(struct.unpack("<QQ", raw.read(16)), (1, 1))
            raw.seek(genesis.BOOT * genesis.BLOCK_BYTES + 8)
            self.assertEqual(raw.read(24), self.uuid + bytes(8))
            raw.seek(genesis.SECURITY * genesis.BLOCK_BYTES + 88)
            self.assertEqual(raw.read(32), sha256(self.config).digest())

    def test_mismatched_trust_manifest_signature_and_bound_asset_prevent_publication(self):
        for path in (self.trust, self.catalog / "file-volume.sig", self.catalog / "rule-profile.bin"):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                denied = self.command("generate")
                self.assertNotEqual(denied.returncode, 0, denied.stdout)
                self.assertFalse(self.image.exists())
                path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()

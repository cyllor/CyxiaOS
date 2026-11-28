"""Host regression for the canonical D08 test inputs; not a guest verdict."""
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

import v020_g4_d08_catalog as c


class CatalogTests(unittest.TestCase):
    def test_actual_canonical_objects_and_real_signature(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / 'catalog'
            first = c.build(root)
            wire, second = c.read_catalog(root)
            self.assertEqual(first, second)
            rules = (root / 'rule-profile.bin').read_bytes()
            sec = (root / 'security-profile.bin').read_bytes()
            self.assertEqual(len(rules), 80)
            self.assertEqual(struct.unpack_from('<IHHQIIQ', rules), (0x43595255, 2, 32, 1, 1, 80, 0))
            self.assertEqual(struct.unpack_from('<IHHQ', sec), (0x43595350, 3, 256, 1))
            self.assertEqual(sec[16:48], sha256(rules).digest())
            self.assertEqual(sec[221:], bytes(35))
            self.assertEqual(struct.unpack_from('<H', sec, 219)[0], 45)
            self.assertEqual(struct.unpack_from('<H', sec, 188)[0], 5)
            self.assertEqual(struct.unpack_from('<H', sec, 190)[0], 50)
            self.assertEqual(wire[64:96], sha256(rules).digest())
            self.assertEqual(wire[96:128], sha256(sec).digest())
            self.assertEqual(wire[192:256], bytes(64))
            self.assertEqual(wire[512:524], bytes(12))

    def test_tamper_rejects_every_asset_and_signature(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / 'catalog'
            c.build(root)
            for p in sorted(root.iterdir()):
                before = p.read_bytes()
                for at in {0, len(before) - 1}:
                    with self.subTest(asset=p.name, offset=at):
                        changed = bytearray(before)
                        changed[at] ^= 1
                        p.write_bytes(changed)
                        with self.assertRaises(ValueError):
                            c.read_catalog(root)
                        p.write_bytes(before)
            (root / 'extra').write_bytes(b'x')
            with self.assertRaises(ValueError):
                c.read_catalog(root)
            (root / 'extra').unlink()
            c.read_catalog(root)

    def test_catalog_uses_new_real_hashes_not_legacy_labels(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / 'catalog'
            c.build(root)
            wire, _ = c.read_catalog(root)
            self.assertNotEqual(wire[64:96], sha256(c.CATALOG[0]).digest())
            self.assertNotEqual(wire[96:128], sha256(c.CATALOG[1]).digest())
            self.assertEqual(wire[128:160], sha256(c.CATALOG[2]).digest())
            # Independent old fixture may be validly signed, but is not this catalog.
            from test_v020_signed_scratch_vector import signed_vector
            (root / 'offline-config.bin').write_bytes(signed_vector(Path(d)))
            with self.assertRaises(ValueError):
                c.read_catalog(root)


if __name__ == '__main__':
    unittest.main()

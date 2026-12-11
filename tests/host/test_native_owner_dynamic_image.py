"""Signed model 3 uses actual PT_DYNAMIC and remains a closed in-image loader."""
from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests/host'))
import native_owner_dynamic_image as dynamic
import native_owner_runtime_fixture as runtime
import test_native_owner_runtime_fixture as original
from test_native_owner_static_image import image


def dynamic_image():
    raw = image()
    struct.pack_into('<Q', raw, 40, 0)
    struct.pack_into('<HHH', raw, 58, 0, 0, 0)
    struct.pack_into('<H', raw, 56, 4)
    struct.pack_into('<IIQQQQQQ', raw, 64 + 3 * 56,
                     2, 6, 0x2100, 0x2100, 0x2100, 96, 96, 8)
    for i, (tag, value) in enumerate(((7, 0x2F00), (8, 24), (9, 24),
                                    (0x6FFFFFF9, 1), (0x6FFFFFFB, 0x08000000), (0, 0))):
        struct.pack_into('<QQ', raw, 0x2100 + i * 16, tag, value)
    return raw


class NativeOwnerDynamicImageTests(unittest.TestCase):
    def test_dynamic_relative_image_accepts_64k_link_alignment(self):
        raw = dynamic_image()
        for index in (0, 1):
            struct.pack_into('<Q', raw, 64 + index * 56 + 48, 65536)
        metadata = dynamic.validate(raw, runtime.check_static_elf(raw, 3))
        self.assertEqual(metadata['relocations'], [dict(offset=0x2080, info=1027, addend=0x1000)])

    def test_stripped_image_is_signed_without_rewriting_program_or_relocations(self):
        raw = bytes(dynamic_image())
        for model in (1, 2):
            with self.assertRaises(ValueError):
                runtime.check_static_elf(raw, model)
        metadata = dynamic.validate(raw, runtime.check_static_elf(raw, 3))
        self.assertEqual(metadata['relocations'], [dict(offset=0x2080, info=1027, addend=0x1000)])
        with tempfile.TemporaryDirectory() as directory:
            catalog = original.NativeOwnerRuntimeFixtureTests().catalog(directory, raw)
            receipt = runtime.prepare(catalog, execution_model=3)
            self.assertEqual((catalog / 'linux-process.elf').read_bytes(), raw)
            self.assertEqual(receipt['execution_model'], 'DYNAMIC_RELATIVE')
            self.assertEqual(receipt['elf_sha256'], sha256(raw).hexdigest())
            manifest = (catalog / 'native-owner-runtime.bin').read_bytes()
            self.assertEqual(struct.unpack_from('<I', manifest, 12)[0], 3)
            self.assertEqual(receipt['closure'][0]['dynamic_dependencies'], [])
            self.assertFalse(receipt['guest_execution'])

    def test_external_dependencies_and_implicit_loader_behavior_fail_before_signing(self):
        for tag in (1, 2, 3, 12, 13, 15, 17, 18, 19, 20, 22, 23, 25, 26, 27, 28, 29, 32, 35, 36, 37):
            with self.subTest(tag=tag):
                raw = dynamic_image()
                struct.pack_into('<Q', raw, 0x2100, tag)
                with self.assertRaises(ValueError):
                    runtime.check_static_elf(raw, 3)

    def test_dynamic_ranges_duplicates_terminator_and_relocation_semantics(self):
        for offset, value in ((0x2108, 0x4000), (0x2118, 25), (0x2118, 129 * 24),
                              (0x2120, 8), (0x2128, 16), (0x2138, 2),
                              (0x2148, 0x08000004), (0x2150, 30), (0x2158, 1),
                              (0x2F00, 0x1000), (0x2F00, 0x2000), (0x2F00, 0x2081),
                              (0x2F08, (1 << 32) | 1027), (0x2F10, (1 << 64) - 1)):
            with self.subTest(offset=offset, value=value):
                raw = dynamic_image()
                struct.pack_into('<Q', raw, offset, value)
                with self.assertRaises(ValueError):
                    runtime.check_static_elf(raw, 3)

    def test_model_three_requires_a_dynamic_program_header(self):
        with self.assertRaises(ValueError):
            runtime.check_static_elf(image(), 3)
        for offset, fmt, value in ((0, 'I', 3), (4, 'I', 7), (8, 'Q', 0x2110),
                                   (32, 'Q', 0), (32, 'Q', 95), (40, 'Q', 112),
                                   (48, 'Q', 16)):
            with self.subTest(offset=offset, value=value):
                raw = dynamic_image()
                struct.pack_into('<' + fmt, raw, 64 + 3 * 56 + offset, value)
                with self.assertRaises(ValueError):
                    runtime.check_static_elf(raw, 3)

    def test_dynamic_program_headers_remain_authoritative_with_debug_sections(self):
        raw = dynamic_image()
        # Debug sections cannot override an authenticated dynamic relocation
        # table. A loader need not consume section headers to execute the ELF.
        struct.pack_into('<Q', raw, 40, 0x200)
        struct.pack_into('<HH', raw, 58, 64, 2)
        struct.pack_into('<Q', raw, 0x258, 0x2F80)
        metadata = dynamic.validate(raw, runtime.check_static_elf(raw, 3))
        self.assertEqual(metadata['relocations'][0]['offset'], 0x2080)


if __name__ == '__main__':
    unittest.main()

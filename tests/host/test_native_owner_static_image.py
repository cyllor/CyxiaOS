"""Signed model-2 input qualification; these tests do not execute a guest."""

from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import native_owner_runtime_fixture as runtime
import native_owner_static_image as static
import test_native_owner_runtime_fixture as original


def image(relocations=True):
    raw = bytearray(0x3000)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16,
                     3, 183, 1, 0x1000, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    for index, row in enumerate(((1, 5, 0x1000, 4096, 4096, 4096),
                                 (1, 6, 0x2000, 4096, 4096, 4096),
                                 (7, 4, 0x2000, 8, 24, 16))):
        kind, flags, offset, size, memory, alignment = row
        struct.pack_into("<IIQQQQQQ", raw, 64 + index * 56,
                         kind, flags, offset, offset, offset, size, memory, alignment)
    struct.pack_into("<I", raw, 0x1000, 0xD65F03C0)
    struct.pack_into("<Q", raw, 0x2000, 0x1020304050607080)
    if relocations:
        struct.pack_into("<Q", raw, 40, 0x200)
        struct.pack_into("<HH", raw, 58, 64, 2)
        struct.pack_into("<IIQQQQIIQQ", raw, 0x240,
                         0, 4, 2, 0, 0x2F00, 24, 0, 0, 8, 24)
        struct.pack_into("<QQq", raw, 0x2F00, 0x2080, 1027, 0x1000)
    return raw


class NativeOwnerStaticImageTests(unittest.TestCase):
    def test_owner_link_alignment_checks_the_entire_congruence(self):
        raw = bytearray(original.static_elf())
        struct.pack_into("<Q", raw, 64 + 48, 65536)
        runtime.check_static_elf(raw, 2)
        shifted = raw.copy()
        struct.pack_into("<Q", shifted, 64 + 16, 65536)
        struct.pack_into("<Q", shifted, 24, 65536 + 120)
        runtime.check_static_elf(shifted, 2)
        with self.assertRaises(ValueError):
            runtime.check_static_elf(raw, 1)
        for offset, fmt, value in ((16, "Q", 4096), (4, "I", 7), (48, "Q", 0),
                                   (48, "Q", 8192), (48, "Q", 131072)):
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                invalid = raw.copy()
                struct.pack_into("<" + fmt, invalid, 64 + offset, value)
                if offset == 16:
                    struct.pack_into("<Q", invalid, 24, value + 120)
                runtime.check_static_elf(invalid, 2)

    def test_explicit_model_preserves_the_old_tls_denial(self):
        raw = image()
        for model in (1, 0, 3, True):
            with self.subTest(model=model), self.assertRaises(ValueError):
                runtime.check_static_elf(raw, model)
        elf = runtime.check_static_elf(raw, 2)
        metadata = static.validate(raw, elf)
        self.assertEqual(metadata["tls"], dict(file_offset=8192, file_bytes=8,
                                              memory_bytes=24, data_offset=16,
                                              alignment=16, reserved_bytes=4096))
        self.assertEqual(metadata["relocations"], [dict(offset=0x2080, info=1027, addend=0x1000)])

    def test_model_is_inside_the_separately_signed_manifest(self):
        raw = bytes(image())
        with tempfile.TemporaryDirectory() as directory:
            catalog = original.NativeOwnerRuntimeFixtureTests().catalog(directory, raw)
            with self.assertRaises(ValueError):
                runtime.prepare(catalog)
            self.assertFalse((catalog / "native-owner-runtime.bin").exists())
            receipt = runtime.prepare(catalog, execution_model=2)
            manifest = (catalog / "native-owner-runtime.bin").read_bytes()
            self.assertEqual(struct.unpack_from("<I", manifest, 12)[0], 2)
            self.assertEqual(receipt["execution_model"], "STATIC_TLS_RELATIVE")
            self.assertEqual(receipt["elf_sha256"], sha256(raw).hexdigest())
            self.assertNotEqual(runtime.encode_manifest(sha256(raw).digest(), execution_model=1), manifest)

    def test_tls_zero_fill_does_not_require_an_ordinary_load_alias(self):
        raw = image(False)
        # PT_TLS .tbss extends beyond the small file template's LOAD extent.
        struct.pack_into("<QQ", raw, 120 + 32, 8, 8)
        runtime.check_static_elf(raw, 2)

    def test_tls_extents_alignment_flags_and_dynamic_headers_are_refused(self):
        mutations = ((0, "I", 2), (0, "I", 3), (4, "I", 5),
                     (48, "Q", 0), (48, "Q", 3), (48, "Q", 8192),
                     (40, "Q", 4096), (32, "Q", 25),
                     (8, "Q", 0x2010), (16, "Q", 0x1000))
        for offset, kind, value in mutations:
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                raw = image()
                struct.pack_into("<" + kind, raw, 176 + offset, value)
                runtime.check_static_elf(raw, 2)

    def test_relocations_require_local_mapped_non_tls_writable_targets(self):
        mutations = ((0, 0x1000), (0, 0x2000), (0, 0x2010), (0, 0x2081),
                     (8, 1026), (8, (1 << 32) | 1027),
                     (16, 0x4000), (16, (1 << 64) - 1))
        for offset, value in mutations:
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                raw = image()
                struct.pack_into("<Q", raw, 0x2F00 + offset, value)
                runtime.check_static_elf(raw, 2)

    def test_duplicate_and_unbounded_relocation_tables_are_refused(self):
        raw = image()
        raw[0x2F18:0x2F30] = raw[0x2F00:0x2F18]
        struct.pack_into("<Q", raw, 0x260, 48)
        with self.assertRaises(ValueError):
            runtime.check_static_elf(raw, 2)
        for offset, value in ((24, 0x3000), (32, 25), (32, 129 * 24), (48, 1), (56, 16)):
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                raw = image()
                struct.pack_into("<Q", raw, 0x240 + offset, value)
                runtime.check_static_elf(raw, 2)

    def test_implicit_relocations_constructors_and_extended_sections_are_refused(self):
        for kind in (9, 19, 14, 15, 16):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                raw = image()
                struct.pack_into("<I", raw, 0x244, kind)
                runtime.check_static_elf(raw, 2)
        for count in (0, 65):
            with self.subTest(count=count), self.assertRaises(ValueError):
                raw = image()
                struct.pack_into("<H", raw, 60, count)
                runtime.check_static_elf(raw, 2)


if __name__ == "__main__":
    unittest.main()

"""Signed static-runtime input checks, without claiming native execution."""

from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import native_owner_runtime_fixture as fixture
from test_v020_signed_scratch_vector import LABEL, sign_scratch_fixture, unsigned_bytes
from verify_ed25519 import signature as verify_signature


def static_elf():
    raw = bytearray(128)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16,
                     3, 183, 1, 120, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0, 0, 128, 4096, 4096)
    struct.pack_into("<I", raw, 120, 0xD65F03C0)
    return bytes(raw)


class NativeOwnerRuntimeFixtureTests(unittest.TestCase):
    def catalog(self, directory, elf=None):
        directory = Path(directory)
        catalog = directory / "catalog"
        catalog.mkdir()
        config = unsigned_bytes() + sign_scratch_fixture(directory, LABEL + unsigned_bytes())
        elf = static_elf() if elf is None else elf
        for name, raw in (
            ("offline-ed25519-pubkey.bin", fixture.PUBLIC_KEY),
            ("offline-config.bin", config),
            ("linux-process.elf", elf),
            ("linux-process.sig", sign_scratch_fixture(
                directory, fixture.LINUX_LABEL + sha256(config).digest() + sha256(elf).digest())),
        ):
            (catalog / name).write_bytes(raw)
        return catalog

    def test_exact_manifest_bytes_are_signed_and_identity_is_not_the_elf_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog = self.catalog(directory)
            receipt = fixture.prepare(catalog)
            raw = (catalog / "native-owner-runtime.bin").read_bytes()
            signature = (catalog / "native-owner-runtime.sig").read_bytes()
            self.assertEqual(len(raw), 128)
            self.assertEqual(raw[:8], b"CYXOWNR1")
            self.assertEqual(receipt["execution_model"], "STATIC_SELF_CONTAINED")
            self.assertFalse(receipt["guest_execution"])
            self.assertFalse(receipt["production_authority"])
            self.assertEqual(receipt["manifest_sha256"], sha256(raw).hexdigest())
            self.assertNotEqual(receipt["manifest_sha256"], receipt["elf_sha256"])
            self.assertEqual(struct.unpack_from("<HHHH", raw, 32), (2, 2, 16, 8))
            self.assertEqual(struct.unpack_from("<H", raw, 80), (2,))
            message = (fixture.SIGNATURE_LABEL + sha256((catalog / "offline-config.bin").read_bytes()).digest()
                       + sha256((catalog / "linux-process.elf").read_bytes()).digest() + sha256(raw).digest())
            verify_signature(fixture.PUBLIC_KEY, message, signature)
            for at in (0, len(message) - 33, len(message) - 1):
                changed = bytearray(message)
                changed[at] ^= 1
                with self.assertRaises(ValueError):
                    verify_signature(fixture.PUBLIC_KEY, bytes(changed), signature)

    def test_changed_qualified_linux_package_is_rejected_before_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog = self.catalog(directory)
            raw = bytearray((catalog / "linux-process.elf").read_bytes())
            raw[-1] ^= 1
            (catalog / "linux-process.elf").write_bytes(raw)
            with self.assertRaises(ValueError):
                fixture.prepare(catalog)
            self.assertFalse((catalog / "native-owner-runtime.bin").exists())

    def test_linux_rights_are_separate_from_launcher_templates_and_old_signatures(self):
        profile = dict(allowed_child_roles=0, max_threads_per_process=1)
        for mask in (1, 2, 3):
            with self.subTest(mask=mask), tempfile.TemporaryDirectory() as directory:
                catalog = self.catalog(directory)
                receipt = fixture.prepare(catalog, linux_derivations=mask, **profile)
                raw = (catalog / "native-owner-runtime.bin").read_bytes()
                self.assertEqual(raw[:10], b"CYXOWNR2\x02\0")
                self.assertEqual(struct.unpack_from("<I", raw, 28)[0], mask)
                self.assertEqual(raw[82:], bytes(46))
                self.assertEqual(receipt["allowed_child_roles"], 0)
                self.assertEqual(receipt["linux_derivations"], mask)
                signature = (catalog / "native-owner-runtime.sig").read_bytes()
                body = b"".join(sha256((catalog / name).read_bytes()).digest() for name in
                                ("offline-config.bin", "linux-process.elf", "native-owner-runtime.bin"))
                verify_signature(fixture.PUBLIC_KEY, b"CYX/STARTUP-NATIVE-OWNER-TRIAL/v2" + body, signature)
                with self.assertRaises(ValueError):
                    verify_signature(fixture.PUBLIC_KEY, fixture.SIGNATURE_LABEL + body, signature)
        for changed in (dict(linux_derivations=4), dict(linux_derivations=True),
                        dict(max_threads_per_process=2), dict(max_processes=1),
                        dict(allowed_child_roles=4), dict(execution_model=2)):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                fixture.encode_manifest(sha256(static_elf()).digest(),
                                        **{**profile, "linux_derivations": 1, **changed})

    def test_changed_policy_or_signer_is_rejected_before_outputs(self):
        for filename in ("offline-config.bin", "offline-ed25519-pubkey.bin"):
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as directory:
                catalog = self.catalog(directory)
                raw = bytearray((catalog / filename).read_bytes())
                raw[-1] ^= 1
                (catalog / filename).write_bytes(raw)
                with self.assertRaises(ValueError):
                    fixture.prepare(catalog)
                self.assertFalse((catalog / "native-owner-runtime.bin").exists())

    def test_interpreter_dynamic_headers_and_bad_isa_are_not_static_closures(self):
        for offset, value in ((64, 2), (64, 3), (18, 62)):
            with self.subTest(offset=offset, value=value), tempfile.TemporaryDirectory() as directory:
                raw = bytearray(static_elf())
                struct.pack_into("<H" if offset == 18 else "<I", raw, offset, value)
                catalog = self.catalog(directory, bytes(raw))
                with self.assertRaises(ValueError):
                    fixture.prepare(catalog)
                self.assertFalse((catalog / "native-owner-runtime.bin").exists())

    def test_implementation_caps_and_child_graph_are_not_silently_relaxed(self):
        cases = ({"max_processes": 3}, {"max_threads_per_process": 3}, {"max_contexts": 3},
                 {"max_fds": 1}, {"max_fds": 2}, {"max_fds": 17}, {"max_ipc": 9}, {"generation": 0},
                 {"template_generation": 0}, {"role": 0, "allowed_child_roles": 1 << 2},
                 {"role": 2, "allowed_child_roles": 1 << 2},
                 {"max_processes": 1, "allowed_child_roles": 1 << 2})
        for options in cases:
            with self.subTest(options=options), tempfile.TemporaryDirectory() as directory:
                catalog = self.catalog(directory)
                with self.assertRaises(ValueError):
                    fixture.prepare(catalog, **options)
                self.assertFalse((catalog / "native-owner-runtime.bin").exists())

    def test_existing_input_pair_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog = self.catalog(directory)
            fixture.prepare(catalog)
            before = (catalog / "native-owner-runtime.bin").read_bytes()
            with self.assertRaises(ValueError):
                fixture.prepare(catalog, generation=2)
            self.assertEqual((catalog / "native-owner-runtime.bin").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()

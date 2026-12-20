"""Actual startup build admission and public-key-only RT fixture generation."""

from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from v0303_realtime_catalog import (PUBLIC_TEST_KEY, encode_manifest,
                                  signature_message, write_fixture)
from verify_ed25519 import signature as verify_signature


def entries():
    return [{"selector": 2, "package_digest": bytes([2]) * 32,
             "phase_ns": 0, "period_ns": 100_000_000, "deadline_ns": 80_000_000,
             "budget_ns": 20_000_000, "priority": 10}]


class RealtimeCatalogInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-rt-catalog-build-")
        cls.binary = Path(cls.temporary.name) / "build-inputs"
        source = Path(cls.temporary.name) / "main.rs"
        source.write_text(
            '#![allow(dead_code)]\n'
            f'#[path = "{ROOT / "kernel/build/startup_catalog.rs"}"] mod startup_catalog;\n'
            f'#[path = "{ROOT / "kernel/build/business_package.rs"}"] mod business_package;\n'
            'fn main() { business_package::build(std::env::args().nth(1).as_deref() == Some("normal")); }\n')
        result = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", str(source),
                                 "-o", str(cls.binary)], text=True, capture_output=True, timeout=60)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def run_build(self, root, *, rt=True, normal=True):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("CARGO_FEATURE_") and not key.startswith("CYXIA_STARTUP_")}
        output = root / "out"
        (output / "startup-catalog").mkdir(parents=True, exist_ok=True)
        environment.update(CYXIA_STARTUP_CATALOG_DIR=str(root), OUT_DIR=str(output))
        if rt:
            environment["CARGO_FEATURE_V0303_REALTIME"] = "1"
        return subprocess.run([str(self.binary), "normal" if normal else "diagnostic"],
                              env=environment, text=True, capture_output=True, timeout=10)

    def base(self, root, *, realtime=True, business=True):
        if business:
            (root / "business-package.elf").write_bytes(b"E" * 64)
            (root / "business-package.sig").write_bytes(b"S" * 64)
        if realtime:
            (root / "business-realtime.bin").write_bytes(encode_manifest(entries()))
            (root / "business-realtime.sig").write_bytes(b"R" * 64)

    def test_general_catalog_does_not_acquire_realtime_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.base(root, realtime=False)
            result = self.run_build(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("cargo:rustc-cfg=cyxia_business_realtime", result.stdout)
            self.assertFalse((root / "out/startup-catalog/business-realtime.bin").exists())

    def test_complete_enabled_policy_is_copied_for_guest_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.base(root)
            result = self.run_build(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("cargo:rustc-cfg=cyxia_business_realtime", result.stdout)
            for name in ["business-realtime.bin", "business-realtime.sig"]:
                self.assertEqual((root / name).read_bytes(), (root / "out/startup-catalog" / name).read_bytes())

    def test_policy_cannot_be_silently_ignored_by_disabled_or_diagnostic_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.base(root)
            for flags in [{"rt": False}, {"normal": False}]:
                with self.subTest(flags=flags):
                    result = self.run_build(root, **flags)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("realtime task assets require", result.stderr)

    def test_incomplete_policy_or_missing_business_image_is_rejected(self):
        for missing in ["business-realtime.bin", "business-realtime.sig",
                        "business-package.elf", "business-package.sig"]:
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.base(root)
                (root / missing).unlink()
                result = self.run_build(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("must be supplied together", result.stderr)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.base(root, business=False)
            self.assertNotEqual(self.run_build(root).returncode, 0)

    def test_v2_build_copies_cpu0_and_checks_version_specific_extent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.base(root)
            path = root / "business-realtime.bin"
            legacy = path.read_bytes()
            v2 = encode_manifest([dict(entries()[0], selector=0)], version=2)
            for malformed in [legacy + bytes(96), v2[:320], v2[:400],
                              legacy[:10] + v2[10:], v2[:8] + legacy[8:10] + v2[10:]]:
                with self.subTest(header=malformed[:10], size=len(malformed)):
                    path.write_bytes(malformed)
                    self.assertNotEqual(self.run_build(root).returncode, 0)
            path.write_bytes(v2)
            result = self.run_build(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "out/startup-catalog" / path.name).read_bytes(), v2)

    def test_wrong_manifest_extent_is_rejected_before_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.base(root)
            (root / "business-realtime.bin").write_bytes(bytes(319))
            result = self.run_build(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid startup input length", result.stderr)


class RealtimeCatalogFixture(unittest.TestCase):
    def test_fixture_signature_binds_the_exact_catalog_and_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "offline-ed25519-pubkey.bin").write_bytes(PUBLIC_TEST_KEY)
            (root / "offline-config.bin").write_bytes(b"public scratch policy")
            report = write_fixture(root, entries())
            raw = (root / "business-realtime.bin").read_bytes()
            signed = (root / "business-realtime.sig").read_bytes()
            config = sha256(b"public scratch policy").digest()
            verify_signature(PUBLIC_TEST_KEY, signature_message(config, raw), signed)
            self.assertEqual(len(raw), 320)
            self.assertTrue(report["test_key_only"])
            with self.assertRaises(ValueError):
                verify_signature(PUBLIC_TEST_KEY, signature_message(sha256(b"another policy").digest(), raw), signed)

    def test_fixture_refuses_another_catalog_key_without_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "offline-ed25519-pubkey.bin").write_bytes(bytes([7]) * 32)
            (root / "offline-config.bin").write_bytes(b"opaque production policy")
            with self.assertRaises(ValueError):
                write_fixture(root, entries())
            self.assertFalse((root / "business-realtime.bin").exists())
            self.assertFalse((root / "business-realtime.sig").exists())

    def test_encoder_rejects_ambiguous_and_overflowing_contracts(self):
        for field, value in [("selector", 0), ("selector", 4), ("priority", 0),
                             ("period_ns", 0), ("budget_ns", 90_000_000),
                             ("phase_ns", 100_000_000), ("deadline_ns", 1 << 64),
                             ("priority", True)]:
            with self.subTest(field=field, value=value):
                records = entries()
                records[0][field] = value
                with self.assertRaises(ValueError):
                    encode_manifest(records)
        with self.assertRaises(ValueError):
            encode_manifest(entries() * 2)

    def test_cpu0_requires_explicit_v2_and_a_separate_signature_domain(self):
        legacy = encode_manifest(entries())
        self.assertEqual(sha256(legacy).hexdigest(),
                         "988181b42ba41086e5c3c39bc6038a7ebc5ce5df1614c7be559dbed8db3197c1")
        bindings = [dict(entries()[0], selector=slot) for slot in range(4)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "offline-ed25519-pubkey.bin").write_bytes(PUBLIC_TEST_KEY)
            (root / "offline-config.bin").write_bytes(b"public scratch policy")
            report = write_fixture(root, bindings, version=2)
            raw = (root / "business-realtime.bin").read_bytes()
            signed = (root / "business-realtime.sig").read_bytes()
            self.assertEqual((len(raw), raw[:10], report["entries"]), (416, b"CYXRTS02\x02\0", 4))
            self.assertEqual(raw[32::96], bytes(range(4)))
            covered = sha256(b"public scratch policy").digest() + sha256(raw).digest()
            verify_signature(PUBLIC_TEST_KEY, b"CYX/STARTUP-REALTIME-SOFT/v2" + covered, signed)
            with self.assertRaises(ValueError):
                verify_signature(PUBLIC_TEST_KEY, b"CYX/STARTUP-REALTIME-SOFT/v1" + covered, signed)
            for wire in [raw[:320], legacy + bytes(96), raw[:8] + legacy[8:10] + raw[10:]]:
                with self.assertRaises(ValueError):
                    signature_message(bytes([1]) * 32, wire)

    def test_v2_rejects_unknown_versions_duplicate_reordered_or_invalid_bindings(self):
        first = dict(entries()[0], selector=0)
        for version in [0, True, 1, 3, 2.0]:
            with self.subTest(version=version), self.assertRaises(ValueError):
                encode_manifest([first], version=version)
        for selectors in [[], [0, 0], [1, 0], [4], [0, 1, 2, 3, 4], [False]]:
            with self.subTest(selectors=selectors), self.assertRaises(ValueError):
                encode_manifest([dict(first, selector=slot) for slot in selectors], version=2)

    def test_encoder_checks_next_phase_even_when_deadline_fits(self):
        record = entries()[0]
        record.update(phase_ns=7, period_ns=(1 << 64) - 8,
                      deadline_ns=11, budget_ns=1)
        self.assertEqual(len(encode_manifest([record])), 320)
        # The deadline still fits, but the next nominal phase cannot wrap.
        record["period_ns"] += 1
        with self.assertRaises(ValueError):
            encode_manifest([record])


if __name__ == "__main__":
    unittest.main()

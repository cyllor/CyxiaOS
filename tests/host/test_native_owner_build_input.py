"""Execute the real catalog build loader's profile-specific length boundary.

This checks build input shape only; Guest verification owns signature authority.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeOwnerBuildInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cyx-native-build-input-")
        cls.directory = Path(cls.temporary.name)
        source = cls.directory / "loader.rs"
        source.write_text(
            f'#[path = "{ROOT / "kernel/build/startup_catalog.rs"}"] mod startup_catalog;\n'
            f'#[path = "{ROOT / "kernel/build/business_package.rs"}"] mod business_package;\n'
            'fn main() { business_package::build(true); }\n'
        )
        cls.executable = cls.directory / "loader"
        compiled = subprocess.run(
            [os.environ.get("RUSTC", "rustc"), "--edition=2021", str(source), "-o", str(cls.executable)],
            capture_output=True, text=True, check=False,
        )
        if compiled.returncode:
            raise AssertionError(compiled.stdout + compiled.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def load(self, arena, manifest_bytes, signature_bytes=64):
        with tempfile.TemporaryDirectory(dir=self.directory) as temporary:
            directory = Path(temporary)
            catalog = directory / "catalog"
            catalog.mkdir()
            output = directory / "out"
            (output / "startup-catalog").mkdir(parents=True)
            for name, count in (
                ("business-package.elf", 64), ("business-package.sig", 64),
                ("business-task-services.bin", 32), ("business-task-services.sig", 64),
                ("linux-process.elf", 64), ("linux-process.sig", 64),
                ("native-owner-runtime.bin", manifest_bytes),
                ("native-owner-runtime.sig", signature_bytes),
            ):
                (catalog / name).write_bytes(bytes(count))
            env = {name: value for name, value in os.environ.items()
                   if not name.startswith("CARGO_FEATURE_")}
            env.update(CYXIA_STARTUP_CATALOG_DIR=str(catalog), OUT_DIR=str(output),
                       CARGO_FEATURE_V0303_LINUX_PROCESS_TRIAL="1",
                       CARGO_FEATURE_V0303_NATIVE_OWNER_TRIAL="1",
                       CARGO_FEATURE_PROTOTYPE_MEMORY="1")
            if arena:
                env["CARGO_FEATURE_V0303_GROUP_ARENA_TRIAL"] = "1"
            result = subprocess.run([str(self.executable)], env=env, capture_output=True,
                                    text=True, check=False)
            copied = output / "startup-catalog/native-owner-runtime.bin"
            return result, copied.read_bytes() if copied.exists() else None

    def test_each_profile_accepts_only_its_own_exact_manifest_size(self):
        for arena, expected in ((False, 128), (True, 256)):
            for length in (127, 128, 129, 255, 256, 257):
                with self.subTest(arena=arena, length=length):
                    result, copied = self.load(arena, length)
                    if length == expected:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(copied, bytes(length))
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("invalid startup input length for native-owner-runtime.bin", result.stderr)

    def test_both_profiles_still_require_exact_signature_size(self):
        for arena, length in ((False, 128), (True, 256)):
            for signature_bytes in (0, 63, 65):
                with self.subTest(arena=arena, signature_bytes=signature_bytes):
                    result, _ = self.load(arena, length, signature_bytes)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("invalid startup input length for native-owner-runtime.sig", result.stderr)


if __name__ == "__main__":
    unittest.main()

"""Exercise the actual strong owner providers through a bounded transport seam."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeOwnerTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang++"), "Clang is required for Chromium buffer diagnostics")
    def test_cxx17_provider_with_chromium_buffer_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "cyxia").symlink_to(ROOT / "ports/chromium/native", target_is_directory=True)
            result = subprocess.run(
                ["clang++", "-std=c++17", "-Werror", "-Wunsafe-buffer-usage", "-fsyntax-only",
                 "-DCYXIAOS_OWNER_TEST_TRANSPORT=1", "-I", str(base),
                 str(ROOT / "ports/chromium/native/native_owner.cc")],
                capture_output=True, text=True)
            if "unknown warning option '-Wunsafe-buffer-usage'" in result.stderr:
                self.skipTest("This Clang predates the Chromium buffer diagnostic")
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_provider_protocol_and_failures(self):
        compiler = os.environ.get("CXX", shutil.which("g++"))
        self.assertIsNotNone(compiler, "a C++ compiler is required")
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            (out / "cyxia").symlink_to(ROOT / "ports/chromium/native", target_is_directory=True)
            command = [compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                       "-DCYXIAOS_OWNER_TEST_TRANSPORT=1", "-I", str(out),
                       str(ROOT / "ports/chromium/native/native_owner.cc"),
                       str(ROOT / "ports/chromium/native/runtime_bridge.cc"),
                       str(ROOT / "tests/host/chromium_native_owner_harness.cc"),
                       "-o", str(out / "owners")]
            subprocess.run(command, check=True, capture_output=True, text=True)
            result = subprocess.run([str(out / "owners")], check=True,
                                    capture_output=True, text=True)
            self.assertIn("native owner provider protocol: PASS", result.stdout)

    def test_production_provider_has_no_host_fallback(self):
        compiler = os.environ.get("CXX", shutil.which("g++"))
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            (out / "cyxia").symlink_to(ROOT / "ports/chromium/native", target_is_directory=True)
            result = subprocess.run([compiler, "-std=c++20", "-I", str(out),
                                     "-c", str(ROOT / "ports/chromium/native/native_owner.cc"),
                                     "-o", str(out / "owner.o")], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires the native AArch64 target", result.stderr)


if __name__ == "__main__":
    unittest.main()

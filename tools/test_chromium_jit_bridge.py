#!/usr/bin/env python3
"""Compile the real JIT source adapter; test call pairing and fail-closed paths.

The linked provider is a host fixture, never native permission/cache evidence.
"""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class JitBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="cyxia-jit-bridge-")
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name)
        include = cls.path / "cyxia"
        include.mkdir()
        for name in ("runtime_owner.h", "jit_owner.h", "jit_bridge.h"):
            shutil.copyfile(ROOT / "ports/chromium/native" / name, include / name)
        cls.compiler = os.environ.get("CYXIA_JIT_TEST_CXX", "g++")
        cls.args = [cls.compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                    "-fno-exceptions", "-fno-rtti", "-I", str(cls.path)]
        cls.bridge = ROOT / "ports/chromium/native/jit_bridge.cc"
        cls.binary = cls.path / "jit-test"
        result = subprocess.run(cls.args + [str(cls.bridge), str(
            ROOT / "tests/host/chromium_jit_bridge_harness.cc"), "-o", str(cls.binary)],
            text=True, capture_output=True)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    def run_case(self, name):
        return subprocess.run([str(self.binary), name], text=True,
                              capture_output=True, timeout=10)

    def test_nested_scope_and_retirement_pairing(self):
        result = self.run_case("nested")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("native-begin:"), 2)
        self.assertEqual(result.stdout.count("native-end:"), 2)
        self.assertLess(result.stdout.index("native-retire:"),
                        result.stdout.index("native-end:"))
        self.assertIn("native_jit_execution=NOT_RUN", result.stdout)

    def test_actual_memory_operations_preserve_intent_and_owner_inputs(self):
        result = self.run_case("memory")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("native-memory:"), 10)

    def test_page_retirement_covers_objects_without_individual_unregister(self):
        result = self.run_case("range-retire")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("native-retire-range:"), 1)
        self.assertNotIn("native-retire:", result.stdout)
        self.assertLess(result.stdout.index("native-retire-range:"),
                        result.stdout.index("native-memory:"))
        result = self.run_case("range-referenced")
        self.assertEqual(result.returncode, -signal.SIGABRT)
        self.assertNotIn("PAGE_METADATA_DELETED", result.stdout)
        self.assertNotIn("native-memory:", result.stdout)
        self.assertNotIn("native-end:", result.stdout)

    def test_invalid_ranges_have_no_native_effect(self):
        result = self.run_case("invalid-ranges")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("native-memory:", result.stdout)

    def test_definite_rejection_is_not_replayed_or_freed(self):
        result = self.run_case("memory-rejected")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("native-memory:"), 1)

    def test_missing_provider_fails_to_link(self):
        main = self.path / "missing.cc"
        main.write_text('#include "cyxia/jit_bridge.h"\n'
                        'int main() { cyxia::EnterJitWrite(); }\n')
        result = subprocess.run(self.args + [str(self.bridge), str(main), "-o",
                                             str(self.path / "missing")],
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        for symbol in ("GetJitOwner", "GetRuntimeOwner", "ExpectedRuntimeIdentity"):
            self.assertIn(symbol, result.stderr)

    def test_uncertain_effects_and_stale_sessions_never_reopen_or_retry(self):
        cases = ("unenrolled", "wrong-runtime", "empty-runtime", "bad-ticket",
                 "begin-unknown", "end-unknown", "end-revoked", "flush-unknown",
                 "retire-referenced", "memory-unknown", "bad-address",
                 "unmatched-close", "session-change", "authority-change",
                 "owner-change", "nesting-overflow")
        for case in cases:
            with self.subTest(case=case):
                result = self.run_case(case)
                self.assertEqual(result.returncode, -signal.SIGABRT,
                                 result.stdout + result.stderr)
                self.assertNotIn("HOST_ADAPTER_PASS", result.stdout)
                for operation in ("begin", "end", "memory", "retire"):
                    self.assertLessEqual(result.stdout.count("native-" + operation + ":"), 1)
                if case in ("unenrolled", "wrong-runtime", "empty-runtime"):
                    self.assertNotIn("native-begin:", result.stdout)
                if case in ("session-change", "authority-change", "owner-change"):
                    self.assertNotIn("native-end:", result.stdout)


if __name__ == "__main__":
    unittest.main()

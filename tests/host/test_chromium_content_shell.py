"""Compile the production source adapter with a host-only owner test double.

This never builds Chromium or claims a target sandbox/fork/JIT result.
"""
from pathlib import Path
import os
import resource
import shutil
import signal
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ContentShellAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = os.environ.get("CXX") or shutil.which("g++")
        if not cls.compiler:
            raise unittest.SkipTest("a host C++ compiler is unavailable")

    def stage(self, work):
        include = work / "cyxia"
        include.mkdir()
        for name in ("runtime_owner.h", "runtime_bridge.h", "runtime_bridge.cc"):
            shutil.copyfile(ROOT / "ports/chromium/native" / name, include / name)
        return include

    def compile(self, work, sources, output, extra=()):
        return subprocess.run(
            [self.compiler, "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
             "-fno-exceptions", "-fno-rtti", "-I", str(work), *map(str, sources),
             "-o", str(output), *extra], text=True, capture_output=True, timeout=90)

    def test_real_bridge_behavior(self):
        with tempfile.TemporaryDirectory(prefix="cyxia-content-shell-") as temporary:
            work = Path(temporary)
            staged = self.stage(work)
            exe = work / "check"
            result = self.compile(work, [staged / "runtime_bridge.cc",
                                        ROOT / "tests/host/chromium_content_shell_harness.cc"], exe)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            checked = subprocess.run([str(exe)], text=True, capture_output=True, timeout=10)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
            self.assertIn("host adapter checks: 11 PASS; native execution: NOT_RUN", checked.stdout)
            self.assertEqual(sum(line.startswith("PASS ") for line in checked.stdout.splitlines()), 11)
            print(checked.stdout, end="")

    def test_no_provider_is_a_link_failure(self):
        with tempfile.TemporaryDirectory(prefix="cyxia-no-provider-") as temporary:
            work = Path(temporary)
            staged = self.stage(work)
            (work / "main.cc").write_text(
                '#include "cyxia/runtime_bridge.h"\n'
                'int main() { return static_cast<int>(cyxia::EnterContentProcess('
                '{"content_shell"}, cyxia::EntryKind::kInitial)); }\n')
            obj = work / "bridge.o"
            compiled = self.compile(work, [staged / "runtime_bridge.cc"], obj, ("-c",))
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            linked = self.compile(work, [obj, work / "main.cc"], work / "invalid-target")
            self.assertNotEqual(linked.returncode, 0, "provider-free executable linked")
            self.assertIn("GetRuntimeOwner", linked.stderr)
            self.assertIn("ExpectedRuntimeIdentity", linked.stderr)

    def test_unregistered_fork_child_stops_instead_of_rejoining_zygote(self):
        with tempfile.TemporaryDirectory(prefix="cyxia-invalid-fork-child-") as temporary:
            work = Path(temporary)
            staged = self.stage(work)
            exe = work / "check"
            compiled = self.compile(work, [staged / "runtime_bridge.cc",
                                          ROOT / "tests/host/chromium_content_shell_harness.cc"], exe)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)

            def run_mode(mode):
                return subprocess.run([str(exe), mode], text=True, capture_output=True, timeout=10,
                                      preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))

            trap = run_mode("--compiler-trap")
            self.assertIn(-trap.returncode, (signal.SIGILL, signal.SIGTRAP), trap.stdout + trap.stderr)
            for mode in ("--bad-fork-owner", "--bad-fork-session", "--bad-fork-runtime",
                         "--unknown-launch", "--bad-exec-zero", "--bad-exec-negative",
                         "--bad-exec-overflow"):
                with self.subTest(mode=mode):
                    checked = run_mode(mode)
                    self.assertEqual(checked.returncode, trap.returncode, checked.stdout + checked.stderr)
                    if mode == "--unknown-launch":
                        self.assertEqual(checked.stderr.count("OWNER_UNKNOWN_CALL 1"), 1)
                        self.assertNotIn("OWNER_UNKNOWN_CALL 2", checked.stderr)

    def test_negative_control_missing_pid_pipe_is_detected(self):
        with tempfile.TemporaryDirectory(prefix="cyxia-pid-pipe-mutant-") as temporary:
            work = Path(temporary)
            staged = self.stage(work)
            source = staged / "runtime_bridge.cc"
            raw = source.read_text()
            old = "(oracle_count != 1 || control_read_count != 1 || parent_write_count != 1)"
            self.assertEqual(raw.count(old), 1)
            mutant = "(static_cast<void>(control_read_count), static_cast<void>(parent_write_count), oracle_count != 1)"
            source.write_text(raw.replace(old, mutant))
            exe = work / "mutant"
            compiled = self.compile(work, [source,
                                          ROOT / "tests/host/chromium_content_shell_harness.cc"], exe)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            checked = subprocess.run([str(exe)], text=True, capture_output=True, timeout=10)
            self.assertEqual(checked.returncode, 77, checked.stdout + checked.stderr)
            self.assertIn("missing PID/control endpoint admitted", checked.stderr)


if __name__ == "__main__":
    unittest.main()

"""Capture a host trace with --capture PATH, or run its replay and mutation tests."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
try:
    import g1_if08_timer_oracle as oracle
finally:
    sys.path.pop(0)


def capture():
    with tempfile.TemporaryDirectory() as temp:
        env = dict(os.environ)
        env.setdefault("CARGO_TARGET_DIR", str(Path(temp) / "target"))
        messages = subprocess.check_output(
            ["cargo", "build", "--locked", "--offline", "-j", "3", "-p", "cyxia-kernel-core",
             "-p", "cyxia-contracts", "--message-format=json-render-diagnostics"],
            cwd=ROOT, env=env, text=True)
        libraries = {}
        for row in map(json.loads, messages.splitlines()):
            if row["reason"] == "compiler-artifact":
                for name in row["filenames"]:
                    if name.endswith(".rlib"):
                        libraries[row["target"]["name"]] = Path(name)
        binary = Path(temp) / "timer-trace"
        args = ["rustc", "--edition=2024", "-C", "panic=abort", "-o", str(binary),
                str(Path(__file__).with_name("g1_if08_timer_trace.rs").resolve()),
                "-L", f"dependency={libraries['cyxia_kernel_core'].parent / 'deps'}"]
        for name in ("cyxia_kernel_core", "cyxia_contracts"):
            args.extend(["--extern", f"{name}={libraries[name]}"])
        subprocess.run(args, check=True, cwd=ROOT, env=env)
        return subprocess.check_output([str(binary)], timeout=10)


class TimerTrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = capture()

    def test_observations(self):
        report = oracle.validate(self.raw)
        self.assertEqual(report["kind"], "candidate_validation_not_verdict")
        self.assertEqual(report["formal_status"], "NOT_RUN")
        self.assertEqual(report["scope"], "host_only")
        self.assertEqual(report["retired"], 5)

    def test_every_row_is_required_in_order(self):
        rows = self.raw.splitlines(keepends=True)
        for i in range(len(rows)):
            for replacement in ([], [rows[i], rows[i]]):
                with self.subTest(i=i), self.assertRaises(ValueError):
                    oracle.validate(b"".join(rows[:i] + replacement + rows[i+1:]))
        rows[2], rows[3] = rows[3], rows[2]
        with self.assertRaises(ValueError):
            oracle.validate(b"".join(rows))

    def test_false_results_are_rejected_at_every_lifecycle_boundary(self):
        for original in (b"start:a Stale", b"rearm:x:c Stale", b"post:b:y Stale",
                         b"retry:1 true", b"rearm:x:d Closed", b"post:c:z Closed",
                         b"finish:x Stale", b"retire:1 Busy", b"start:c Closed",
                         b"arm:d Closed", b"retire:1 Stale", b"old_ticket:1 Stale"):
            with self.subTest(event=original):
                self.assertIn(original, self.raw)
                with self.assertRaises(ValueError):
                    oracle.validate(self.raw.replace(original, original.split()[0] + b" Ok", 1))
        for marker in (b"finish:y Ok", b"finish:x Ok", b"rearm:y:d Closed", b"old_ticket:1 Stale"):
            prefix = marker + b"\npoll:"
            self.assertIn(prefix, self.raw)
            with self.assertRaises(ValueError):
                oracle.validate(self.raw.replace(prefix + b"1 Draining", prefix + b"1 Drained")
                                .replace(prefix + b"2 Draining", prefix + b"2 Drained"))
        for generation in (3, 4, 5):
            row = f"poll:{generation} Draining".encode()
            self.assertIn(row, self.raw)
            with self.assertRaises(ValueError):
                oracle.validate(self.raw.replace(row, row.replace(b"Draining", b"Drained")))

    def test_every_observation_affects_replay(self):
        rows = self.raw.splitlines(keepends=True)
        for i in range(1, len(rows) - 1):
            event, outcome = rows[i].split()
            wrong = b"Stale" if outcome == b"Ok" else b"Ok"
            replacement = event + b" " + wrong + b"\n"
            with self.subTest(i=i), self.assertRaises(ValueError):
                oracle.validate(b"".join(rows[:i] + [replacement] + rows[i+1:]))

    def test_cli_rejects_late_callback_and_truncated_or_oversized_input(self):
        bad = self.raw.replace(b"start:c Closed", b"start:c Ok")
        self.assertNotEqual(bad, self.raw)
        with tempfile.TemporaryDirectory() as temp:
            trace = Path(temp) / "observations"
            for raw in (self.raw, bad, self.raw[:-1], b"x" * (oracle.LIMIT + 1)):
                trace.write_bytes(raw)
                result = subprocess.run([sys.executable, "-B", oracle.__file__, str(trace)],
                                        capture_output=True, check=False, timeout=10)
                self.assertEqual(result.returncode, 0 if raw == self.raw else 2)
                report = json.loads(result.stdout)
                self.assertEqual(report["formal_status"], "NOT_RUN")
                self.assertEqual(report["kind"], "candidate_validation_not_verdict")
                self.assertEqual(report["consistent"], raw == self.raw)
                self.assertEqual(report["scope"], "host_only")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--capture":
        Path(sys.argv[2]).write_bytes(capture())
    else:
        unittest.main()

"""Host log integrity and test selection, independent of runtime qualification."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import r712_work_packages as wp
from tools.r712_test_logs import check_cargo, check_python


RUST = """    Finished `test` profile [optimized + debuginfo] target(s) in 2s
     Running tests/owner.rs (target/debug/deps/owner-493cab245da367ce)

running 2 tests
test scope::current ... ok
test helper ... ignored, requires another environment

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s
"""
PYTHON = """test_replay (tests.host.test_owner.Owner.test_replay) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.123s

OK
"""


class CollectorTests(unittest.TestCase):
    def test_plan_covers_unmapped_inputs_even_while_already_dirty(self):
        # A Rust module used by the target need not be a package's representative entry.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            module = root / "crates/example/src/owner.rs"
            module.parent.mkdir(parents=True)
            module.write_text("fn owner() {}")
            first = wp.host_source_digest(root)
            subprocess.run(["git", "add", "crates"], cwd=root, check=True)
            self.assertEqual(wp.host_source_digest(root), first)
            module.write_text("fn owner() { changed() }")
            second = wp.host_source_digest(root)
            self.assertNotEqual(first, second)
            helper = root / "tools/probe.py"
            helper.parent.mkdir()
            helper.write_text("pass")
            self.assertNotEqual(second, wp.host_source_digest(root))
            helper.unlink()
            capture = root / "tests/fixtures/serial.bin"
            capture.parent.mkdir(parents=True)
            capture.write_bytes(b"raw")
            self.assertNotEqual(second, wp.host_source_digest(root))
            capture.unlink()
            (root / "artifacts").mkdir()
            (root / "artifacts/log").write_text("new output")
            self.assertEqual(second, wp.host_source_digest(root))
            module.unlink()
            with self.assertRaisesRegex(ValueError, "missing or linked"):
                wp.host_source_digest(root)

    def test_exact_tests_for_every_package(self):
        plan = wp.plan([])
        self.assertEqual(len(plan["packages"]), 60)
        self.assertEqual(plan["runtime"], "NOT_RUN")
        self.assertFalse(plan["formal_verdict"])
        self.assertEqual(plan["checkout"]["host_source_sha256"], wp.host_source_digest(wp.ROOT))
        self.assertEqual(set(plan["batches"]), {
            "python", "default", "all-features", "unified-cpu-pool",
            "v040-cap-validate-bridge-trial",
        })
        role = wp.plan(["R6-F13-D3"])
        profile = "v040-cap-validate-bridge-trial"
        command = role["batches"][profile]
        self.assertEqual(command[command.index("--features") + 1], profile)
        self.assertIn("cap_validate_bridge_v040", command)
        only = wp.plan(["R6-F12-D1", "R6-F12-D4"])
        self.assertEqual(len(only["packages"]), 2)
        self.assertEqual(set(only["batches"]), {"unified-cpu-pool"})
        command = only["batches"]["unified-cpu-pool"]
        self.assertIn("--exact", command)
        self.assertEqual(command.count("f12_window_admission"), 1)
        self.assertIn("shared_lower_bound_returns_only_unused_service_on_proven_cancellation", command)
        child = wp.plan(["R6-F13-D2"])
        targets = child["packages"]["R6-F13-D2"]["targets"]
        self.assertEqual({t["target"] for t in targets}, {"v0301_d02_owner", "signed_child_admission"})
        self.assertEqual({t["package"] for t in targets}, {"cyxia-kernel-core", "cyxia-prototype"})
        checkpoint = wp.plan(["R6-F06-D2", "R6-F06-D4"])
        shared = "cold_checkpoint_file_preserves_edges_and_unknown_across_power_cuts"
        for row in checkpoint["packages"].values():
            self.assertIn(shared, [name for target in row["targets"] for name in target["tests"]])
        self.assertEqual(checkpoint["batches"]["default"].count(shared), 1)
        self.assertEqual(checkpoint["host_tests"], 3)
        for choice in (["R6-F12-D9"], ["R6-F12-D1"] * 2):
            with self.assertRaises(ValueError):
                wp.plan(choice)

    def test_rust_requires_exact_target_test_and_complete_clean_exit(self):
        expected = {("owner", "scope::current")}
        check_cargo(RUST, expected)
        for bad in (RUST.replace("owner.rs", "reader.rs"), RUST.replace("owner-", "reader-"),
                    RUST.replace("scope::", "other::"), RUST.replace("current", "current_ex"),
                    RUST.replace("2 tests", "1 test"), RUST.split("test result")[0],
                    RUST + "error: could not compile owner\n", RUST + RUST,
                    RUST.replace("... ok", "... FAILED"), RUST.replace("0 failed", "1 failed"),
                    RUST.replace("current ... ok", "current ... ignored").replace(
                        "helper ... ignored, requires another environment", "helper ... ok")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_cargo(bad, expected)

    def test_network_custody_does_not_rely_on_workspace_feature_unification(self):
        key = "R6-F07-D4"
        selected = wp.plan([key])
        self.assertIn("--all-features", selected["batches"]["all-features"])
        with wp.MAPPING.open(encoding="utf-8", newline="") as source:
            row = next(row for row in csv.DictReader(source) if row["work_package"] == key)
        with self.assertRaisesRegex(ValueError, "smoltcp"):
            wp.bind_test(key, dict(row, profile="default"))

    def test_source_map_cannot_substitute_or_repeat_an_owner(self):
        rows = wp.MAPPING.read_text(encoding="utf-8").splitlines()
        with tempfile.TemporaryDirectory() as tmp:
            mapping = Path(tmp) / "mutated.csv"
            for reason, bad in (
                ("incomplete work package", [r for r in rows if not r.startswith("R6-F15-D4,")]),
                ("duplicate test binding", rows + [rows[1]]),
                ("missing entry", [rows[0], rows[1].replace(",seal,", ",absent_entry,"), *rows[2:]]),
                ("missing Rust test", [rows[0], rows[1].replace("publication_requires", "bogus_requires"), *rows[2:]]),
            ):
                mapping.write_text("\n".join(bad), encoding="utf-8")
                with patch.object(wp, "MAPPING", mapping), self.assertRaisesRegex(ValueError, reason):
                    wp.plan([])

    def test_nonzero_process_status_precedes_a_successful_text_summary(self):
        selection = ["R6-F01-D2"]
        frozen = wp.plan(selection)

        def unsuccessful(args, *, stdout, **kwargs):
            stdout.write(RUST.replace("owner", "f02_native_rotation").replace(
                "scope::current", "every_direction_is_a_single_scheduler_transfer_with_two_paid_grants").encode())
            return subprocess.CompletedProcess(args, 101)

        with tempfile.TemporaryDirectory() as tmp, patch.object(wp, "plan", return_value=frozen), \
                patch.object(subprocess, "run", side_effect=unsuccessful):
            result = wp.collect(Path(tmp) / "failed", selection, {})
            self.assertIn("101", result["errors"]["default"])
            self.assertEqual(result["results"][selection[0]]["status"], "REJECTED")

    def test_python_requires_exact_method_and_complete_clean_exit(self):
        expected = {"tests.host.test_owner.Owner.test_replay"}
        check_python(PYTHON, expected)
        check_python(PYTHON.replace("Owner.test_replay", "Owner"), expected)
        for bad in (PYTHON.replace("Owner", "Other"), PYTHON.replace("1 test", "2 tests"),
                    PYTHON.replace("... ok", "... skipped"), PYTHON.replace("OK", "FAILED"),
                    PYTHON.replace("OK", "OK (skipped=1)"), PYTHON.split("Ran ")[0], PYTHON + PYTHON,
                    PYTHON + "error[E0599]: no method named x\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_python(bad, expected)

    def test_external_capture_cannot_be_promoted_or_reused_after_edit(self):
        def invoke(*options, success=True):
            result = subprocess.run([sys.executable, "-B", str(wp.__file__), *options],
                                    text=True, capture_output=True, cwd=wp.ROOT)
            self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
            return json.loads(result.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "capture"
            raw = Path(tmp) / "external.log"
            raw.write_text(RUST.replace("owner", "f02_native_rotation").replace(
                "scope::current", "every_direction_is_a_single_scheduler_transfer_with_two_paid_grants"))
            args = ["--wp", "R6-F01-D2", "--run", directory, "--cargo-log", f"default={raw}"]
            logged = invoke(*args)
            self.assertEqual(logged["results"]["R6-F01-D2"]["origin"], "EXTERNAL_LOG_UNBOUND")
            self.assertEqual(logged["results"]["R6-F01-D2"]["status"], "LOG_MATCHED")
            self.assertEqual(logged["runtime"], "NOT_RUN")
            self.assertFalse(logged["formal_verdict"])
            invoke(*args, success=False)
            self.assertEqual(logged, invoke("--replay", directory))
            plan = directory / "plan.json"
            original = plan.read_bytes()
            stale = json.loads(original)
            stale["packages"]["R6-F01-D2"]["source_sha256"] = "0" * 64
            plan.write_text(json.dumps(stale))
            invoke("--replay", directory, success=False)
            plan.write_bytes(original)
            result = directory / "result.json"
            result.write_text(json.dumps(dict(logged, formal_verdict=True)))
            invoke("--replay", directory, success=False)
            result.write_text(json.dumps(logged))
            (directory / "default.log").write_text(RUST)
            invoke("--replay", directory, success=False)


if __name__ == "__main__":
    unittest.main()

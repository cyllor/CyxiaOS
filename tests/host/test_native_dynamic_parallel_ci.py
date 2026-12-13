"""Input handoff and complete-result gates for parallel dynamic SDK validation.

Synthetic inputs exercise orchestration only; these are not Guest results.
"""
from copy import deepcopy
import json
import lzma
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import native_dynamic_ci_inputs as inputs


class RuntimeInputHandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dist = self.root / "inputs"
        self.dist.mkdir()
        self.source = "a" * 40
        specs = {}
        for name, data in (("clang", b"clang archive"), ("sysroot", b"sysroot archive")):
            path = self.dist / name
            path.write_bytes(data)
            identity = inputs.sdk.digest(path)
            path.rename(self.dist / (identity["sha256"] + ".tar.xz"))
            specs[name] = {"archive_bytes": identity["bytes"],
                           "archive_sha256": identity["sha256"]}
        package = self.dist / "libc-test.deb"
        package.write_bytes(b"locked package bytes")
        identity = inputs.sdk.digest(package)
        row = {"Package": "libc-test", "Version": "1", "Architecture": "arm64",
               "Filename": "pool/libc-test.deb", "Size": str(identity["bytes"]),
               "SHA256": identity["sha256"]}
        index = self.dist / "Packages-arm64.xz"
        index.write_bytes(lzma.compress(("\n".join(f"{key}: {value}" for key, value in row.items())
                                        + "\n\n").encode()))
        self.runtime_lock = {"package_index": inputs.sdk.digest(index), "packages": [row]}
        self.addCleanup(patch.stopall)
        patch.object(inputs.sdk, "lock_inputs", return_value=specs).start()
        patch.object(inputs.runtime, "authenticated_inputs",
                     return_value=(self.runtime_lock, {"status": "VERIFIED"})).start()

    def seal(self):
        return inputs.seal_runtime(self.dist, self.source,
                                   {"run_id": "123", "run_attempt": "1"})

    def test_manifest_binds_current_files_source_and_producer(self):
        expected = self.seal()
        receipt = inputs.verify_runtime(self.dist, self.source, expected)
        self.assertEqual(receipt["producer"], {"run_id": "123", "run_attempt": "1"})
        self.assertEqual(receipt["source_commit"], self.source)
        self.assertEqual(set(receipt["files"]),
                         {path.name for path in self.dist.iterdir()} - {inputs.MANIFEST})
        # A later consumer attempt may reuse the successful original producer.
        with patch.dict(inputs.os.environ, {"GITHUB_RUN_ATTEMPT": "2"}):
            self.assertEqual(inputs.verify_runtime(self.dist, self.source, expected), receipt)

    def test_changed_missing_extra_or_linked_archives_refuse_before_materialization(self):
        expected = self.seal()
        path = self.dist / "libc-test.deb"
        original = path.read_bytes()
        with patch.object(inputs.sdk, "assemble") as assemble:
            path.write_bytes(original + b"!")
            with self.assertRaises(ValueError):
                inputs.restore_runtime(self.dist, self.root / "stage", self.root / "evidence",
                                       self.source, expected)
            assemble.assert_not_called()
        path.write_bytes(original)
        path.unlink()
        with self.assertRaises((OSError, ValueError)):
            inputs.verify_runtime(self.dist, self.source, expected)
        path.write_bytes(original)
        extra = self.dist / "unexpected-binary"
        extra.write_bytes(b"not a locked input")
        with self.assertRaises(ValueError):
            inputs.verify_runtime(self.dist, self.source, expected)
        extra.unlink()
        original_path = self.root / "original-package"
        path.rename(original_path)
        path.symlink_to(original_path)
        with self.assertRaises(ValueError):
            inputs.verify_runtime(self.dist, self.source, expected)

    def test_wrong_producer_manifest_source_and_lock_refuse(self):
        expected = self.seal()
        with self.assertRaises(ValueError):
            inputs.verify_runtime(self.dist, self.source, "0" * 64)
        with self.assertRaises(ValueError):
            inputs.verify_runtime(self.dist, "b" * 40, expected)
        with patch.object(inputs, "lock_identity", return_value={"changed": "lock"}):
            with self.assertRaises(ValueError):
                inputs.verify_runtime(self.dist, self.source, expected)
        manifest = self.dist / inputs.MANIFEST
        receipt = json.loads(manifest.read_text())
        receipt["producer"]["run_attempt"] = "2"
        manifest.write_text(json.dumps(receipt))
        with self.assertRaises(ValueError):
            inputs.verify_runtime(self.dist, self.source, expected)


class CompleteDynamicResultTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "guest").mkdir()
        self.source = "a" * 40
        self.case = "dynamic-sdk"
        self.raw = {"status": "PASS", "guest_execution": True, "qemu_started": True,
                    "qemu_exit": 0, "timeout_seconds": 120, "diagnostic_only": False,
                    "production_acceptance": False, "control_plane": "off"}
        self.report = {"kind": "NATIVE_DYNAMIC_SDK_CI", "case": self.case,
                       "status": "PASS", "proof_class": "RUNTIME_QEMU",
                       "source_commit": self.source, "guest_execution": True,
                       "production_acceptance": False, "formal_gate_status_changed": False,
                       "browser_execution": "NOT_RUN", "inputs_unchanged": True,
                       "guest_result_status": "PASS",
                       "commands": [{"label": "guest", "status": "COMPLETED", "returncode": 0},
                                    {"label": "recheck-capture", "status": "COMPLETED", "returncode": 0}]}

    def write(self):
        inputs.build_ci.write_json(self.root / "guest/run.json", self.raw)
        self.report["run_sha256"] = inputs.build_ci.digest(self.root / "guest/run.json")
        inputs.build_ci.write_json(self.root / "summary.json", self.report)

    def check(self):
        return inputs.check_native_result(self.root, self.case, self.source)

    def test_each_case_requires_its_own_successful_native_receipt(self):
        for case in inputs.CASES:
            self.case = self.report["case"] = case
            self.write()
            self.check()
        for change in ({"case": "dynamic-sdk"}, {"status": "FAIL"},
                       {"source_commit": "b" * 40}, {"guest_execution": False},
                       {"browser_execution": "PASS"}, {"production_acceptance": True},
                       {"formal_gate_status_changed": True}, {"inputs_unchanged": False},
                       {"guest_result_status": "FAIL"}, {"commands": []},
                       {"commands": [{"label": "guest", "status": "TIMEOUT"}]}):
            with self.subTest(change=change):
                saved = deepcopy(self.report)
                self.report.update(change)
                self.write()
                with self.assertRaises(ValueError):
                    self.check()
                self.report = saved

    def test_missing_changed_and_diagnostic_guest_receipts_cannot_pass(self):
        self.write()
        path = self.root / "guest/run.json"
        path.write_text(path.read_text() + " ")
        with self.assertRaises(ValueError):
            self.check()
        for change in ({"status": "FAIL"}, {"guest_execution": False},
                       {"qemu_started": False}, {"qemu_exit": -15},
                       {"timeout_seconds": 360}, {"diagnostic_only": True},
                       {"production_acceptance": True}, {"control_plane": "on"}):
            with self.subTest(change=change):
                saved = deepcopy(self.raw)
                self.raw.update(change)
                self.write()
                with self.assertRaises(ValueError):
                    self.check()
                self.raw = saved
        path.unlink()
        with self.assertRaises((OSError, ValueError)):
            self.check()

    def test_aggregate_gate_rejects_failure_cancelled_skipped_missing_or_extra_jobs(self):
        needs = {name: {"result": "success"} for name in inputs.REQUIRED_JOBS}
        inputs.check_jobs(needs)
        for name in inputs.REQUIRED_JOBS:
            for result in ("failure", "cancelled", "skipped", "", None):
                candidate = deepcopy(needs)
                candidate[name]["result"] = result
                with self.subTest(name=name, result=result), self.assertRaises(ValueError):
                    inputs.check_jobs(candidate)
            candidate = deepcopy(needs)
            del candidate[name]
            with self.assertRaises(ValueError):
                inputs.check_jobs(candidate)
        with self.assertRaises(ValueError):
            inputs.check_jobs({**needs, "unknown": {"result": "success"}})


if __name__ == "__main__":
    unittest.main()

"""Reject stale/wrong build and runtime identities in the native CI driver.

Synthetic Cargo/receipt data exercise evidence linkage only, never guest PASS.
The existing fixture test suite independently owns guest workload assertions.
"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import linux_process_native_ci as ci


class BuildIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.target = self.root / "target"
        self.kernel = self.target / ci.TARGET / "release/cyxia-kernel"
        self.kernel.parent.mkdir(parents=True)
        self.kernel.write_bytes(b"synthetic kernel for metadata tests")
        self.out = self.kernel.parent / "build/cyxia-kernel-current/out"
        (self.out / "startup-catalog").mkdir(parents=True)
        (self.out / "startup-catalog/lifecycle-packages-to-sign.bin").write_bytes(b"current roster")
        self.rows = [
            {"reason": "build-script-executed", "package_id": "current#cyxia-kernel@0.20.0-dev",
             "out_dir": str(self.out), "cfgs": sorted(ci.REQUIRED_CFGS)},
            {"reason": "compiler-artifact", "package_id": "current#cyxia-kernel@0.20.0-dev",
             "manifest_path": str(ROOT / "kernel/Cargo.toml"),
             "target": {"name": "cyxia-kernel", "kind": ["bin"]},
             "profile": {"test": False}, "features": sorted(ci.REQUIRED_FEATURES),
             "executable": str(self.kernel)},
            {"reason": "build-finished", "success": True},
        ]

    def check(self, rows, signed=False):
        path = self.root / "cargo.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return ci.checked_build(path, self.target, signed=signed)

    def test_accepts_only_the_artifacts_own_build_script(self):
        other = {"reason": "build-script-executed", "package_id": "unrelated#cyxia-kernel-helper@1",
                 "out_dir": "/not/the/kernel", "cfgs": []}
        result = self.check([other, *self.rows])
        self.assertEqual(result["message"], str(self.out / "startup-catalog/lifecycle-packages-to-sign.bin"))
        rows = deepcopy(self.rows)
        rows[0]["package_id"] = "unrelated#cyxia-kernel-helper@1"
        with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
            self.check(rows)

    def test_missing_duplicate_or_failed_build_is_rejected(self):
        bad = deepcopy(self.rows)
        bad[-1]["success"] = False
        for rows in (self.rows[:-1], [*self.rows, self.rows[1]], [*self.rows, self.rows[0]], bad):
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                self.check(rows)

    def test_stale_outside_target_and_wrong_profile_are_rejected(self):
        for row_index, key, value in (
                (0, "out_dir", str(self.root / "previous/out")),
                (1, "executable", str(self.root / "previous/kernel.elf")),
                (1, "manifest_path", str(self.root / "other/Cargo.toml")),
                (1, "features", sorted(ci.REQUIRED_FEATURES | {"v020-el1-kaslr"})),
                (1, "features", [])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                rows = deepcopy(self.rows)
                rows[row_index][key] = value
                self.check(rows)

    def test_lifecycle_cfg_must_change_between_builds(self):
        with self.assertRaisesRegex(ValueError, "lifecycle signature"):
            self.check(self.rows, signed=True)
        rows = deepcopy(self.rows)
        rows[0]["cfgs"].append("cyxia_lifecycle_package_signature")
        self.check(rows, signed=True)
        with self.assertRaisesRegex(ValueError, "lifecycle signature"):
            self.check(rows, signed=False)

    def test_roster_drift_or_unsigned_kernel_cannot_follow_signing(self):
        before = {"message_sha256": "roster", "package_id": "kernel", "features": ["trial"],
                  "elf_sha256": "unsigned"}
        after = {**before, "elf_sha256": "signed"}
        signature = b"public-test-signature".ljust(64, b".")
        ci.check_rebuild(before, after, signature, b"ELF" + signature)
        for changed in ({"message_sha256": "new roster"}, {"features": ["another"]},
                        {"elf_sha256": "unsigned"}, {"package_id": "other"}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                ci.check_rebuild(before, {**after, **changed}, signature, b"ELF" + signature)
        with self.assertRaisesRegex(ValueError, "does not embed"):
            ci.check_rebuild(before, after, signature, b"unsigned ELF")


class RunIdentityTests(unittest.TestCase):
    def data(self):
        prepared = {"outputs": {"catalog/linux-process.elf": {"sha256": "linux", "bytes": 1},
                                "catalog/offline-config.bin": {"sha256": "config", "bytes": 2}}}
        verified = {"status": "PASS", "syscalls": 15, "request_id": 8}
        run = {"kind": "NATIVE_QEMU_PROTECTED_LINUX_PROCESS", "status": "PASS",
               "guest_execution": True, "qemu_started": True, "production_acceptance": False,
               "control_plane": "off", "feature": ci.FEATURE, "qemu_exit": 0,
               "kernel": {"sha256": "kernel"}, "qemu": {"sha256": "qemu"}, "judge_sha256": "judge",
               "report": deepcopy(verified), "linux_package": prepared["outputs"]["catalog/linux-process.elf"],
               "offline_config": prepared["outputs"]["catalog/offline-config.bin"],
               "transport": {"lost": 0, "corrupt": 0, "pending_bytes": 0}}
        return prepared, verified, run

    def check(self, prepared, verified, run):
        ci.check_run(run, verified, kernel_sha="kernel", qemu_sha="qemu", judge_sha="judge", prepared=prepared)

    def test_uses_current_fixture_contract_without_replacing_old_or_new_counts(self):
        prepared, verified, run = self.data()
        self.check(prepared, verified, run)
        prepared["workload_contract"] = {"syscalls": 27, "vm_requests": 20}
        verified.update(syscalls=27, request_id=20)
        run.update(report=deepcopy(verified), workload_contract=deepcopy(prepared["workload_contract"]))
        self.check(prepared, verified, run)
        run["workload_contract"]["syscalls"] = 15
        with self.assertRaisesRegex(ValueError, "workload contract"):
            self.check(prepared, verified, run)

    def test_foreign_run_or_false_execution_cannot_pass(self):
        for changes in ({"kernel": {"sha256": "old kernel"}}, {"qemu": {"sha256": "stock"}},
                        {"judge_sha256": "old judge"}, {"guest_execution": False},
                        {"production_acceptance": True}, {"control_plane": "on"},
                        {"qemu_exit": -15}, {"status": "FAIL"}):
            prepared, verified, run = self.data()
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check(prepared, verified, {**run, **changes})

    def test_raw_verdict_input_or_uart_mismatch_is_rejected(self):
        for changes in ({"report": {"status": "PASS", "syscalls": 14}},
                        {"linux_package": {"sha256": "old fixture", "bytes": 1}},
                        {"offline_config": {"sha256": "other config", "bytes": 2}},
                        {"transport": {"lost": 1, "corrupt": 0, "pending_bytes": 0}},
                        {"transport": {"lost": 0, "corrupt": 0, "pending_bytes": 1}}):
            prepared, verified, run = self.data()
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check(prepared, verified, {**run, **changes})


if __name__ == "__main__":
    unittest.main()

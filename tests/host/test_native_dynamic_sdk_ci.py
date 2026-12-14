"""Reject mixed builds and false native claims in the isolated SDK CI lane.

Synthetic receipts only exercise linkage controls; they are not Guest evidence.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_dynamic_sdk_ci as ci
from tests.host import test_native_dynamic_sdk_fixture as fixture_tests
from tests.host import test_linux_process_native_ci as build_tests


class DynamicBuildIdentityTests(unittest.TestCase):
    def test_channel_requires_its_exact_threaded_profile_and_allows_existing_jit(self):
        harness = build_tests.BuildIdentityTests(methodName="runTest")
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        rows = deepcopy(harness.rows)
        rows[1]["features"] += [ci.FEATURE, "v0303-browser-runtime-trial",
                                "v0303-jit-tombstone-trial", "v0303-dynamic-thread-trial",
                                "v0303-dynamic-channel-trial"]

        def check(candidate):
            path = harness.root / "dynamic-channel.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in candidate))
            return ci.checked_build(path, harness.target, signed=False,
                                    feature="v0303-dynamic-channel-trial")

        self.assertIn("v0303-jit-tombstone-trial", check(rows)["features"])
        for feature in ("v0303-group-parallel-trial", "v0303-group-arena-trial",
                        "v0303-native-fork-vm-trial", "v0303-segmented-runtime-trial",
                        "v0303-browser-image-trial"):
            wrong = deepcopy(rows)
            wrong[1]["features"].append(feature)
            with self.subTest(feature=feature), self.assertRaises(ValueError):
                check(wrong)
        for feature in (ci.FEATURE, "v0303-browser-runtime-trial", "v0303-dynamic-thread-trial",
                        "v0303-dynamic-channel-trial", "v0303-jit-tombstone-trial"):
            wrong = deepcopy(rows)
            wrong[1]["features"].remove(feature)
            with self.subTest(missing=feature), self.assertRaises(ValueError):
                check(wrong)

    def test_current_cargo_artifact_and_dynamic_feature_are_both_required(self):
        harness = build_tests.BuildIdentityTests(methodName="runTest")
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        rows = deepcopy(harness.rows)
        rows[1]["features"].append(ci.FEATURE)

        def check(candidate, signed=False):
            path = harness.root / "dynamic.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in candidate))
            return ci.checked_build(path, harness.target, signed=signed)

        self.assertIn(ci.FEATURE, check(rows)["features"])
        signed = deepcopy(rows)
        signed[0]["cfgs"].append("cyxia_lifecycle_package_signature")
        self.assertIn(ci.FEATURE, check(signed, signed=True)["features"])
        mutations = [(1, "features", sorted(ci.build_ci.REQUIRED_FEATURES)),
                     (0, "out_dir", str(harness.root / "old/out")),
                     (0, "package_id", "unrelated-build-script"),
                     (2, "success", False)]
        mutations += [(1, "features", rows[1]["features"] + [feature])
                      for feature in (*ci.COMPETING_FEATURES, "v0303-dynamic-thread-trial",
                                      "v0303-dynamic-channel-trial")]
        for row, field, value in mutations:
            wrong = deepcopy(rows)
            wrong[row][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                check(wrong)
        with self.assertRaises(ValueError):
            check(rows, signed=True)


class DynamicObservationScopeTests(unittest.TestCase):
    def test_standard_deadline_cannot_use_extended_diagnostic_scope(self):
        process = ci.fixture.process_fixture
        workload = ci.fixture.DynamicWorkload({})
        self.assertEqual(process.execution_scope(120, workload), {"kind": workload.run_kind})
        for timeout in (0, -1, 120.01, 360, float("inf"), float("nan")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                process.execution_scope(timeout, workload)
        diagnostic = process.execution_scope(360, workload, True)
        self.assertEqual(diagnostic["kind"], "NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC")
        self.assertTrue(diagnostic["diagnostic_only"])
        self.assertFalse(diagnostic["qualifies_for_standard_ci"])
        self.assertEqual(diagnostic["standard_timeout_seconds"], 120)
        for timeout in (0, 120, 360.01, float("inf"), float("nan")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                process.execution_scope(timeout, workload, True)
        for foreign in (None, SimpleNamespace(feature="v0303-native-runtime-trial")):
            with self.subTest(workload=foreign), self.assertRaises(ValueError):
                process.execution_scope(360, foreign, True)


class DynamicRunIdentityTests(unittest.TestCase):
    def data(self):
        workload = ci.fixture.DynamicWorkload({})
        workload.manifest = fixture_tests.manifest()
        process = ci.fixture.process_fixture
        raw = struct.pack("<12Q", process.REPORT_MAGIC, 1, 4, 8, 1, 12, 0, 0, 0, 0, 0, 1)
        protected = workload.verify_report(raw)
        native = workload.verify_extra({"dynamic-sdk": fixture_tests.raw_report()}, protected)
        verified = {"status": "PASS", "kind": "DYNAMIC_SDK_CAPTURE_ORACLE_ONLY",
                    "native_execution_evidence": "NOT_VERIFIED_BY_THIS_RECHECK",
                    "production_authority": False, "report": protected, "native_reports": native}
        prepared = {"outputs": {"catalog/linux-process.elf": {"sha256": "bootstrap", "bytes": 6240},
                                 "catalog/offline-config.bin": {"sha256": "config", "bytes": 588}},
                    "native_inputs": {"manifest": "dynamic", "generation": 1},
                    "task_service_supply": {"vm_pages": 1024},
                    "workload_contract": {"expected_stdout_hex": ci.fixture.EXPECTED_STDOUT.hex()},
                    "genesis": {"image_sha256": "actual-seed", "file_blocks": 472}}
        result = {"kind": workload.run_kind, "status": "PASS", "guest_execution": True,
                  "timeout_seconds": 120,
                  "qemu_started": True, "production_acceptance": False, "control_plane": "off",
                  "feature": ci.FEATURE, "qemu_exit": 0, "kernel": {"sha256": "kernel", "bytes": 4096},
                  "qemu": {"sha256": "qemu", "bytes": 8192, "version": "pinned QEMU\n"},
                  "judge_sha256": "judge",
                  "report": deepcopy(protected), "native_reports": deepcopy(native),
                  "linux_package": prepared["outputs"]["catalog/linux-process.elf"],
                  "offline_config": prepared["outputs"]["catalog/offline-config.bin"],
                  **{key: deepcopy(prepared[key]) for key in
                     ("native_inputs", "task_service_supply", "workload_contract")},
                  "seed": deepcopy(prepared["genesis"]),
                  "transport": {"lost": 0, "corrupt": 0, "pending_bytes": 0}}
        return workload, prepared, verified, result

    def check(self, workload, prepared, verified, result):
        ci.check_run(result, verified, workload=workload, prepared=prepared,
                     kernel_sha="kernel", qemu_sha="qemu", judge_sha="judge")

    def test_channel_receipt_requires_its_actual_raw_judges_and_case(self):
        from tests.host import test_browser_runtime_bundle as browser_tests
        browser = browser_tests.fixture
        _, prepared, verified, result = self.data()
        workload = browser.EpollWorkload({})
        workload.rows = browser.assemble(browser_tests.objects(4), bytes([7]) * 32)[2]
        app, loader = (r["base"] + r["entry"] for r in workload.rows[:2])
        row = bytearray(browser.sdk.REPORT_BYTES)
        struct.pack_into("<13Q", row, 0, browser.sdk.REPORT_MAGIC, 1, 4, loader, loader, app, 1,
                         15, 15, 15, 100, 8, len(browser.STDOUT))
        row[256:256 + len(browser.STDOUT)] = browser.STDOUT
        captures = {
            "dynamic-sdk": bytes(row),
            "jit": struct.pack("<16Q", 0x4359584A49543131, 1, 2, 2, 1, 1, 2, 4, 4, 4, 2, 0, 10, 0, 0, 1),
            "runtime": struct.pack("<16Q", 0x43595852554E5431, 1, 4, 0, 1, 0, 5, 1, 1, 0, 0, 1, 0, 0, 1, 0),
            "ipc": struct.pack("<18Q", 0x4359584950433031, 3, 1, 2, 2, 3, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1),
            "epoll": struct.pack("<8Q", 0x43595845504F4C31, 1, 4, 2, 2, 0, 4, 0),
        }
        native = workload.verify_extra(captures, verified["report"])
        verified.update(kind="BROWSER_LIBRARIES_CAPTURE_ORACLE_ONLY", native_reports=native)
        result.update(kind=workload.run_kind, feature=workload.feature, native_reports=deepcopy(native))
        self.check(workload, prepared, verified, result)
        for name in native:
            bad_verified, bad_result = deepcopy(verified), deepcopy(result)
            del bad_verified["native_reports"][name]
            del bad_result["native_reports"][name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                self.check(workload, prepared, bad_verified, bad_result)
        for change in ({"feature": ci.FEATURE}, {"kind": ci.fixture.DynamicWorkload.run_kind},
                       {"workload_contract": {}}, {"judge_sha256": "sdk-only-judge"}):
            bad = deepcopy(result)
            bad.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(workload, prepared, verified, bad)
        wrong_oracle = {**verified, "kind": "DYNAMIC_SDK_CAPTURE_ORACLE_ONLY"}
        with self.assertRaises(ValueError):
            self.check(workload, prepared, wrong_oracle, result)

    def test_foreign_inputs_builds_and_incomplete_execution_cannot_pass(self):
        self.check(*self.data())
        changes = ({"kind": "NATIVE_QEMU_PROTECTED_LINUX_PROCESS"}, {"feature": "other"},
                   {"kind": "NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC"},
                   {"timeout_seconds": 360}, {"diagnostic_only": True},
                   {"guest_execution": False}, {"qemu_started": False}, {"qemu_exit": -15},
                   {"production_acceptance": True}, {"control_plane": "on"}, {"status": "FAIL"},
                   {"kernel": {"sha256": "old"}}, {"qemu": {"sha256": "stock"}},
                   {"judge_sha256": "other"}, {"native_inputs": {}}, {"seed": {"image_sha256": "other"}},
                   {"task_service_supply": {"vm_pages": 2048}}, {"workload_contract": {}},
                   {"linux_package": {"sha256": "another-bootstrap"}}, {"offline_config": {}},
                   {"report": {"status": "PASS", "state": 3}}, {"native_reports": {}},
                   {"transport": {"lost": 0, "corrupt": 0, "pending_bytes": 1}})
        for change in changes:
            data = self.data()
            data[-1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(*data)

    def test_recheck_is_not_execution_and_terminal_failure_cannot_be_erased(self):
        for change in ({"kind": "NATIVE_GUEST_PASS"}, {"native_execution_evidence": "PASS"},
                       {"production_authority": True}, {"status": "FAIL"}):
            data = self.data()
            data[2].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(*data)
        data = self.data()
        data[-1]["terminal_failure"] = {"marker": "SECURE_DEGRADED"}
        data[-1]["native_observations"] = {"dynamic-file-custody": {"authoritative": False, "pins": 0}}
        with self.assertRaisesRegex(ValueError, "terminal failure cannot pass"):
            self.check(*data)
        for field, value in (("browser_execution", "PASS"), ("production_acceptance", True)):
            data = self.data()
            data[2]["native_reports"]["dynamic-sdk"][field] = value
            data[-1]["native_reports"] = deepcopy(data[2]["native_reports"])
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(*data)


class DynamicExtendedIdentityTests(unittest.TestCase):
    def data(self):
        original = DynamicRunIdentityTests(methodName="runTest").data()[-1]
        result = deepcopy(original)
        original.update(status="FAIL", control_plane="UNVERIFIED", report={"state": 1})
        result.update(kind="NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC", timeout_seconds=360,
                      diagnostic_only=True, qualifies_for_standard_ci=False,
                      standard_timeout_seconds=120)
        result["kernel"]["path"] = "/different/diagnostic/kernel.elf"
        result["qemu"]["path"] = "/different/diagnostic/qemu"
        return original, result

    def test_current_binary_bytes_must_match_before_replay(self):
        original, _ = self.data()
        with tempfile.TemporaryDirectory() as temporary:
            paths = {name: Path(temporary) / name for name in ("kernel", "qemu")}
            for name, path in paths.items():
                path.write_bytes((name + "-standard-bytes").encode())
                original[name].update(ci.fixture.process_fixture.identity(path))
            ci.check_extended_inputs(original, **paths)
            for name, path in paths.items():
                saved = path.read_bytes()
                for changed in (b"!" + saved[1:], saved + b"!"):
                    with self.subTest(name=name, bytes=len(changed)):
                        path.write_bytes(changed)
                        with self.assertRaisesRegex(ValueError, name):
                            ci.check_extended_inputs(original, **paths)
                path.write_bytes(saved)
            wrong_size = deepcopy(original)
            wrong_size["kernel"]["bytes"] += 1
            with self.assertRaisesRegex(ValueError, "kernel"):
                ci.check_extended_inputs(wrong_size, **paths)

    def test_replay_keeps_exact_inputs_but_can_make_execution_progress(self):
        original, result = self.data()
        ci.check_extended_run(result, original)
        result["status"] = "FAIL"
        ci.check_extended_run(result, original)
        changes = ({"kernel": {"sha256": "other", "bytes": 4096}},
                   {"kernel": {"sha256": "kernel", "bytes": 4097}},
                   {"qemu": {"sha256": "other", "bytes": 8192, "version": "pinned QEMU\n"}},
                   {"qemu": {"sha256": "qemu", "bytes": 8193, "version": "pinned QEMU\n"}},
                   {"qemu": {"sha256": "qemu", "bytes": 8192, "version": "other"}},
                   {"linux_package": {"sha256": "other", "bytes": 6240}},
                   {"offline_config": {"sha256": "other", "bytes": 588}},
                   {"seed": {"image_sha256": "other", "file_blocks": 472}},
                   {"native_inputs": {"manifest": "different-runtime", "generation": 1}},
                   {"task_service_supply": {"vm_pages": 2048}},
                   {"workload_contract": {"expected_stdout_hex": "00"}},
                   {"feature": "other"}, {"judge_sha256": "other"})
        for change in changes:
            candidate = deepcopy(result)
            candidate.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.check_extended_run(candidate, original)
        for name in ("kernel", "qemu", "native_inputs", "seed", "task_service_supply"):
            missing_original, missing_result = deepcopy(original), deepcopy(result)
            del missing_original[name]
            del missing_result[name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                ci.check_extended_run(missing_result, missing_original)

    def test_replay_scope_and_original_standard_scope_are_required(self):
        original, result = self.data()
        changes = ({"kind": ci.fixture.DynamicWorkload.run_kind}, {"diagnostic_only": False},
                   {"qualifies_for_standard_ci": True}, {"standard_timeout_seconds": 360})
        changes += tuple({"timeout_seconds": value} for value in
                         (120, 359, 360.01, float("inf"), float("nan")))
        for change in changes:
            candidate = deepcopy(result)
            candidate.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.check_extended_run(candidate, original)
        for change in ({"kind": "NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC"},
                       {"status": "PASS"}, {"timeout_seconds": 360},
                       {"diagnostic_only": True}, {"feature": "other"}):
            candidate = deepcopy(original)
            candidate.update(change)
            with self.subTest(original=change), self.assertRaises(ValueError):
                ci.check_extended_run(result, candidate)


class DynamicFailureRetentionTests(unittest.TestCase):
    def test_failed_actual_launch_stays_executed_and_preserves_observations(self):
        captured = {"status": "FAIL", "guest_execution": True, "error": "startup refused",
                    "terminal_failure": {"marker": "SECURE_DEGRADED"},
                    "failure_startup_observations": {"block": {"authoritative": False, "part": 6}},
                    "native_observations": {"dynamic-file-custody": {"recorded": False}},
                    "native_observation_capture_errors": {"dynamic-sdk": "uninitialized"}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = SimpleNamespace(output=root / "output", target_dir=root / "target", expected_commit="a" * 40)

            def fail_with_capture():
                (args.output / "guest").mkdir()
                ci.build_ci.write_json(args.output / "guest/run.json", captured)
                raise ValueError("synthetic command failure")

            with patch.object(ci.build_ci, "git", side_effect=lambda *argv:
                              args.expected_commit if argv == ("rev-parse", "HEAD") else ""), \
                    patch.object(ci, "source_inputs", side_effect=fail_with_capture):
                report = ci.run(args)
            self.assertEqual(json.loads((args.output / "summary.json").read_text()), report)
        self.assertEqual(report["status"], "FAIL")
        self.assertTrue(report["guest_execution"])
        self.assertEqual(report["guest_result_status"], "FAIL")
        for name in ("terminal_failure", "failure_startup_observations", "native_observations",
                     "native_observation_capture_errors"):
            self.assertEqual(report[name], captured[name])
        self.assertEqual(report["browser_execution"], "NOT_RUN")
        self.assertFalse(report["formal_gate_status_changed"])

    def test_stale_checkout_and_existing_target_refuse_before_tools_or_guest(self):
        for stale, existing in ((True, False), (False, True)):
            with self.subTest(stale=stale, existing=existing), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                args = SimpleNamespace(output=root / "output", target_dir=root / "target", expected_commit="a" * 40)
                if existing:
                    args.target_dir.mkdir()
                with patch.object(ci.build_ci, "git", return_value="b" * 40 if stale else "a" * 40), \
                        patch.object(ci, "execute", side_effect=AssertionError("must not start tools")):
                    report = ci.run(args)
                self.assertEqual(report["status"], "FAIL")
                self.assertFalse(report["guest_execution"])
                self.assertEqual(report["commands"], [])

    @unittest.skipUnless(hasattr(os, "fork") and Path("/proc").exists(), "POSIX process-group probe")
    def test_timeout_stops_a_term_ignoring_descendant_before_return(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            marker = directory / "child.pid"
            script = ("import os,signal,sys,time\n"
                      "if os.fork() == 0:\n"
                      " signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                      " open(sys.argv[1],'w').write(str(os.getpid()))\n"
                      " time.sleep(60)\n"
                      "else:\n time.sleep(60)\n")
            with (directory / "stdout").open("wb") as stdout, (directory / "stderr").open("wb") as stderr:
                with self.assertRaises(subprocess.TimeoutExpired):
                    ci.execute([sys.executable, "-c", script, str(marker)], env=os.environ.copy(),
                               stdout=stdout, stderr=stderr, timeout=1)
            pid = int(marker.read_text())
            status = Path(f"/proc/{pid}/status")
            # An orphan may remain awaiting init's reap, but cannot run after
            # the owned command group has been killed.
            try:
                state = next(line for line in status.read_text().splitlines() if line.startswith("State:"))
            except (FileNotFoundError, ProcessLookupError):
                pass
            else:
                self.assertIn("Z", state)


if __name__ == "__main__":
    unittest.main()

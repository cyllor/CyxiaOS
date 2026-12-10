"""Evidence-linkage controls for the isolated native owner QEMU runner.

These synthetic records test rejection paths. They are never guest evidence.
The actual AArch64 executables and hardware-effect reports remain separate.
"""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci
import v0303_linux_process_fixture as original
from tests.host import test_native_owner_runtime_fixture as runtime_fixture_tests


def report_bytes(**changes):
    row = dict(zip(original.REPORT_FIELDS, (
        original.REPORT_MAGIC, 1, 4, 8, 1, 4, 1, 0, 0, 0, 0, 3), strict=True))
    row.update(changes)
    return struct.pack("<12Q", *(row[name] for name in original.REPORT_FIELDS))


def jit_bytes(**changes):
    row = dict(zip(ci.JIT_FIELDS, (
        ci.JIT_MAGIC, 1, 2, 2, 1, 0, 2, 3, 4, 4, 2, 0, 9, 0, 0, 1), strict=True))
    row.update(changes)
    return struct.pack("<16Q", *(row[name] for name in ci.JIT_FIELDS))


def jit_captures(**changes):
    return {"jit": jit_bytes(**changes), "jit-diagnostic": bytes(72)}


class NativeVerdictTests(unittest.TestCase):
    def setUp(self):
        self.workload = ci.NativeWorkload("jit")

    def test_original_linux_verdict_is_unchanged_and_not_used_for_jit(self):
        self.assertEqual(len(original.SUCCESS_SVCS), 27)
        self.assertEqual(original.ASSERTION_PHASES, 38)
        with self.assertRaisesRegex(ValueError, "progress"):
            original.verify_report(report_bytes())
        self.assertEqual(self.workload.verify_report(report_bytes())["status"], "PASS")

    def test_jit_needs_real_exit_and_physical_retirement(self):
        for change in ({"state": 3}, {"task_id": 0}, {"generation": 0},
                       {"exit_code": 125}, {"exit_code": 9}, {"vm_live_pages": 1},
                       {"reservations": 1}, {"syscalls": 27}, {"request_id": 20},
                       {"faults": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.workload.verify_report(report_bytes(**change))
        with self.assertRaises(ValueError):
            self.workload.verify_report(report_bytes()[:-1])

    def test_publication_ack_and_native_retirement_cannot_be_omitted(self):
        base = self.workload.verify_report(report_bytes())
        result = self.workload.verify_extra(jit_captures(), base)
        self.assertEqual(result["jit"]["content_generation"], 2)
        for change in ({"begin_completed": 1}, {"end_completed": 1}, {"registered": 0},
                       {"cache_clean_pages": 0}, {"pte_breaks": 0},
                       {"execution_seen_mask": 0}, {"execution_seen_mask": 16},
                       {"last_publication_ack_mask": 0}, {"last_publication_ack_mask": 5},
                       {"pending_request": 9}, {"content_generation": 1},
                       {"last_completed_request": 8}, {"live_explicit_refs": 1},
                       {"retained_retire_request": 8}, {"vm_physically_retired": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.workload.verify_extra(jit_captures(**change), base)
        for captures in ({}, {"jit": jit_bytes()}, {**jit_captures(), "jit": jit_bytes()[:-8]},
                         {**jit_captures(), "extra": b""}):
            with self.subTest(keys=list(captures)), self.assertRaises(ValueError):
                self.workload.verify_extra(captures, base)

    def test_compiled_contract_requires_actual_fixed_instruction_sequence(self):
        words = []
        for phase in range(1, 18):
            words.append(0xD2800013 | phase << 5)
        for call in ci.JIT_SVCS:
            words.extend((0xD2800008 | call << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = self.workload.instruction_contract(code)
        self.assertEqual(contract["compiled_success_svc_numbers"], list(ci.JIT_SVCS))
        self.assertEqual(contract["compiled_success_sha256"], sha256(code).hexdigest())
        with self.assertRaisesRegex(ValueError, "syscall sequence"):
            self.workload.instruction_contract(code[:-8])
        changed = list(words)
        changed[0] = 0xD2800013 | 99 << 5
        with self.assertRaisesRegex(ValueError, "assertion phase"):
            self.workload.instruction_contract(struct.pack("<" + "I" * len(changed), *changed))
        changed = list(words)
        changed[-2] = 0xD503201F
        with self.assertRaisesRegex(ValueError, "MOVZ x8"):
            self.workload.instruction_contract(struct.pack("<" + "I" * len(changed), *changed))


class NativeRunIdentityTests(unittest.TestCase):
    def data(self):
        workload = ci.NativeWorkload("jit")
        protected = workload.verify_report(report_bytes())
        native = workload.verify_extra(jit_captures(), protected)
        prepared = {"outputs": {
            "catalog/linux-process.elf": {"sha256": "linux", "bytes": 1},
            "catalog/offline-config.bin": {"sha256": "config", "bytes": 2}},
            "workload_contract": {"case": "jit"}, "native_inputs": {"manifest_sha256": "manifest"}}
        result = {"kind": workload.run_kind, "status": "PASS", "guest_execution": True,
                  "qemu_started": True, "production_acceptance": False, "control_plane": "off",
                  "feature": ci.FEATURE, "qemu_exit": 0, "kernel": {"sha256": "kernel"},
                  "qemu": {"sha256": "qemu"}, "judge_sha256": "judge", "report": protected,
                  "native_reports": native,
                  "linux_package": prepared["outputs"]["catalog/linux-process.elf"],
                  "offline_config": prepared["outputs"]["catalog/offline-config.bin"],
                  "workload_contract": deepcopy(prepared["workload_contract"]),
                  "native_inputs": deepcopy(prepared["native_inputs"]),
                  "transport": {"lost": 0, "corrupt": 0, "pending_bytes": 0}}
        return workload, prepared, protected, native, result

    def check(self, workload, prepared, protected, native, result):
        ci.check_run(result, protected, native, workload=workload, kernel_sha="kernel",
                     qemu_sha="qemu", judge_sha="judge", prepared=prepared)

    def test_exact_native_case_and_raw_reports_are_required(self):
        self.check(*self.data())
        for changes in ({"kind": "NATIVE_QEMU_PROTECTED_LINUX_PROCESS"},
                        {"feature": original.FEATURE}, {"guest_execution": False},
                        {"production_acceptance": True}, {"control_plane": "on"},
                        {"qemu_exit": -15}, {"native_reports": {}},
                        {"kernel": {"sha256": "old"}}, {"judge_sha256": "other"},
                        {"native_inputs": {"manifest_sha256": "other"}},
                        {"workload_contract": {"case": "runtime-fork"}},
                        {"transport": {"lost": 0, "corrupt": 0, "pending_bytes": 1}}):
            args = list(self.data())
            args[-1].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check(*args)


class NativeRuntimeVerdictTests(unittest.TestCase):
    def data(self, case):
        threaded = case == "runtime-thread"
        workload = ci.NativeWorkload(case)
        protected = workload.verify_report(report_bytes(syscalls=1, request_id=int(threaded), faults=0))
        values = (ci.RUNTIME_MAGIC, 1, 4, int(not threaded), int(threaded), int(threaded),
                  1, int(threaded), int(threaded), int(not threaded), int(not threaded),
                  1, 0, 0, int(threaded), 0)
        row = dict(zip(ci.RUNTIME_FIELDS, values, strict=True))
        return workload, protected, row

    def encode(self, row):
        return struct.pack("<16Q", *(row[name] for name in ci.RUNTIME_FIELDS))

    def test_runtime_requires_real_child_entry_and_complete_resource_retirement(self):
        for case in ("runtime-fork", "runtime-thread"):
            workload, protected, row = self.data(case)
            workload.verify_extra({"runtime": self.encode(row)}, protected)
            for changes in ({"state": 1}, {"child_entries": 0}, {"retired_children": 0},
                            {"live_ofd_refs": 1}, {"pending_waits": 1}, {"identity_rejects": 1}):
                with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                    workload.verify_extra({"runtime": self.encode({**row, **changes})}, protected)

    def test_fork_and_thread_have_independent_execution_oracles(self):
        for case, changes in (
                ("runtime-fork", {"launches": 0}), ("runtime-fork", {"bytes_read": 0}),
                ("runtime-fork", {"bytes_written": 0}), ("runtime-fork", {"clones": 1}),
                ("runtime-thread", {"clones": 0}), ("runtime-thread", {"execs": 0}),
                ("runtime-thread", {"futex_waits": 0}), ("runtime-thread", {"futex_woken": 0}),
                ("runtime-thread", {"clear_tid_stores": 0})):
            workload, protected, row = self.data(case)
            with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                workload.verify_extra({"runtime": self.encode({**row, **changes})}, protected)


class NativeJitDiagnosticTests(unittest.TestCase):
    def diagnostic(self, **changes):
        row = {"magic": 0x4359584A44473131, "request_id": 3, "session_id": 1,
               "wire_command": 4, "stage": 8, "native_errno": -13,
               "started_ns": 90, "finished_ns": 100, "deadline_ns": 120}
        row.update(changes)
        return struct.pack("<5Qq3Q", *(row[name] for name in (
            "magic", "request_id", "session_id", "wire_command", "stage", "native_errno",
            "started_ns", "finished_ns", "deadline_ns")))

    def test_actual_binary_fields_and_signed_errno_are_observation_only(self):
        result = ci.decode_jit_diagnostic(self.diagnostic())
        self.assertTrue(result["recorded"])
        self.assertFalse(result["authoritative"])
        self.assertEqual(result["native_errno"], -13)
        self.assertEqual(result["request_id"], 3)
        self.assertEqual(result["wire_command"], 4)
        self.assertEqual(result["stage"], 8)
        self.assertEqual(result["elapsed_ns"], 10)
        self.assertFalse(result["counter_regressed"])

    def test_unrecorded_slot_and_counter_regression_are_not_success_claims(self):
        empty = ci.decode_jit_diagnostic(bytes(72))
        self.assertFalse(empty["recorded"])
        self.assertFalse(empty["authoritative"])
        regression = ci.decode_jit_diagnostic(self.diagnostic(finished_ns=80))
        self.assertTrue(regression["counter_regressed"])
        self.assertEqual(regression["elapsed_ns"], -10)

    def test_unknown_or_truncated_diagnostic_is_rejected_by_decoder(self):
        for raw in (bytes(71), bytes(73), self.diagnostic(magic=1)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                ci.decode_jit_diagnostic(raw)

    def test_retained_again_or_malformed_observation_does_not_override_oracle(self):
        workload = ci.NativeWorkload("jit")
        protected = workload.verify_report(report_bytes())
        for raw in (bytes(72), self.diagnostic(), self.diagnostic(magic=1)):
            captures = {"jit": jit_bytes(), "jit-diagnostic": raw}
            result = workload.verify_extra(captures, protected)
            self.assertEqual(result["jit"]["status"], "PASS")
            observation = workload.observations(captures)["jit_last_error"]
            self.assertFalse(observation["authoritative"])
        observation = workload.observations({"jit-diagnostic": self.diagnostic(magic=1)})
        self.assertIn("decode_error", observation["jit_last_error"])


class NativeInputBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workload = ci.NativeWorkload("jit")
        self.catalog = runtime_fixture_tests.NativeOwnerRuntimeFixtureTests().catalog(self.temporary.name)
        native = self.workload.prepare_catalog(self.catalog)
        sources = (ROOT / "tools/v0303_linux_process_fixture.py", self.workload.source,
                   ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs",
                   ROOT / "crates/kernel-core/src/security/network/tls_deadline.rs",
                   ROOT / "tools/v020_task_vm_fixture.py", ROOT / "tools/fixtures/v020-task-vm.S",
                   *self.workload.extra_sources)
        self.prepared = {"feature": ci.FEATURE, "production_authority": False,
                         "guest_execution": False, "native_inputs": native,
                         "source_sha256": {str(path.relative_to(ROOT)): ci.build_ci.digest(path)
                                           for path in sources},
                         "outputs": {"catalog/" + path.name: original.identity(path)
                                     for path in self.catalog.iterdir()}}
        self.kernel = b"synthetic container for byte linkage only" + b"".join(
            path.read_bytes() for path in sorted(self.catalog.iterdir()))

    def test_current_profile_source_and_manifest_signature_are_all_bound(self):
        self.workload.validate_inputs(self.catalog, self.prepared, self.kernel)
        for key, value in (("manifest_sha256", "other"), ("generation", 2),
                           ("initial_role", "zygote"), ("production_authority", True)):
            changed = deepcopy(self.prepared)
            changed["native_inputs"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "receipt"):
                self.workload.validate_inputs(self.catalog, changed, self.kernel)
        changed = deepcopy(self.prepared)
        changed["source_sha256"][str(self.workload.source.relative_to(ROOT))] = "other"
        with self.assertRaisesRegex(ValueError, "source changed"):
            self.workload.validate_inputs(self.catalog, changed, self.kernel)

    def test_raw_signature_and_manifest_cannot_be_replaced_by_updated_receipts(self):
        for name in ("native-owner-runtime.bin", "native-owner-runtime.sig"):
            path = self.catalog / name
            before = path.read_bytes()
            try:
                changed_bytes = before + b"\x00" if name.endswith(".bin") else before[:-1] + bytes([before[-1] ^ 1])
                path.write_bytes(changed_bytes)
                changed = deepcopy(self.prepared)
                changed["outputs"]["catalog/" + name] = original.identity(path)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.workload.validate_inputs(self.catalog, changed, self.kernel)
            finally:
                path.write_bytes(before)
        with self.assertRaisesRegex(ValueError, "does not embed"):
            self.workload.validate_inputs(self.catalog, self.prepared, b"different kernel")

    def test_old_linux_feature_is_insufficient_for_the_native_executor(self):
        old = set(ci.build_ci.REQUIRED_FEATURES)
        with patch.object(ci.build_ci, "checked_build", return_value={"features": sorted(old)}):
            with self.assertRaisesRegex(ValueError, "native owner feature"):
                ci.checked_build(Path("cargo.jsonl"), Path("target"), signed=True)
        with patch.object(ci.build_ci, "checked_build", return_value={"features": sorted(old | {ci.FEATURE})}):
            self.assertIn(ci.FEATURE, ci.checked_build(Path("cargo.jsonl"), Path("target"), signed=True)["features"])
        self.assertEqual(set(ci.build_ci.REQUIRED_FEATURES), old)


if __name__ == "__main__":
    unittest.main()

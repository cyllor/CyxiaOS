"""Evidence-linkage controls for the isolated native owner QEMU runner.

These synthetic records test rejection paths. They are never guest evidence.
The actual AArch64 executables and hardware-effect reports remain separate.
"""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
from types import SimpleNamespace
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


class NativeApplicationObservationTests(unittest.TestCase):
    def reports(self):
        import native_application_observation as application
        native = [0] * 80
        native[:10] = [2, application.MAGIC, 1, 7, 42, 7, 100, 101, 1, 4]
        native[21:25] = [1, 1, 0, 0]
        native[33:37] = [application.UNKNOWN] * 4
        native[40:76] = [application.UNKNOWN] * 36
        native[-1] = 2
        cpu = [0] * 24
        cpu[:9] = [2, application.MAGIC, 1, 42, 7, 110, 105, 1, 1]
        cpu[-1] = 2
        return {"application-observation": struct.pack("<160Q", *(native * 2)),
                "application-cpu-observation": struct.pack("<24Q", *cpu)}

    def fixtures(self):
        import native_owner_ipc_fixture as ipc
        import native_owner_epoll_fixture as epoll
        from tests.host import test_native_owner_arena_fixture as arena
        work = ci.NativeWorkload("jit")
        yield work, work.verify_report(report_bytes()), jit_captures(), {"jit": jit_bytes(end_completed=0)}
        for work in (ci.workload_for("runtime-arena"), ipc.IpcWorkload(), ci.workload_for("runtime-epoll")):
            captures = {"arena": arena.capture(), "runtime": arena.runtime()}
            if "ipc" in work.extra_reports:
                captures["ipc"] = struct.pack(f"<{len(ipc.FIELDS)}Q", *ipc.EXPECTED)
            if "epoll" in work.extra_reports:
                captures["epoll"] = struct.pack("<8Q", epoll.EPOLL_MAGIC, 1,
                    epoll.EPOLL_CALLS, 0, 0, 1, epoll.EPOLL_CALLS, 1)
            yield work, work.verify_report(arena.protected()), captures, {"runtime": arena.runtime(live_ofd_refs=1)}

    def test_every_native_source_closure_captures_both_optional_owner_views(self):
        import native_owner_ipc_fixture as ipc
        import native_application_observation as application
        reports = {"application-observation": ("V0303_NATIVE_APPLICATION_OBSERVATION", application.APPLICATION_BYTES),
                   "application-cpu-observation": ("V0303_NATIVE_APPLICATION_CPU_OBSERVATION", application.CPU_BYTES)}
        for work in (*map(ci.workload_for, ci.CASES), ipc.IpcWorkload()):
            with self.subTest(case=work.case):
                self.assertIn(ROOT / "tools/native_application_observation.py", work.extra_sources)
                for name, location in reports.items():
                    self.assertEqual(work.extra_reports[name], location)
                    self.assertIn(name, work.optional_observation_reports)

    def test_missing_or_torn_application_views_never_change_original_verdict(self):
        reports = self.reports()
        torn = {name: struct.pack("<Q", 3) + raw[8:] for name, raw in reports.items()}
        variants = ({}, {name: b"bad" for name in reports},
                    {name: bytes(len(raw)) for name, raw in reports.items()}, reports, torn)
        for work, protected, captures, rejected in self.fixtures():
            expected = work.verify_extra(captures, protected)
            for optional in variants:
                with self.subTest(case=work.case, lengths={k: len(v) for k, v in optional.items()}):
                    supplied = {**captures, **optional}
                    self.assertEqual(work.verify_extra(supplied, protected), expected)
                    observed = work.observations(supplied)
                    for name in reports:
                        self.assertFalse(observed[name]["authoritative"])
                    with self.assertRaises(ValueError):
                        work.verify_extra({**supplied, **rejected}, protected)
                    with self.assertRaises(ValueError):
                        work.verify_extra(supplied, {**protected, "status": "FAIL"})
            decoded = work.observations(reports)
            self.assertEqual(decoded["application-observation"]["observation"]["first"]["group"],
                             {"id": 42, "generation": 7})
            self.assertFalse(decoded["application-observation"]["observation"]["formal_verdict"])
            self.assertEqual(decoded["application-cpu-observation"]["observation"]["sampled_ns"], 110)
            for name in reports:
                self.assertIn("decode_error", work.observations(torn)[name])

    def test_missing_application_files_remain_optional_at_capture_readback(self):
        for work, protected, captures, _ in self.fixtures():
            with self.subTest(case=work.case), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                for name, raw in captures.items():
                    (path / ("native-" + name + ".bin")).write_bytes(raw)
                loaded = work.read_extra_captures(path)
                self.assertEqual(work.verify_extra(loaded, protected), work.verify_extra(captures, protected))
                for name, raw in self.reports().items():
                    (path / ("native-" + name + ".bin")).write_bytes(raw)
                observed = work.observations(work.read_extra_captures(path))
                self.assertEqual(observed["application-cpu-observation"]["observation"]["group"]["id"], 42)
                (path / ("native-" + next(iter(captures)) + ".bin")).unlink()
                with self.assertRaises(FileNotFoundError):
                    work.read_extra_captures(path)


class NativeRunIdentityTests(unittest.TestCase):
    def data(self):
        workload = ci.NativeWorkload("jit")
        protected = workload.verify_report(report_bytes())
        native = workload.verify_extra(jit_captures(), protected)
        prepared = {"outputs": {
            "catalog/linux-process.elf": {"sha256": "linux", "bytes": 1},
            "catalog/offline-config.bin": {"sha256": "config", "bytes": 2}},
            "workload_contract": {"case": "jit"}, "native_inputs": {"manifest_sha256": "manifest"},
            "task_service_supply": {"case": "jit", "owned_pages": 1, "vm_pages": 4,
                                    "grant_sha256": "grant", "signature_sha256": "signature"}}
        result = {"kind": workload.run_kind, "status": "PASS", "guest_execution": True,
                  "qemu_started": True, "production_acceptance": False, "control_plane": "off",
                  "feature": ci.FEATURE, "qemu_exit": 0, "kernel": {"sha256": "kernel"},
                  "qemu": {"sha256": "qemu"}, "judge_sha256": "judge", "report": protected,
                  "native_reports": native,
                  "linux_package": prepared["outputs"]["catalog/linux-process.elf"],
                  "offline_config": prepared["outputs"]["catalog/offline-config.bin"],
                  "workload_contract": deepcopy(prepared["workload_contract"]),
                  "native_inputs": deepcopy(prepared["native_inputs"]),
                  "task_service_supply": deepcopy(prepared["task_service_supply"]),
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
                        {"task_service_supply": {"case": "jit", "vm_pages": 10}},
                        {"task_service_supply": None},
                        {"workload_contract": {"case": "runtime-fork"}},
                        {"transport": {"lost": 0, "corrupt": 0, "pending_bytes": 1}}):
            args = list(self.data())
            args[-1].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check(*args)

    def test_terminal_failure_cannot_be_reclassified_by_valid_reports_or_stop_acks(self):
        args = list(self.data())
        args[-1].update(terminal_failure={"marker": "PANIC_STOP", "phase": "final_capture"},
                        terminal_observations={"stop": {"authoritative": False, "confirmed_mask": 15}})
        with self.assertRaisesRegex(ValueError, "terminal failure cannot pass"):
            self.check(*args)


class NativeTerminalSummaryTests(unittest.TestCase):
    def test_parallel_summary_keeps_last_parent_debit_separate_from_the_child(self):
        # The child failed first in job 150893535848. The final parent debit
        # is a later sample and must not replace the child's charge.
        raw = struct.pack("<32Q", ci.CHILD_FAILURE_MAGIC, 1, 2, 1, 3, 288, 1,
            44_897_237_616, 125, 0x7b2201480, 0x56000000, 0, 220, 18, 9,
            33053229120, 0, 1, 2_000_000, 3_871_477, 44_897_237_616,
            2, 5, 0, 1, 44_856_671_280, 448, 2, 0, 0, 0, 2)
        child = ci.decode_child_failure_diagnostic(raw)
        parent = {"reserved_ns": 1_937_396, "actual_ns": 1_981_952,
                  "finished_ns": 48_073_040_416, "settled": 2}
        captured = {"status": "FAIL", "guest_execution": True,
                    "diagnostic": {**parent, "vm_stage": 2, "vm_result": 1},
                    "native_observations": {"child_failure": child},
                    "error": "native EL0 assertion or conservative close: 125"}
        report = self.failure_summary("runtime-parallel", captured)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["guest_error"], captured["error"])
        self.assertEqual(report["native_observations"]["child_failure"], child)
        self.assertIn("last_parent_dispatch", report)
        self.assertFalse(report["last_parent_dispatch"]["authoritative"])
        self.assertEqual(report["last_parent_dispatch"]["raw_fields"], parent)
        self.assertEqual(child["d01"]["excess_cpu_ns"], 1_871_477)
        self.assertEqual(child["d01"]["elapsed_wall_ns"], 40_566_336)
        self.assertNotIn("last_parent_dispatch", self.failure_summary("jit", captured))

    def test_failure_receipt_preserves_terminal_observations_and_capture_errors(self):
        # The early failure injects a synthetic receipt to exercise the real
        # finally block without building or executing a kernel.
        captured = {"status": "FAIL", "guest_execution": True, "error": "guest reported PANIC_STOP",
            "terminal_failure": {"marker": "PANIC_STOP", "phase": "final_capture",
                                 "validated_uart_frame": False},
            "terminal_report_locations": {"cpu_2": {"pa": 0x40602190, "size": 56, "cpu": 2}},
            "terminal_observations": {"cpu_2": {"authoritative": False, "state": 2,
                                               "elr": 0x4020123C, "esr": 0x96000046}},
            "terminal_observation_capture_errors": {"stop": "incomplete terminal stop evidence"},
            "terminal_raw_evidence": {"cpu_2": {"file": "terminal-cpu-2.bin", "bytes": 56,
                                                "sha256": "synthetic"}},
            "terminal_failure_snapshot_error": "protected report capture unavailable",
            "terminal_stack_bounds": {"cpu_2": {"cpu": 2, "va": 0xFFFF000040600000,
                                                "pa": 0x40600000, "size": 65536}},
            "terminal_stack_samples": {"cpu_2": {"authoritative": False, "bytes": 16,
                "file": "terminal-stack-cpu-2.bin", "sha256": "synthetic",
                "interpretation": "RAW_STACK_BYTES_NOT_A_BACKTRACE", "complete": True}},
            "terminal_stack_capture_errors": {"cpu_3": "software stop SP outside normal stack"}}
        report = self.failure_summary("jit", captured)
        for name, value in captured.items():
            if name.startswith("terminal_"):
                self.assertEqual(report[name], value)
        self.assertEqual(report["guest_error"], captured["error"])
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["guest_result_status"], "FAIL")
        self.assertTrue(report["guest_execution"])
        self.assertEqual(report["browser_execution"], "NOT_RUN")
        self.assertFalse(report["native_ready"])
        self.assertFalse(report["formal_gate_status_changed"])

    def failure_summary(self, case, captured):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(case=case, target_sdk=None, cxx_sources=None,
                output=root / "output", target_dir=root / "target", expected_commit="a" * 40)

            def fail_with_receipt():
                guest = args.output / "guest"
                guest.mkdir()
                ci.build_ci.write_json(guest / "run.json", captured)
                raise ValueError("synthetic guest failure")

            with patch.object(ci.build_ci, "git", side_effect=lambda *argv:
                    args.expected_commit if argv == ("rev-parse", "HEAD") else ""), \
                    patch.object(ci, "source_inputs", side_effect=fail_with_receipt):
                report = ci.run(args)
            self.assertEqual(json.loads((args.output / "summary.json").read_text()), report)
        return report


class NativeRuntimeVerdictTests(unittest.TestCase):
    def data(self, case):
        threaded = case == "runtime-thread"
        workload = ci.NativeWorkload(case)
        protected = workload.verify_report(report_bytes(syscalls=workload.base_syscalls,
            request_id=workload.base_request, faults=workload.minimum_faults))
        values = (ci.RUNTIME_MAGIC, 1, 4, int(not threaded), int(threaded), int(threaded),
                  1, int(threaded), int(threaded), int(not threaded), int(not threaded),
                  1, 0, 0, int(threaded), 0)
        row = dict(zip(ci.RUNTIME_FIELDS, values, strict=True))
        return workload, protected, row

    def encode(self, row):
        return struct.pack("<16Q", *(row[name] for name in ci.RUNTIME_FIELDS))

    def captures(self, case, row, **parallel_changes):
        captures = {"runtime": self.encode(row)}
        if case == "runtime-fork-vm":
            parallel = dict(zip(ci.PARALLEL_FIELDS, (
                ci.PARALLEL_MAGIC, 1, 12, 1, 0, 12, 0, 0, 0, 0, 0, 0), strict=True))
            parallel.update(parallel_changes)
            captures["parallel"] = struct.pack("<12Q", *(parallel[name] for name in ci.PARALLEL_FIELDS))
        return captures

    def test_runtime_requires_real_child_entry_and_complete_resource_retirement(self):
        for case in ("runtime-fork", "runtime-fork-vm", "runtime-thread"):
            workload, protected, row = self.data(case)
            workload.verify_extra(self.captures(case, row), protected)
            for changes in ({"state": 1}, {"child_entries": 0}, {"retired_children": 0},
                            {"live_ofd_refs": 1}, {"pending_waits": 1}, {"identity_rejects": 1}):
                with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                    workload.verify_extra(self.captures(case, {**row, **changes}), protected)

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

    def test_linux_fork_and_vfork_bind_exact_rights_and_retirement(self):
        for case, mask, execs in (("runtime-linux-fork", 1, 0), ("runtime-vfork", 2, 0),
                                  ("runtime-vfork-exec", 2, 1)):
            workload, protected, row = self.data(case)
            self.assertEqual(workload.profile["linux_derivations"], mask)
            self.assertEqual(workload.profile["allowed_child_roles"], 0)
            row.update(execs=execs)
            workload.verify_extra(self.captures(case, row), protected)
            for changes in ({"launches": 0}, {"execs": 1 - execs}, {"clones": 1},
                            {"retired_children": 0}, {"child_entries": 0}, {"live_ofd_refs": 1},
                            {"pending_waits": 1}, {"bytes_read": 0}, {"bytes_written": 0}):
                with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                    workload.verify_extra(self.captures(case, {**row, **changes}), protected)

    def test_dynamic_fork_requires_its_own_memory_effects_and_cannot_reuse_static_receipt(self):
        workload, protected, row = self.data("runtime-fork-vm")
        self.assertEqual(workload.feature, "v0303-native-fork-vm-trial")
        for change in ({"syscalls": 1}, {"request_id": 0}, {"faults": 2},
                       {"vm_live_pages": 1}, {"reservations": 3}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                workload.verify_report(report_bytes(**{"syscalls": 3, "request_id": 2, "faults": 3, **change}))
        words = [0xD2800013 | phase << 5 for phase in range(1, 15)]
        for call in ci.FORK_VM_SVCS:
            words.extend((0xD2800008 | call << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = workload.instruction_contract(code)
        self.assertEqual(contract["fork_memory"], "EAGER_PRIVATE_ANONYMOUS_INDEPENDENT_ROOT")
        self.assertEqual(contract["inherited_vm_pages"], 3)
        self.assertIs(contract["copy_on_write"], False)
        with self.assertRaisesRegex(ValueError, "syscall sequence"):
            ci.NativeWorkload("runtime-fork").instruction_contract(code)

    def test_dynamic_fork_requires_both_actual_cpu_returns_without_claiming_overlap(self):
        workload, protected, row = self.data("runtime-fork-vm")
        result = workload.verify_extra(self.captures(workload.case, row), protected)
        self.assertEqual(result["parallel"]["entered_cpu_mask"], 12)
        self.assertEqual(result["parallel"]["overlaps"], 0)
        for change in ({"magic": 0}, {"version": 2}, {"entered_cpu_mask": 4},
                       {"entered_cpu_mask": 8}, {"returned_cpu_mask": 4},
                       {"returned_cpu_mask": 8}, {"max_contexts": 0},
                       {"max_contexts": 3}, {"outstanding_after_retirement": 1},
                       *({f"reserved_{index}": 1} for index in range(4))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                workload.verify_extra(self.captures(workload.case, row, **change), protected)
        captures = self.captures(workload.case, row)
        for changed in ({"runtime": captures["runtime"]},
                        {**captures, "parallel": captures["parallel"][:-8]}):
            with self.subTest(keys=changed.keys()), self.assertRaises(ValueError):
                workload.verify_extra(changed, protected)


class NativeContinuationVerdictTests(unittest.TestCase):
    def data(self):
        workload = ci.NativeWorkload("runtime-continuation")
        protected = workload.verify_report(report_bytes(syscalls=1, request_id=2, faults=0))
        runtime = dict(zip(ci.RUNTIME_FIELDS, (
            ci.RUNTIME_MAGIC, 1, 4, 0, 2, 0, 2, 0, 0, 1, 1, 2, 0, 0, 2, 0), strict=True))
        continuation = dict(zip(ci.CONTINUATION_FIELDS, (
            ci.CONTINUATION_MAGIC, 1, 1, 1, 0, 1, 0, 3), strict=True))
        return workload, protected, runtime, continuation

    def captures(self, runtime, continuation):
        return {"runtime": struct.pack("<16Q", *(runtime[name] for name in ci.RUNTIME_FIELDS)),
                "continuation": struct.pack("<8Q", *(continuation[name] for name in ci.CONTINUATION_FIELDS))}

    def test_success_requires_actual_block_and_exact_retirement(self):
        workload, protected, runtime, continuation = self.data()
        self.assertEqual(workload.verify_extra(self.captures(runtime, continuation), protected)
                         ["continuation"]["status"], "PASS")
        for field in ci.CONTINUATION_FIELDS:
            changed = dict(continuation)
            changed[field] = 0 if changed[field] else 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                workload.verify_extra(self.captures(runtime, changed), protected)
        for changes in ({"clones": 1}, {"retired_children": 1}, {"clear_tid_stores": 1},
                        {"execs": 1}, {"bytes_read": 0}, {"bytes_written": 0},
                        {"live_ofd_refs": 1}, {"pending_waits": 1}, {"identity_rejects": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                workload.verify_extra(self.captures({**runtime, **changes}, continuation), protected)
        for changes in ({"syscalls": 2}, {"request_id": 1}, {"faults": 1}, {"exit_code": 15}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                workload.verify_report(report_bytes(**{**dict(syscalls=1, request_id=2, faults=0), **changes}))

    def test_missing_extra_or_truncated_capture_cannot_pass(self):
        workload, protected, runtime, continuation = self.data()
        captures = self.captures(runtime, continuation)
        for changed in ({"runtime": captures["runtime"]},
                        {**captures, "continuation": captures["continuation"][:-8]},
                        {**captures, "extra": b""}):
            with self.subTest(keys=list(changed)), self.assertRaises(ValueError):
                workload.verify_extra(changed, protected)

    def test_success_graph_is_separate_from_prior_single_child_case(self):
        workload = ci.NativeWorkload("runtime-continuation")
        words = [0xD2800013 | phase << 5 for phase in range(1, 16)]
        for call in ci.CONTINUATION_SVCS:
            words.extend((0xD2800008 | call << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = workload.instruction_contract(code)
        self.assertEqual(contract["expected_clones"], 2)
        self.assertEqual(contract["expected_execs"], 0)
        self.assertEqual(contract["thread_slot_reuses"], 1)
        self.assertEqual(contract["completed_pipe_operations"], 3)
        with self.assertRaisesRegex(ValueError, "syscall sequence"):
            ci.NativeWorkload("runtime-thread").instruction_contract(code)


class NativeProviderVerdictTests(unittest.TestCase):
    case = "provider"
    execution_model = 2

    def data(self):
        workload = ci.NativeWorkload(self.case)
        protected = workload.verify_report(report_bytes(syscalls=1, request_id=2))
        runtime = dict(zip(ci.RUNTIME_FIELDS, (
            ci.RUNTIME_MAGIC, 1, 4, 0, 1, 1, 2, 0, 0, 0, 0, 1, 0, 0, 1, 0), strict=True))
        return workload, protected, runtime

    def captures(self, runtime, **jit):
        return {"runtime": struct.pack("<16Q", *(runtime[name] for name in ci.RUNTIME_FIELDS)),
                **jit_captures(**{"last_completed_request": 10, **jit})}

    def test_provider_requires_combined_clone_exec_and_real_jit_retirement(self):
        workload, protected, runtime = self.data()
        self.assertEqual(workload.profile["execution_model"], self.execution_model)
        self.assertEqual(workload.profile["max_processes"], 1)
        self.assertEqual(workload.profile["max_threads_per_process"], 2)
        for waits in (0, 1):
            changed = {**runtime, "futex_waits": waits, "futex_woken": waits}
            result = workload.verify_extra(self.captures(changed), protected)
            self.assertEqual(set(result), {"runtime", "jit"})
            self.assertEqual(result["jit"]["last_completed_request"], 10)
        for changes in ({"launches": 1}, {"clones": 0}, {"execs": 0}, {"child_entries": 1},
                        {"clear_tid_stores": 0}, {"retired_children": 0},
                        {"bytes_read": 1}, {"bytes_written": 1}, {"identity_rejects": 1},
                        {"live_ofd_refs": 1}, {"pending_waits": 1},
                        {"futex_waits": 1}, {"futex_woken": 1},
                        {"futex_waits": 2, "futex_woken": 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                workload.verify_extra(self.captures({**runtime, **changes}), protected)
        for changes in ({"last_completed_request": 9}, {"begin_completed": 1},
                        {"end_completed": 1}, {"registered": 0}, {"pte_breaks": 2},
                        {"last_publication_ack_mask": 0}, {"vm_physically_retired": 0},
                        {"pending_request": 10}, {"live_explicit_refs": 1}):
            with self.subTest(jit_changes=changes), self.assertRaises(ValueError):
                workload.verify_extra(self.captures(runtime, **changes), protected)
        for changes in ({"syscalls": 2}, {"request_id": 1}, {"faults": 0}, {"exit_code": 17}):
            with self.subTest(protected_changes=changes), self.assertRaises(ValueError):
                workload.verify_report(report_bytes(**{**dict(syscalls=1, request_id=2), **changes}))

    def test_jit_only_or_runtime_only_reports_do_not_qualify_provider(self):
        workload, protected, runtime = self.data()
        captures = self.captures(runtime)
        for omitted in captures:
            with self.subTest(omitted=omitted), self.assertRaises(ValueError):
                workload.verify_extra({name: raw for name, raw in captures.items() if name != omitted}, protected)


class NativeProviderPreparationTests(unittest.TestCase):
    case = "provider"
    execution_model = 2

    def test_dependencies_are_explicit_and_survive_sanitized_environment(self):
        with patch.dict(ci.os.environ, {"CYXIA_NATIVE_TARGET_SDK": "ambient-sdk",
                                       "CYXIA_NATIVE_CXX_SOURCES": "ambient-cxx"}, clear=True):
            with self.assertRaisesRegex(ValueError, "explicit"):
                ci.NativeWorkload(self.case).preparation_arguments()
        sdk, sources = ROOT / "synthetic-sdk", ROOT / "synthetic-cxx"
        workload = ci.NativeWorkload(self.case, target_sdk=sdk, cxx_sources=sources)
        with patch.dict(ci.os.environ, {}, clear=True):
            self.assertEqual(workload.preparation_arguments(),
                             ["--target-sdk", sdk, "--cxx-sources", sources])
        self.assertTrue(set(ci.provider_input.INPUTS) <= set(workload.extra_sources))
        self.assertTrue(set(ci.provider_input.HEADERS) <= set(workload.extra_sources))
        self.assertEqual(ci.NativeWorkload("runtime-continuation").preparation_arguments(), [])

    def test_compiler_receipt_is_rederived_from_bytes_and_current_source_closure(self):
        sdk, sources = ROOT / "synthetic-sdk", ROOT / "synthetic-cxx"
        workload = ci.NativeWorkload(self.case, target_sdk=sdk, cxx_sources=sources)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "synthetic-provider.elf"
            output.write_bytes(b"synthetic compiler wiring only; not an executable")
            contract = {"case": "provider", "source_sha256": {"source": "current"}}
            with patch.object(ci.provider_input, "compile_provider", return_value=({}, [], contract)) as compiler, \
                    patch.object(ci.provider_input, "contract", return_value=contract):
                _, _, accepted = workload.compile(Path("clang"), Path("ld.lld"), output)
                compiler.assert_called_once_with(Path("clang"), Path("ld.lld"), output,
                                                 sdk_root=sdk, cxx_sources=sources,
                                                 execution_model=self.execution_model)
                self.assertEqual(accepted["protected_request_id"], 2)
                self.assertEqual(accepted["jit_last_completed_request"], 10)
            with patch.object(ci.provider_input, "compile_provider", return_value=({}, [], {"case": "provider"})), \
                    patch.object(ci.provider_input, "contract", return_value=contract), \
                    self.assertRaisesRegex(ValueError, "compiler receipt"):
                workload.compile(Path("clang"), Path("ld.lld"), output)


class NativeProviderDynamicPreparationTests(NativeProviderPreparationTests):
    case = "provider-dynamic"
    execution_model = 3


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

    def test_native_rpc_labels_match_actual_rust_discriminants(self):
        source = (ROOT / "crates/kernel-core/src/control_plane/control_rpc_v1.rs").read_text()
        enum = re.search(r"pub enum Error\s*\{([^}]+)\}", source)
        self.assertIsNotNone(enum)
        entries = re.findall(r"^\s*(\w+)\s*=\s*(-\d+),\s*$", enum.group(1), re.M)
        self.assertTrue(entries)
        self.assertEqual(ci.NATIVE_RPC_ERRNO_NAMES,
                         {int(value): name for name, value in entries})
        for name, value in entries:
            with self.subTest(name=name):
                result = ci.decode_jit_diagnostic(self.diagnostic(
                    stage=4, native_errno=int(value)))
                self.assertEqual(result["native_errno"], int(value))
                self.assertEqual(result["native_errno_name"], name)
                self.assertFalse(result["authoritative"])

    def test_metadata_again_is_not_auth_or_a_timeout_verdict(self):
        for code, name in ((-13, "Again"), (-1, "Auth"), (-6, "Timeout"),
                           (-999, "UNKNOWN")):
            with self.subTest(code=code):
                result = ci.decode_jit_diagnostic(self.diagnostic(
                    stage=4, native_errno=code, finished_ns=150))
                self.assertEqual(result["stage_name"], "metadata_gate")
                self.assertEqual(result["native_errno_name"], name)
                self.assertEqual(result["native_errno"], code)
                self.assertEqual(result["elapsed_ns"], 60)
                self.assertFalse(result["authoritative"])
                self.assertNotIn("status", result)
        self.assertNotIn("native_errno_name", ci.decode_jit_diagnostic(bytes(72)))

    def test_stop_stage_diagnostic_is_observation_only(self):
        result = ci.decode_jit_diagnostic(self.diagnostic(stage=23))
        self.assertEqual(result["stage_name"], "stop_capture")
        self.assertFalse(result["authoritative"])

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


class NativeAdmissionDiagnosticTests(unittest.TestCase):
    def diagnostic(self, **changes):
        row = {"magic": 0x43595841444D3131, "request_id": 9, "actor_id": 258,
               "actor_generation": 1, "stage": 2, "error_domain": 1, "raw_error": 7,
               "custody_mask": 9, "at_ns": 123456789}
        row.update(changes)
        return struct.pack("<9Q", *(row[name] for name in ci.ADMISSION_DIAGNOSTIC_FIELDS))

    def test_exact_raw_domain_identity_and_custody_are_preserved(self):
        result = ci.decode_admission_diagnostic(self.diagnostic())
        self.assertTrue(result["recorded"])
        self.assertFalse(result["authoritative"])
        self.assertEqual(result["selection"], "LAST_RUNTIME_ADMISSION_ERROR")
        self.assertEqual((result["request_id"], result["actor_id"], result["actor_generation"]),
                         (9, 258, 1))
        self.assertEqual((result["error_domain_name"], result["raw_error"]),
                         ("CYXIA_CONTROL_PLANE_ERROR", 7))
        self.assertEqual(result["stage_name"], "d02_submit")
        self.assertEqual(result["at_ns"], 123456789)
        self.assertEqual(result["custody"], dict(pending=True, admission=False, receipt=False,
                                               private_child=True, released=False))
        self.assertEqual(result["unknown_custody_bits"], 0)
        self.assertNotIn("native_errno", result)

    def test_arena_admission_diagnostic_does_not_claim_construction_custody(self):
        for stage, domain in ((0x200, 4), (0x220, 3), (0x222, 3)):
            for mask in (0, 31, 63):
                with self.subTest(stage=stage, mask=mask):
                    result = ci.decode_admission_diagnostic(self.diagnostic(
                        stage=stage, error_domain=domain, raw_error=5, custody_mask=mask))
                    self.assertFalse(result["authoritative"])
                    self.assertEqual(result["custody_mask"], mask)
                    self.assertEqual(result["unknown_custody_bits"], mask & ~31)
                    self.assertEqual(result["custody_scope"], "LEGACY_RUNTIME_CONTROL_FIELDS_ONLY")
                    self.assertEqual(result["arena_construction_custody"], "UNKNOWN")
                    if stage == 0x200:
                        self.assertEqual(result["root_prepare_error_origin"], "UNKNOWN")
                    else:
                        self.assertNotIn("root_prepare_error_origin", result)

    def test_zero_control_error_and_no_reservation_have_distinct_domains(self):
        invalid = ci.decode_admission_diagnostic(self.diagnostic(raw_error=0))
        absent = ci.decode_admission_diagnostic(self.diagnostic(stage=5, error_domain=0, raw_error=0))
        scheduler = ci.decode_admission_diagnostic(self.diagnostic(stage=5, error_domain=2, raw_error=0))
        self.assertTrue(invalid["recorded"])
        self.assertEqual(invalid["error_domain_name"], "CYXIA_CONTROL_PLANE_ERROR")
        self.assertEqual(absent["error_domain_name"], "NO_NATIVE_ERROR")
        self.assertEqual(scheduler["error_domain_name"], "CYXIA_SCHEDULER_ERROR")
        for result in (invalid, absent, scheduler):
            self.assertEqual(result["raw_error"], 0)
            self.assertFalse(result["authoritative"])

    def test_all_stages_unknown_fields_and_large_unsigned_error_remain_observations(self):
        for stage, expected in ((1, "scheduler_lock_unavailable"), (2, "d02_submit"),
                                (3, "d02_rejected"), (4, "d02_start"),
                                (5, "scheduler_admit"), (6, "d02_complete")):
            with self.subTest(stage=stage):
                result = ci.decode_admission_diagnostic(self.diagnostic(stage=stage))
                self.assertEqual(result["stage_name"], expected)
        result = ci.decode_admission_diagnostic(self.diagnostic(
            stage=99, error_domain=99, raw_error=(1 << 64) - 1, custody_mask=63))
        self.assertEqual(result["stage_name"], "unknown")
        self.assertEqual(result["error_domain_name"], "unknown")
        self.assertEqual(result["raw_error"], (1 << 64) - 1)
        self.assertTrue(all(result["custody"].values()))
        self.assertEqual(result["unknown_custody_bits"], 32)
        self.assertFalse(result["authoritative"])

    def test_empty_and_malformed_slots_do_not_imply_any_admission(self):
        result = ci.decode_admission_diagnostic(bytes(72))
        self.assertFalse(result["recorded"])
        self.assertFalse(result["authoritative"])
        self.assertNotIn("request_id", result)
        for raw in (b"", bytes(71), bytes(73), self.diagnostic(magic=1)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                ci.decode_admission_diagnostic(raw)

    def test_all_native_workloads_capture_without_new_success_requirements(self):
        for case in ci.CASES:
            with self.subTest(case=case):
                workload = ci.workload_for(case)
                self.assertEqual(workload.extra_reports["runtime-admission-diagnostic"],
                                 ("V0303_NATIVE_RUNTIME_ADMISSION_DIAGNOSTIC", 72))
                self.assertIn("runtime-admission-diagnostic", workload.optional_observation_reports)
                for raw in (bytes(72), self.diagnostic(), self.diagnostic(magic=1)):
                    result = workload.observations({"runtime-admission-diagnostic": raw})
                    self.assertFalse(result["runtime_admission_last_error"]["authoritative"])
                self.assertIn("decode_error", workload.observations({})["runtime_admission_last_error"])

    def test_observation_cannot_override_jit_or_provider_oracles(self):
        provider = NativeProviderVerdictTests()
        workload, protected, runtime = provider.data()
        fixtures = ((ci.NativeWorkload("jit"), ci.NativeWorkload("jit").verify_report(report_bytes()),
                     jit_captures()), (workload, protected, provider.captures(runtime)))
        for workload, protected, valid in fixtures:
            for raw in (None, bytes(72), self.diagnostic(), self.diagnostic(magic=1), b"bad"):
                with self.subTest(case=workload.case, length=None if raw is None else len(raw)):
                    captures = dict(valid)
                    if raw is not None:
                        captures["runtime-admission-diagnostic"] = raw
                    self.assertEqual(workload.verify_extra(captures, protected)["jit"]["status"], "PASS")
                    with self.assertRaises(ValueError):
                        workload.verify_extra({**captures, "jit": jit_bytes(end_completed=0)}, protected)
                    with self.assertRaisesRegex(ValueError, "75"):
                        workload.verify_report(report_bytes(exit_code=75))
                    with self.assertRaises(ValueError):
                        workload.verify_extra(captures, {**protected, "status": "FAIL"})

    def test_capture_reader_tolerates_only_missing_observation(self):
        workload = ci.NativeWorkload("jit")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name, raw in jit_captures().items():
                (path / ("native-" + name + ".bin")).write_bytes(raw)
            captures = workload.read_extra_captures(path)
            self.assertEqual(set(captures), {"jit", "jit-diagnostic"})
            workload.verify_extra(captures, workload.verify_report(report_bytes()))
            self.assertIn("decode_error", workload.observations(captures)["runtime_admission_last_error"])
            (path / "native-runtime-admission-diagnostic.bin").write_bytes(self.diagnostic())
            self.assertIn("runtime-admission-diagnostic", workload.read_extra_captures(path))
            (path / "native-jit.bin").unlink()
            with self.assertRaises(FileNotFoundError):
                workload.read_extra_captures(path)


class NativeAdmissionCaptureTests(unittest.TestCase):
    def test_missing_or_missized_observation_export_is_recorded_without_weakening_reports(self):
        workload = ci.NativeWorkload("runtime-thread")
        parsed = {"segments": [{"type": 1}]}
        for failure in (ValueError("missing diagnostic export"), {"size": 64, "pa": 3}):
            def lookup(raw, name, loads):
                self.assertEqual(loads, parsed["segments"])
                if name == "V0303_NATIVE_RUNTIME_REPORT":
                    return {"size": 128, "pa": 2}
                if isinstance(failure, Exception):
                    raise failure
                return failure
            with self.subTest(failure=str(failure)), patch.object(original, "symbol", side_effect=lookup):
                locations, errors = original.extra_report_locations(b"", parsed, workload)
                self.assertEqual(locations, {"runtime": {"size": 128, "pa": 2}})
                self.assertEqual(set(errors), workload.optional_observation_reports)
        with patch.object(original, "symbol", side_effect=ValueError("required report absent")), \
                self.assertRaisesRegex(ValueError, "required report"):
            original.extra_report_locations(b"", parsed, workload)

    def test_read_failure_preserves_original_error_only_for_optional_observation(self):
        workload = ci.NativeWorkload("runtime-thread")
        locations = {"runtime": {"size": 128, "pa": 2},
                     "runtime-admission-diagnostic": {"size": 72, "pa": 3}}
        for error in (OSError("readback unavailable"), ValueError("partial read"),
                      RuntimeError("QMP read failed"), TimeoutError("read timeout")):
            def capture(name, location):
                if name == "native-runtime.bin":
                    return bytes(128)
                raise error
            with self.subTest(error=str(error)):
                captured, errors = original.capture_extra_reports(
                    locations, capture, workload.optional_observation_reports)
                self.assertEqual(captured, {"runtime": bytes(128)})
                self.assertEqual(errors, {"runtime-admission-diagnostic": str(error)})
        with self.assertRaisesRegex(ValueError, "required read failure"):
            original.capture_extra_reports(locations,
                lambda name, location: (_ for _ in ()).throw(ValueError("required read failure")),
                workload.optional_observation_reports)

    def test_valid_observation_is_captured_exactly_and_original_fixture_has_no_extra_gate(self):
        workload = ci.NativeWorkload("runtime-thread")
        locations = {name: {"size": extent, "pa": index}
                     for index, (name, (_, extent)) in enumerate(workload.extra_reports.items())}
        captures, errors = original.capture_extra_reports(
            locations, lambda name, location: bytes(location["size"]), workload.optional_observation_reports)
        self.assertEqual(set(captures), set(workload.extra_reports))
        self.assertEqual(captures["runtime-admission-diagnostic"], bytes(72))
        self.assertEqual(errors, {})
        self.assertEqual(original.extra_report_locations(b"", {}, None), ({}, {}))
        with self.assertRaisesRegex(ValueError, "diagnostic absent"):
            original.capture_extra_reports({"jit-diagnostic": {"size": 72}},
                lambda name, location: (_ for _ in ()).throw(ValueError("diagnostic absent")),
                workload.optional_observation_reports)


class NativeChildFailureDiagnosticTests(unittest.TestCase):
    def diagnostic(self, **changes):
        row = dict.fromkeys(ci.CHILD_FAILURE_FIELDS, 0)
        row.update(magic=ci.CHILD_FAILURE_MAGIC, version=1, sequence_begin=2, sequence_end=2,
            cause=1, cpu=3, actor=288, generation=7, at_ns=90, exit_code=125,
            pc=0x1234, esr=0x92000045, far=0x2000000000, x8=63, x19=14,
            context_kind=2, sp=0x8000, context_present=1, reserved_ns=2_000_000,
            actual_ns=2_500_000, finished_ns=90, settled=2, raw_d01_error=0,
            continued=1, entered=1, started_ns=80, dispatch_window=0, context_source=2)
        row.update(changes)
        return struct.pack("<32Q", *(row[name] for name in ci.CHILD_FAILURE_FIELDS))

    def test_rejected_dispatch_keeps_exact_child_identity_registers_and_zero_error(self):
        result = ci.decode_child_failure_diagnostic(self.diagnostic())
        self.assertFalse(result["authoritative"])
        self.assertFalse(result["atomic_snapshot"])
        self.assertEqual(result["identity"], dict(cpu=3, actor=288, generation=7))
        self.assertEqual(result["cause"], "d01_settlement_rejected")
        self.assertEqual(result["context"], dict(pc=0x1234, esr=0x92000045, far=0x2000000000,
            x8=63, x19=14, context_kind=2, sp=0x8000, captured_root=0,
            source="returned_child_before_retirement"))
        self.assertEqual(result["d01"]["raw_error"], 0)
        self.assertEqual(result["d01"]["error_domain"], "D01_SCHEDULER")

    def test_auth_context_and_same_dispatch_success_are_distinct_from_budget_rejection(self):
        pending = ci.decode_child_failure_diagnostic(self.diagnostic(cause=3, settled=0, context_source=1))
        self.assertEqual(pending["cause"], "returned_root_auth_rejected")
        self.assertNotIn("d01", pending)
        attached = ci.decode_child_failure_diagnostic(self.diagnostic(cause=3, settled=1,
            sequence_begin=4, sequence_end=4, actual_ns=1_000, context_source=1))
        self.assertEqual(attached["cause"], "returned_root_auth_rejected")
        self.assertEqual(attached["d01"]["settlement"], "success")
        self.assertIsNone(attached["d01"]["raw_error"])
        missing = ci.decode_child_failure_diagnostic(self.diagnostic(context_present=0, context_source=0))
        self.assertFalse(missing["context_recorded"])
        self.assertNotIn("context", missing)

    def test_absent_or_torn_child_observation_never_becomes_a_verdict(self):
        self.assertFalse(ci.decode_child_failure_diagnostic(bytes(256))["recorded"])
        workload = ci.NativeWorkload("runtime-fork-vm")
        self.assertIn("child-failure-diagnostic", workload.optional_observation_reports)
        self.assertEqual(workload.extra_reports["child-failure-diagnostic"],
                         ("V0303_NATIVE_CHILD_FAILURE_DIAGNOSTIC", 256))
        for raw in (b"", bytes(255), bytes(257), self.diagnostic(magic=1), self.diagnostic(version=2),
                    self.diagnostic(sequence_begin=1), self.diagnostic(sequence_end=4),
                    self.diagnostic(settled=9), self.diagnostic(context_present=3)):
            with self.subTest(raw=raw[:8]), self.assertRaises(ValueError):
                ci.decode_child_failure_diagnostic(raw)
            observation = workload.observations({"child-failure-diagnostic": raw})["child_failure"]
            self.assertFalse(observation["authoritative"])
            self.assertIn("decode_error", observation)

    def test_child_snapshot_cannot_qualify_or_reject_the_protected_native_report(self):
        fixture = NativeRuntimeVerdictTests()
        workload, protected, row = fixture.data("runtime-fork-vm")
        valid = fixture.captures(workload.case, row)
        baseline = workload.verify_extra(valid, protected)
        for raw in (None, bytes(256), self.diagnostic(), self.diagnostic(cause=3, settled=1), b"bad"):
            captures = dict(valid)
            if raw is not None:
                captures["child-failure-diagnostic"] = raw
            self.assertEqual(workload.verify_extra(captures, protected), baseline)
            invalid = fixture.captures(workload.case, {**row, "retired_children": 0})
            if raw is not None:
                invalid["child-failure-diagnostic"] = raw
            with self.assertRaises(ValueError):
                workload.verify_extra(invalid, protected)
        locations = {"runtime": {"size": 128}, "child-failure-diagnostic": {"size": 256}}
        captured, errors = original.capture_extra_reports(locations,
            lambda name, location: bytes(location["size"]) if name == "native-runtime.bin" else
                (_ for _ in ()).throw(ValueError("optional child observation unavailable")),
            workload.optional_observation_reports)
        self.assertEqual(captured, {"runtime": bytes(128)})
        self.assertIn("child-failure-diagnostic", errors)

    def test_parallel_collects_first_child_failure_without_changing_any_native_verdict(self):
        workload = ci.NativeWorkload("runtime-parallel")
        self.assertIn("child-failure-diagnostic", workload.optional_observation_reports)
        self.assertEqual(workload.extra_reports["child-failure-diagnostic"],
                         ("V0303_NATIVE_CHILD_FAILURE_DIAGNOSTIC", 256))
        protected = workload.verify_report(report_bytes(syscalls=4, request_id=4))
        runtime = dict(zip(ci.RUNTIME_FIELDS, (
            ci.RUNTIME_MAGIC, 1, 4, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0), strict=True))
        parallel = dict(zip(ci.PARALLEL_FIELDS, (
            ci.PARALLEL_MAGIC, 1, 12, 2, 1, 12, 7, 0, 0, 0, 0, 0), strict=True))
        def captures(runtime_row=runtime, parallel_row=parallel):
            return {"runtime": struct.pack("<16Q", *(runtime_row[key] for key in ci.RUNTIME_FIELDS)),
                    "parallel": struct.pack("<12Q", *(parallel_row[key] for key in ci.PARALLEL_FIELDS)),
                    **jit_captures(execution_seen_mask=12, last_publication_ack_mask=12)}
        baseline = workload.verify_extra(captures(), protected)
        for raw in (None, bytes(256), self.diagnostic(), self.diagnostic(sequence_end=4), b"bad"):
            extra = {} if raw is None else {"child-failure-diagnostic": raw}
            self.assertEqual(workload.verify_extra({**captures(), **extra}, protected), baseline)
            observation = workload.observations(extra)["child_failure"]
            self.assertFalse(observation["authoritative"])
            for invalid in (captures({**runtime, "retired_children": 0}),
                            captures(parallel_row={**parallel, "overlaps": 0}),
                            {**captures(), **jit_captures(execution_seen_mask=4, last_publication_ack_mask=4)}):
                with self.subTest(raw=raw, invalid=invalid), self.assertRaises(ValueError):
                    workload.verify_extra({**invalid, **extra}, protected)


class NativeWaitDiagnosticTests(unittest.TestCase):
    def diagnostic(self, **changes):
        row = dict.fromkeys(ci.WAIT_DIAGNOSTIC_FIELDS, 0)
        row.update(magic=ci.WAIT_DIAGNOSTIC_MAGIC, version=1, sequence_begin=20, sequence_end=20,
            valid_mask=63, stage=5, wait_serial=1, terminal_actor=288, terminal_generation=7,
            terminal_code=0, terminal_at_ns=123, wait_actor=258, wait_generation=7,
            expected_child=288, expected_child_generation=7, requested_pid=-1, status_pointer=0x4000,
            immediate_kind=2, probe_stage=3, probe_kind=1, wake_value=288, delivered_value=288,
            delivered_actor=258, delivered_generation=7, delivered_status_pointer=0x4000,
            copies_completed=1, copy_retry_errno=1, copy_retained=1)
        row.update(changes)
        return struct.pack("<32Q", *(row[name] & ((1 << 64) - 1) for name in ci.WAIT_DIAGNOSTIC_FIELDS))

    def test_exact_offsets_identities_and_previous_retries_do_not_define_the_result(self):
        result = ci.decode_wait_diagnostic(self.diagnostic())
        self.assertEqual(len(ci.WAIT_DIAGNOSTIC_FIELDS), 32)
        self.assertFalse(result["authoritative"])
        self.assertFalse(result["atomic_snapshot"])
        self.assertTrue(result["sequence_markers_match"])
        self.assertEqual(result["static_bytes"], 256)
        self.assertEqual(result["wait_request"], dict(serial=1, actor=258, generation=7,
            expected_child=288, expected_child_generation=7, pid=-1, status_pointer=0x4000, options=0))
        self.assertEqual(result["child_terminal"], dict(actor=288, generation=7, code=0, at_ns=123))
        self.assertEqual(result["copyout_counts"], dict(completed=1, retry_linux_errno=1, retained=1, permanent_linux_errno=0))
        self.assertEqual(result["last_status_probe"]["kind"], "completed")
        self.assertIsNone(result["last_status_probe"]["errno"])
        self.assertEqual(result["wake_result"], 288)
        self.assertEqual(result["delivery"]["value"], 288)
        self.assertTrue(result["terminal_matches_wait_child"])
        self.assertTrue(result["delivery_matches_wait_request"])

    def test_retained_and_linux_errno_are_distinct_and_do_not_replace_terminal_code(self):
        retained = ci.decode_wait_diagnostic(self.diagnostic(
            valid_mask=15, stage=3, probe_kind=3, probe_errno=0, copies_completed=0))
        self.assertEqual(retained["immediate"], dict(kind="pending", value=None, error_domain="NONE"))
        self.assertEqual(retained["last_status_probe"], dict(stage="wake_copyout", kind="retained",
            error_domain="RUNTIME_RETENTION", errno=None))
        self.assertNotIn("wake_result", retained)
        self.assertNotIn("delivery", retained)
        error = ci.decode_wait_diagnostic(self.diagnostic(terminal_code=139, probe_kind=4,
            probe_errno=-13, wake_value=-14, delivered_value=-14, copy_permanent_errno=1))
        self.assertEqual(error["child_terminal"]["code"], 139)
        self.assertEqual(error["last_status_probe"]["error_domain"], "LINUX")
        self.assertEqual(error["last_status_probe"]["errno"], -13)
        self.assertEqual(error["delivery"]["value"], -14)
        immediate = ci.decode_wait_diagnostic(self.diagnostic(immediate_kind=3, immediate_value=-38))
        self.assertEqual(immediate["immediate"], dict(kind="linux_errno", value=-38, error_domain="LINUX"))

    def test_valid_bits_and_actor_generations_prevent_cross_lifetime_association(self):
        mismatch = ci.decode_wait_diagnostic(self.diagnostic(
            expected_child_generation=8, delivered_generation=8, delivered_status_pointer=0x5000))
        self.assertFalse(mismatch["terminal_matches_wait_child"])
        self.assertFalse(mismatch["delivery_matches_wait_request"])
        independent = ci.decode_wait_diagnostic(self.diagnostic(valid_mask=65))
        self.assertEqual(independent["unknown_valid_bits"], 64)
        self.assertIsNone(independent["terminal_matches_wait_child"])
        self.assertNotIn("wait_request", independent)
        self.assertNotIn("immediate", independent)
        self.assertNotIn("last_status_probe", independent)
        self.assertNotIn("wake_result", independent)
        self.assertNotIn("delivery", independent)

    def test_empty_unknown_or_incomplete_samples_are_only_observation_failures(self):
        empty = ci.decode_wait_diagnostic(bytes(256))
        self.assertFalse(empty["recorded"])
        self.assertFalse(empty["authoritative"])
        workload = ci.NativeWorkload("runtime-fork-vm")
        for raw in (b"", bytes(255), bytes(257), self.diagnostic(magic=1), self.diagnostic(version=2),
                    self.diagnostic(sequence_begin=21, sequence_end=21), self.diagnostic(sequence_end=22)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                ci.decode_wait_diagnostic(raw)
            observation = workload.observations({"runtime-wait-diagnostic": raw})["runtime_wait"]
            self.assertFalse(observation["authoritative"])
            self.assertIn("decode_error", observation)

    def test_all_cases_keep_wait_capture_optional(self):
        for case in ci.CASES:
            with self.subTest(case=case):
                workload = ci.workload_for(case)
                self.assertEqual(workload.extra_reports["runtime-wait-diagnostic"],
                                 ("V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC", 256))
                self.assertIn("runtime-wait-diagnostic", workload.optional_observation_reports)
                self.assertIn("decode_error", workload.observations({})["runtime_wait"])
        workload = ci.NativeWorkload("jit")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name, raw in jit_captures().items():
                (path / ("native-" + name + ".bin")).write_bytes(raw)
            self.assertNotIn("runtime-wait-diagnostic", workload.read_extra_captures(path))
            (path / "native-runtime-wait-diagnostic.bin").write_bytes(self.diagnostic())
            self.assertEqual(workload.read_extra_captures(path)["runtime-wait-diagnostic"], self.diagnostic())

    def test_optional_observation_cannot_change_protected_pass_or_failure(self):
        provider = NativeProviderVerdictTests()
        workload, protected, runtime = provider.data()
        fixtures = ((ci.NativeWorkload("jit"), ci.NativeWorkload("jit").verify_report(report_bytes()),
                     jit_captures()), (workload, protected, provider.captures(runtime)))
        for workload, protected, valid in fixtures:
            baseline = workload.verify_extra(valid, protected)
            for raw in (None, bytes(256), self.diagnostic(), self.diagnostic(terminal_code=139),
                        self.diagnostic(sequence_begin=21), b"bad"):
                with self.subTest(case=workload.case, length=None if raw is None else len(raw)):
                    captures = dict(valid)
                    if raw is not None:
                        captures["runtime-wait-diagnostic"] = raw
                    self.assertEqual(workload.verify_extra(captures, protected), baseline)
                    with self.assertRaises(ValueError):
                        workload.verify_extra({**captures, "jit": jit_bytes(end_completed=0)}, protected)
                    with self.assertRaises(ValueError):
                        workload.verify_extra(captures, {**protected, "status": "FAIL"})
                    with self.assertRaisesRegex(ValueError, "8"):
                        workload.verify_report(report_bytes(exit_code=8))

    def test_optional_capture_transport_errors_are_retained_without_hiding_required_errors(self):
        workload = ci.NativeWorkload("runtime-thread")
        locations = {"runtime": {"size": 128, "pa": 2},
                     "runtime-wait-diagnostic": {"size": 256, "pa": 3}}
        for error in (OSError("readback unavailable"), ValueError("partial read"),
                      RuntimeError("QMP read failed"), TimeoutError("read timeout")):
            def capture(name, location):
                if name == "native-runtime.bin":
                    return bytes(128)
                raise error
            with self.subTest(error=str(error)):
                captured, errors = original.capture_extra_reports(locations, capture, workload.optional_observation_reports)
                self.assertEqual(captured, {"runtime": bytes(128)})
                self.assertEqual(errors, {"runtime-wait-diagnostic": str(error)})
        with self.assertRaisesRegex(ValueError, "required read failure"):
            original.capture_extra_reports(locations,
                lambda name, location: (_ for _ in ()).throw(ValueError("required read failure")),
                workload.optional_observation_reports)


class NativeProviderDynamicVerdictTests(NativeProviderVerdictTests):
    case = "provider-dynamic"
    execution_model = 3


class NativeTaskSupplySelectionTests(unittest.TestCase):
    def test_only_declared_cases_change_the_default_signed_supply(self):
        expected = {"jit": 4, "jit-tombstone": 10, "runtime-fork": 4,
                    "runtime-linux-fork": 4, "runtime-vfork": 4, "runtime-vfork-exec": 4,
                    "runtime-fork-vm": 5, "runtime-thread": 4,
                    "runtime-continuation": 4, "runtime-parallel": 4,
                    "provider": 4, "provider-dynamic": 4, "runtime-arena": 56,
                    "runtime-epoll": 56}
        self.assertEqual(set(expected), set(ci.CASES))
        default = original.native_fixture.TASK_GRANT
        self.assertEqual(struct.unpack("<IIQQHHI", default),
                         (0x2000, 0, 7, 20_000_000, 2, 1, 4))
        for case, pages in ((None, 4), *expected.items()):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                catalog = root / "catalog"
                catalog.mkdir()
                binding = sha256(b"test policy").digest() + sha256(b"test ELF").digest()
                workload = None if case is None else ci.workload_for(case)
                supply = original.prepare_task_services(catalog, binding,
                    lambda name, message: runtime_fixture_tests.sign_scratch_fixture(root, message),
                    workload=workload)
                grant = (catalog / "business-task-services.bin").read_bytes()
                signature = (catalog / "business-task-services.sig").read_bytes()
                self.assertEqual(grant[:28], default[:28])
                self.assertEqual(struct.unpack_from("<HI", grant, 26), (1, pages))
                if pages == 4:
                    self.assertEqual(grant, default)
                original.verify_signature(original.PUBLIC_KEY,
                    original.TASK_SERVICES_LABEL + binding + grant, signature)
                self.assertEqual((supply["case"], supply["owned_pages"], supply["vm_pages"],
                                  supply["committed_page_limit"]),
                                 ("linux-process" if case is None else case, 1, pages, pages + 1))
                self.assertEqual(supply["grant_sha256"], sha256(grant).hexdigest())

    def test_undeclared_selector_cannot_obtain_a_signed_supply(self):
        with self.assertRaisesRegex(ValueError, "unsupported native owner trial case"):
            ci.NativeWorkload("undeclared-case")
        workload = ci.NativeWorkload("jit")
        workload.case = "undeclared-case"
        with tempfile.TemporaryDirectory() as directory, patch.object(
                runtime_fixture_tests, "sign_scratch_fixture") as signer:
            with self.assertRaisesRegex(ValueError, "no declared task-service supply"):
                original.prepare_task_services(Path(directory), bytes(64), signer, workload=workload)
            signer.assert_not_called()
            self.assertEqual(list(Path(directory).iterdir()), [])


class NativeInputBindingTests(unittest.TestCase):
    case = "jit"

    def elf(self):
        return None

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workload = ci.NativeWorkload(self.case)
        self.catalog = runtime_fixture_tests.NativeOwnerRuntimeFixtureTests().catalog(self.temporary.name, self.elf())
        self.grant_binding = (sha256((self.catalog / "offline-config.bin").read_bytes()).digest()
                              + sha256((self.catalog / "linux-process.elf").read_bytes()).digest())
        task_supply = original.prepare_task_services(
            self.catalog, self.grant_binding,
            lambda name, message: runtime_fixture_tests.sign_scratch_fixture(
                Path(self.temporary.name), message), workload=self.workload)
        native = self.workload.prepare_catalog(self.catalog)
        sources = (ROOT / "tools/v0303_linux_process_fixture.py", self.workload.source,
                   ROOT / "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs",
                   ROOT / "crates/kernel-core/src/security/network/tls_deadline.rs",
                   ROOT / "tools/v020_task_vm_fixture.py", ROOT / "tools/fixtures/v020-task-vm.S",
                   *self.workload.extra_sources)
        self.prepared = {"feature": self.workload.feature, "production_authority": False,
                         "guest_execution": False, "native_inputs": native,
                         "task_service_supply": task_supply,
                         "source_sha256": {str(path.relative_to(ROOT)): ci.build_ci.digest(path)
                                           for path in sources},
                         "outputs": {"catalog/" + path.name: original.identity(path)
                                     for path in self.catalog.iterdir()}}
        self.kernel = b"synthetic container for byte linkage only" + b"".join(
            path.read_bytes() for path in sorted(self.catalog.iterdir()))

    def replace_task_grant(self, grant, signature=None):
        if signature is None:
            signature = runtime_fixture_tests.sign_scratch_fixture(
                Path(self.temporary.name), original.TASK_SERVICES_LABEL + self.grant_binding + grant)
        (self.catalog / "business-task-services.bin").write_bytes(grant)
        (self.catalog / "business-task-services.sig").write_bytes(signature)
        changed = deepcopy(self.prepared)
        for name in ("business-task-services.bin", "business-task-services.sig"):
            changed["outputs"]["catalog/" + name] = original.identity(self.catalog / name)
        changed["task_service_supply"] = original.task_service_supply(
            self.case, grant, self.grant_binding, signature)
        kernel = b"synthetic container for byte linkage only" + b"".join(
            path.read_bytes() for path in sorted(self.catalog.iterdir()))
        return changed, kernel

    def test_current_profile_source_and_manifest_signature_are_all_bound(self):
        self.workload.validate_inputs(self.catalog, self.prepared, self.kernel)
        for key, value in (("manifest_sha256", "other"), ("generation", 2),
                           ("initial_role", "undeclared-role"), ("production_authority", True)):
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

    def test_valid_signature_cannot_authorize_different_case_supply(self):
        expected = self.workload.task_grant()
        pages = struct.unpack_from("<I", expected, 28)[0]
        mutations = [(28, "<I", value) for value in sorted({4, pages - 1, pages + 1} - {pages})]
        mutations.extend(((26, "<H", 2), (24, "<H", 3)))
        for offset, form, value in mutations:
            grant = bytearray(expected)
            struct.pack_into(form, grant, offset, value)
            changed, kernel = self.replace_task_grant(bytes(grant))
            with self.subTest(offset=offset, value=value), self.assertRaisesRegex(
                    ValueError, "exact finite supply"):
                self.workload.validate_inputs(self.catalog, changed, kernel)

    def test_grant_signature_must_authenticate_the_actual_policy_and_elf(self):
        grant = self.workload.task_grant()
        wrong_binding_signature = runtime_fixture_tests.sign_scratch_fixture(
            Path(self.temporary.name), original.TASK_SERVICES_LABEL + bytes(64) + grant)
        original_signature = (self.catalog / "business-task-services.sig").read_bytes()
        corrupted = original_signature[:-1] + bytes([original_signature[-1] ^ 1])
        for signature in (wrong_binding_signature, corrupted):
            changed, kernel = self.replace_task_grant(grant, signature)
            with self.subTest(signature=sha256(signature).hexdigest()), self.assertRaises(ValueError):
                self.workload.validate_inputs(self.catalog, changed, kernel)

    def test_task_supply_declaration_cannot_replace_signed_bytes(self):
        for key, value in (("case", "undeclared-case"), ("owned_pages", 2),
                           ("vm_pages", 2048), ("committed_page_limit", 2049),
                           ("grant_sha256", "other"), ("signature_sha256", "other"),
                           ("signed_message_sha256", "other")):
            changed = deepcopy(self.prepared)
            changed["task_service_supply"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "supply receipt"):
                self.workload.validate_inputs(self.catalog, changed, self.kernel)
        changed = deepcopy(self.prepared)
        del changed["task_service_supply"]
        with self.assertRaisesRegex(ValueError, "supply receipt"):
            self.workload.validate_inputs(self.catalog, changed, self.kernel)

    def test_kernel_cannot_omit_the_selected_grant_signature(self):
        kernel = b"synthetic container for byte linkage only" + b"".join(
            path.read_bytes() for path in sorted(self.catalog.iterdir())
            if path.name != "business-task-services.sig")
        with self.assertRaisesRegex(ValueError, "exact task-service grant and signature"):
            self.workload.validate_inputs(self.catalog, self.prepared, kernel)


class NativeTombstoneInputBindingTests(NativeInputBindingTests):
    case = "jit-tombstone"


class NativeForkVmInputBindingTests(NativeInputBindingTests):
    case = "runtime-fork-vm"


class NativeProviderInputBindingTests(NativeInputBindingTests):
    case = "provider"
    execution_model = "STATIC_TLS_RELATIVE"

    def test_model_and_header_closure_cannot_be_relabelled(self):
        self.workload.validate_inputs(self.catalog, self.prepared, self.kernel)
        self.assertEqual(self.prepared["native_inputs"]["execution_model"], self.execution_model)
        for model in ("STATIC_SELF_CONTAINED", "STATIC_TLS_RELATIVE", "DYNAMIC_RELATIVE", "DYNAMIC_RUNTIME_BUNDLE"):
            if model == self.execution_model:
                continue
            changed = deepcopy(self.prepared)
            changed["native_inputs"]["execution_model"] = model
            with self.subTest(model=model), self.assertRaisesRegex(ValueError, "receipt"):
                self.workload.validate_inputs(self.catalog, changed, self.kernel)
        for source in ci.provider_input.HEADERS:
            changed = deepcopy(self.prepared)
            del changed["source_sha256"][str(source.relative_to(ROOT))]
            with self.subTest(source=source.name), self.assertRaisesRegex(ValueError, "source manifest"):
                self.workload.validate_inputs(self.catalog, changed, self.kernel)


class NativeProviderDynamicInputBindingTests(NativeProviderInputBindingTests):
    case = "provider-dynamic"
    execution_model = "DYNAMIC_RELATIVE"

    def elf(self):
        from tests.host.test_native_owner_dynamic_image import dynamic_image
        return bytes(dynamic_image())


if __name__ == "__main__":
    unittest.main()

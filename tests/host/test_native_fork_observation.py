"""Static fork first-trigger diagnostics, never native or budget evidence.

Production producer, worker adapter, rejection branches and D01 Scheduler
execute with explicit host CPU/Context seams. Each Rust case starts a fresh
process; the boot-owned first record has no reset API. Decoder/oracle tests
use synthetic byte records, not claims about the earlier failed QEMU run.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_chromium_native_vm import ROOT, block
from tests.host.test_native_arena_recovery import scheduler_source
from tests.host import test_native_owner_native_ci as existing

ci = existing.ci
BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
OBSERVATION = BUSINESS.with_suffix("") / "task_services/parallel/fork_observation.rs"
TEMPLATE = Path(__file__).with_name("native_fork_observation_harness.rs.in")
CASES = (
    "actual_budget_refusal_retains_original_debit_quarantine_and_first_reason",
    "actual_dispatch_branch_preserves_error_zero_and_ignores_busy_or_success",
    "cancelled_unstarted_dispatch_has_identity_but_no_invented_charge",
    "child_dispatch_cannot_borrow_outer_worker_context",
    "parent_parallel_failure_is_recorded_but_normal_parent_retirement_is_not",
    "wrong_cpu_epoch_or_generation_cannot_claim_first_sample",
    "full_epoch_and_raw_clock_regression_are_preserved",
    "incomplete_first_writer_is_not_reclaimed_or_overwritten",
    "concurrent_terminal_triggers_publish_only_one_complete_sample",
)


def source():
    business = BUSINESS.read_text()
    finish = (BUSINESS.with_suffix("") / "settlement_finish.rs").read_text()
    replacements = {
        "// ACTUAL_SCHEDULER": scheduler_source(),
        "// ACTUAL_UNIFIED_SLOTS": (
            '#[path = "'
            + str(ROOT / "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs")
            + '"]\nmod unified_slots;'
        ),
        "// ACTUAL_THREAD": block(business, "fn thread("),
        "// ACTUAL_OBSERVATION": OBSERVATION.read_text(),
        "// ACTUAL_ADAPTER": block(business, "fn observe_fork_retirement("),
        "// ACTUAL_DISPATCH_OBSERVATION": block(business,
            "if let Err(error) = result\n                && error != cyxia_prototype::domains::Error::Busy"),
        "// ACTUAL_SETTLEMENT_OBSERVATION": block(finish, "if let Err(error) = settled {"),
    }
    code = TEMPLATE.read_text()
    for marker, actual in replacements.items():
        code = code.replace(marker, actual)
    return code


def observation(**changes):
    row = dict(zip(ci.FORK_RETIREMENT_FIELDS, (
        2, ci.FORK_RETIREMENT_MAGIC, 1, 5, 3, 259, 7, 7, 7, 3_000_000,
        5, 1, 13, 2_000_000, 2_508_827, 2, 3_000_000, 0, 1,
        0x1234, 0x56000000, 64, 6, 9), strict=True))
    row.update(changes)
    return struct.pack("<24Q", *(row[name] for name in ci.FORK_RETIREMENT_FIELDS))


class NativeForkObservationTests(unittest.TestCase):
    def compile_run(self, code, cases, label="actual", expected=0):
        with tempfile.TemporaryDirectory(prefix="cyx-fork-observation-") as temporary:
            directory = Path(os.environ.get("CYX_FORK_OBSERVATION_EVIDENCE_DIR", temporary)) / label
            directory.mkdir(parents=True, exist_ok=True)
            rust, binary = directory / "observe.rs", directory / "observe"
            rust.write_text(code)
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                str(rust), "-o", str(binary)], capture_output=True, text=True, timeout=60)
            (directory / "compile.log").write_text(compiled.stdout + compiled.stderr)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            outputs = []
            for case in cases:
                ran = subprocess.run([str(binary), "--exact", "native::tests::" + case],
                    capture_output=True, text=True, timeout=30)
                outputs.append(ran.stdout + ran.stderr)
                self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
            (directory / "run.log").write_text("\n".join(outputs))
            (directory / "receipt.json").write_text(json.dumps({
                "status": "PASS" if expected == 0 else "MUTATION_REJECTED",
                "proof_scope": "actual source with host CPU/Context seams; no native execution or cost proof",
                "cases": list(cases), "expected_exit": expected,
                "source_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                  for path in (BUSINESS, OBSERVATION, TEMPLATE)},
                "harness_sha256": hashlib.sha256(code.encode()).hexdigest(),
            }, indent=2) + "\n")

    def test_actual_first_trigger_producer_and_worker_branches(self):
        self.compile_run(source(), CASES)

    def test_negative_controls_reject_foreign_context_and_reclaimed_first_writer(self):
        actual = source()
        mutations = (
            (actual.replace("let context = context.filter(|_| task == thread(slot, expected_epoch));",
                            "let context = context;", 1),
             "child_dispatch_cannot_borrow_outer_worker_context", "foreign-context"),
            (actual.replace("REPORT[0]\n            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)\n            .is_err()",
                            "REPORT[0].swap(1, Ordering::AcqRel) == u64::MAX", 1),
             "incomplete_first_writer_is_not_reclaimed_or_overwritten", "reclaimed-first-writer"),
        )
        for mutated, case, label in mutations:
            with self.subTest(mutation=label):
                self.assertNotEqual(mutated, actual)
                self.compile_run(mutated, (case,), label, expected=101)

    def test_only_static_fork_registers_optional_stopped_observation(self):
        report = "fork-retirement-observation"
        for case in ci.CASES:
            workload = ci.workload_for(case)
            if case == "runtime-fork-vm":
                self.assertEqual(workload.extra_reports.get(report),
                                 ("V0303_NATIVE_FORK_RETIREMENT_OBSERVATION", 192))
                self.assertIn(report, workload.optional_observation_reports)
            else:
                self.assertNotIn(report, workload.extra_reports)

    def test_decoder_keeps_charge_clock_epoch_error_zero_and_historical_scope(self):
        epoch = (1 << 64) - 2
        row = ci.decode_fork_retirement_observation(observation(
            raw_error=0, expected_epoch=epoch, generation=epoch, observed_epoch=epoch - 1,
            finished_ns=1))
        self.assertEqual(row["raw_d01_error"], 0)
        self.assertEqual(row["expected_epoch"], epoch)
        self.assertEqual(row["dispatch"]["observed_dispatch_actual_ns"], 2_508_827)
        self.assertEqual(row["dispatch"]["observed_elapsed_wall_ns"], -1)
        self.assertEqual(row["dispatch"]["excess_cpu_ns"], 508_827)
        self.assertFalse(row["authoritative"])
        self.assertFalse(row["formal_verdict"])
        self.assertFalse(row["diagnostic_cost_measured"])
        self.assertEqual(row["current_custody"], "UNKNOWN")
        self.assertEqual(row["completion"], "UNKNOWN")
        self.assertEqual(row["later_events"], "NOT_RECORDED")
        self.assertEqual(row["context"]["x19"], 6)

    def test_absent_context_or_unstarted_charge_cannot_be_fabricated(self):
        absent = (1 << 64) - 1
        row = ci.decode_fork_retirement_observation(observation(
            origin=6, raw_error=3, context_present=0, actual_ns=absent, finished_ns=absent))
        self.assertNotIn("context", row)
        self.assertIsNone(row["dispatch"]["observed_dispatch_actual_ns"])
        self.assertIsNone(row["dispatch"]["observed_elapsed_wall_ns"])
        row = ci.decode_fork_retirement_observation(observation(
            origin=9, raw_error=absent, dispatch_present=0))
        self.assertIsNone(row["raw_d01_error"])
        self.assertNotIn("dispatch", row)

    def test_absent_or_partial_publication_is_unknown_never_a_completion_receipt(self):
        empty = ci.decode_fork_retirement_observation(bytes(192))
        self.assertFalse(empty["recorded"])
        self.assertEqual(empty["completion"], "UNKNOWN")
        workload = ci.NativeWorkload("runtime-fork-vm")
        for raw in (None, b"short", observation(state=1), observation(state=0),
                    observation(magic=0), observation(version=2), observation(origin=11),
                    observation(cpu=0), observation(cpu=2), observation(expected_epoch=0),
                    observation(generation=8), observation(dispatch_present=2), observation(context_present=2)):
            captures = {} if raw is None else {"fork-retirement-observation": raw}
            with self.subTest(raw=None if raw is None else raw[:8]):
                result = workload.observations(captures)["fork_retirement_first_trigger"]
                self.assertIsNone(result["recorded"])
                self.assertIn("decode_error", result)
                self.assertFalse(result["authoritative"])
                self.assertEqual(result["completion"], "UNKNOWN")

    def test_optional_observation_cannot_override_success_failure_or_retirement_oracles(self):
        fixtures = existing.NativeRuntimeVerdictTests()
        workload, protected, runtime = fixtures.data("runtime-fork-vm")
        valid = fixtures.captures(workload.case, runtime)
        expected = workload.verify_extra(valid, protected)
        for raw in (None, bytes(192), observation(), observation(state=1), b"malformed"):
            captures = dict(valid)
            if raw is not None:
                captures["fork-retirement-observation"] = raw
            workload.observations(captures)
            self.assertEqual(workload.verify_extra(captures, protected), expected)
            with self.assertRaisesRegex(ValueError, "125"):
                workload.verify_report(existing.report_bytes(
                    syscalls=3, request_id=2, faults=3, exit_code=125))
            for changed in ({**captures, "parallel": bytes(96)},
                            {**captures, "runtime": bytes(128)},
                            {name: value for name, value in captures.items() if name != "runtime"}):
                with self.assertRaises(ValueError):
                    workload.verify_extra(changed, protected)

    def test_stopped_optional_capture_failure_keeps_required_reports(self):
        workload = ci.NativeWorkload("runtime-fork-vm")
        locations = {"runtime": {"pa": 1, "size": 128},
                     "fork-retirement-observation": {"pa": 2, "size": 192}}
        def capture(name, location):
            if name == "native-runtime.bin":
                return bytes(location["size"])
            raise TimeoutError("stopped observation unavailable")
        captured, errors = existing.original.capture_extra_reports(
            locations, capture, workload.optional_observation_reports)
        self.assertEqual(captured, {"runtime": bytes(128)})
        self.assertEqual(errors, {"fork-retirement-observation": "stopped observation unavailable"})
        with self.assertRaisesRegex(ValueError, "required"):
            existing.original.capture_extra_reports(locations,
                lambda *_: (_ for _ in ()).throw(ValueError("required capture missing")),
                workload.optional_observation_reports)


if __name__ == "__main__":
    unittest.main()

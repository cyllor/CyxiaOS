"""Synthetic rejection tests for the independent native multicore oracle.

These records never constitute Guest execution evidence.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import native_owner_native_ci as ci


class ParallelOracleTests(unittest.TestCase):
    def setUp(self):
        self.case = ci.NativeWorkload("runtime-parallel")

    def test_failed_case_shows_partial_parallel_progress_without_granting_a_pass(self):
        # Jobs 150887220688 and 150893535848 both closed with 125, but only
        # the second observed both CPUs. Contention counts are group totals.
        for mask, peak, overlaps, waits in ((4, 1, 0, 0), (12, 2, 1, 60)):
            raw = struct.pack("<12Q", ci.PARALLEL_MAGIC, 1, mask, peak, overlaps,
                              mask, waits, 0, 0, 0, 0, 0)
            observed = self.case.observations({"parallel": raw})
            self.assertIn("parallel_progress", observed)
            progress = observed["parallel_progress"]
            self.assertFalse(progress["authoritative"])
            self.assertEqual((progress["entered_cpu_mask"], progress["overlaps"],
                              progress["metadata_contentions"]), (mask, overlaps, waits))
            self.assertNotIn("status", progress)
            if mask == 4:
                with self.assertRaises(ValueError):
                    self.case.verify_parallel(raw)
        self.assertFalse(self.case.observations({"parallel": bytes(96)})["parallel_progress"]["recorded"])
        for raw in (b"", bytes(95), bytes(97), bytes([1]) * 96):
            self.assertIn("decode_error", self.case.observations({"parallel": raw})["parallel_progress"])
            with self.assertRaises(ValueError):
                self.case.verify_parallel(raw)


    def test_fork_vm_partial_group_counters_remain_diagnostic_only(self):
        case = ci.NativeWorkload("runtime-fork-vm")
        raw = struct.pack("<12Q", ci.PARALLEL_MAGIC, 1, 4, 1, 0, 4, 0, 0, 0, 0, 0, 0)
        observed = case.observations({"parallel": raw})["parallel_progress"]
        self.assertTrue(observed["recorded"])
        self.assertEqual(observed["capture_status"], "OBSERVED")
        self.assertEqual((observed["entered_cpu_mask"], observed["returned_cpu_mask"],
                          observed["max_contexts"]), (4, 4, 1))
        self.assertEqual(observed["scope"], "STOPPED_GROUP_COUNTERS_NOT_VM_CURSOR")
        for key in ("authoritative", "atomic_snapshot", "vm_cursor_proof",
                    "retirement_proof", "causal_phase_proof"):
            self.assertFalse(observed[key])
        self.assertNotIn("status", observed)
        self.assertEqual(case.extra_reports["parallel"], ("V0303_NATIVE_PARALLEL_REPORT", 96))
        self.assertNotIn("parallel", case.optional_observation_reports)
        with self.assertRaises(ValueError):
            case.verify_parallel(raw)
        for captures in ({}, {"parallel": b""}, {"parallel": bytes(95)},
                         {"parallel": bytes(97)}, {"parallel": bytes(96)},
                         {"parallel": bytes([1])*96},
                         {"parallel": struct.pack("<12Q", ci.PARALLEL_MAGIC, 2, *([0]*10))},
                         {"parallel": raw[:-8]+struct.pack("<Q", 1)}):
            with self.subTest(captures=captures):
                progress=case.observations(captures)["parallel_progress"]
                self.assertFalse(progress["recorded"])
                self.assertEqual(progress["capture_status"], "UNBOUND")
                self.assertFalse(progress["authoritative"])
                self.assertFalse(progress["vm_cursor_proof"])
                self.assertFalse(progress["retirement_proof"])
                self.assertFalse(progress["causal_phase_proof"])
                self.assertNotIn("entered_cpu_mask", progress)
                self.assertNotIn("status", progress)
                with self.assertRaises(ValueError):
                    case.verify_parallel(captures.get("parallel", b""))

    def test_observed_overlap_and_exact_execution_set_are_required(self):
        good = dict(zip(ci.PARALLEL_FIELDS,
                        (ci.PARALLEL_MAGIC, 1, 12, 2, 1, 12, 7, 0, 0, 0, 0, 0), strict=True))
        def encode(row):
            return struct.pack("<12Q", *(row[key] for key in ci.PARALLEL_FIELDS))
        self.assertEqual(self.case.verify_parallel(encode(good))["parallel"]["status"], "PASS")
        for change in ({"magic": 0}, {"version": 2}, {"entered_cpu_mask": 4},
                       {"max_contexts": 1}, {"overlaps": 0}, {"returned_cpu_mask": 4},
                       {"outstanding_after_retirement": 1}, {"reserved_0": 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.case.verify_parallel(encode({**good, **change}))
        with self.assertRaises(ValueError):
            self.case.verify_parallel(encode(good)[:-8])

    def test_single_cpu_jit_receipt_cannot_qualify_parallel_case(self):
        good = dict(zip(ci.JIT_FIELDS,
                        (ci.JIT_MAGIC, 1, 2, 2, 1, 0, 2, 3, 12, 12, 2, 0, 9, 0, 0, 1), strict=True))
        def encode(row):
            return struct.pack("<16Q", *(row[key] for key in ci.JIT_FIELDS))
        self.case.verify_jit(encode(good))
        for change in ({"execution_seen_mask": 4, "last_publication_ack_mask": 4},
                       {"last_publication_ack_mask": 4}, {"pending_request": 9},
                       {"vm_physically_retired": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.case.verify_jit(encode({**good, **change}))

    def test_success_graph_binds_peer_execution_and_clone(self):
        words = [0xD2800013 | phase << 5 for phase in range(1, 19)]
        for nr in ci.PARALLEL_SVCS:
            words.extend((0xD2800008 | nr << 5, 0xD4000001))
        code = struct.pack("<" + "I" * len(words), *words)
        contract = self.case.instruction_contract(code)
        self.assertEqual(contract["generated_code_values_on_each_context"], [42, 7])
        self.assertEqual(contract["actual_execution_mask"], 12)
        self.assertEqual(contract["publication_ack_mask"], 12)
        self.assertEqual(self.case.feature, "v0303-group-parallel-trial")
        with self.assertRaises(ValueError):
            self.case.instruction_contract(code[:-8])


SETTLEMENT = ROOT / "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
SETTLEMENT_FAILURE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/settlement_failure.rs"

PARALLEL_SETTLEMENT_HARNESS = r"""
#![allow(dead_code, unused_imports)]
// ACTUAL_SCHEDULER
use domains::{Error, ObjectKey};
use domains::tasks::{Scheduler, ThreadSpec, CpuLayout, RunState, Dispatch};
use std::sync::atomic::{AtomicU64, Ordering};
static EPOCH: AtomicU64 = AtomicU64::new(7);
static FAILED_DISPATCH: AtomicU64 = AtomicU64::new(0);
static COST: AtomicU64 = AtomicU64::new(2_508_827);
const OBSERVER_PRESENT: bool = true;
const EXPECTED_RAW_ERROR: u64 = 5;
fn placement() -> CpuLayout { CpuLayout { business_mask: 14, healthy_mask: 15, generation: 7 } }
// ACTUAL_SETTLEMENT_ADAPTER
mod settlement_failure {
// ACTUAL_SETTLEMENT_FAILURE
    pub fn snapshot() -> [u64; 16] { core::array::from_fn(|i| REPORT[i].load(Ordering::Acquire)) }
}
mod timer { use super::*; pub fn cpu_elapsed_ns(_: u64) -> u64 { COST.load(Ordering::Acquire) } }
fn now_ns() -> u64 { 3_000_001 }
mod task_services { pub mod parallel {
    use super::super::*;
    pub use super::super::settlement_failure::record_settlement_failure;
    pub fn request_failed_dispatch(thread: ObjectKey) {
        if OBSERVER_PRESENT {
            assert_eq!(settlement_failure::snapshot()[0], 2,
                "the failure sample must publish before request_failed_dispatch");
        }
        FAILED_DISPATCH.store(thread.generation, Ordering::Release);
    }
    pub fn retire_child(_: ObjectKey, _: i32) { panic!("parallel settlement must not retire a child"); }
}}
fn worker_settlement(scheduler: &mut Scheduler, dispatch: Dispatch) -> Result<(), Error> {
    let mut request = settlement_adapter::Request::new(dispatch, RunState::Runnable, true);
    request.origin = settlement_adapter::Origin::Parallel;
    request.cost_ns = timer::cpu_elapsed_ns(0);
    let receipt = settlement_adapter::apply(scheduler, request);
    assert_eq!((receipt.request.cost_ns, receipt.finished_ns),
        (COST.load(Ordering::Acquire), 3_000_001));
    receipt.result
}
fn scheduled() -> (Scheduler, Dispatch, ObjectKey) {
    let mut scheduler = Scheduler::new();
    let group = ObjectKey { id: 900, generation: 7 };
    let child = ObjectKey { id: 288, generation: 7 };
    scheduler.register_group(group).unwrap();
    scheduler.admit(ThreadSpec { key: child, group, cpu: 3, allowed_mask: 8,
        minimum_ns: 0, budget_ns: 20_000_000 }, placement(), 1).unwrap();
    let dispatch = scheduler.dispatch(3, placement(), 1, 2_000_000).unwrap().unwrap();
    (scheduler, dispatch, child)
}
#[test]
fn failed_parallel_settlement_records_rejected_dispatch_and_keeps_error_and_route() {
    let (mut scheduler, dispatch, _child) = scheduled();
    let before = (dispatch.cpu, dispatch.thread, dispatch.sequence, dispatch.window,
                  dispatch.reserved_ns);
    let result = worker_settlement(&mut scheduler, dispatch);
    assert_eq!(result, Err(Error::Budget), "the original scheduler error must be returned");
    assert_eq!(scheduler.quarantine_mask(), 8, "the failed CPU stays quarantined");
    assert_eq!(scheduler.active(3), None);
    assert_eq!(FAILED_DISPATCH.load(Ordering::Acquire), 7,
        "the non-IPC failed dispatch must still route through request_failed_dispatch");
    assert_eq!(scheduler.dispatch(3, placement(), 3_000_002, 2_000_000), Err(Error::NotReady));
    let row = settlement_failure::snapshot();
    if OBSERVER_PRESENT {
        assert_eq!(row[0], 2);
        assert_eq!(&row[1..3], &[0x4359585053455431u64, 1]);
        assert_eq!(&row[3..11], &[u64::from(before.0), before.1.id, before.1.generation,
            before.2, before.3, before.4, 2_508_827, EXPECTED_RAW_ERROR]);
        assert_eq!(&row[11..16], &[2, 0, 0, 0, 0]);
    } else {
        assert_eq!(row, [0; 16]);
    }
}
#[test]
fn first_failure_wins_and_a_later_rejected_dispatch_cannot_overwrite_it() {
    let (mut scheduler, dispatch, _) = scheduled();
    assert_eq!(worker_settlement(&mut scheduler, dispatch), Err(Error::Budget));
    let recorded = settlement_failure::snapshot();
    let (mut later_scheduler, later, _) = scheduled();
    assert_eq!(later.sequence, dispatch.sequence);
    assert_eq!(worker_settlement(&mut later_scheduler, later), Err(Error::Budget));
    assert_eq!(settlement_failure::snapshot(), recorded);
    assert_eq!(recorded[0], if OBSERVER_PRESENT { 2 } else { 0 });
    assert_eq!(FAILED_DISPATCH.load(Ordering::Acquire), 7);
}
#[test]
fn successful_parallel_settlement_records_nothing_and_keeps_success() {
    COST.store(1_000_000, Ordering::Release);
    let (mut scheduler, dispatch, _) = scheduled();
    assert_eq!(worker_settlement(&mut scheduler, dispatch), Ok(()));
    assert_eq!(scheduler.quarantine_mask(), 0);
    assert_eq!(FAILED_DISPATCH.load(Ordering::Acquire), 0);
    assert_eq!(settlement_failure::snapshot(), [0; 16]);
}
"""


class ParallelSettlementDiagnosticTests(unittest.TestCase):
    def diagnostic(self, **changes):
        row = dict.fromkeys(ci.PARALLEL_SETTLEMENT_FIELDS, 0)
        row.update(state=2, magic=ci.PARALLEL_SETTLEMENT_MAGIC, version=1, cpu=2,
                   thread_id=258, thread_generation=7, sequence=400, window=419,
                   reserved_ns=2_000_000, actual_ns=2_123_172, error=5, settled=2)
        row.update(changes)
        return struct.pack("<16Q", *(row[name] for name in ci.PARALLEL_SETTLEMENT_FIELDS))

    def test_decodes_exact_rejected_parallel_settlement_and_scheduler_error(self):
        result = ci.decode_parallel_settlement_diagnostic(self.diagnostic())
        self.assertTrue(result["recorded"])
        self.assertFalse(result["authoritative"])
        self.assertEqual(result["selection"], "FIRST_NON_IPC_PARALLEL_SETTLEMENT_FAILURE")
        self.assertEqual(result["identity"], dict(cpu=2, thread_id=258, thread_generation=7))
        self.assertEqual(result["dispatch"], dict(sequence=400, window=419, reserved_ns=2_000_000,
                                                  actual_ns=2_123_172, excess_cpu_ns=123_172))
        self.assertEqual((result["error"], result["error_name"]), (5, "Budget"))
        self.assertEqual(result["settlement"], "rejected")
        self.assertFalse(result["settled"])
        unknown = ci.decode_parallel_settlement_diagnostic(self.diagnostic(error=250))
        self.assertEqual(unknown["error_name"], "Unknown")

    def test_absent_or_torn_record_never_becomes_a_verdict(self):
        self.assertFalse(ci.decode_parallel_settlement_diagnostic(bytes(128))["recorded"])
        for raw in (b"", bytes(127), bytes(129), self.diagnostic(magic=1),
                    self.diagnostic(version=2), self.diagnostic(state=1),
                    self.diagnostic(settled=1), self.diagnostic(cpu=4),
                    self.diagnostic(thread_generation=0)):
            with self.subTest(raw=raw[:8]), self.assertRaises(ValueError):
                ci.decode_parallel_settlement_diagnostic(raw)
            workload = ci.NativeWorkload("runtime-parallel")
            observation = workload.observations({"parallel-settlement-diagnostic": raw})[
                "parallel_settlement_failure"]
            self.assertFalse(observation["authoritative"])
            self.assertIn("decode_error", observation)

    def test_only_non_ipc_group_parallel_cases_capture_the_optional_record(self):
        for case in ("runtime-parallel", "runtime-fork-vm"):
            workload = ci.NativeWorkload(case)
            self.assertEqual(workload.extra_reports["parallel-settlement-diagnostic"],
                             ("V0303_NATIVE_PARALLEL_SETTLEMENT_DIAGNOSTIC", 128))
            self.assertIn("parallel-settlement-diagnostic", workload.optional_observation_reports)
        for case in ("jit", "runtime-thread", "runtime-continuation", "runtime-fork"):
            self.assertNotIn("parallel-settlement-diagnostic", ci.NativeWorkload(case).extra_reports)
        for case in ("runtime-arena", "runtime-epoll"):
            self.assertNotIn("parallel-settlement-diagnostic",
                             ci.workload_for(case).extra_reports)

    def test_missing_optional_record_never_raises_and_empty_capture_decodes_absent(self):
        workload = ci.NativeWorkload("runtime-parallel")
        missing = workload.observations({})["parallel_settlement_failure"]
        self.assertFalse(missing["authoritative"])
        self.assertIn("decode_error", missing)
        record = dict.fromkeys(ci.PARALLEL_SETTLEMENT_FIELDS, 0)
        empty = workload.observations({"parallel-settlement-diagnostic":
            struct.pack("<16Q", *(record[name] for name in ci.PARALLEL_SETTLEMENT_FIELDS))})[
                "parallel_settlement_failure"]
        self.assertFalse(empty["recorded"])
        self.assertNotIn("decode_error", empty)
        decoded = workload.observations({"parallel-settlement-diagnostic": self.diagnostic()})[
            "parallel_settlement_failure"]
        self.assertTrue(decoded["recorded"])
        self.assertFalse(decoded["authoritative"])


class ParallelSettlementObservationHarnessTests(unittest.TestCase):
    def compile_run(self, source, cases, expected=0, expected_panic=None):
        with tempfile.TemporaryDirectory(prefix="cyx-parallel-settlement-") as folder:
            folder = Path(folder)
            path, binary = folder / "parallel.rs", folder / "parallel"
            path.write_text(source)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    "--cfg", 'feature="v0303-group-parallel-trial"',
                                    str(path), "-o", str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            for case in cases:
                ran = subprocess.run([str(binary), "--exact", case], capture_output=True,
                                     text=True, timeout=30)
                if expected_panic:
                    self.assertEqual(ran.returncode, 101, ran.stdout + ran.stderr)
                    self.assertIn(expected_panic, ran.stderr)
                else:
                    self.assertEqual(ran.returncode, expected, ran.stdout + ran.stderr)
                    self.assertIn("1 passed", ran.stdout)

    def adapter_source(self, settlement):
        """Build the existing settlement-adapter extraction from `settlement`."""
        from tests.host.test_chromium_native_vm import block
        records = "\n".join(block(settlement, marker, True) for marker in (
            "pub(super) enum Origin {", "pub(super) struct Request {",
            "impl Request {", "pub(super) struct Receipt {"))
        apply = block(settlement, "fn apply(").replace("fn apply(", "pub(super) fn apply(", 1)
        return ("mod settlement_adapter { use super::*; use domains::Error as ScheduleError;\n"
                "fn layout(_:u64)->CpuLayout { super::placement() }\n" + records + "\n"
                + apply + "\n}\n")

    def harness(self, *, settlement=None, failure=None, observer_present=True,
                expected_raw_error=5):
        from tests.host.test_native_arena_recovery import scheduler_source
        settlement = SETTLEMENT.read_text() if settlement is None else settlement
        adapter = self.adapter_source(settlement)
        if settlement == SETTLEMENT.read_text():
            self.assertEqual(adapter, __import__("tests.host.test_signed_worker_dispatch",
                             fromlist=["settlement_adapter_source"]).settlement_adapter_source(),
                             "the local adapter extraction must match the shared helper")
        if observer_present:
            self.assertIn("task_services::parallel::record_settlement_failure(", adapter)
        else:
            self.assertNotIn("task_services::parallel::record_settlement_failure(", adapter)
        failure = (SETTLEMENT_FAILURE.read_text() if failure is None else failure)
        failure = (failure.replace("pub(in super::super::super)", "pub")
                          .replace("pub(in super::super)", "pub").replace("pub(super)", "pub"))
        source = (PARALLEL_SETTLEMENT_HARNESS
                  .replace("// ACTUAL_SCHEDULER", scheduler_source())
                  .replace("// ACTUAL_SETTLEMENT_ADAPTER", adapter)
                  .replace("// ACTUAL_SETTLEMENT_FAILURE", failure))
        source = source.replace("const OBSERVER_PRESENT: bool = true;",
                                "const OBSERVER_PRESENT: bool = " + str(observer_present).lower() + ";")
        source = source.replace("const EXPECTED_RAW_ERROR: u64 = 5;",
                                "const EXPECTED_RAW_ERROR: u64 = " + str(expected_raw_error) + ";")
        return source

    def test_actual_settlement_records_rejected_parallel_dispatch_without_changing_return(self):
        self.compile_run(self.harness(), (
            "failed_parallel_settlement_records_rejected_dispatch_and_keeps_error_and_route",
            "first_failure_wins_and_a_later_rejected_dispatch_cannot_overwrite_it",
            "successful_parallel_settlement_records_nothing_and_keeps_success"))

    def test_removing_the_record_keeps_the_original_budget_error_route_and_success(self):
        settlement = SETTLEMENT.read_text()
        start = settlement.index(
            '        #[cfg(not(feature = "v0303-group-arena-trial"))]\n'
            '        if let Err(error) = result {\n'
            '            task_services::parallel::record_settlement_failure(')
        end = settlement.index('        #[cfg(feature = "v0303-native-ipc-trial")]', start)
        removed = settlement[:start] + settlement[end:]
        self.assertNotIn("record_settlement_failure(", removed)
        self.compile_run(self.harness(settlement=removed, observer_present=False), (
            "failed_parallel_settlement_records_rejected_dispatch_and_keeps_error_and_route",
            "first_failure_wins_and_a_later_rejected_dispatch_cannot_overwrite_it",
            "successful_parallel_settlement_records_nothing_and_keeps_success"))

    def test_a_changed_raw_error_value_cannot_change_the_returned_error(self):
        failure = SETTLEMENT_FAILURE.read_text().replace(
            "        error as u64,\n        SETTLED_REJECTED,",
            "        (error as u64).wrapping_add(100),\n        SETTLED_REJECTED,", 1)
        self.assertNotEqual(failure, SETTLEMENT_FAILURE.read_text())
        self.compile_run(self.harness(failure=failure, expected_raw_error=105), (
            "failed_parallel_settlement_records_rejected_dispatch_and_keeps_error_and_route",))


if __name__ == "__main__":
    unittest.main()

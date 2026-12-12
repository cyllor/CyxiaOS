"""CPU3 first-retirement publication over real Scheduler and worker source.

The native clock, CPU identity, base Context, service bodies, entry, FILE cleanup
and terminal park are explicit host seams. The phase harness executes the real
sample sites and turn branches with supplied CPU milestones. This is control-flow
and publication evidence; it does not run IRQs, VM retirement or measure cost.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_signed_worker_dispatch import BUSINESS, FILE_OBSERVER, source as base_source
from tests.host.test_chromium_native_vm import block

TEMPLATE = Path(__file__).with_name("native_file_worker_observation_harness.rs.in")


def source(mutation=None):
    business = BUSINESS.read_text()
    setup_sample = ('        #[cfg(feature = "v0303-linux-process-trial")]\n'
                    '        let linux_setup_ns = timer::cpu_elapsed_ns(started);\n')
    before_sample = ('        #[cfg(feature = "v0303-linux-process-trial")]\n'
                     '        let linux_before_settle_ns = timer::cpu_elapsed_ns(started);\n')
    if mutation == "swap_timing_fields":
        business = business.replace("setup_cpu_ns: linux_setup_ns,", "setup_cpu_ns: linux_before_settle_ns,")
        business = business.replace("before_settlement_cpu_ns: linux_before_settle_ns,",
                                    "before_settlement_cpu_ns: linux_setup_ns,")
    elif mutation == "late_setup_sample":
        assert business.count(setup_sample) == business.count(before_sample) == 1
        business = business.replace(setup_sample, "", 1).replace(before_sample, setup_sample + before_sample, 1)
    elif mutation == "early_before_settlement_sample":
        assert business.count(before_sample) == 1
        business = business.replace(before_sample, "", 1).replace("        let next = 'turn: {",
                                    before_sample + "        let next = 'turn: {", 1)
    elif mutation == "timer_mislabeled_syscall":
        old = "signed_exec_trap::Return::Timer => file_worker_observation::TurnPath::Timer"
        assert business.count(old) == 1
        business = business.replace(old, "signed_exec_trap::Return::Timer => file_worker_observation::TurnPath::Syscall", 1)
    code = base_source()
    code = code.replace("mod file_owner {pub const CPU:usize=3;}", """
mod file_owner {
 pub const CPU:usize=3;
 pub static RETIRES:super::AtomicU64=super::AtomicU64::new(0);
 pub fn retire(slot:usize,epoch:u64){assert_eq!((slot,epoch),(3,7));
  RETIRES.fetch_add(1,super::Ordering::AcqRel);}
 pub fn drive<T>(slot:usize,epoch:u64,_exec:&mut T,_deadline:u64)->(super::RunState,bool){
  assert_eq!((slot,epoch),(3,7));super::CPU_NS.store(1_900_111,super::Ordering::Release);
  (super::RunState::Runnable,true)}
}
""", 1)
    dispatch = block(business[business.index("let dispatched = try_scheduler"):], "|scheduler| {")
    settle = block(business[business.index("let (settled, _cost, _finished_ns) = settle_scheduler"):],
                   "|scheduler| {")
    sampling = business[business.index("        let mut entered = wall != 0"):
                        business.index("        let (settled, _cost, _finished_ns) = settle_scheduler")]
    # Activate the same service branches in this nested host module, without
    # changing the older CPU2 harness's cfg/retirement seams. Service bodies
    # are mocked, but no sample statement or branch body is replaced.
    sampling = sampling.replace("#[cfg(cyxia_business_task_services)]",
                                '#[cfg(feature = "host_turn_services")]')
    exit_route = block(business, "if next == RunState::Exited {")
    retirement = block(business, "fn retire(")
    fallback = retirement[retirement.index("    // Capture entry"):
                          retirement.index('    #[cfg(feature = "v0303-group-arena-trial")]')]
    epochs = {}
    for name in ("AfterTakeEpoch", "LoopEpoch", "AfterPermitEpoch"):
        at = business.index("file_worker_observation::Origin::" + name)
        begin = business.rfind("if slot == file_owner::CPU {", 0, at)
        epochs[name] = block(business[begin:], "if slot == file_owner::CPU {")
    if mutation == "drop_settlement_record":
        settle = settle.replace("if slot == file_owner::CPU {", "if false {", 1)
    elif mutation == "misclassify_owner_exit":
        exit_route = exit_route.replace("if owner_turn {", "if false && owner_turn {", 1)
    harness = TEMPLATE.read_text()
    harness = harness.replace("// ACTUAL_DISPATCH", dispatch.replace("|scheduler|", "|scheduler: &mut Scheduler|", 1))
    harness = harness.replace("// ACTUAL_SETTLEMENT", settle.replace("|scheduler|", "|scheduler: &mut Scheduler|", 1))
    harness = harness.replace("// ACTUAL_SAMPLED_TURN", sampling)
    harness = harness.replace("// ACTUAL_EXIT", exit_route)
    harness = harness.replace("// ACTUAL_FALLBACK", fallback)
    for name, fragment in epochs.items():
        harness = harness.replace("// ACTUAL_" + name, fragment)
    code += harness
    if mutation == "overwrite_first":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("|| REPORT[0]\n            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)\n            .is_err()",
                                   "|| { REPORT[0].store(1, Ordering::Relaxed); false }", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    elif mutation == "replace_dispatch_actor":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("|dispatch| dispatch.thread.id", "|_dispatch| base_thread.id", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    elif mutation == "wrong_cpu_guard":
        original = FILE_OBSERVER.read_text()
        changed = original.replace("slot != file_owner::CPU", "slot != 2", 1)
        assert changed != original
        code = code.replace(original, changed, 1)
    return code


def execute(mutation=None, selected="cpu3_cases"):
    with tempfile.TemporaryDirectory(prefix="cyx-file-worker-") as temporary:
        directory = Path(temporary)
        path, binary = directory / "worker.rs", directory / "worker"
        path.write_text(source(mutation))
        built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                "--cfg", 'feature="v0303-dynamic-runtime-trial"',
                                "--cfg", 'feature="v0303-linux-process-trial"',
                                "--cfg", 'feature="host_turn_services"',
                                "--cfg", "cyxia_file_owner_package", str(path), "-o", str(binary)],
                               text=True, capture_output=True, timeout=60)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)
        result = subprocess.run([str(binary), "--test-threads=1", "--nocapture", selected],
                                text=True, capture_output=True, timeout=30)
        evidence = os.environ.get("CYX_FILE_WORKER_EVIDENCE")
        if evidence:
            output = Path(evidence) / (mutation or "actual")
            output.mkdir(parents=True, exist_ok=True)
            (output / "harness.rs").write_text(path.read_text())
            (output / "stdout.log").write_text(result.stdout)
            (output / "stderr.log").write_text(result.stderr)
            (output / "receipt.json").write_text(json.dumps({
                "kind": "HOST_EXTRACTED_PRODUCTION_CONTROL_FLOW", "mutation": mutation,
                "selected": selected, "returncode": result.returncode,
                "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "binary_size": binary.stat().st_size,
            }, indent=2) + "\n")
        return result


class FileWorkerObservationWriterTests(unittest.TestCase):
    def test_actual_writer_worker_paths_and_real_scheduler(self):
        result = execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout)

    def test_first_record_overwrite_negative_control(self):
        result = execute("overwrite_first", "cpu3_first_record_survives_fallback")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("first CPU3 record overwritten", result.stdout + result.stderr)

    def test_dispatch_actor_replacement_negative_control(self):
        result = execute("replace_dispatch_actor", "cpu3_settlement_preserves_owner_actor")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("dispatch actor replaced by base worker", result.stdout + result.stderr)

    def test_wrong_cpu_guard_negative_control(self):
        result = execute("wrong_cpu_guard", "cpu3_wrong_cpu_and_partial_are_not_claimed")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("wrong CPU claimed the CPU3 record", result.stdout + result.stderr)

    def test_missing_settlement_call_negative_control(self):
        result = execute("drop_settlement_record", "cpu3_settlement_preserves_owner_actor")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("missing CPU3 settlement record", result.stdout + result.stderr)

    def test_owner_exit_false_worker_termination_negative_control(self):
        result = execute("misclassify_owner_exit", "cpu3_owner_exit_does_not_retire_worker")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("owner exit falsely retired whole worker", result.stdout + result.stderr)

    def test_swapped_timing_fields_negative_control(self):
        result = execute("swap_timing_fields", "cpu3_settlement_preserves_owner_actor")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("timing samples misplaced", result.stdout + result.stderr)

    def test_setup_sample_moved_past_turn_negative_control(self):
        result = execute("late_setup_sample", "cpu3_actual_phase_samples_and_return_paths")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("setup sample moved past turn", result.stdout + result.stderr)

    def test_before_settlement_sample_moved_before_turn_negative_control(self):
        result = execute("early_before_settlement_sample", "cpu3_actual_phase_samples_and_return_paths")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("before-settlement sample moved before turn", result.stdout + result.stderr)

    def test_actual_timer_event_mislabeled_negative_control(self):
        result = execute("timer_mislabeled_syscall", "cpu3_actual_phase_samples_and_return_paths")
        self.assertEqual(result.returncode, 101, result.stdout + result.stderr)
        self.assertIn("actual return path mislabeled", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

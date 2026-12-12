"""CPU3 first-retirement publication over real Scheduler and worker source.

The native clock, CPU identity, base Context, FILE cleanup and terminal park
are explicit host seams. This is control-flow/publication evidence only; it
does not run native IRQs, file work, VM retirement, or measure observer cost.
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
    code = base_source()
    code = code.replace("mod file_owner {pub const CPU:usize=3;}", """
mod file_owner {
 pub const CPU:usize=3;
 pub static RETIRES:super::AtomicU64=super::AtomicU64::new(0);
 pub fn retire(slot:usize,epoch:u64){assert_eq!((slot,epoch),(3,7));
  RETIRES.fetch_add(1,super::Ordering::AcqRel);}
}
""", 1)
    dispatch = block(business[business.index("let dispatched = try_scheduler"):], "|scheduler| {")
    settle = block(business[business.index("let (settled, _cost, _finished_ns) = settle_scheduler"):],
                   "|scheduler| {")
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


if __name__ == "__main__":
    unittest.main()

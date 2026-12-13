"""Run actual preemption records and mailbox with explicit hardware seams.

No host CPU-slot substitution establishes target execution or native SMP PASS.
The suite distinguishes SGI delivery, full context return, stop ACK and BBM ACK.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_process_vm_owner import ROOT, host_owner_module, native_types, item

TRANSPORT = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/stop_requests.rs"
OWNER = TRANSPORT.with_name("owner_context.rs")


def source_parts():
    driver = (ROOT / "crates/driver-gicv2/src/lib.rs").read_text()
    targets = "\n".join((
        driver[driver.index("pub struct CpuTargets("):driver.index(";", driver.index("pub struct CpuTargets(")) + 1],
        item(driver, "impl Default for CpuTargets {"), item(driver, "impl CpuTargets {"),
    ))
    actual = TRANSPORT.read_text()
    actual = actual.replace(item(actual, "fn synchronize_stopped() {"),
                            "fn synchronize_stopped() { super::host_stop_sync(); }")
    # Observation and negative-input injection are test-only; production
    # target ACK and running transitions remain unmodified in the actual case.
    actual += """
pub(super) fn host_ack(binding: OwnerBinding, cpu: usize) -> u64 {
    REQUESTS[owner_context::registered_index(binding).unwrap()].lanes[cpu].ack.load(Ordering::Acquire)
}
pub(super) fn host_old_ack(binding: OwnerBinding, cpu: usize, old: u64) {
    REQUESTS[owner_context::registered_index(binding).unwrap()].lanes[cpu].ack.store(old, Ordering::Release);
}
"""
    template = Path(__file__).with_name("process_vm_stop_requests_harness.rs.in").read_text()
    template = template.replace("// ACTUAL_TYPES", native_types()).replace(
        "// ACTUAL_CPU_TARGETS", targets)
    return actual, template


class NativeOwnerStop(unittest.TestCase):
    def test_actual_stop_target_protocol_and_negative_controls(self):
        actual, template = source_parts()
        no_running = re.sub(r"\s*\|\| lane\.running\.load\(Ordering::SeqCst\) != 0", "", actual)
        no_root = re.sub(r"\s*\|\| captured_root != binding\.root_pa\(\) \| \(u64::from\(binding\.asid\(\)\) << 48\)", "", actual)
        no_generation = actual.replace("lane.target_generation.load(Ordering::Acquire) != generation", "false")
        no_generation = no_generation.replace("lane.entered_generation.load(Ordering::Acquire) != generation", "false")
        no_generation = re.sub(r"if epoch != generation\s*\{\s*continue;\s*\}", "if false { continue; }", no_generation)
        variants = (("actual", actual, 0), ("irq-acks-before-context-save", no_running, 101),
                    ("wrong-root-consumed", no_root, 101), ("wrong-cpu-incarnation", no_generation, 101))
        rustc = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        for name, changed, expected in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory(prefix="cyx-stop-") as directory:
                if name != "actual":
                    self.assertNotEqual(changed, actual, "mutation anchor must affect production code")
                path = Path(directory)
                (path / "stop.rs").write_text(changed)
                owner = host_owner_module(OWNER, path)
                source = template.replace("// ACTUAL_NATIVE_OWNER", f'#[path = "{owner}"] mod owner_context;').replace(
                    "// ACTUAL_NATIVE_STOP", f'#[path = "{path / "stop.rs"}"] pub(super) mod stop_requests;')
                (path / "test.rs").write_text(source)
                build = subprocess.run([rustc, "--edition=2024", "--test", str(path / "test.rs"), "-o", str(path / "test")],
                                       capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                run = subprocess.run([str(path / "test"), "--test-threads=1"], capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
                self.assertIn("::actual_mailbox_waits_for_each_full_return_and_keeps_original_targets ... " +
                              ("ok" if not expected else "FAILED"), run.stdout)


if __name__ == "__main__":
    unittest.main()

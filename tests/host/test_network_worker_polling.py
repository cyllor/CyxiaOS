"""Placement, handoff and polling guards for the signed network worker.

The host exercises actual admission, dispatch and trap ownership with simulated
CPU, gate, clock and device state. The 2 ms idle and D11 checks remain static.
The paired QEMU CYXIA_TIMER_IRQS/CAPACITY measurement remains NOT_RUN.
"""

from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
if not __package__:
    sys.path.insert(0, str(ROOT))
WORKER = ROOT / "kernel/src/arch/aarch64/production/network_worker.rs"
CONTRACTS = ROOT / "crates/contracts/src/resource.rs"


def block(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    for at in range(opening + 1, len(source)):
        depth += (source[at] == "{") - (source[at] == "}")
        if depth == 0:
            return source[start:at + 1]
    raise AssertionError(f"unclosed block: {signature}")


def integer_constant(text, name):
    match = re.search(rf"const {name}: (?:u64|usize) = ([0-9_]+);", text)
    if match is None:
        raise AssertionError(f"missing constant {name}")
    return int(match.group(1).replace("_", ""))


class NetworkWorkerPollingContractTests(unittest.TestCase):
    def setUp(self):
        self.worker = WORKER.read_text()

    def test_authorized_slots_and_network_budget(self):
        self.assertNotRegex(self.worker, r"const CPU: usize = \d+")
        self.assertIn("service_placement::network_slot(", self.worker)
        self.assertIn("owns_slot(", self.worker)
        self.assertEqual(integer_constant(self.worker, "BUDGET_NS"), 20_000_000)
        self.assertEqual(integer_constant(self.worker, "MAX_SLICE_NS"), 6_000_000)
        self.assertEqual(integer_constant(self.worker, "POLL_NS"), 2_000_000)

    def test_successful_and_empty_turns_both_enter_the_two_millisecond_idle(self):
        run = block(self.worker, "fn run(epoch: u64)")
        self.assertIn("let state = advance(grant, start);", run)
        self.assertIn("drop(permit);", run)
        self.assertEqual(run.count("idle(POLL_NS)"), 2)
        after_success = run[run.index("drop(permit);"):]
        self.assertIn("if PUBLISHED.load(Ordering::Acquire) == epoch", after_success)
        self.assertIn("idle(POLL_NS);", after_success)
        # The gate-denied branch is the other idler and stays outside the
        # success branch.
        before_success = run[:run.index("let state = advance(grant, start);")]
        self.assertIn("idle(POLL_NS);", before_success)

    def test_current_window_bound_is_a_guard_not_a_throughput_claim(self):
        window = integer_constant(CONTRACTS.read_text(), "CPU_ACCOUNTING_WINDOW_NS")
        poll = integer_constant(self.worker, "POLL_NS")
        self.assertEqual(window, 100_000_000)
        # If every turn completes without rearming early, at most one idle
        # deadline per poll interval (plus the boundary) can be armed.
        self.assertEqual(window // poll + 1, 51)

    def test_no_notify_hook_is_installed_without_signed_d11_policy(self):
        kernel_sources = list((ROOT / "kernel/src").rglob("*.rs"))
        mentions = [path for path in kernel_sources if "set_notify_hooks" in path.read_text()]
        self.assertEqual(mentions, [], "D11 notify hooks need a signed target first")
        self.assertIn("set_notify_hooks", (
            ROOT / "crates/driver-virtio/src/net/batched.rs"
        ).read_text())

    def test_network_has_its_own_live_custody_after_root_retirement(self):
        body = block(self.worker, "fn placement(epoch: u64)")
        self.assertNotIn("BUSINESS_MASK", self.worker)
        self.assertNotIn("authorize_business_core", self.worker)
        for dependency in ("staged(epoch)", "view.enabled", "view.token", "registered_slot()",
                           "cpu::affinity()", "PUBLISHED.load", "STOPPED.load", "ONLINE.load"):
            self.assertIn(dependency, body)
        self.assertIn("scheduler.stats().quarantine_mask", self.worker)
        self.assertIn("placement.business_mask & placement.healthy_mask", self.worker)

    def test_legacy_cpu0_pool_mask_remains_unchanged(self):
        pool = (ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs").read_text()
        manifest = (ROOT / "crates/kernel-core/src/control_plane/role_manifest_v0199.rs").read_text()
        self.assertRegex(manifest, r"pub const BUSINESS_MASK: u64 = 0b1110")
        self.assertIn("pub use super::role_manifest_v0199::", pool)
        legacy = block(pool, "pub const fn permits_business_v0199(")
        self.assertIn("valid_v0199_masks(", legacy)
        self.assertIn("permits_business(", legacy)

    def test_actual_handoff_and_dispatch_reject_wrong_slot_epoch_and_replay(self):
        from tests.host.test_chromium_native_vm import declaration
        from tests.host.test_native_arena_recovery import scheduler_source

        kernel = ROOT / "crates/kernel-core/src"
        control = (kernel / "control_plane/cpu0_v0199.rs").read_text()
        broker = (WORKER.parent.parent / "sec_n_broker/resident.rs").read_text()
        file_owner = (kernel / "security/startup_catalog_v0199/file_owner.rs").read_text()
        platform = (ROOT / "crates/contracts/src/platform.rs").read_text()
        methods = ("fn owner_slot(", "pub(crate) fn owns_slot(", "fn select_worker(",
                   "pub(super) fn stage(", "pub(super) fn staged(", "pub(super) fn running_on(",
                   "pub(super) fn thread(", "pub(super) fn admit(", "pub(super) fn publish(",
                   "pub(super) fn close(", "fn placement(", "pub(super) fn advance(",
                   "pub(super) fn retire_owned(")
        code = Path(__file__).with_name("network_worker_harness.rs.in").read_text()
        code = code.replace("// SCHEDULER", scheduler_source())
        code = code.replace("// SUPPORT", "\n".join([
            f'#[path = "{WORKER.with_name("service_placement.rs")}"] mod service_placement;',
            declaration(control, "CONTROL_WINDOW_NS"),
            declaration(control, "NETWORK_WORKER_THREAD_ID"),
            declaration(platform, "BOOT_CPUS"), declaration(platform, "CPU_CAPACITY"),
        ]))
        code = code.replace("// FILE_OWNER", declaration(file_owner, "CPU"))
        code = code.replace("// NETWORK_WORKER", "\n".join([
            *(declaration(self.worker, name) for name in
              ("CLOSED", "EXIT_MARGIN_NS", "BUDGET_NS", "MAX_SLICE_NS")),
            *(declaration(self.worker, name, "static") for name in
              ("OWNER_SLOT", "PREPARED", "PUBLISHED")),
            declaration(self.worker, "ENGINE", "static mut"),
            *(block(self.worker, marker) for marker in methods),
        ]))
        code = code.replace("// ENTRY", "\n".join([
            declaration(broker, "FATAL_BROKER_CONTEXT"),
            declaration(broker, "EXPECTED_ENTRY", "static"),
            block(broker, "pub(super) fn publish_entry("),
            block(broker, "pub(crate) fn verify_trap("),
        ]))
        # Replace only privileged instructions with event probes in the
        # standalone boot path. The production branch order stays intact.
        candidate = block(self.worker, "pub(crate) fn worker(slot:")
        code = code.replace("// STANDALONE", candidate.replace("core::arch::asm!", "probe_asm!"))
        with tempfile.TemporaryDirectory(prefix="cyx-worker-") as base:
            path = Path(base) / "worker.rs"
            binary = path.with_suffix("")
            path.write_text(code)
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            str(path), "--cfg", "cyxia_business_package",
                            "--cfg", "cyxia_business_task_services", "--cfg", "cyxia_file_owner_package",
                            "-o", str(binary)], check=True, timeout=60)
            result = subprocess.run([str(binary), "alternate_"], text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("2 passed; 0 failed", result.stdout)
            print(result.stdout)

    def test_actual_service_placement_handles_alternative_grants_and_failed_peers(self):
        source = WORKER.with_name("service_placement.rs")
        with tempfile.TemporaryDirectory(prefix="cyx-service-slots-") as base:
            path = Path(base) / "slots.rs"
            binary = path.with_suffix("")
            path.write_text(f'#[path = "{source}"] mod service_placement;\n' + r"""
use service_placement::{network_slot, task_slot};
#[test]
fn signed_slot_and_parallel_partner_use_available_records() {
    let mut grant = [0u8; 32];
    let slots = 0b1111;
    grant[24] = 2;
    assert_eq!(task_slot(&grant, slots, false, Some(3)), Some(2));
    assert_eq!(task_slot(&grant, slots, true, None), Some(2));
    assert_eq!(task_slot(&grant, slots, true, Some(3)), None);
    grant[24] = 1;
    assert_eq!(task_slot(&grant, slots, true, Some(3)), Some(1));
    assert_eq!(task_slot(&grant, 0b1011, true, None), None);
    assert_eq!(task_slot(&grant, slots, false, Some(1)), None);
    grant[24] = 3;
    assert_eq!(task_slot(&grant, slots, true, None), None);
    assert_eq!(task_slot(&grant, slots, false, None), Some(3));
    for bad in [0u16, 4, 64, 0x102, u16::MAX] {
        grant[24..26].copy_from_slice(&bad.to_le_bytes());
        assert_eq!(task_slot(&grant, slots, false, None), None);
    }
}
#[test]
fn network_placement_intersects_registration_with_live_unreserved_workers() {
    let registered = 0b1111;
    assert_eq!(network_slot(0b1111, registered, 0b1100), Some(1));
    assert_eq!(network_slot(0b1111, registered, 0b0110), Some(3));
    assert_eq!(network_slot(0b1111, 0b1101, 0b1000), Some(2));
    assert_eq!(network_slot(0b1101, registered, 0b1000), Some(2));
    assert_eq!(network_slot(0b1011, 0b1101, 0b1000), None);
    assert_eq!(network_slot(0b1111, registered, 0b1110), None);
    assert_eq!(network_slot(0, registered, 0), None);
    assert_eq!(network_slot(0b1111, 0, 0), None);
}
""")
            subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                            str(path), "-o", str(binary)], check=True, timeout=60)
            subprocess.run([str(binary)], check=True, timeout=30)


if __name__ == "__main__":
    unittest.main()

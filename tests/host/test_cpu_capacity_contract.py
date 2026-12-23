"""Static guard for the shared CPU capacity and the legacy diagnostic profile.

This is a host text contract, not a QEMU/native CPU-count run. It prevents a
single-constant "4 -> 8" edit from looking like an architecture-wide change
before the transition page, evidence layouts and budget owners are updated.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


def constant(text, name):
    match = re.search(rf"\b(?:pub\s+)?(?:\([^)]*\)\s+)?const {name}: usize = (\d+);", text)
    if match is None:
        raise AssertionError(f"missing integer constant {name}")
    return int(match.group(1))


class CpuCapacityContractTests(unittest.TestCase):
    def test_boot_description_slots_are_not_runtime_capacity(self):
        platform = (ROOT / "crates/contracts/src/platform.rs").read_text()
        self.assertIn("pub const BOOT_CPUS: usize = 8;", platform)
        self.assertIn("pub const CPU_CAPACITY: usize = BOOT_CPUS;", platform)
        self.assertIn(
            "pub const MAX_CPUS: usize = cyxia_contracts::CPU_CAPACITY;",
            (ROOT / "crates/arch-aarch64/src/cpu.rs").read_text(),
        )

    def test_capacity_domains_use_shared_or_explicit_bounds(self):
        memory = (ROOT / "crates/kernel-core/src/security/memory.rs").read_text()
        self.assertIn(
            "pub const MAX_CPUS: u8 = cyxia_contracts::CPU_CAPACITY as u8;", memory
        )
        self.assertIn(
            "pub const MAX_CPUS: usize = cyxia_contracts::CPU_CAPACITY;",
            (ROOT / "crates/arch-x86_64/src/interrupts.rs").read_text(),
        )
        self.assertIn(
            "cpu::slot() >= cyxia_contracts::CPU_CAPACITY",
            (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text(),
        )
        window = (ROOT / "crates/kernel-core/src/security/audit_denials_v2/window.rs").read_text()
        self.assertIn("if cpu >= CPU_CAPACITY ||", window)
        self.assertIn("old: &[Sample; CPU_CAPACITY]", window)
        self.assertIn(
            "const CPU_CAPACITY: usize = cyxia_contracts::CPU_CAPACITY;",
            (ROOT / "kernel/src/arch/aarch64/panic_stop.rs").read_text(),
        )
        self.assertIn(
            "const VM_EXECUTION_CPUS: usize = cyxia_contracts::CPU_CAPACITY;",
            (
                ROOT
                / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
            ).read_text(),
        )
        self.assertIn(
            "const CPUS: usize = cyxia_contracts::CPU_CAPACITY;",
            (
                ROOT
                / "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
            ).read_text(),
        )

    def test_native_signed_recovery_tracks_all_slots(self):
        directory = ROOT / "kernel/src/arch/aarch64/production"
        events = (directory / "recovery.rs").read_text()
        durable = (directory / "recovery/durable.rs").read_text()
        self.assertIn("recovery_proof_v3::ACCUMULATOR_COUNT", events)
        self.assertIn("[Slot; ACCUMULATOR_COUNT]", events)
        self.assertIn("EVENTS: [AtomicU64; ACCUMULATOR_COUNT]", events)
        self.assertIn("persisted_count: [u64; ACCUMULATOR_COUNT]", durable)
        self.assertNotIn("recovery_proof_v2::{ACCUMULATOR_COUNT", durable)
        self.assertIn("if i >= ACCUMULATOR_COUNT", durable)
        self.assertIn("STOPPED_WRITERS.load(Ordering::Acquire) & bit == 0", durable)

    def test_transition_page_is_already_exactly_full_at_eight_cpus(self):
        transitions = (
            ROOT / "crates/kernel-core/src/security/memory/transitions.rs"
        ).read_text()
        self.assertIn("BBM_TRANSITION_SLOTS: usize = CPU_COUNT * PER_CPU_SLOTS;", transitions)
        page_bytes = constant(transitions, "BBM_TRANSITION_PAGE_BYTES")
        snapshots = constant(transitions, "BBM_TARGET_SET_SLOTS")
        per_cpu = constant(transitions, "PER_CPU_SLOTS")
        self.assertIn(
            "pub const CPU_COUNT: usize = cyxia_contracts::CPU_CAPACITY;",
            transitions,
        )
        cpu_count = constant((ROOT / "crates/contracts/src/platform.rs").read_text(), "BOOT_CPUS")
        slots = cpu_count * per_cpu
        self.assertEqual((slots, page_bytes, snapshots, per_cpu, cpu_count),
                         (128, 8192, 16, 16, 8))
        self.assertIn("core::mem::size_of::<TransitionRecord>() == 56", transitions)
        self.assertEqual(cpu_count, slots // per_cpu)
        self.assertEqual(slots * 56 + snapshots * cpu_count * 8, page_bytes)
        enlarged_raw = slots * 56 + snapshots * (cpu_count * 2) * 8
        enlarged_aligned = (enlarged_raw + page_bytes - 1) // page_bytes * page_bytes
        self.assertEqual(enlarged_raw, 9216)
        self.assertEqual(enlarged_aligned, 16384)


if __name__ == "__main__":
    unittest.main()

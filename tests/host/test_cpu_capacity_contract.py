"""Static guard for the independent capacities currently capped at four CPUs.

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
        self.assertIn(
            "pub const MAX_CPUS: usize = cyxia_contracts::BOOT_CPUS;",
            (ROOT / "crates/arch-aarch64/src/cpu.rs").read_text(),
        )

    def test_four_cpu_limits_are_separate_versioned_capacity_domains(self):
        memory = (ROOT / "crates/kernel-core/src/security/memory.rs").read_text()
        self.assertIn("pub const MAX_CPUS: u8 = 4;", memory)
        self.assertIn(
            "pub const MAX_CPUS: usize = 4;",
            (ROOT / "crates/arch-x86_64/src/interrupts.rs").read_text(),
        )
        self.assertIn(
            "cpu::slot() >= 4",
            (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text(),
        )
        window = (ROOT / "crates/kernel-core/src/security/audit_denials_v2/window.rs").read_text()
        self.assertIn("if cpu >= 4 ||", window)
        self.assertIn("&[Sample; 4]", window)
        self.assertIn(
            "const CPU_CAPACITY: usize = 4;",
            (ROOT / "kernel/src/arch/aarch64/panic_stop.rs").read_text(),
        )
        self.assertIn(
            "const VM_EXECUTION_CPUS: usize = 4;",
            (
                ROOT
                / "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
            ).read_text(),
        )
        self.assertIn(
            "const CPUS: usize = 4;",
            (
                ROOT
                / "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
            ).read_text(),
        )

    def test_transition_page_is_already_exactly_full_at_four_cpus(self):
        transitions = (
            ROOT / "crates/kernel-core/src/security/memory/transitions.rs"
        ).read_text()
        slots = constant(transitions, "BBM_TRANSITION_SLOTS")
        page_bytes = constant(transitions, "BBM_TRANSITION_PAGE_BYTES")
        snapshots = constant(transitions, "BBM_TARGET_SET_SLOTS")
        per_cpu = constant(transitions, "PER_CPU_SLOTS")
        self.assertIn(
            "pub const CPU_COUNT: usize = BBM_TRANSITION_SLOTS / PER_CPU_SLOTS;",
            transitions,
        )
        cpu_count = slots // per_cpu
        self.assertEqual((slots, page_bytes, snapshots, per_cpu, cpu_count),
                         (64, 4096, 16, 16, 4))
        self.assertIn("core::mem::size_of::<TransitionRecord>() == 56", transitions)
        self.assertEqual(cpu_count, slots // per_cpu)
        self.assertEqual(slots * 56 + snapshots * cpu_count * 8, page_bytes)
        enlarged_raw = slots * 56 + snapshots * (cpu_count * 2) * 8
        enlarged_aligned = (enlarged_raw + page_bytes - 1) // page_bytes * page_bytes
        self.assertEqual(enlarged_raw, 4608)
        self.assertEqual(enlarged_aligned, 8192)


if __name__ == "__main__":
    unittest.main()

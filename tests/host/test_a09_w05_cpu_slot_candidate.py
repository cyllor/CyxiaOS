"""A09 second-round W05: default-off business CPU-slot record map.

The candidate feature `unified-cpu-pool` selects an explicit slot -> record
table for the fixed signed-business tables instead of deriving an index with
`slot - 1`. Slot zero and unknown slots have no record and fail closed. The
table still contains only the legacy worker slots [1, 2, 3]: `BUSINESS_CORES`,
`BUSINESS_MASK`, the worker assertion, the SMP entry and the default branches
are unchanged.

This is a host/source check only. It does not run the kernel, QEMU or a board
and does not claim any G1/G2 gate. PREPARATION_ONLY, G1-IF-01 NOT_READY.

Run from the worktree root:
    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_w05_cpu_slot_candidate -v
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from test_chromium_native_vm import ROOT, block  # noqa: E402

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SLOTS = BUSINESS.with_suffix("") / "unified_slots.rs"
FINISH = BUSINESS.with_suffix("") / "settlement_finish.rs"
SMP = ROOT / "kernel/src/arch/aarch64/smp.rs"
CPU0 = ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs"

HARNESS = r'''
#![allow(dead_code)]
const BUSINESS_THREAD_ID_BASE: u64 = 256;

#[path = ACTUAL_SLOTS]
mod unified_slots;

#[test]
fn slot_zero_has_no_record_and_never_underflows() {
    assert_eq!(unified_slots::RECORD_COUNT, 3);
    assert_eq!(unified_slots::RECORD_SLOTS, [1, 2, 3]);
    assert_eq!(unified_slots::record_of(0), None);
    assert_eq!(unified_slots::record_of(4), None);
    assert_eq!(unified_slots::record_of(usize::MAX), None);
    // No host-side subtraction is involved: the explicit table is the only
    // relation between a dense CPU slot and a fixed record.
    assert_eq!(unified_slots::slot_of(0), Some(1));
    assert_eq!(unified_slots::slot_of(1), Some(2));
    assert_eq!(unified_slots::slot_of(2), Some(3));
    assert_eq!(unified_slots::slot_of(3), None);
}

#[test]
fn legacy_worker_slots_keep_their_exact_record_and_thread_id() {
    for (slot, record) in [(1usize, 0usize), (2, 1), (3, 2)] {
        assert_eq!(unified_slots::record_of(slot), Some(record));
        assert_eq!(unified_slots::slot_of(record), Some(slot));
        assert_eq!(
            unified_slots::thread_id(slot, BUSINESS_THREAD_ID_BASE),
            Some(BUSINESS_THREAD_ID_BASE + slot as u64),
        );
    }
    assert_eq!(unified_slots::thread_id(4, BUSINESS_THREAD_ID_BASE), None);
    assert_eq!(unified_slots::thread_id(1, u64::MAX), None);
}

#[test]
fn slot_zero_thread_id_cannot_alias_the_group_id() {
    // An ordinary group thread is ObjectKey { id: BUSINESS_THREAD_ID_BASE }.
    // Slot zero must not produce that same id as a "business worker".
    assert_eq!(
        unified_slots::thread_id(0, BUSINESS_THREAD_ID_BASE),
        None,
    );
    assert_ne!(
        unified_slots::thread_id(0, BUSINESS_THREAD_ID_BASE),
        Some(BUSINESS_THREAD_ID_BASE),
    );
}
'''


class A09W05CpuSlotCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.business = BUSINESS.read_text(encoding="utf-8")
        cls.slots = SLOTS.read_text(encoding="utf-8")
        cls.finish = FINISH.read_text(encoding="utf-8")
        cls.smp = SMP.read_text(encoding="utf-8")
        cls.cargo = (ROOT / "kernel/Cargo.toml").read_text(encoding="utf-8")

    def test_candidate_is_default_off(self):
        self.assertIn(
            '\nunified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]\n', self.cargo
        )
        default = next(
            line for line in self.cargo.splitlines() if line.startswith("default =")
        )
        self.assertNotIn("unified-cpu-pool", default)

    def test_explicit_slot_map_is_gated_and_compiles_only_under_the_feature(self):
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            '#[path = "signed_business/unified_slots.rs"]\n'
            "mod unified_slots;",
            self.business,
        )
        self.assertIn("RECORD_COUNT == BUSINESS_CORES", self.business)
        # The default branch is still the literal legacy arithmetic. Only the
        # cfg-selected feature branch consults the explicit record table.
        self.assertIn(
            '#[cfg(not(feature = "unified-cpu-pool"))]\n'
            "fn business_record(slot: usize) -> usize {\n"
            "    slot - 1\n"
            "}",
            self.business,
        )
        self.assertIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            "fn business_record(slot: usize) -> usize {\n"
            "    unified_slots::record_of(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT))\n"
            "}",
            self.business,
        )
        # The prior I05 checked settlement index stays intact for the default
        # build (and its feature branch stays checked).
        self.assertIn("    let index = slot - 1;", self.finish)
        self.assertIn(
            "let Some(index) = settlement::settlement_record_index(slot) else {",
            self.finish,
        )
        self.assertIn("    let storage = backing(slot - 1);", self.business)

    def test_fixed_cpu0_boundaries_and_default_semantics_are_not_moved(self):
        self.assertIn("pub(super) const BUSINESS_CORES: usize = 3;", self.business)
        self.assertIn("        business_mask: BUSINESS_MASK,", self.business)
        self.assertIn("    if !on_signed_cpu(0)", self.business)
        self.assertIn(
            "    assert!((1..=BUSINESS_CORES).contains(&slot) && cpu::slot() == slot);",
            self.business,
        )
        self.assertIn("pub const BUSINESS_MASK: u64 = 0b1110;", CPU0.read_text())
        self.assertIn("production::signed_business::worker(slot);", self.smp)
        self.assertNotIn("unified-cpu-pool", self.smp)
        # No candidate path adds CPU0 to the business mask or prepares slot 0.
        self.assertNotIn("unified_slots::record_of(0).is_some()", self.business)

    def test_slot_map_behavior_with_the_feature_compiled(self):
        with tempfile.TemporaryDirectory(prefix="cyx-w05-slots-") as folder:
            folder = Path(folder)
            source = folder / "slots.rs"
            binary = folder / "slots"
            source.write_text(
                HARNESS.replace("ACTUAL_SLOTS", json.dumps(str(SLOTS))),
                encoding="utf-8",
            )
            built = subprocess.run(
                [
                    os.environ.get("RUSTC", "rustc"),
                    "--edition=2024",
                    "--test",
                    "--cfg",
                    'feature="unified-cpu-pool"',
                    str(source),
                    "-o",
                    str(binary),
                ],
                text=True,
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run(
                [str(binary), "--test-threads=1", "--nocapture"],
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("3 passed", ran.stdout)
            print(ran.stdout, end="")


if __name__ == "__main__":
    unittest.main()

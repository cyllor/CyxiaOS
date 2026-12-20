"""A09/W05 (V0.30.3 C3 default): explicit four-record business table.

The signed roster has four fixed identities in dense slot order [1, 2, 3, 0].
The legacy three-worker count and mask describe the secondary CPUs. CPU0
can host GENERAL or an explicitly authenticated v2 RT_SOFT binding. A
mobile root keeps its sealed backing, actor, ASID and TID across handoffs.

These are host/source checks only. They do not run the kernel, QEMU or a board
and do not claim any G1/G2 gate. PREPARATION_ONLY, G1-IF-01 NOT_READY.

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
from test_chromium_native_vm import ROOT  # noqa: E402

BUSINESS = ROOT / "kernel/src/arch/aarch64/production/signed_business.rs"
SLOTS = BUSINESS.with_suffix("") / "unified_slots.rs"
FINISH = BUSINESS.with_suffix("") / "settlement_finish.rs"
FIXED = BUSINESS.with_suffix("") / "fixed_tables.rs"
SETTLEMENT = BUSINESS.with_suffix("") / "settlement.rs"
RESIDENT = ROOT / "kernel/src/arch/aarch64/production/signed_resident.rs"
SMP = ROOT / "kernel/src/arch/aarch64/smp.rs"
RECOVERY = ROOT / "kernel/src/arch/aarch64/production/recovery.rs"
CPU0 = ROOT / "crates/kernel-core/src/control_plane/cpu0_v0199.rs"

HARNESS = r'''
#![allow(dead_code)]
const BUSINESS_THREAD_ID_BASE: u64 = 256;

#[path = ACTUAL_SLOTS]
mod unified_slots;

#[test]
fn qualified_slots_require_current_gate_health_and_owner() {
    use unified_slots::Qualification;
    let mut q = Qualification {
        online: 0xff, healthy: 0xff, prepared: 0xff, enabled: 0xff,
        published: 7, retired: 0, stopped: 0,
    };
    assert_eq!(q.admitted(7, false), 0b1110);
    assert_eq!(q.admitted(7, true), 0b1111);
    assert_eq!(q.admitted(8, true), 0);
    assert_eq!(q.admitted(0, true), 0);
    q.published = u64::MAX;
    assert_eq!(q.admitted(u64::MAX, true), 0);
    q.published = 7;
    q.enabled &= !1;
    assert_eq!(q.admitted(7, true), 0b1110);
    q.prepared &= !4;
    q.healthy &= !2;
    q.online &= !8;
    assert_eq!(q.admitted(7, true), 0);
    q.prepared = 0xf;
    q.enabled = 0xf;
    q.retired = 4;
    q.stopped = 1;
    assert_eq!(q.admitted(7, true), 0);
    q.stopped = 0;
    assert_eq!(q.admitted(7, true), 1);
    assert_eq!(q.admitted(7, false), 0);
}

#[test]
fn explicit_four_record_table_resolves_cpu0_as_record_three() {
    assert_eq!(unified_slots::RECORD_COUNT, 4);
    assert_eq!(unified_slots::RECORD_SLOTS, [1, 2, 3, 0]);
    assert_eq!(unified_slots::record_of(0), Some(3));
    assert_eq!(unified_slots::slot_of(3), Some(0));
    assert_eq!(unified_slots::slot_of(0), Some(1));
    assert_eq!(unified_slots::slot_of(1), Some(2));
    assert_eq!(unified_slots::slot_of(2), Some(3));
    assert_eq!(unified_slots::slot_of(4), None);
    assert_eq!(unified_slots::record_of(4), None);
    assert_eq!(unified_slots::record_of(usize::MAX), None);

    for (slot, record) in [(1usize, 0usize), (2, 1), (3, 2)] {
        assert_eq!(unified_slots::record_of(slot), Some(record));
        assert_eq!(unified_slots::slot_of(record), Some(slot));
        assert_eq!(
            unified_slots::thread_id(slot, BUSINESS_THREAD_ID_BASE),
            Some(BUSINESS_THREAD_ID_BASE + slot as u64),
        );
        assert_eq!(unified_slots::asid(slot), Some(0xB0 + slot as u8));
    }

    // CPU0 is record 3 / TID 0x104 / ASID 0xB0, never the group TID 0x100.
    assert_eq!(
        unified_slots::thread_id(0, BUSINESS_THREAD_ID_BASE),
        Some(BUSINESS_THREAD_ID_BASE + 4),
    );
    assert_ne!(
        unified_slots::thread_id(0, BUSINESS_THREAD_ID_BASE),
        Some(BUSINESS_THREAD_ID_BASE),
    );
    assert_eq!(unified_slots::asid(0), Some(0xB0));
    assert_eq!(unified_slots::RECORD_MASK, 0b1111);
    assert_eq!(unified_slots::REMOTE_COUNT, 3);
    assert!(!unified_slots::remote(0));
    assert!(unified_slots::remote(1) && unified_slots::remote(2) && unified_slots::remote(3));
    assert!(!unified_slots::remote(4) && !unified_slots::remote(usize::MAX));
    assert_eq!(unified_slots::thread_id(4, BUSINESS_THREAD_ID_BASE), None);
    assert_eq!(unified_slots::thread_id(0, u64::MAX), None);
}
'''


class A09W05CpuSlotCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.business = BUSINESS.read_text(encoding="utf-8")
        cls.slots = SLOTS.read_text(encoding="utf-8")
        cls.finish = FINISH.read_text(encoding="utf-8")
        cls.fixed = FIXED.read_text(encoding="utf-8")
        cls.settlement = SETTLEMENT.read_text(encoding="utf-8")
        cls.resident = RESIDENT.read_text(encoding="utf-8")
        cls.smp = SMP.read_text(encoding="utf-8")
        cls.recovery = RECOVERY.read_text(encoding="utf-8")

    def test_record_table_is_default_and_remote_worker_count_is_preserved(self):
        self.assertIn("pub(super) const BUSINESS_CORES: usize = unified_slots::REMOTE_COUNT;", self.business)
        self.assertIn(
            "pub(super) const BUSINESS_RECORDS: usize = unified_slots::RECORD_COUNT;",
            self.business,
        )
        self.assertIn('#[path = "signed_business/unified_slots.rs"]\nmod unified_slots;',
                      self.business)
        self.assertNotIn(
            '#[cfg(feature = "unified-cpu-pool")]\n'
            '#[path = "signed_business/unified_slots.rs"]\nmod unified_slots;',
            self.business,
        )
        self.assertIn("pub use super::role_manifest_v0199::{", CPU0.read_text())
        self.assertIn("pub const BUSINESS_MASK: u64 = 0b1110;",
                      CPU0.with_name("role_manifest_v0199.rs").read_text())
        self.assertIn("eligibility.eligible_mask(current, unified_slots::RECORD_MASK)", self.business)
        self.assertNotIn("BUSINESS_MASK", self.business)
        self.assertNotIn("authorize_business_core(", self.business)
        self.assertIn("facts.admitted(epoch, general)", self.business)
        self.assertIn("if prepared & !unified_slots::RECORD_MASK != 0 {", self.business)
        self.assertLess(self.business.index("let prepared = PREPARED.load(Ordering::Acquire);"),
                        self.business.index("facts.admitted(epoch, general)"))
        self.assertIn("view.enabled && view.token == Some(token)", self.business)
        self.assertIn("online & !capacity != 0", self.business)
        self.assertIn(
            "    assert!(unified_slots::remote(slot) && cpu::slot() == slot);",
            self.business,
        )
        # Activation checks every sealed root. Legacy progress remains three-wide.
        self.assertIn("fn realtime_routes() -> Result<[u8; BUSINESS_RECORDS], Error>", self.business)
        self.assertIn("pub(super) fn progress() -> [u64; BUSINESS_CORES]", self.business)
        # The separate experimental owner and wake adapters remain opt-in.
        cargo = (ROOT / "kernel/Cargo.toml").read_text(encoding="utf-8")
        default = next(line for line in cargo.splitlines() if line.startswith("default ="))
        self.assertNotIn("unified-cpu-pool", default)

    def test_record_arrays_and_lookups_use_the_explicit_four_record_table(self):
        for needle in (
            "static mut BACKING: [Backing; BUSINESS_RECORDS]",
            "static mut CONTEXTS: [user::Context; BUSINESS_RECORDS]",
            "static mut ROOTS: [Option<fixed_tables::Root>; BUSINESS_RECORDS]",
            "static ACTIVE: [AtomicU64; BUSINESS_RECORDS]",
            "static STOPPED_ROOTS: [AtomicU64; BUSINESS_RECORDS]",
            "static IDLE_ARMED: [AtomicBool; BUSINESS_RECORDS]",
            "static TURNS: [AtomicU64; BUSINESS_RECORDS]",
            "Gate; BUSINESS_RECORDS]",
            "unified_slots::RECORD_MASK",
            "pub(super) fn record_slot(record: usize) -> usize",
            "fn business_asid(slot: usize) -> u8",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.business)
        self.assertIn(
            "    unified_slots::record_of(slot).unwrap_or_else(|| fatal(BUSINESS_FAULT))\n",
            self.business,
        )
        self.assertIn(
            "    unified_slots::slot_of(record).unwrap_or_else(|| fatal(BUSINESS_FAULT))\n",
            self.business,
        )
        # No record index or storage lookup may still be derived from a slot.
        for stale in (
            "    let storage = backing(slot - 1);",
            "    let record = slot - 1;",
            "        .checked_sub(1)\n        .filter(|&index| index < BUSINESS_CORES)",
            "    let slot = index\n        .checked_add(1)",
        ):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, self.business)
        # Identity/table consumers use the same explicit record table.
        self.assertIn("unified_slots::thread_id(slot, BUSINESS_THREAD_ID_BASE)", self.fixed)
        self.assertIn("unified_slots::asid(slot)", self.fixed)
        self.assertIn("record_slot(index)", self.fixed)
        self.assertIn("super::unified_slots::record_of(slot)", self.settlement)
        self.assertIn(
            "let Some(index) = settlement::settlement_record_index(slot) else {",
            self.finish,
        )
        self.assertIn("business_record(file_owner::CPU)", self.business)
        self.assertIn("unified_slots::thread_id(cpu, BUSINESS_THREAD_ID_BASE)", self.business)

    def test_cpu0_general_admission_turn_trap_and_retire_wiring(self):
        for needle in (
            "fn cpu0_general_facts(epoch: u64) -> bool",
            "fn cpu0_general_layout(epoch: u64) -> Option<CpuLayout>",
            "fn cpu0_general_prepublication_layout(epoch: u64) -> Option<CpuLayout>",
            "fn cpu0_general_turn_layout(epoch: u64) -> Option<CpuLayout>",
            "pub(super) fn cpu0_general_turn(",
            "pub(super) fn cpu0_take(turn: &mut Cpu0PendingTurn, epoch: u64) -> Option<RunState>",
            "pub(super) const CPU0_GENERAL_RECORD: usize",
            "pub(super) fn cpu0_progress() -> [u64; 3]",
            "pub(in super::super) fn cpu0_business_entry_active() -> bool",
            "pub(super) fn retire_cpu0(",
            "pub(super) fn cpu0_entry_quiescent() -> bool",
            "pub(super) fn cpu0_dispatch_quiescent() -> bool",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.business)
        # V1 keeps the local root GENERAL. A v2 selection must follow
        # the same signed contract and publication checks as every worker.
        policy = (BUSINESS.parent / "realtime_policy.rs").read_text()
        self.assertIn("if root.selector == 0 && !root.roster.contains_selector(0)", policy)
        self.assertIn(".contract_for(root.selector, root.image, 0)", policy)
        self.assertIn("roster: &package.realtime,", self.business)
        self.assertIn("selector: slot as u16,", self.business)
        self.assertIn("image: digest,", self.business)
        self.assertIn("policy::select::<1, 1, BUSINESS_RECORDS>(Request::Catalog(root))", self.business)
        self.assertIn("Admitted::Soft(contract) => Some(contract)", self.business)
        self.assertIn("routes[business_record(slot)].1 = Some(task)", self.business)
        self.assertIn("scheduler.stage_realtime(spec, contract, placement, now_ns())", self.business)
        # Blocker regressions caught in final review: live/CLOSED CPU0 root
        # context, short-reservation cancellation before entry, and sleep
        # deadline cleanup on retirement.
        self.assertIn("self.binding.slot == 0", self.fixed)
        self.assertIn("grant.reserved_ns <= EXIT_MARGIN_NS", self.business)
        self.assertIn("clear_cpu0_sleep();", self.business)
        # The resident is the only CPU0 turn caller and drains the
        # pending settlement receipt before dropping the retained permit.
        self.assertIn("signed_business::cpu0_general_turn(", self.resident)
        self.assertIn("signed_business::cpu0_take(turn, boot_epoch)", self.resident)
        self.assertIn("take_root(turn, epoch)", self.business)
        self.assertIn("fn context(&mut self) -> &mut user::Context", self.business)
        self.assertIn("fn cpu0_general_quiescent() -> bool", self.resident)
        self.assertNotIn("discard_cpu0_turn_gap", self.resident)
        self.assertIn("budget.finish_cpu0_turn(scheduler_ns)?", self.resident)
        self.assertIn("Cpu0Turn::Idle => 0", self.resident)
        self.assertIn("Cpu0Turn::Settled(cost) => cost", self.resident)
        self.assertIn("Cpu0Turn::Pending(turn, cost)", self.resident)
        self.assertIn("let cost = request.cost_ns;", self.business)
        # Trap routing: role capture defers to the ordinary business vector,
        # whose smp path consumes record 3's ACTIVE/STOPPED_ROOTS.
        self.assertIn("signed_business::cpu0_business_entry_active()", self.resident)
        self.assertIn("production::signed_business::cpu0_business_entry_active()", self.smp)
        self.assertIn("if (slot != 0 || tracked || cpu0_general) && matches!(kind, 8 | 9)", self.smp)
        # The CPU0 settlement SGI may be its own source target when the
        # immediate scheduler claim fails; other unregistered sources stay bad.
        self.assertIn("let cpu0_source = WAKE_TARGETS.target(0) == Some(source);", self.business)
        self.assertIn(
            "slot == 0 && on_signed_cpu(0) && (worker_source || cpu0_source)",
            self.business,
        )
        # Separate native evidence frame with explicit record index/slot.
        self.assertIn("EvidenceFrame::Cpu0Business", self.resident)
        self.assertIn("V0303_CPU0_GENERAL_PROGRESS", self.resident)
        self.assertIn("signed_business::cpu0_progress()", self.resident)
        # Whole-round boundary includes retired/credit and role-entry guards.
        self.assertIn("signed_business::cpu0_general_retired()", self.resident)
        self.assertIn("signed_business::cpu0_dispatch_quiescent()", self.resident)
        self.assertIn("if signed_business::cpu0_business_entry_active()", self.resident)
        # Settlement failure / exit uses the returning CPU0 retire and returns.
        self.assertIn("if slot == 0 {", self.finish)
        self.assertIn("retire_cpu0(", self.finish)
        self.assertIn("pub(super) fn retire_cpu0(", self.business)
        # Recovery keeps CPU0's own accumulator and never transfers a writer
        # bit for slot zero.
        self.assertIn("if i >= ACCUMULATOR_COUNT || !actor.valid() || !owned", self.recovery)
        self.assertIn("assert!(i < ACCUMULATOR_COUNT && READY.load(Ordering::Acquire));", self.recovery)
        self.assertIn("if i == 0 {\n        return;\n    }", self.recovery)

    def test_slot_map_behavior_default_compiled(self):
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
            self.assertIn("2 passed", ran.stdout)


if __name__ == "__main__":
    unittest.main()

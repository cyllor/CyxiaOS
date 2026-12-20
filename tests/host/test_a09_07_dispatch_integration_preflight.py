"""A09-07 WP-03/WP-04 preparation guard: fixed-CPU0 boundary inventory.

This is a source-inventory tripwire for the preparation document
``docs/implementation/a09-07-wp03-wp04-dispatch-integration-preparation-20261219.md``.
It does NOT evaluate eligibility, scheduling, ownership or accounting, and it is
not an acceptance test. It records the fixed-CPU0 boundaries that still exist
on baseline fb6e0482: a partial unified-CPU cutover that moves one boundary
without the rest (and without updating the G1 evidence) must fail this guard.

If a boundary legitimately changes, update this inventory in the same reviewed
change together with the G1-IF-01 evidence; do not delete a failing assertion to
get a green test. No production code, mask, assertion or default path is changed
by running it.

Run (inside the MacData worktree, through the repository wrapper):
    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_07_dispatch_integration_preflight -v
"""

from pathlib import Path
import json
import unittest

ROOT = Path(__file__).resolve().parents[2]

GAP_KINDS = [
    "semantic_fields",
    "authority",
    "lifecycle_and_linearization",
    "encoding_and_compatibility",
    "finite_capacity",
    "positive_negative_vectors",
    "independent_oracle",
    "migration_and_retirement",
]


class A0907DispatchIntegrationPreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.freeze = json.loads(
            (ROOT / "docs/design/v0.30.3/contracts/g1/freeze_register.json").read_text(
                encoding="utf-8"
            )
        )
        cls.if01 = next(
            family for family in cls.freeze["families"] if family["id"] == "G1-IF-01"
        )

    def read(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def assert_boundary(self, relative, needle):
        self.assertTrue(
            needle in self.read(relative),
            msg=f"{relative}: fixed-CPU0 boundary snippet missing: {needle!r}",
        )

    def test_g1_if01_is_still_preparation_only(self):
        # This is the prerequisite, not a defect: closing G1 requires owner
        # decisions, frozen hashes, vectors and an independent oracle. A local
        # preparation document or host test cannot change these fields.
        self.assertEqual(self.freeze["design_status"], "Proposed")
        self.assertEqual(self.freeze["formal_gates"]["G0"], "REVIEW_PENDING")
        self.assertEqual(self.freeze["formal_gates"]["G1"], "NOT_READY")
        self.assertEqual(self.freeze["formal_gates"]["G2"], "NOT_RUN")
        self.assertEqual(self.if01["owners"], ["F01", "F02"])
        self.assertEqual(self.if01["design_status"], "Proposed")
        self.assertEqual(self.if01["g1_status"], "NOT_READY")
        self.assertEqual(
            [gap["kind"] for gap in self.if01["gaps"]], GAP_KINDS
        )
        for gap in self.if01["gaps"]:
            self.assertEqual(gap["status"], "OPEN", msg=gap["kind"])
            self.assertIsNone(gap["evidence"], msg=gap["kind"])
        self.assertIsNone(self.if01["deployment_values"])
        self.assertEqual(self.if01["deployment_values_status"], "UNFROZEN")

    def test_control_plane_constants_are_still_fixed_cpu0_cpu1_3(self):
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
            "pub const ONLINE: u64 = 0b1111;",
        )
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
            "pub const CONTROL_CPU: usize = 0;",
        )
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
            "pub const BUSINESS_MASK: u64 = 0b1110;",
        )
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/role_manifest_v0199.rs",
            "pub const REQUIRED_ONLINE_MASK: u64 = 0b1111;",
        )
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/role_manifest_v0199.rs",
            "pub const ROLE_COUNT: usize = 8;",
        )

    def test_cpu0_is_still_excluded_from_business_placement(self):
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
            "    if cpu == 0\n        || cpu > 3\n",
        )
        self.assert_boundary(
            "crates/kernel-core/src/security/process.rs",
            "    if cpu == 0 {\n        return Err(Error::Unauthorized);\n    }",
        )
        self.assert_boundary(
            "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
            "pub const fn fixed_masks(online: u64, control: u64, business: u64) -> bool {",
        )

    def test_role_cap_and_publication_authority_is_still_cpu0_bound(self):
        manifest = "crates/kernel-core/src/control_plane/role_manifest_v0199.rs"
        self.assert_boundary(
            manifest, "        if cpu != CONTROL_CPU || !actor.valid() || registered_endpoint == 0 {"
        )
        self.assert_boundary(
            manifest,
            "        if cpu != CONTROL_CPU || cap == 0 || cap.count_ones() != 1 {",
        )
        self.assert_boundary(
            manifest,
            "        if cpu != CONTROL_CPU || !self.member.same_registration(&member) {",
        )
        self.assert_boundary(manifest, "|| entry.cpu_mask != CONTROL_MASK")
        self.assert_boundary(
            "crates/kernel-core/src/security/cap_record_v3.rs",
            "        if cpu != rm::CONTROL_CPU || !holder.valid() {",
        )
        self.assert_boundary(
            "crates/kernel-core/src/security/cap_record_v3.rs",
            ".can_act(role, r.holder, authority, 0)",
        )
        self.assert_boundary(
            "crates/kernel-core/src/security/syscall.rs",
            "    if executing_cpu != crate::control_plane::cpu0_v0199::CONTROL_CPU",
        )
        self.assert_boundary(
            "crates/kernel-core/src/security/syscall.rs",
            "        || control_mask != crate::control_plane::cpu0_v0199::CONTROL_MASK",
        )

    def test_resident_loop_and_ledger_are_still_cpu0_only(self):
        resident = "kernel/src/arch/aarch64/production/signed_resident.rs"
        ledger = "crates/kernel-core/src/control_plane/role_budget_v0199.rs"
        self.assert_boundary(resident, "    assert_eq!(cpu::slot(), 0);")
        self.assert_boundary(resident, "        ledger: Cpu0BudgetLedger::new(),")
        self.assert_boundary(resident, "    ledger: Cpu0BudgetLedger,")
        self.assert_boundary(
            resident,
            "        0, Class::Recovery, SETTLEMENT_CPU_NS, SETTLEMENT_WALL_NS, start.wall,",
        )
        self.assertEqual(
            self.read(ledger).count("if cpu != CONTROL_CPU"),
            10,
            msg="role_budget_v0199.rs CPU0-only checks changed; update the same-batch plan",
        )
        self.assert_boundary(ledger, "pub const LIMIT_NS: u64 = 70_000_000;")
        self.assert_boundary(ledger, "pub const CLASS_LIMITS: [u64; 6] = [")
        self.assert_boundary(ledger, "    active: Option<Turn>,")
        self.assert_boundary(ledger, "pub struct Cpu0BudgetLedger {")

    def test_business_is_still_fixed_three_slots_and_settlement_cpu0_consumer(self):
        business = "kernel/src/arch/aarch64/production/signed_business.rs"
        settlement = "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
        self.assert_boundary(business, "pub(super) const BUSINESS_CORES: usize = 3;")
        self.assert_boundary(business, "        facts.admitted(epoch, general)")
        self.assert_boundary(business, "    if !on_signed_cpu(0)")
        self.assert_boundary(
            business,
            "    assert!((1..=BUSINESS_CORES).contains(&slot) && cpu::slot() == slot);",
        )
        self.assert_boundary(
            business,
            "    if slot > BUSINESS_CORES || cpu::registered_slot() != Some(slot) {",
        )
        self.assert_boundary(
            business, "pub(crate) fn worker(slot: usize) -> ! {"
        )
        self.assert_boundary(settlement, "const CPUS: usize = cyxia_contracts::CPU_CAPACITY;")
        self.assert_boundary(
            settlement,
            "static MAILBOXES: [Mailbox<Request, Receipt>; CPUS] = [const { Mailbox::new() }; CPUS];",
        )
        self.assert_boundary(settlement, "    if cpu::registered_slot() != Some(0) {")
        self.assert_boundary(settlement, "    if cpu::registered_slot() != Some(slot) {")
        self.assert_boundary(settlement, "    let finished_ns = now_ns();")
        self.assert_boundary(
            "kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs",
            "    let Some(index) = settlement::settlement_record_index(slot) else {",
        )
        self.assert_boundary(
            "kernel/src/arch/aarch64/production/role_loader.rs",
            "        if super::cpu::registered_slot() != Some(profile::CONTROL_CPU) {",
        )
        self.assert_boundary(
            "kernel/src/arch/aarch64/production/role_loader.rs",
            "        || super::cpu::registered_slot() != Some(profile::CONTROL_CPU)",
        )

    def test_completion_caller_candidate_is_wired_behind_its_build_gate(self):
        # 12/19 work/v0303-f02-completion-caller-20261219 is a separate
        # default-off GENERAL-only candidate. It has now been integrated with
        # its build gate and tests; the remaining WP-03/WP-04 G1 debt is still
        # OPEN in the frozen design.
        self.assertTrue(
            (
                ROOT
                / "kernel/src/arch/aarch64/production/signed_business/completion_supply.rs"
            ).exists()
        )
        self.assertIn("CYXIA_COMPLETION_SUPPLY", self.read("kernel/build.rs"))
        self.assertIn(
            "mod completion_supply", self.read(
                "kernel/src/arch/aarch64/production/signed_business.rs"
            )
        )

    def test_preparation_document_exists_and_names_the_key_gap(self):
        document = self.read(
            "docs/implementation/"
            "a09-07-wp03-wp04-dispatch-integration-preparation-20261219.md"
        )
        for phrase in (
            "migration_and_retirement",
            "WP-03",
            "WP-04",
            "1/2/4 CPU",
            "CPU0",
            "stop proof",
            "PREPARATION_ONLY",
        ):
            self.assertIn(phrase, document)


if __name__ == "__main__":
    unittest.main()

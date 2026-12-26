"""PREPARATION_ONLY tripwire for fixed-CPU0 default and opt-in unified boundaries.

This is the static half of the A09-I10 acceptance / integration check carrier.
It reads source text and the G1 register only; it does not run the kernel,
change a production path, or alter a formal gate.

Why a tripwire: a unified-CPU cutover must be a same-batch change across
placement, authority, context ownership, budgets, settlement, wake routing and
the G1 record (see A09-07 WP-03/WP-04 preparation, sections 2, 5 and 7).  If
one of the current key rejection points disappears without the other layers
and the G1 evidence moving with it, this test must FAIL instead of letting a
partial cutover look green.  When the boundary legitimately moves, update this
inventory in the same reviewed change with the G1-IF-01 evidence; never delete
a failing assertion just to get a pass.

Round-2 integration extension: the default-off ``unified-cpu-pool`` Cargo
feature may add candidate-only modules and methods, but the default build
must keep the fixed CPU0 gate and must not select the feature.  This file
pins both the legacy snippets *and* the opt-in cfg boundaries, so a partial
cutover cannot silently make CPU0 business a default behaviour.  The CPU0
``Unauthorized`` result from the default path is expected, not a failure.

Status: PREPARATION_ONLY.  Exit 0 means only "the baseline still has these
boundaries and G1-IF-01 still has 8 OPEN gaps".  It is not an acceptance PASS;
QEMU / device acceptance is UNKNOWN and has not been run.

Run from the worktree root:
    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_impl_10_default_boundary_tripwire -v
"""

from __future__ import annotations

from pathlib import Path
import json
import unittest


ROOT = Path(__file__).resolve().parents[2]

GAP_KINDS = (
    "semantic_fields",
    "authority",
    "lifecycle_and_linearization",
    "encoding_and_compatibility",
    "finite_capacity",
    "positive_negative_vectors",
    "independent_oracle",
    "migration_and_retirement",
)

REQUIRED_DOC_FACETS = (
    "PREPARATION_ONLY",
    "UNKNOWN",
    "NOT_READY",
    "G1-IF-01",
    "semantic_fields",
    "authority",
    "lifecycle_and_linearization",
    "encoding_and_compatibility",
    "finite_capacity",
    "positive_negative_vectors",
    "independent_oracle",
    "migration_and_retirement",
)

CPU0_V0199 = "crates/kernel-core/src/control_plane/cpu0_v0199.rs"
ROLE_MANIFEST = "crates/kernel-core/src/control_plane/role_manifest_v0199.rs"
PROCESS = "crates/kernel-core/src/security/process.rs"
CAP_RECORD = "crates/kernel-core/src/security/cap_record_v3.rs"
SYSCALL = "crates/kernel-core/src/security/syscall.rs"
ROLE_LOADER = "kernel/src/arch/aarch64/production/role_loader.rs"
SIGNED_RESIDENT = "kernel/src/arch/aarch64/production/signed_resident.rs"
ROLE_BUDGET = "crates/kernel-core/src/control_plane/role_budget_v0199.rs"
SIGNED_BUSINESS = "kernel/src/arch/aarch64/production/signed_business.rs"
SETTLEMENT = "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
SETTLEMENT_FINISH = (
    "kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs"
)
SCHEDULER = "crates/prototype/src/domains/tasks/scheduler.rs"
KERNEL_CARGO = "kernel/Cargo.toml"
CORE_CARGO = "crates/kernel-core/Cargo.toml"
UNIFIED_CONTRAST_TEST = (
    "crates/kernel-core/tests/v0303_unified_cpu_legacy_contrast.rs"
)
DOC = (
    "docs/implementation/a09-impl-10-acceptance-harness-20261219.md"
)

# Candidate modules added by the integrated default-off feature.  The cfg and
# declaration are one record: removing either side makes the module default
# compiled or unreachable, and this tripwire must fail in both cases.
UNIFIED_MODULE_DECLS = (
    (
        "crates/kernel-core/src/security/mod.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cpu;',
    ),
    (
        "crates/kernel-core/src/security/mod.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cpu_observation;',
    ),
    (
        "crates/kernel-core/src/security/mod.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cap_publish;',
    ),
    (
        "crates/kernel-core/src/security/mod.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cpu_wake_route;',
    ),
    (
        "crates/kernel-core/src/lib.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod unified_cpu_pool;',
    ),
    (
        "crates/kernel-core/src/control_plane/mod.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod role_authority_candidate;',
    ),
    (
        "crates/kernel-core/src/v0302/budget.rs",
        '#[cfg(feature = "unified-cpu-pool")]\npub mod domain_budget;',
    ),
)

UNIFIED_CANDIDATE_TEST_FILES = (
    "crates/kernel-core/tests/a09_domain_budget.rs",
    "crates/kernel-core/tests/role_authority_candidate.rs",
    "crates/kernel-core/tests/unified_cpu_pool.rs",
    "crates/kernel-core/tests/v0303_unified_cpu_cap_publish.rs",
    "crates/kernel-core/tests/v0303_unified_cpu_eligibility.rs",
    "crates/kernel-core/tests/v0303_unified_cpu_legacy_contrast.rs",
    "crates/kernel-core/tests/v0303_unified_cpu_observation.rs",
    "crates/kernel-core/tests/v0303_unified_cpu_wake_route.rs",
)

# (label, path, exact source snippet) -- every entry is a current hard
# rejection point that a partial unified-CPU change must not silently remove.
BOUNDARY_SNIPPETS = {
    "control_plane_constants": (
        ("legacy ONLINE mask", CPU0_V0199, "REQUIRED_ONLINE_MASK as ONLINE"),
        ("legacy CONTROL_CPU is zero", ROLE_MANIFEST, "pub const CONTROL_CPU: usize = 0;"),
        ("legacy masks come from the frozen manifest", CPU0_V0199, "pub use super::role_manifest_v0199::{"),
        ("count derived from the legacy manifest", CPU0_V0199, "pub use super::fixed::ALL_BUSINESS_COUNT;"),
        (
            "role manifest CONTROL_MASK is CPU0 only",
            ROLE_MANIFEST,
            "pub const CONTROL_MASK: u64 = 1u64 << CONTROL_CPU;",
        ),
        (
            "role manifest business mask",
            ROLE_MANIFEST,
            "pub const BUSINESS_MASK: u64 = 0b1110;",
        ),
        (
            "role manifest requires all four online CPUs",
            ROLE_MANIFEST,
            "pub const REQUIRED_ONLINE_MASK: u64 = 0b1111;",
        ),
        (
            "role count is eight",
            ROLE_MANIFEST,
            "pub const ROLE_COUNT: usize = 8;",
        ),
    ),
    "legacy_exclusion_and_signed_pool_admission": (
        (
            "fixed mask predicate",
            CPU0_V0199,
            "pub const fn fixed_masks(online: u64, control: u64, business: u64) -> bool {",
        ),
        (
            "fixed mask equality",
            CPU0_V0199,
            "online == ONLINE && control == CONTROL_MASK && business == BUSINESS_MASK",
        ),
        (
            "frozen layout rejects CPU0 or out-of-range business bits",
            CPU0_V0199,
            "business & !BUSINESS_MASK == 0",
        ),
        (
            "snapshot validation requires CPU0 business to be denied",
            CPU0_V0199,
            "|| snapshot.permits(CONTROL_CPU, Plane::Business)",
        ),
        (
            "legacy authority uses the frozen mask",
            PROCESS,
            "|| !cpu0_v0199::permits_business_v0199(",
        ),
        (
            "permits delegates to cpu0_v0199",
            PROCESS,
            "&& cpu0_v0199::permits_business(",
        ),
    ),
    "role_cap_and_publication_authority_cpu0_bound": (
        (
            "manifest endpoint_holder membership gate",
            ROLE_MANIFEST,
            "if !cpu_permits_mask(entry.cpu_mask, cpu) {",
        ),
        (
            "manifest can_act_validated membership gate",
            ROLE_MANIFEST,
            "if entry.actor != actor || entry.caps & cap == 0 || !cpu_permits_mask(entry.cpu_mask, cpu) {",
        ),
        (
            "manifest registration membership gate",
            ROLE_MANIFEST,
            "if !cpu_permits_mask(self.member.cpu_mask, cpu) || !self.member.same_registration(&member) {",
        ),
        (
            "inventory online mask equality",
            ROLE_MANIFEST,
            "if self.online_mask != REQUIRED_ONLINE_MASK",
        ),
        (
            "inventory role mask is admitted by online membership",
            ROLE_MANIFEST,
            "|| !membership.admits(entry.cpu_mask)",
        ),
        (
            "inventory membership comes from the manifest online mask (D5)",
            ROLE_MANIFEST,
            "let membership = ControlCpuMembership::from_online_mask(self.online_mask)?;",
        ),
        (
            "cap lookup CPU0 gate",
            CAP_RECORD,
            "        if cpu != rm::CONTROL_CPU || !holder.valid() {",
        ),
        (
            "cap issue hard-codes cpu argument zero",
            CAP_RECORD,
            ".can_act(role, r.holder, authority, 0)",
        ),
        (
            "v0199 publish gate executing CPU",
            SYSCALL,
            "    if executing_cpu != crate::control_plane::cpu0_v0199::CONTROL_CPU",
        ),
        (
            "v0199 publish gate control mask",
            SYSCALL,
            "        || control_mask != crate::control_plane::cpu0_v0199::CONTROL_MASK",
        ),
        (
            "role loader lifecycle CPU0 gate",
            ROLE_LOADER,
            "        if super::cpu::registered_slot() != Some(profile::CONTROL_CPU) {",
        ),
        (
            "role loader retirement CPU0 gate",
            ROLE_LOADER,
            "        || super::cpu::registered_slot() != Some(profile::CONTROL_CPU)",
        ),
        (
            "role loader registered binding CPU0 gate",
            ROLE_LOADER,
            "    if cpu != profile::CONTROL_CPU || ROLES.get(index) != Some(&member.role) {",
        ),
    ),
    "resident_loop_and_ledger_are_cpu0_only": (
        (
            "resident run asserts cpu slot 0",
            SIGNED_RESIDENT,
            "    assert_eq!(cpu::slot(), 0);",
        ),
        (
            "resident budget is one Cpu0BudgetLedger",
            SIGNED_RESIDENT,
            "        ledger: Cpu0BudgetLedger::new(),",
        ),
        (
            "resident Budget field is Cpu0BudgetLedger",
            SIGNED_RESIDENT,
            "    ledger: Cpu0BudgetLedger,",
        ),
        (
            "settlement recovery is charged as CPU0 recovery",
            SIGNED_RESIDENT,
            "        0, Class::Recovery, SETTLEMENT_CPU_NS, SETTLEMENT_WALL_NS, start.wall,",
        ),
        (
            "fixed ledger window limit",
            ROLE_BUDGET,
            "pub const LIMIT_NS: u64 = 70_000_000;",
        ),
        (
            "fixed ledger class limits",
            ROLE_BUDGET,
            "pub const CLASS_LIMITS: [u64; 6] = [",
        ),
        (
            "ledger holds one active turn",
            ROLE_BUDGET,
            "    active: Option<Turn>,",
        ),
        (
            "ledger type name",
            ROLE_BUDGET,
            "pub struct Cpu0BudgetLedger {",
        ),
    ),
    "signed_roster_and_settlement_cpu0_consumer": (
        ("signed admission intersects the live roster", SIGNED_BUSINESS,
         "eligibility.eligible_mask(current, unified_slots::RECORD_MASK)"),
        (
            "remote count is derived from business records",
            SIGNED_BUSINESS,
            "pub(super) const BUSINESS_CORES: usize = unified_slots::REMOTE_COUNT;",
        ),
        (
            "live layout rechecks signed eligibility",
            SIGNED_BUSINESS,
            "        facts.admitted(epoch, general)",
        ),
        (
            "prepare requires on_signed_cpu(0) for seal/open",
            SIGNED_BUSINESS,
            "    if !on_signed_cpu(0)",
        ),
        (
            "worker slot assertion",
            SIGNED_BUSINESS,
            "    assert!(unified_slots::remote(slot) && cpu::slot() == slot);",
        ),
        (
            "realtime wake registration rejects slots outside the signed roster",
            SIGNED_BUSINESS,
            "    if unified_slots::record_of(slot).is_none() || cpu::registered_slot() != Some(slot) {",
        ),
        (
            "worker entry point",
            SIGNED_BUSINESS,
            "pub(crate) fn worker(slot: usize) -> ! {",
        ),
        (
            "business storage uses the explicit four-record table",
            SIGNED_BUSINESS,
            "    let storage = backing(business_record(slot));",
        ),
        (
            "on_signed_cpu requires the local slot online",
            SIGNED_BUSINESS,
            "        && ONLINE.load(Ordering::Acquire) & (1u64 << slot) != 0",
        ),
        ("settlement CPUS is four", SETTLEMENT, "const CPUS: usize = cyxia_contracts::CPU_CAPACITY;"),
        (
            "settlement mailbox array is four slots",
            SETTLEMENT,
            "static MAILBOXES: [Mailbox<Request, Receipt>; CPUS] = [const { Mailbox::new() }; CPUS];",
        ),
        (
            "settlement recover is CPU0-only",
            SETTLEMENT,
            "    if cpu::registered_slot() != Some(0) {",
        ),
        (
            "settlement submit/take are bound to the dispatch CPU",
            SETTLEMENT,
            "    if cpu::registered_slot() != Some(slot) {",
        ),
        (
            "settlement apply uses apply-time now_ns as finished time",
            SETTLEMENT,
            "    let finished_ns = now_ns();",
        ),
        (
            "settlement finish resolves the explicit record table",
            SETTLEMENT_FINISH,
            "    let Some(index) = settlement::settlement_record_index(slot) else {",
        ),
    ),
    "scheduler_layout_has_no_per_cpu_lifecycle": (
        (
            "CpuLayout has only business/healthy/generation masks",
            SCHEDULER,
            "pub struct CpuLayout {\n    pub business_mask: u64,\n    pub healthy_mask: u64,\n    pub generation: u64,\n}",
        ),
        (
            "CpuLayout permits is just a mask intersection",
            SCHEDULER,
            "            && self.business_mask & self.healthy_mask & (1u64 << cpu) != 0",
        ),
        (
            "relocate still refuses realtime owners",
            SCHEDULER,
            "        if initial.realtime.is_some() {\n            return Err(Error::Unsupported);\n        }",
        ),
    ),
}


class A09I10DefaultBoundaryTripwire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.freeze = json.loads(
            (
                ROOT
                / "docs/design/v0.30.3/contracts/g1/freeze_register.json"
            ).read_text(encoding="utf-8")
        )
        cls.if01 = next(
            family
            for family in cls.freeze["families"]
            if family["id"] == "G1-IF-01"
        )
        cls.profile_candidate = json.loads(
            (
                ROOT
                / "docs/design/v0.30.3/contracts/g1/profile_candidate.json"
            ).read_text(encoding="utf-8")
        )

    def read(self, relative: str) -> str:
        return (ROOT / relative).read_text(encoding="utf-8")

    def assert_boundary(self, relative: str, needle: str) -> None:
        self.assertIn(
            needle,
            self.read(relative),
            msg=(
                f"{relative}: fixed default-boundary snippet missing: "
                f"{needle!r}; a partial unified-CPU cutover must update the "
                "same-batch plan and G1 evidence, not silently drop it"
            ),
        )

    def test_g1_if01_is_still_not_ready_with_all_eight_gaps_open(self):
        # This is the prerequisite, not a defect. Closing G1 needs owner
        # decisions, versioned hashes, vectors, an independent oracle and an
        # approval record; a local preparation doc/test cannot change it.
        self.assertEqual(self.freeze["design_status"], "Proposed")
        self.assertEqual(
            self.freeze["formal_gates"],
            {
                "G0": "REVIEW_PENDING",
                "G1": "NOT_READY",
                "G2": "NOT_RUN",
                "G3": "NOT_RUN",
                "G4-QEMU": "NOT_RUN",
                "G5-ARCH": "NOT_RUN",
            },
        )
        self.assertEqual(self.if01["owners"], ["F01", "F02"])
        self.assertEqual(self.if01["design_status"], "Proposed")
        self.assertEqual(self.if01["g1_status"], "NOT_READY")
        self.assertEqual(self.if01["deployment_values_status"], "UNFROZEN")
        self.assertIsNone(self.if01["deployment_values"])
        self.assertEqual(
            [gap["kind"] for gap in self.if01["gaps"]], list(GAP_KINDS)
        )
        for gap in self.if01["gaps"]:
            with self.subTest(gap=gap["kind"]):
                self.assertEqual(gap["status"], "OPEN")
                self.assertIsNone(gap["evidence"])

    def test_profile_candidate_still_has_no_usable_finite_values(self):
        self.assertEqual(self.profile_candidate["status"], "Proposed")
        self.assertEqual(self.profile_candidate["G1"], "NOT_READY")
        self.assertIsNone(self.profile_candidate["deployment_profile_id"])
        self.assertIsNone(self.profile_candidate["deployment_profile_sha256"])
        self.assertFalse(
            self.profile_candidate["finite_model_constants_are_deployment_values"]
        )
        parameters = self.profile_candidate["parameters"]
        self.assertEqual(len(parameters), 14)
        for name, parameter in parameters.items():
            with self.subTest(parameter=name):
                self.assertIsNone(parameter["value"])
                self.assertEqual(parameter["status"], "UNBOUND")

    def test_default_feature_set_does_not_enable_a_unified_pool(self):
        lines = (ROOT / "kernel/Cargo.toml").read_text(encoding="utf-8").splitlines()
        default_lines = [
            line for line in lines if line.strip().startswith("default = [")
        ]
        self.assertEqual(len(default_lines), 1)
        self.assertIn('"v020-production"', default_lines[0])
        self.assertNotIn("unified-cpu-pool", default_lines[0])

    def test_unified_cpu_pool_is_an_opt_in_feature_in_both_crates(self):
        # Integration currently gives kernel-core's feature its
        # v0303-realtime dependency because the observation candidate imports
        # v0302::topology.  The kernel entry stays an empty opt-in placeholder.
        # Neither feature may enter its crate's default line.
        expected = {
            KERNEL_CARGO: 'unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]',
            CORE_CARGO: 'unified-cpu-pool = ["v0303-realtime"]',
        }
        for relative, expected_line in expected.items():
            with self.subTest(crate=relative):
                lines = self.read(relative).splitlines()
                feature_lines = [
                    line
                    for line in lines
                    if line.strip().startswith("unified-cpu-pool = ")
                ]
                self.assertEqual(feature_lines, [expected_line])
                default_lines = [
                    line for line in lines if line.strip().startswith("default = [")
                ]
                self.assertEqual(len(default_lines), 1)
                self.assertNotIn("unified-cpu-pool", default_lines[0])

    def test_unified_candidate_modules_and_tests_are_feature_gated(self):
        for relative, snippet in UNIFIED_MODULE_DECLS:
            with self.subTest(module=relative, snippet=snippet):
                self.assertIn(snippet, self.read(relative))
        for relative in UNIFIED_CANDIDATE_TEST_FILES:
            with self.subTest(test=relative):
                self.assertEqual(
                    self.read(relative).splitlines()[0],
                    '#![cfg(feature = "unified-cpu-pool")]',
                    msg=(
                        "candidate test must compile away without the explicit "
                        "unified-cpu-pool feature"
                    ),
                )

    def test_unified_feature_entries_coexist_with_unchanged_default_gates(self):
        # These are additions next to the default CPU0 gates pinned above;
        # none may be an unconditional replacement for the fixed default path.
        entries = (
            (
                ROLE_MANIFEST,
                '#[cfg(feature = "unified-cpu-pool")]\n    pub fn authorize_role(',
            ),
            (
                SETTLEMENT,
                '#[cfg(feature = "unified-cpu-pool")]\npub(super) fn recover_admitted(',
            ),
            (
                SETTLEMENT_FINISH,
                '    let Some(index) = settlement::settlement_record_index(slot) else {',
            ),
        )
        for relative, snippet in entries:
            with self.subTest(file=relative, snippet=snippet):
                self.assertIn(snippet, self.read(relative))
        # The feature-gated role entry exists on both manifest wrappers.
        self.assertEqual(
            self.read(ROLE_MANIFEST).count(
                '#[cfg(feature = "unified-cpu-pool")]\n    pub fn authorize_role('
            ),
            2,
        )

    def test_rust_contrast_test_pins_default_rejection_and_unified_admission(self):
        source = self.read(UNIFIED_CONTRAST_TEST)
        self.assertEqual(
            source.splitlines()[0], '#![cfg(feature = "unified-cpu-pool")]'
        )
        for name in (
            "legacy_authorize_business_core_still_rejects_cpu0",
            "legacy_authorize_business_core_still_keeps_cpu1_through_cpu3_as_business_cpus",
            "unified_candidate_admits_cpu0_while_legacy_gate_still_denies_it",
        ):
            with self.subTest(test=name):
                self.assertIn(f"fn {name}()", source)
        self.assertIn("Err(Error::Unauthorized)", source)
        self.assertIn("candidate model admits a healthy, admitted CPU0", source)

    def test_all_key_default_rejection_points_are_still_present(self):
        checked = 0
        for group, entries in BOUNDARY_SNIPPETS.items():
            for label, relative, needle in entries:
                with self.subTest(group=group, point=label):
                    self.assert_boundary(relative, needle)
                    checked += 1
        # Guard against an accidental empty/truncated inventory.
        self.assertGreaterEqual(checked, 40)

    def test_cpu0_gate_counts_are_unchanged(self):
        self.assertEqual(
            self.read(ROLE_BUDGET).count("if cpu != CONTROL_CPU"),
            10,
            msg="role_budget_v0199.rs CPU0-only checks changed; same-batch plan required",
        )
        self.assertEqual(
            self.read(SIGNED_RESIDENT).count("assert_eq!(cpu::slot(), 0);"),
            2,
            msg="signed_resident.rs CPU0 slot assertions changed",
        )
        # Pin every original owner separately, including the cold OFF
        # check. Only the domain-budget profile can offer a stopped root.
        loader = self.read(ROLE_LOADER)
        owner = "registered_slot() != Some(profile::CONTROL_CPU)"
        guarded = ("load_role_with_identity", "detached_role",
                   "admit_linux_runtime_candidate", "role_stop_verified",
                   "retire_or_collect")
        self.assertEqual(loader.count(owner), len(guarded))
        for name in guarded:
            body = loader.split(f"fn {name}(", 1)[1].split("\n}", 1)[0]
            self.assertIn(owner, body, name)
        self.assertIn(
            '#[cfg(all(cyxia_startup_catalog, feature = "v0303-domain-budget-trial"))]\n'
            "pub(super) fn retire_or_collect(", loader,
        )

    def test_preparation_document_exists_and_states_the_unmet_status(self):
        document = self.read(DOC)
        for facet in REQUIRED_DOC_FACETS:
            with self.subTest(facet=facet):
                self.assertIn(facet, document)
        for phrase in (
            "8 个 gap",
            "全部 `OPEN`",
            "默认构建",
            "QEMU",
            "UNKNOWN",
            "I10",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, document)


if __name__ == "__main__":
    unittest.main()

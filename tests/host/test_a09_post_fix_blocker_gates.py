"""A09 F10 post-fix blocker verification carrier (read-only host test).

The REVIEW found five blocker/should-fix negative cases in the default-off
``unified-cpu-pool`` owner-bound scheduler candidate (REV-01..05).  F01 owns
the production fix in a separate worktree; this carrier makes the dependency
explicit and is written to be **RED before that fix is merged and GREEN
after**.  It changes no production behaviour, no formal design/gate and no
other worktree.

The read-only source pins normally inspect this worktree.  Set
``CYXIA_POST_FIX_SOURCE_ROOT`` to another worktree to check its fixed source
without modifying it.  The carrier files themselves (script, REV-24 host
tests, documentation) are always checked in this worktree.

Run from the worktree root through the repository wrapper:

    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_post_fix_blocker_gates -v
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import unittest


WORKTREE = Path(__file__).resolve().parents[2]
SOURCE_ROOT = Path(
    os.environ.get("CYXIA_POST_FIX_SOURCE_ROOT", str(WORKTREE))
).resolve()
POST_FIX_SCRIPT = WORKTREE / "tools/a09_post_fix_blocker_selfcheck.py"
MAIN_SELFCHECK = WORKTREE / "tools/a09_r2_post_integration_selfcheck.py"
POST_FIX_DOC = (
    WORKTREE
    / "docs/implementation/a09-f10-post-fix-blocker-acceptance-20261219.md"
)
EXPECTED_CASE_IDS = {
    "epoch_max",
    "source_gen_stale",
    "target_busy",
    "not_entered_contradiction",
    "owner_identity_collision",
}


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class A09PostFixBlockerGates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = _load(POST_FIX_SCRIPT, "a09_post_fix_blocker_selfcheck")
        cls.main_selfcheck = _load(
            MAIN_SELFCHECK, "a09_r2_post_integration_selfcheck"
        )

    def test_owner_stop_blocker_fix_contract_is_present(self):
        # EXPECTED RED until F01's owner_stop/identity fix is merged here.
        # On the pre-fix worktree every item below names an actual missing fix.
        failures = self.script.source_contract_failures(SOURCE_ROOT)
        self.assertFalse(
            failures,
            msg=(
                f"F01 REVIEW blocker fix dependency is not present in "
                f"{SOURCE_ROOT} (EXPECTED RED before F01 merges):\n  - "
                + "\n  - ".join(failures)
            ),
        )

    def test_blocker_negative_tests_exist_under_the_explicit_feature(self):
        failures = self.script.required_test_failures(SOURCE_ROOT)
        self.assertFalse(
            failures,
            msg=(
                f"F01 REVIEW blocker negative tests are not present in "
                f"{SOURCE_ROOT} (EXPECTED RED before F01 merges):\n  - "
                + "\n  - ".join(failures)
            ),
        )

    def test_review_blocker_cases_cover_all_five_negative_ids(self):
        ids = {case["id"] for case in self.script.BLOCKER_CASES}
        self.assertEqual(ids, EXPECTED_CASE_IDS)
        seen_reviews = set()
        for case in self.script.BLOCKER_CASES:
            with self.subTest(case=case["id"]):
                self.assertRegex(case["review"], r"^REV-\d+$")
                seen_reviews.add(case["review"])
                self.assertTrue(case["summary"])
                self.assertTrue(case["rust_tests"])
                for name in case["rust_tests"]:
                    self.assertRegex(name, r"^[a-z0-9_]+$")
        self.assertEqual(
            seen_reviews,
            {"REV-01", "REV-02", "REV-03", "REV-04", "REV-05"},
        )

    def test_post_fix_groups_separate_default_and_feature_commands(self):
        self.assertTrue(self.script.DEFAULT_COMMANDS)
        self.assertTrue(self.script.FEATURE_COMMANDS)
        for command in self.script.DEFAULT_COMMANDS:
            with self.subTest(default=command[:8]):
                self.assertNotIn("--features", command)
                self.assertNotIn("unified-cpu-pool", command)
        for command in self.script.FEATURE_COMMANDS:
            with self.subTest(feature=command[:8]):
                self.assertIn("--features", command)
                position = command.index("--features")
                self.assertEqual(
                    command[position + 1 : position + 2],
                    ("unified-cpu-pool",),
                )
                self.assertIn("cyxia-prototype", command)
                self.assertIn("--test", command)
                self.assertIn("unified_cpu_owner_scheduler", command)

    def test_rev24_slot_mapping_and_claim_key_behavior_tests_are_present(self):
        finish = (
            WORKTREE
            / "kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "let Some(index) = settlement::settlement_record_index(slot) else {",
            finish,
        )
        self.assertIn("retire_cpu0(", finish)
        settlement = (
            WORKTREE
            / "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
        ).read_text(encoding="utf-8")
        self.assertIn("unified_slots::record_of(slot)", settlement)
        # REV-24 is a host-test fix only: it must not rewrite the production
        # file (which would also invalidate the bound Chromium source digests).
        self.assertNotIn("settlement_record(", finish)

        settlement = (
            WORKTREE
            / "kernel/src/arch/aarch64/production/signed_business/settlement.rs"
        ).read_text(encoding="utf-8")
        self.assertNotIn("test_publish_with_key", settlement)

        host_test = (
            WORKTREE / "tests/host/test_signed_scheduler_settlement.py"
        ).read_text(encoding="utf-8")
        for token in (
            "def test_settlement_finish_record_guard_resolves_cpu0_and_rejects_unknown(",
            "def test_unified_cpu_pool_candidate_claim_key_mismatch_is_rejected(",
            "TEST_PUBLISH_HELPER = r\'\'\'",
            "MISMATCH_CASES = r\'\'\'",
            '"-C", "overflow-checks=off"',
            "program, 31, (",
        ):
            with self.subTest(test=token):
                self.assertIn(token, host_test)

        for test_name in (
            "unified_candidate_rejects_substituted_claim_key_without_accounting",
            "unified_candidate_rejects_substituted_generation_without_accounting",
            "unified_candidate_rejects_a_record_misrouted_to_another_mailbox",
        ):
            with self.subTest(test=test_name):
                self.assertIn(f"fn {test_name}()", host_test)
                self.assertIn("settlement::test_publish_with_key(", host_test)
                self.assertIn("recover_admitted(1, true, 100_000)", host_test)

        # The shared .in template stays byte-unchanged; the three mismatch
        # tests are injected only into the derived host program.
        harness = (
            WORKTREE / "tests/host/native_scheduler_settlement_harness.rs.in"
        ).read_text(encoding="utf-8")
        self.assertNotIn("test_publish_with_key", harness)
        self.assertNotIn(
            "unified_candidate_rejects_substituted_claim_key_without_accounting",
            harness,
        )

    def test_main_selfcheck_lists_post_fix_group_and_prototype_targets(self):
        targets = set(
            self.main_selfcheck.PROTOTYPE_CANDIDATE_TEST_TARGETS
        )
        self.assertEqual(
            targets, {"unified_cpu_owner_scheduler", "unified_completion_supply",
                      "f02_domain_scheduler_integration"}
        )
        prototype_commands = [
            command
            for command in self.main_selfcheck.FEATURE_COMMANDS
            if "cyxia-prototype" in command
        ]
        self.assertEqual(len(prototype_commands), 1)
        for target in targets:
            self.assertIn(target, prototype_commands[0])
            self.assertIn("--test", prototype_commands[0])
        self.assertTrue(self.main_selfcheck.POST_FIX_COMMANDS)
        joined = " ".join(
            " ".join(command)
            for command in self.main_selfcheck.POST_FIX_COMMANDS
        )
        self.assertIn("a09_post_fix_blocker_selfcheck.py", joined)

    def test_post_fix_document_records_dependency_and_commands(self):
        document = POST_FIX_DOC.read_text(encoding="utf-8")
        for facet in (
            "REV-24",
            "REV-01",
            "REV-02",
            "REV-03",
            "REV-04",
            "REV-05",
            "F01",
            "RED",
            "GREEN",
            "--run default",
            "--run feature",
            "--features unified-cpu-pool",
            "PREPARATION_ONLY",
            "NOT_READY",
        ):
            with self.subTest(facet=facet):
                self.assertIn(facet, document)

    def test_candidate_feature_stays_default_off(self):
        for relative, expected in (
            ("kernel/Cargo.toml", 'unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]'),
            (
                "crates/kernel-core/Cargo.toml",
                'unified-cpu-pool = ["v0303-realtime"]',
            ),
            (
                "crates/prototype/Cargo.toml",
                'unified-cpu-pool = ["dep:cyxia-kernel-core", "cyxia-kernel-core/unified-cpu-pool"]',
            ),
        ):
            with self.subTest(manifest=relative):
                lines = (WORKTREE / relative).read_text(encoding="utf-8").splitlines()
                self.assertIn(expected, [line.strip() for line in lines])
                defaults = [
                    line for line in lines if line.strip().startswith("default = [")
                ]
                if relative == "crates/prototype/Cargo.toml":
                    # The prototype manifest has no default feature list at
                    # all; it must not acquire the candidate implicitly.
                    self.assertLessEqual(len(defaults), 1)
                else:
                    self.assertEqual(len(defaults), 1)
                for line in defaults:
                    self.assertNotIn("unified-cpu-pool", line)


if __name__ == "__main__":
    unittest.main()

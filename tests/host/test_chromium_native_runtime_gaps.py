"""T10 native-runtime gap register: fail-closed validation and no false closure.

This is a safe host test only. It does not run a guest, build a kernel or build
Chromium. It re-validates the candidate register against:
  * the linked-profile production_gaps computed from a synthetic ELF (the
    existing sample_kernel from test_chromium_browser_profile), so the register
    cannot drift from tools/chromium_browser_profile.py;
  * every source/doc anchor token and its approximate line (drift -> fail);
  * the frozen verification plan, which must stay NOT_RUN for BP-T17/T18/T19/
    T22/T24 (a register is evidence tracking, never a gate promotion);
  * negative mutations: claimed CLOSED status, missing acceptance/negative
    controls, stale anchors, or a host-evidence-closes policy are rejected.

The three blockers in the register remain OPEN by construction: host evidence
never closes a production gap.
"""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from tests.host.test_chromium_browser_profile import SMALL, sample_kernel
from tools import chromium_browser_profile as linked
from tools import chromium_native_runtime_gaps as gaps
from tools import chromium_port as port
from tools import chromium_va_layout as layout

ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / "docs/design/v0.30.3/verification/browser/verification_plan.json"
RELATED_GROUPS = {"BP-T17", "BP-T18", "BP-T19", "BP-T22", "BP-T24"}


class NativeRuntimeGapRegisterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.register = gaps.load_register()
        contract = port.load_contract()
        dimensions = layout.load_profiles(contract)["profiles"][SMALL]["dimensions"]
        cls.temporary = tempfile.TemporaryDirectory()
        kernel = Path(cls.temporary.name) / "sample.elf"
        kernel.write_bytes(sample_kernel())
        cls.linked = linked.analyze(dimensions, kernel)
        cls.production_gaps = cls.linked["production_gaps"]

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    # -- positive evidence binding ----------------------------------------
    def test_register_validates_against_linked_production_gaps(self):
        summary = gaps.validate_register(self.register, production_gaps=self.production_gaps)
        self.assertTrue(summary["candidate_only"])
        self.assertTrue(summary["production_gaps_checked"])
        self.assertEqual(set(summary["blockers"]), set(gaps.T10_BLOCKERS))
        self.assertGreater(summary["anchors_checked"], 40)
        for name in gaps.T10_BLOCKERS:
            self.assertEqual(summary["blockers"][name]["closure_status"], "OPEN")
            self.assertGreater(summary["blockers"][name]["gaps"], 0)
            self.assertTrue(summary["blockers"][name]["next_slice"].startswith("T10-"))
        # The T10 register covers exactly the linked map minus the VM-contract
        # blocker handled by lane T09; no other production gap may appear or vanish.
        self.assertEqual(set(self.production_gaps) - set(gaps.T10_BLOCKERS), set(gaps.OUT_OF_SCOPE))
        for name in gaps.T10_BLOCKERS:
            self.assertIn(name, self.linked["blockers"])
            self.assertEqual(self.register["blockers"][name]["production_gap_missing"],
                             self.production_gaps[name]["missing"])
        self.assertFalse(self.linked["native_ready"])
        self.assertFalse(self.linked["production_authority"])
        self.assertEqual(self.linked["status"], "BLOCKED_NATIVE_RUNTIME")

    def test_l1_evidence_gap_is_recorded_not_hidden(self):
        scope = self.register["scope"]
        self.assertFalse(scope["l1_profile_revalidatable"])
        self.assertIn("576,613", scope["l1_profile_revalidation_reason"])
        self.assertIn("524,288", scope["l1_profile_revalidation_reason"])
        self.assertFalse(self.production_gaps["BROWSER_PHYSICAL_PAGE_TABLE_METADATA_BUDGETS_UNBOUND"]
                         .get("control_pool_observed", False))

    def test_register_is_candidate_only_without_closure_evidence(self):
        self.assertEqual(self.register["status"], "CANDIDATE_OPEN")
        self.assertEqual(self.register["runtime_validation"], "NOT_RUN")
        self.assertTrue(self.register["governance"]["host_evidence_never_closes"])
        self.assertTrue(self.register["governance"]["no_design_gate_edits"])
        for name in gaps.T10_BLOCKERS:
            self.assertNotIn("closure_evidence", self.register["blockers"][name])

    # -- negative controls: no false closure or drift ---------------------
    def test_closed_status_or_host_only_policy_is_rejected(self):
        mutated = copy.deepcopy(self.register)
        mutated["blockers"][gaps.T10_BLOCKERS[0]]["closure_status"] = "CLOSED"
        with self.assertRaisesRegex(gaps.GapRegisterError, "must stay OPEN"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

        mutated = copy.deepcopy(self.register)
        mutated["governance"]["host_evidence_never_closes"] = False
        with self.assertRaisesRegex(gaps.GapRegisterError, "host_evidence_never_closes"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

        mutated = copy.deepcopy(self.register)
        mutated["status"] = "CLOSED"
        with self.assertRaisesRegex(gaps.GapRegisterError, "CANDIDATE_OPEN"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

    def test_missing_next_slice_evidence_or_escape_is_rejected(self):
        for key in ("acceptance", "negative_controls", "tests", "dependencies"):
            mutated = copy.deepcopy(self.register)
            mutated["blockers"][gaps.T10_BLOCKERS[1]]["next_slice"][key] = []
            with self.subTest(key=key), self.assertRaises(gaps.GapRegisterError):
                gaps.validate_register(mutated, production_gaps=self.production_gaps)

        mutated = copy.deepcopy(self.register)
        mutated["blockers"][gaps.T10_BLOCKERS[2]]["next_slice"]["files"][0]["path"] = "../escape"
        with self.assertRaisesRegex(gaps.GapRegisterError, "escapes the worktree"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

        mutated = copy.deepcopy(self.register)
        mutated["blockers"][gaps.T10_BLOCKERS[0]]["evidence_gaps"][0]["severity"] = "cosmetic"
        with self.assertRaisesRegex(gaps.GapRegisterError, "severity"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

    def test_stale_anchor_token_or_line_is_rejected(self):
        mutated = copy.deepcopy(self.register)
        anchor = mutated["blockers"]["NATIVE_JIT_PUBLICATION_UNBOUND"]["existing_mechanisms"][0]["anchors"][0]
        anchor["token"] = "this token does not exist anywhere in the worktree"
        with self.assertRaisesRegex(gaps.GapRegisterError, "token not found"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

        mutated = copy.deepcopy(self.register)
        anchor = mutated["blockers"]["NATIVE_JIT_PUBLICATION_UNBOUND"]["existing_mechanisms"][0]["anchors"][0]
        anchor["line_hint"] += 500
        with self.assertRaisesRegex(gaps.GapRegisterError, "anchor drifted"):
            gaps.validate_register(mutated, production_gaps=self.production_gaps)

    def test_linked_gap_map_drift_is_rejected(self):
        mutated = copy.deepcopy(self.production_gaps)
        mutated["NATIVE_JIT_PUBLICATION_UNBOUND"]["missing"] = "cleared by a host test"
        with self.assertRaisesRegex(gaps.GapRegisterError, "drifted from the register"):
            gaps.validate_register(self.register, production_gaps=mutated)

        mutated = copy.deepcopy(self.production_gaps)
        mutated.pop("NATIVE_PROCESS_SANDBOX_UNBOUND")
        with self.assertRaisesRegex(gaps.GapRegisterError, "production_gaps keys drifted"):
            gaps.validate_register(self.register, production_gaps=mutated)

    def test_frozen_verification_plan_remains_not_run(self):
        plan = json.loads(PLAN.read_text(encoding="utf-8"))
        self.assertEqual(plan["status"], "Proposed")
        self.assertEqual(plan["runtime_validation"], "NOT_RUN")
        seen = set()
        for group in plan["test_groups"]:
            if group["id"] not in RELATED_GROUPS:
                continue
            seen.add(group["id"])
            self.assertEqual(group["execution_status"], "NOT_RUN")
            self.assertEqual(group["command_status"], "NOT_IMPLEMENTED")
            self.assertIsNone(group["judge"]["implementation"])
            for case in group["cases"]:
                self.assertEqual(case["execution_status"], "NOT_RUN")
                self.assertIsNone(case["result"])
                self.assertEqual(case["evidence_refs"], [])
        self.assertEqual(seen, RELATED_GROUPS)


if __name__ == "__main__":
    unittest.main()

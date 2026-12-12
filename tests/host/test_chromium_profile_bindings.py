"""WP-02 B0 binding-candidate checks: classification, null!=0!=unlimited,
frozen-package immutability, evidence freshness and BA-05 hook interface.

All negatives run on a relocated fixture root so the real frozen design
package and the real candidate file are never mutated.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools import chromium_profile_bindings as tool

ROOT = tool.ROOT
CANDIDATES_REL = tool.DEFAULT_CANDIDATES


def load_real_candidates():
    return json.loads((ROOT / CANDIDATES_REL).read_text(encoding="utf-8"))


def fixture_paths(doc):
    """Every artifact the checker reads or pins, relative to the repo root."""
    paths = {
        tool.FROZEN_PROFILE, tool.FROZEN_PLAN, tool.LOCK, tool.PROFILES,
        tool.BROWSER_LAYOUT, tool.TASK_VM, tool.CATALOG_PROFILE,
        doc["design_source"]["path"], doc["design_plan"]["path"],
    }
    for entry in doc["bindings"].values():
        for ref in entry["evidence_refs"]:
            paths.add(ref["path"])
    return sorted(paths)


class Fixture:
    """A relocated copy of the real artifacts plus a writable candidate file."""

    def __init__(self, tmp: Path):
        self.root = tmp
        self.doc = load_real_candidates()
        for rel in fixture_paths(self.doc):
            target = tmp / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        self.candidates_path = tmp / CANDIDATES_REL
        self.save()

    def save(self):
        self.candidates_path.write_text(
            json.dumps(self.doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def binding(self, key):
        return self.doc["bindings"][key]

    def check(self):
        self.save()
        return tool.classify(self.root, self.candidates_path)

    def expect_error(self, needle=None):
        self.save()
        try:
            tool.classify(self.root, self.candidates_path)
        except tool.BindingError as error:
            message = str(error)
            if needle is not None and needle not in message:
                raise AssertionError(
                    "expected %r in error, got %r" % (needle, message)) from error
            return message
        raise AssertionError("expected BindingError, but classify() passed")


class RealArtifactTests(unittest.TestCase):
    def setUp(self):
        self.doc = load_real_candidates()
        self.frozen = json.loads((ROOT / tool.FROZEN_PROFILE).read_text(encoding="utf-8"))

    def test_thirty_eight_keys_classified(self):
        candidates, candidate_count, unbound_count = tool.classify(ROOT, ROOT / CANDIDATES_REL)
        self.assertEqual(len(candidates["bindings"]), 38)
        self.assertEqual(candidate_count + unbound_count, 38)
        self.assertEqual(candidates["summary"]["total"], 38)
        self.assertEqual(candidate_count, 9)
        self.assertEqual(unbound_count, 29)

    def test_key_set_equals_frozen(self):
        self.assertEqual(set(self.doc["bindings"]), set(self.frozen["bindings"]))

    def test_frozen_package_stays_all_null_unbound(self):
        for key, item in self.frozen["bindings"].items():
            self.assertIsNone(item["value"], key)
            self.assertEqual(item["binding_status"], "UNBOUND", key)

    def test_derivable_keys_are_candidates(self):
        expected = {
            "build.chromium_revision", "build.v8_revision", "build.toolchain_and_arguments",
            "platform.va_layout", "v8.reservation_layout",
            "budget.virtual_ranges_and_mappings", "budget.physical_commit_and_metadata",
            "verification.workflows_and_denominator", "security.web_principal_binding",
        }
        actual = {k for k, e in self.doc["bindings"].items() if e["classification"] == "CANDIDATE"}
        self.assertEqual(actual, expected)

    def test_every_unbound_has_reason_and_evidence(self):
        for key, entry in self.doc["bindings"].items():
            self.assertTrue(entry["evidence_refs"], key)
            if entry["classification"] == "STILL_UNBOUND":
                self.assertIsNone(entry["candidate_value"], key)
                self.assertTrue(entry["blocking_reason"].strip(), key)
                self.assertEqual(entry["binding_status"], "UNBOUND", key)
            else:
                self.assertEqual(entry["binding_status"], "CANDIDATE_PENDING_G1", key)

    def test_owner_and_rule_copied_verbatim(self):
        for key, entry in self.doc["bindings"].items():
            frozen_item = self.frozen["bindings"][key]
            for field in ("owner", "required_before", "evidence_kind", "validation_rule"):
                self.assertEqual(entry[field], frozen_item[field], key + "." + field)

    def test_no_gate_claims(self):
        self.assertEqual(self.doc["status"], "CANDIDATE")
        self.assertEqual(self.doc["gate_claims"], "NONE")
        self.assertEqual(self.doc["runtime_validation"], "NOT_RUN")
        self.assertTrue(self.doc["frozen_design_package_untouched"])

    def test_default_capacity_is_separate_from_the_expanded_trial(self):
        constants = tool.rust_constants(ROOT)
        self.assertEqual(constants["metadata_bytes"], 64 * 1024)
        self.assertEqual(constants["region_slots"], 16)
        self.assertEqual(constants["receipts"], 64)
        self.assertEqual(constants["sparse_pages"], 8)

    def test_denominator_matches_frozen_plan(self):
        plan = json.loads((ROOT / tool.FROZEN_PLAN).read_text(encoding="utf-8"))
        cases = [c for g in plan["test_groups"] for c in g["cases"]]
        value = self.doc["bindings"]["verification.workflows_and_denominator"]["candidate_value"]
        self.assertEqual(value["cases_total"], len(cases))
        self.assertEqual(value["cases_required"], sum(c["obligation"] == "REQUIRED" for c in cases))
        self.assertEqual(value["conditional_case_ids"], ["BP-T17-06"])

    def test_ba05_hooks_cover_five_contexts(self):
        hooks = self.doc["ba05_web_principal_hooks"]["hooks"]
        self.assertEqual(len(hooks), 5)
        ids = [h["hook_id"] for h in hooks]
        self.assertEqual(len(set(ids)), 5)
        binding = self.doc["bindings"]["security.web_principal_binding"]["candidate_value"]
        self.assertEqual(set(binding["hook_ids"]), set(ids))

    def test_cli_report_lists_38_keys(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = tool.main(["report"])
        self.assertEqual(code, 0)
        report = json.loads(buffer.getvalue())
        self.assertEqual(report["total_keys"], 38)
        self.assertEqual(len(report["keys"]), 38)
        self.assertTrue(report["checks_passed"])
        self.assertEqual(report["gate_claims"], "NONE")


class NullSemanticsUnitTests(unittest.TestCase):
    def entry(self, value, zero=None):
        entry = {"candidate_value": value}
        if zero is not None:
            entry["zero_semantics"] = zero
        return entry

    def test_justified_zero_passes(self):
        tool.check_null_semantics("k", self.entry({"n": 0}, {"n": "real derived source value"}))

    def test_unjustified_zero_rejected(self):
        with self.assertRaises(tool.BindingError):
            tool.check_null_semantics("k", self.entry({"n": 0}))

    def test_unlimited_sentinel_rejected(self):
        for word in ("unlimited", "UNBOUNDED", "infinity", "null", "无限"):
            with self.assertRaises(tool.BindingError):
                tool.check_null_semantics("k", self.entry({"s": word}))

    def test_null_leaf_rejected(self):
        with self.assertRaises(tool.BindingError):
            tool.check_null_semantics("k", self.entry({"s": None}))

    def test_negative_rejected(self):
        with self.assertRaises(tool.BindingError):
            tool.check_null_semantics("k", self.entry({"n": -1}))

    def test_float_rejected(self):
        with self.assertRaises(tool.BindingError):
            tool.check_null_semantics("k", self.entry({"n": 1.5}))

    def test_bool_flag_allowed(self):
        tool.check_null_semantics("k", self.entry({"flag": True, "n": 3}))

    def test_null_candidate_value_rejected(self):
        with self.assertRaises(tool.BindingError):
            tool.check_null_semantics("k", {"candidate_value": None})


class NegativeFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = Fixture(Path(self.tmp.name))

    def test_candidate_with_null_value_rejected(self):
        self.fixture.binding("build.chromium_revision")["candidate_value"] = None
        self.fixture.expect_error("non-null candidate_value")

    def test_unbound_without_reason_rejected(self):
        self.fixture.binding("build.runtime_closure")["blocking_reason"] = "  "
        self.fixture.expect_error("blocking_reason")

    def test_zero_fill_rejected(self):
        entry = self.fixture.binding("budget.physical_commit_and_metadata")
        entry["candidate_value"]["metadata_bytes"] = 0
        entry.pop("zero_semantics", None)
        self.fixture.expect_error("zero_semantics")

    def test_unlimited_fill_rejected(self):
        entry = self.fixture.binding("verification.workflows_and_denominator")
        entry["candidate_value"]["execution_status_all"] = "unlimited"
        self.fixture.expect_error("sentinel")

    def test_null_leaf_rejected(self):
        entry = self.fixture.binding("v8.reservation_layout")
        entry["candidate_value"]["containment"] = None
        self.fixture.expect_error("null leaf")

    def test_negative_limit_rejected(self):
        entry = self.fixture.binding("budget.virtual_ranges_and_mappings")
        entry["candidate_value"]["region_slots"] = -1
        self.fixture.expect_error("negative")

    def test_unknown_key_rejected(self):
        self.fixture.doc["bindings"]["bogus.key"] = copy.deepcopy(
            self.fixture.binding("build.runtime_closure"))
        self.fixture.expect_error("key set")

    def test_missing_key_rejected(self):
        del self.fixture.doc["bindings"]["build.v8_revision"]
        self.fixture.expect_error("key set")

    def test_owner_reassignment_rejected(self):
        self.fixture.binding("build.chromium_revision")["owner"] = "someone else"
        self.fixture.expect_error("owner")

    def test_evidence_drift_rejected(self):
        target = self.fixture.root / tool.LOCK
        target.write_bytes(target.read_bytes() + b"\n")
        self.fixture.expect_error("stale evidence")

    def test_default_capacity_source_drift_rejected(self):
        target = self.fixture.root / tool.VM_CAPACITY
        target.write_bytes(target.read_bytes() + b"\n")
        self.fixture.expect_error("stale evidence")

    def test_default_capacity_source_binding_is_required(self):
        entry = self.fixture.binding("budget.physical_commit_and_metadata")
        entry["evidence_refs"] = [ref for ref in entry["evidence_refs"]
                                  if ref["path"] != tool.VM_CAPACITY]
        self.fixture.expect_error("default capacity source")

    def test_image_capacity_requires_a_single_root(self):
        target = self.fixture.root / tool.TASK_VM
        original = target.read_text(encoding="utf-8")
        changed = original.replace('not(feature = "v0303-native-fork-vm-trial")',
                                   'feature = "v0303-native-fork-vm-trial"', 1)
        self.assertNotEqual(original, changed)
        target.write_text(changed, encoding="utf-8")
        for entry in self.fixture.doc["bindings"].values():
            for ref in entry["evidence_refs"]:
                if ref["path"] == tool.TASK_VM:
                    ref["sha256"] = tool.sha256_file(target)
        self.fixture.expect_error("CAPACITY_PROFILE default selector")

    def test_expanded_default_selector_cannot_inherit_old_capacity(self):
        target = self.fixture.root / tool.TASK_VM
        original = target.read_text(encoding="utf-8")
        changed = original.replace("DeploymentProfile::bounded_trial_v1()",
                                   "DeploymentProfile::browser_capacity_trial_v2()")
        self.assertNotEqual(original, changed)
        target.write_text(changed, encoding="utf-8")
        for entry in self.fixture.doc["bindings"].values():
            for ref in entry["evidence_refs"]:
                if ref["path"] == tool.TASK_VM:
                    ref["sha256"] = tool.sha256_file(target)
        self.fixture.expect_error("CAPACITY_PROFILE default selector")

    def test_rebound_default_capacity_change_cannot_inherit_old_candidate(self):
        target = self.fixture.root / tool.VM_CAPACITY
        original = target.read_text(encoding="utf-8")
        prefix, body = original.split("pub const fn bounded_trial_v1()", 1)
        changed = body.replace("metadata_bytes: 64 * 1024,", "metadata_bytes: 65 * 1024,", 1)
        self.assertNotEqual(body, changed)
        target.write_text(prefix + "pub const fn bounded_trial_v1()" + changed, encoding="utf-8")
        for entry in self.fixture.doc["bindings"].values():
            for ref in entry["evidence_refs"]:
                if ref["path"] == tool.VM_CAPACITY:
                    ref["sha256"] = tool.sha256_file(target)
        self.fixture.expect_error("metadata_bytes mismatch")

    def test_resident_trial_cannot_become_the_default(self):
        target = self.fixture.root / tool.TASK_VM
        original = target.read_text(encoding="utf-8")
        changed = original.replace("DeploymentProfile::bounded_trial_v1()",
                                   "DeploymentProfile::browser_resident_trial_v5()")
        self.assertNotEqual(original, changed)
        target.write_text(changed, encoding="utf-8")
        for entry in self.fixture.doc["bindings"].values():
            for ref in entry["evidence_refs"]:
                if ref["path"] == tool.TASK_VM:
                    ref["sha256"] = tool.sha256_file(target)
        self.fixture.expect_error("CAPACITY_PROFILE default selector")

    def test_arena_default_selector_cannot_inherit_old_capacity(self):
        target = self.fixture.root / tool.TASK_VM
        original = target.read_text(encoding="utf-8")
        changed = original.replace("DeploymentProfile::bounded_trial_v1()",
                                   "DeploymentProfile::browser_group_capacity_trial_v3()")
        self.assertNotEqual(original, changed)
        target.write_text(changed, encoding="utf-8")
        for entry in self.fixture.doc["bindings"].values():
            for ref in entry["evidence_refs"]:
                if ref["path"] == tool.TASK_VM:
                    ref["sha256"] = tool.sha256_file(target)
        self.fixture.expect_error("CAPACITY_PROFILE default selector")

    def test_frozen_profile_drift_rejected(self):
        target = self.fixture.root / tool.FROZEN_PROFILE
        target.write_bytes(target.read_bytes() + b"\n")
        self.fixture.expect_error("drifted")

    def test_frozen_value_assigned_rejected(self):
        # Re-pin the digest so the freshness guard passes and the immutability
        # guard itself must catch the assigned value.
        frozen_path = self.fixture.root / tool.FROZEN_PROFILE
        frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
        frozen["bindings"]["build.chromium_revision"]["value"] = "0" * 40
        frozen_path.write_text(json.dumps(frozen, ensure_ascii=False), encoding="utf-8")
        import hashlib
        self.fixture.doc["design_source"]["sha256"] = hashlib.sha256(
            frozen_path.read_bytes()).hexdigest()
        self.fixture.expect_error("was assigned a value")

    def test_denominator_mismatch_rejected(self):
        entry = self.fixture.binding("verification.workflows_and_denominator")
        entry["candidate_value"]["cases_total"] = 123
        self.fixture.expect_error("denominator")

    def test_geometry_mismatch_rejected(self):
        entry = self.fixture.binding("v8.reservation_layout")
        entry["candidate_value"]["sandbox_bytes"] = 1
        self.fixture.expect_error("sandbox")

    def test_gate_claim_rejected(self):
        self.fixture.doc["status"] = "FROZEN"
        self.fixture.expect_error("status must be CANDIDATE")

    def test_bound_status_rejected(self):
        self.fixture.binding("build.chromium_revision")["binding_status"] = "BOUND"
        self.fixture.expect_error("never BOUND")

    def test_ba05_duplicate_hook_rejected(self):
        hooks = self.fixture.doc["ba05_web_principal_hooks"]["hooks"]
        hooks[1]["hook_id"] = hooks[0]["hook_id"]
        self.fixture.expect_error("unique")

    def test_ba05_missing_hook_rejected(self):
        self.fixture.doc["ba05_web_principal_hooks"]["hooks"].pop()
        self.fixture.expect_error("five")

    def test_summary_mismatch_rejected(self):
        self.fixture.doc["summary"]["candidate"] = 8
        self.fixture.expect_error("summary.candidate")

    def test_cli_check_exit_codes(self):
        # Healthy fixture exits 0.
        self.fixture.save()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = tool.main(["check", "--root", str(self.fixture.root)])
        self.assertEqual(code, 0)
        # Drifted evidence exits 1 with a stderr message.
        target = self.fixture.root / tool.PROFILES
        target.write_bytes(target.read_bytes() + b" ")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = tool.main(["check", "--root", str(self.fixture.root)])
        self.assertEqual(code, 1)
        self.assertIn("chromium-profile-bindings:", err.getvalue())


if __name__ == "__main__":
    unittest.main()

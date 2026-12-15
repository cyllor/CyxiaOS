import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import design_archive
from tools import reconcile_v0302_proof_review as r

ROOT = Path(__file__).resolve().parents[1]
HISTORY = design_archive.archived_root(ROOT)


class ProofReview(unittest.TestCase):
    def test_exact_design_and_current_legacy_delta(self):
        result = r.report(ROOT)
        self.assertEqual(result["kind"], "REVIEW_ONLY_NOT_FROZEN")
        self.assertEqual(result["document_revision"], "attachment-r2")
        self.assertEqual(result["source_commit"], r.custody.SOURCE_COMMIT)
        self.assertEqual(result["initial_design_commit"], r.custody.INITIAL_DESIGN_COMMIT)
        self.assertEqual(result["initial_manifest_sha256"], r.custody.INITIAL_MANIFEST_SHA256)
        self.assertNotEqual(result["manifest_sha256"], result["initial_manifest_sha256"])
        self.assertNotIn("design_commit", result)
        self.assertEqual(result["stable_ids"], 127)
        self.assertEqual(result["new_id_count"], 44)
        self.assertEqual(result["conditional_arch_rows"], ["V302-CP06", "V302-VM03", "V302-VM04"])
        self.assertEqual(result["stable_design_counts"], {"ARCH_A53": 27, "MODEL_CHECK": 84,
                                                         "RUNTIME_QEMU": 127, "STATIC_EL1": 51})
        legacy = r.legacy_proofs((ROOT / r.historical.INVENTORY).read_bytes())
        m14_added = [{"id": "M14", "design_missing_in_legacy": ["ARCH_A53"],
                      "legacy_additional_preserve": []}]
        self.assertEqual(result["legacy_discrepancies"],
                         [] if "ARCH_A53" in legacy["M14"] else m14_added)
        # The current table repaired this declaration, but the initial table's
        # omission and R11 attribution remain review facts rather than approval.
        self.assertEqual(result["previous_v0302_design_discrepancies"], m14_added)
        record = result["historical_preservation_review"][0]
        self.assertTrue(record["design_table_lists_proof"])
        self.assertFalse(record["previous_v0302_table_lists_proof"])
        self.assertFalse(record["v0301_direct_source_table_lists_proof"])
        self.assertEqual(record["current_design_status"], "PRESENT_PENDING_REVIEW")
        self.assertEqual(record["source_attribution_status"], "REVIEW_REQUIRED")
        self.assertEqual(result["historical_lock_review"], r.historical_sources(ROOT))
        self.assertEqual(result["stable_matrix_revised_rows"], 39)
        self.assertEqual(result["explicit_revision_v0302_ids"], [
            "A01", "A02", "A03", "A04", "A09", "A11", "A15", "A16",
            "E03", "E07", "E13", "E14", "J01", "J07", "J10", "J13"])
        self.assertEqual(len(result["revised_rows_without_explicit_revision"]), 23)
        self.assertIn("SEC-M14", result["revised_rows_without_explicit_revision"])
        self.assertEqual((result["G0"], result["G1"], result["verdicts_created"]), ("REVIEW_PENDING", "NOT_READY", 0))
        self.assertEqual(result["runtime_status"], "NOT_RUN")

    def test_historical_m14_removal_remains_visible(self):
        inventory = ROOT / r.historical.INVENTORY
        obj = json.loads(inventory.read_bytes())
        next(c for c in obj["cases"] if c["id"] == "M14")["g5_additional"] = []
        changed = json.dumps(obj).encode()
        read_bytes = Path.read_bytes
        def read_with_missing_m14(path):
            return changed if path == inventory else read_bytes(path)
        with patch.object(Path, "read_bytes", read_with_missing_m14):
            result = r.report(ROOT)
        self.assertEqual(result["historical_inventory_sha256"], r.custody.digest(changed))
        record = result["historical_preservation_review"][0]
        self.assertEqual(record["id"], "M14")
        self.assertEqual(record["proof_class"], "ARCH_A53")
        self.assertEqual(record["inventory_status"], "MISSING_PENDING_REVIEW")
        self.assertEqual(record["source_commit"], "55c28a93df085dc74eea465e11a748a06adeb569")
        self.assertTrue(record["design_table_lists_proof"])
        self.assertFalse(record["previous_v0302_table_lists_proof"])
        self.assertEqual(record["current_design_status"], "PRESENT_PENDING_REVIEW")
        self.assertEqual(result["legacy_discrepancies"], [{
            "id": "M14", "design_missing_in_legacy": ["ARCH_A53"], "legacy_additional_preserve": []}])
        self.assertEqual((result["G0"], result["G1"], result["verdicts_created"]),
                         ("REVIEW_PENDING", "NOT_READY", 0))

    def test_historical_m14_present_is_not_approval(self):
        inventory = ROOT / r.historical.INVENTORY
        obj = json.loads(inventory.read_bytes())
        next(c for c in obj["cases"] if c["id"] == "M14")["g5_additional"] = ["ARCH_A53"]
        changed = json.dumps(obj).encode()
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", lambda p: changed if p == inventory else read_bytes(p)):
            result = r.report(ROOT)
        record = result["historical_preservation_review"][0]
        self.assertEqual(record["inventory_status"], "PRESENT_PENDING_REVIEW")
        self.assertTrue(record["design_table_lists_proof"])
        self.assertFalse(record["previous_v0302_table_lists_proof"])
        self.assertFalse(record["v0301_direct_source_table_lists_proof"])
        self.assertEqual(record["source_inventory_sha256"],
                         "78d79b0933f23433c105a03f6fcbdb121059ad8459834ab6ce6832edc507ac53")
        self.assertEqual(record["source_attribution_status"], "REVIEW_REQUIRED")
        self.assertEqual(result["legacy_discrepancies"], [])
        self.assertEqual((result["G0"], result["G1"], result["runtime_status"], result["verdicts_created"]),
                         ("REVIEW_PENDING", "NOT_READY", "NOT_RUN", 0))

    def test_missing_current_m14_is_not_hidden_by_historical_presence(self):
        without_arch = {"M14": {"RUNTIME_QEMU", "STATIC_EL1", "MODEL_CHECK"}}
        with_arch = {"M14": without_arch["M14"] | {"ARCH_A53"}}
        record = r.historical_preservation_review(
            without_arch, with_arch, without_arch, without_arch)[0]
        self.assertFalse(record["design_table_lists_proof"])
        self.assertEqual(record["current_design_status"], "MISSING_PENDING_REVIEW")
        self.assertEqual(record["inventory_status"], "PRESENT_PENDING_REVIEW")
        self.assertEqual(record["source_attribution_status"], "REVIEW_REQUIRED")

    def test_rewritten_historical_lock_cannot_anchor_a_review(self):
        lock = HISTORY / r.historical.LOCK
        proposed = json.loads(lock.read_bytes())
        proposed["source_commit"] = "1" * 40
        # The previous verifier accepted the internal hash while its source
        # attribution came from a replaced lock file.
        self.assertEqual(r.historical.freeze_digest(proposed["sources"]), proposed["baseline_sha256"])
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", lambda p: json.dumps(proposed).encode()
                          if p == lock else read_bytes(p)):
            with self.assertRaisesRegex(ValueError, "historical lock identity"):
                r.historical_sources(ROOT)

    def test_reference_requires_an_exact_commit_object(self):
        with self.assertRaisesRegex(ValueError, "full Git SHA"):
            r.review_reference_commits(ROOT, "457fe3f2", {})
        with patch.object(r, "git_object", return_value=b"tag\n"):
            with self.assertRaisesRegex(ValueError, "does not name a commit"):
                r.review_reference_commits(ROOT, "1" * 40, {})

    def test_reference_keeps_the_initial_manifest_anchor(self):
        package = HISTORY / r.custody.DESIGN
        initial_manifest = (package / r.custody.ATTACH
                            / "history/initial-v0302-SHA256SUMS.txt").read_bytes()
        self.assertEqual(r.custody.digest(initial_manifest), r.custody.INITIAL_MANIFEST_SHA256)
        self.assertNotEqual(r.custody.digest(initial_manifest), r.custody.MANIFEST_SHA256)

        def read_source(root, kind, name):
            if kind == "-t":
                return b"commit\n"
            if kind == "tree":
                self.assertIn(name.split(":", 1)[0],
                              (r.DESIGN_SOURCE, r.custody.INITIAL_DESIGN_COMMIT))
                return b"same initial tree"
            if name == f"{r.DESIGN_SOURCE}:{r.custody.DESIGN}/{r.custody.MANIFEST}":
                return initial_manifest
            return b"changed initial payload"

        # The old anchor must be accepted despite the new attachment manifest;
        # an altered old payload must still be rejected independently.
        with patch.object(r, "git_object", side_effect=read_source):
            with self.assertRaisesRegex(ValueError, "design source payload differs"):
                r.review_reference_commits(ROOT, "1" * 40, {})

    def test_revision_git_input_rejects_a_replaced_manifest_or_document(self):
        package = HISTORY / r.custody.DESIGN
        mapping = json.loads((package / r.custody.ATTACH / "文档映射.json").read_bytes())
        incomplete = dict(mapping, documents=mapping["documents"][:-1])
        with self.assertRaisesRegex(ValueError, "revision input module set mismatch"):
            r.review_revision_input(ROOT, incomplete)
        manifest = (package / r.custody.ATTACH
                    / "history/attachment-r1-SHA256SUMS.txt").read_bytes()
        manifest_name = (f'{mapping["revision_source"]["commit"]}:'
                         f'{r.custody.DESIGN}/{r.custody.MANIFEST}')
        for replace_manifest in (True, False):
            def replaced(root, kind, name):
                self.assertEqual(kind, "blob")
                if name == manifest_name and not replace_manifest:
                    return manifest
                return b"replaced source input"
            reason = "revision input manifest differs" if replace_manifest else "revision input DOCX differs"
            with self.subTest(manifest=replace_manifest), \
                    patch.object(r, "git_object", side_effect=replaced), \
                    self.assertRaisesRegex(ValueError, reason):
                r.review_revision_input(ROOT, mapping)

    def test_range_and_row_identity(self):
        self.assertEqual(r.expand("A01–A03,A15"), {"A01", "A02", "A03", "A15"})
        for expr in ("A00", "A03–A01", "A01–E03", "A01,A01", "A1", "X01", "A01–A02,A02"):
            with self.subTest(expr=expr), self.assertRaises(ValueError):
                r.expand(expr)
        valid = [r.HEADER, ["A01", "A01", "—", "—"]]
        self.assertEqual(r.stable_proofs(valid, {"A01"}), {"A01": {"STATIC_EL1", "RUNTIME_QEMU"}})
        for rows, expected in ((valid, {"A02"}), (valid + [valid[1]], {"A01"}),
                               ([r.HEADER, ["A01", "A02", "—", "—"]], {"A01"})):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                r.stable_proofs(rows, expected)

    def test_legacy_identity_and_class_misbindings(self):
        raw = (ROOT / r.historical.INVENTORY).read_bytes()
        for field, value in (("test_id", 65538), ("test_id", True), ("id", "P02"),
                             ("g4_required", ["ARCH_A53", "RUNTIME_QEMU"]),
                             ("g5_additional", ["STATIC_EL1"]),
                             ("g4_required", ["RUNTIME_QEMU", "RUNTIME_QEMU"])):
            obj = json.loads(raw)
            obj["cases"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                r.legacy_proofs(json.dumps(obj).encode())
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            r.legacy_proofs(raw.replace(b'"required_ids": 127,', b'"required_ids": 127, "required_ids": 127,'))

    def test_differences_preserve_both_directions(self):
        design = {"M14": {"RUNTIME_QEMU", "STATIC_EL1"}}
        legacy = {"M14": {"RUNTIME_QEMU", "ARCH_A53"}}
        self.assertEqual(r.differences(design, legacy), [{"id": "M14", "design_missing_in_legacy": ["STATIC_EL1"],
                                                        "legacy_additional_preserve": ["ARCH_A53"]}])
        with self.assertRaises(ValueError):
            r.differences(design, {})

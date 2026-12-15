"""Cross-check the current design custody, proof review and test registry."""

import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools import design_archive
from tools import reconcile_v0302_proof_review as review
from tools import verify_v0302_design_custody as custody
from tools import verify_v0302_test_registry_candidate as registry

ROOT = Path(__file__).resolve().parents[1]
HISTORY = design_archive.archived_root(ROOT)


class V0302SourceReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.review = review.report(ROOT)
        cls.registry = registry.verify(ROOT, (HISTORY / registry.CANDIDATE).read_bytes())

    def test_review_matches_pinned_sources_and_stays_pending(self):
        base = self.registry["inherited_registry_source"]
        for key in ("document_revision", "source_commit", "f15_sha256"):
            self.assertEqual(self.review[key], base[key])
        for key in ("initial_design_commit", "initial_manifest_sha256"):
            self.assertEqual(self.review[key], self.registry[key])
        self.assertEqual(self.review["manifest_sha256"], base["design_manifest_sha256"])
        self.assertEqual(self.review["historical_inventory_sha256"], self.registry["legacy_inventory_sha256"])
        self.assertEqual(self.review["revision_source_paragraph_sha256"],
                         self.registry["explicit_revision_source_sha256"])
        for document in (self.review, self.registry):
            self.assertEqual((document["G0"], document["G1"], document["runtime_status"]),
                             ("REVIEW_PENDING", "NOT_READY", "NOT_RUN"))
        lock = review.historical_lock(ROOT)
        self.assertEqual(set(lock["security_tracks"].values()),
                         {self.review["historical_lock_review"]["baseline_sha256"]})

    def test_missing_design_payload_breaks_custody(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / custody.DESIGN
            shutil.copytree(HISTORY / custody.DESIGN, package)
            (package / "README_设计文档索引.md").unlink()
            with self.assertRaisesRegex(ValueError, "closure mismatch"):
                custody.review(root)

    def test_historical_m14_survives_the_design_revision(self):
        (record,) = self.review["historical_preservation_review"]
        self.assertEqual((record["id"], record["proof_class"]), ("M14", "ARCH_A53"))
        self.assertTrue(record["design_table_lists_proof"])
        self.assertFalse(record["v0301_direct_source_table_lists_proof"])
        self.assertFalse(record["previous_v0302_table_lists_proof"])
        self.assertEqual(record["source_attribution_status"], "REVIEW_REQUIRED")
        self.assertEqual(self.registry["pending_historical_proofs"], [dict(record, id="SEC-M14")])

    def test_cannot_drop_historical_proof_import_a_pass_or_relabel_an_assertion(self):
        for change in ("historical proof", "case result", "assertion disposition"):
            with self.subTest(change=change):
                changed = copy.deepcopy(self.registry)
                case = next(row for row in changed["cases"] if row["id"] == "SEC-M14")
                if change == "historical proof":
                    changed["pending_historical_proofs"].clear()
                elif change == "case result":
                    case["runtime_status"] = "PASS"
                else:
                    case["assertion_changed"] = False
                with self.assertRaisesRegex(ValueError, "candidate differs"):
                    registry.verify(ROOT, json.dumps(changed).encode())


if __name__ == "__main__":
    unittest.main()

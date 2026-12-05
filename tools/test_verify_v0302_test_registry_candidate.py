import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import verify_v0302_test_registry_candidate as registry


ROOT = Path(__file__).resolve().parents[1]


class TestRegistryCandidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / registry.CANDIDATE).read_bytes()
        cls.document = registry.verify(ROOT, cls.raw)
        cls.rows = {case["id"]: case for case in cls.document["cases"]}

    def test_exact_declared_cases_and_legacy_aliases(self):
        self.assertEqual(len(self.rows), 159)
        legacy = [case for case in self.rows.values() if "legacy_v4_test_id" in case]
        self.assertEqual(len(legacy), 127)
        self.assertEqual(len({case["legacy_v4_test_id"] for case in legacy}), 127)
        added = [case for case in self.rows.values() if case["id"].startswith("V302-")]
        self.assertEqual(len(added), 32)
        self.assertTrue(all("legacy_v4_test_id" not in case for case in added))
        self.assertEqual(self.document["G1"], "NOT_READY")
        self.assertEqual(self.document["runtime_status"], "NOT_RUN")

    def test_pending_m14_revision_and_conditional_architecture(self):
        explicit = [case for case in self.rows.values() if case.get("semantic_revision") == "v0.30.2"]
        pending = [case for case in self.rows.values() if case.get("assertion_changed")
                   and case["semantic_revision"] is None]
        self.assertEqual((len(explicit), len(pending)), (16, 23))
        self.assertIsNone(self.rows["SEC-M14"]["semantic_revision"])
        self.assertNotIn("ARCH_A53", self.rows["SEC-M14"]["declared_proof_classes"])
        self.assertIn("ARCH_A53", self.rows["V302-VM03"]["conditional_proof_classes"])
        self.assertIn("ARCH_A53", self.rows["V302-VM04"]["conditional_proof_classes"])
        self.assertIn("ARCH_A53", self.rows["V302-SEC02"]["declared_proof_classes"])
        self.assertEqual(self.rows["V302-SEC02"]["conditional_proof_classes"], [])
        self.assertEqual(self.document["pending_historical_proofs"][0]["id"], "SEC-M14")

    def test_known_source_keeps_historical_obligation_pending(self):
        lock = registry.review.historical_lock(ROOT)
        inventory_path = registry.review.historical.INVENTORY
        observed = self.document["legacy_inventory_sha256"]
        record = self.document["pending_historical_proofs"][0]
        self.assertEqual(record["source_attribution_status"], "REVIEW_REQUIRED")
        if observed == registry.review.M14_INVENTORY_SHA256:
            self.assertEqual(record["inventory_status"], "PRESENT_PENDING_REVIEW")
            self.assertEqual(registry.review.historical_sources(ROOT)["source_digest_differences"], [
                {"path": inventory_path, "locked": lock["sources"][inventory_path],
                 "observed": observed}])
        else:
            self.assertEqual(observed, lock["sources"][inventory_path])
            self.assertEqual(record["inventory_status"], "MISSING_PENDING_REVIEW")
        self.assertEqual((self.document["G0"], self.document["G1"],
                          self.document["runtime_status"]), ("REVIEW_PENDING", "NOT_READY", "NOT_RUN"))

    def test_unrelated_historical_source_drift_is_rejected(self):
        path = ROOT / registry.review.historical.BASELINE
        changed = path.read_bytes() + b"\n"
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", lambda p: changed if p == path else read_bytes(p)):
            with self.assertRaisesRegex(ValueError, "requires? reconciliation"):
                registry.build_registry(ROOT)

    def test_mutated_candidate_can_neither_declare_approval_nor_change_case_identity(self):
        for change in ("runtime", "wire_id", "conditional", "semantic_revision", "delete", "boolean"):
            document = copy.deepcopy(self.document)
            rows = {case["id"]: case for case in document["cases"]}
            if change == "runtime":
                document["runtime_status"] = "PASS"
            elif change == "wire_id":
                rows["V302-UT01"]["legacy_v4_test_id"] = rows["A01"]["legacy_v4_test_id"]
            elif change == "conditional":
                rows["V302-VM03"]["conditional_proof_classes"] = []
            elif change == "semantic_revision":
                rows["SEC-M14"]["semantic_revision"] = "v0.30.2"
            elif change == "delete":
                document["cases"].remove(rows["A01"])
            else:
                rows["A01"]["assertion_changed"] = 1
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "candidate differs"):
                registry.verify(ROOT, json.dumps(document).encode())

    def test_duplicate_header_and_replaced_historical_inventory_are_rejected(self):
        duplicate = self.raw.replace(b'"G1": "NOT_READY",', b'"G1": "NOT_READY", "G1": "READY",', 1)
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            registry.verify(ROOT, duplicate)
        path = ROOT / registry.review.historical.INVENTORY
        obj = json.loads(path.read_bytes())
        next(c for c in obj["cases"] if c["id"] == "M14")["g5_additional"] = ["ARCH_A53"]
        changed = json.dumps(obj).encode()
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", lambda p: changed if p == path else read_bytes(p)):
            with self.assertRaisesRegex(ValueError, "historical inventory differs"):
                registry.verify(ROOT, self.raw)


if __name__ == "__main__":
    unittest.main()

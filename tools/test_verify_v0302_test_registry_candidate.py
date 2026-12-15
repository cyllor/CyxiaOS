import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import design_archive
from tools import verify_v0302_test_registry_candidate as registry

ROOT = Path(__file__).resolve().parents[1]
HISTORY = design_archive.archived_root(ROOT)


class TestRegistryCheckSummary(unittest.TestCase):
    def test_success_reports_registry_consistency_without_claiming_execution(self):
        verified = {
            "G0": "REVIEW_PENDING",
            "G1": "NOT_READY",
            "runtime_status": "NOT_RUN",
            "cases": [{"id": "V302-CP01"}, {"id": "V302-CP02"}],
        }
        before = copy.deepcopy(verified)
        result = registry.check_summary(verified)
        self.assertEqual(result["scope"], "design_registry_consistency")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["cases"], 2)
        self.assertEqual(result["formal_acceptance"], {
            "G0": "REVIEW_PENDING", "G1": "NOT_READY", "runtime_status": "NOT_RUN",
        })
        self.assertEqual(result["runtime_execution"], "NOT_ASSESSED")
        self.assertNotIn("runtime_status", result)
        self.assertEqual(verified, before)


class TestRegistryCandidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (HISTORY / registry.CANDIDATE).read_bytes()
        cls.document = registry.verify(ROOT, cls.raw)
        cls.rows = {case["id"]: case for case in cls.document["cases"]}

    def test_exact_declared_cases_and_legacy_aliases(self):
        self.assertEqual(len(self.rows), 199)
        legacy = [case for case in self.rows.values() if "legacy_v4_test_id" in case]
        self.assertEqual(len(legacy), 127)
        self.assertEqual(len({case["legacy_v4_test_id"] for case in legacy}), 127)
        added = [case for case in self.rows.values() if case["id"].startswith("V302-")
                 and not case["id"].startswith("V302-DB")]
        self.assertEqual(len(added), 44)
        self.assertTrue(all("legacy_v4_test_id" not in case for case in added))
        attachment = [case for case in added if case["id"].startswith("V302-CP")]
        self.assertEqual({case["id"] for case in attachment},
                         {f"V302-CP{i:02d}" for i in range(1, 13)})
        self.assertTrue(all(case["introduced_in"] == "v0.30.2-attachment-r1"
                            and case["semantic_revision"] == "v0.30.2-attachment-r1"
                            for case in attachment))
        retained = [case for case in added if not case["id"].startswith("V302-CP")]
        self.assertEqual(len(retained), 32)
        self.assertTrue(all(case["introduced_in"] == "v0.30.2" for case in retained))
        self.assertEqual(self.document["document_revision"], "attachment-r3-cdcf")
        self.assertEqual(self.document["source_commit"], "adac91ffe23a9c2ad29f1f61cdf98f2d7fbf65b5")
        self.assertEqual(self.document["initial_design_commit"], "9fa707058cbd93fa0489e48c983e081271c80da1")
        self.assertEqual(self.document["initial_manifest_sha256"],
                         "87ba1ade0233a706d846f8130012d8e2ddbda95a90b3fd9d3d8f6f8d99a65c88")
        self.assertEqual(self.document["design_commit"], "b06c713e544daf81187bd61d62436b00780cc599")
        self.assertEqual(self.document["G1"], "NOT_READY")
        self.assertEqual(self.document["runtime_status"], "NOT_RUN")

    def test_r3_adds_exact_case_evidence_and_keeps_formal_verdicts_pending(self):
        expected = {f"CDCF-T{i:02}" for i in range(1, 21)} | {f"V302-DB{i:02}" for i in range(1, 9)}
        new = {k: v for k, v in self.rows.items() if v.get("introduced_in") == "v0.30.2-attachment-r3-cdcf"}
        self.assertEqual(set(new), expected)
        for key, row in new.items():
            with self.subTest(case=key):
                self.assertEqual(row["runtime_status"], "NOT_RUN")
                self.assertTrue(row["input_profile"])
                self.assertEqual(row["assertion_sha256"], registry.custody.digest(row["assertion"].encode()))
                source = HISTORY / row["source_path"]
                self.assertIn(f"| {key} | {row['assertion']} | ", source.read_text(encoding="utf-8"))
                self.assertNotIn("legacy_v4_test_id", row)
        self.assertEqual(new["CDCF-T16"]["source_module"], "F08")
        self.assertEqual(new["V302-DB08"]["source_module"], "F15")
        self.assertEqual(new["CDCF-T16"]["declared_proof_symbols"], ["S", "M", "Q", "A"])
        self.assertEqual(new["V302-DB01"]["declared_proof_symbols"], ["S", "M", "Q"])
        self.assertIsNone(self.document["r3_judge"]["frozen_judge"])

    def test_forged_r3_assertion_source_or_navigation_is_rejected(self):
        directory = HISTORY / "docs/design/v0.30.2-attachment-r3-cdcf"
        for suffix in ("01_功能设计/F08_设备驱动中断与IO.md", "01_功能设计/F15_验证验收与工程交付.md",
                       "02_复核附件/文档映射.json", "02_复核附件/新增验收矩阵.md", "02_复核附件/SHA256SUMS.txt"):
            path = directory / suffix
            read = Path.read_bytes
            with self.subTest(source=suffix), patch.object(
                    Path, "read_bytes", lambda p: read(p) + b"\n" if p == path else read(p)):
                with self.assertRaisesRegex(ValueError, "R3 .*digest"):
                    registry.build_registry(ROOT)

    def test_preserved_m14_revision_and_conditional_architecture(self):
        explicit = [case for case in self.rows.values() if case.get("semantic_revision") == "v0.30.2"]
        pending = [case for case in self.rows.values() if case.get("assertion_changed")
                   and case["semantic_revision"] is None]
        self.assertEqual((len(explicit), len(pending)), (16, 23))
        self.assertIsNone(self.rows["SEC-M14"]["semantic_revision"])
        self.assertIn("ARCH_A53", self.rows["SEC-M14"]["declared_proof_classes"])
        self.assertIn("ARCH_A53", self.rows["V302-CP06"]["conditional_proof_classes"])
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
        self.assertTrue(record["design_table_lists_proof"])
        self.assertFalse(record["v0301_direct_source_table_lists_proof"])
        self.assertFalse(record["previous_v0302_table_lists_proof"])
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
        path = HISTORY / registry.review.historical.BASELINE
        changed = path.read_bytes() + b"\n"
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", lambda p: changed if p == path else read_bytes(p)):
            with self.assertRaisesRegex(ValueError, "requires? reconciliation"):
                registry.build_registry(ROOT)

    def test_mutated_candidate_can_neither_declare_approval_nor_change_case_identity(self):
        for change in ("runtime", "g0", "g1", "wire_id", "conditional", "semantic_revision",
                       "cp_revision", "cp_introduction", "cp_conditional", "m14_proof",
                       "delete_cp", "delete", "boolean", "r3_proof", "r3_input", "r3_result"):
            document = copy.deepcopy(self.document)
            rows = {case["id"]: case for case in document["cases"]}
            if change == "runtime":
                document["runtime_status"] = "PASS"
            elif change == "g0":
                document["G0"] = "APPROVED"
            elif change == "g1":
                document["G1"] = "READY"
            elif change == "wire_id":
                rows["V302-UT01"]["legacy_v4_test_id"] = rows["A01"]["legacy_v4_test_id"]
            elif change == "conditional":
                rows["V302-VM03"]["conditional_proof_classes"] = []
            elif change == "semantic_revision":
                rows["SEC-M14"]["semantic_revision"] = "v0.30.2"
            elif change == "cp_revision":
                rows["V302-CP01"]["semantic_revision"] = "v0.30.2"
            elif change == "cp_introduction":
                rows["V302-CP01"]["introduced_in"] = "v0.30.2"
            elif change == "cp_conditional":
                rows["V302-CP06"]["conditional_proof_classes"] = []
            elif change == "m14_proof":
                rows["SEC-M14"]["declared_proof_classes"].remove("ARCH_A53")
            elif change == "delete_cp":
                document["cases"].remove(rows["V302-CP12"])
            elif change == "delete":
                document["cases"].remove(rows["A01"])
            elif change == "r3_proof":
                rows["CDCF-T16"]["declared_proof_symbols"].remove("A")
            elif change == "r3_input":
                rows["V302-DB03"]["input_profile"] = []
            elif change == "r3_result":
                rows["CDCF-T20"]["runtime_status"] = "PASS"
            else:
                rows["A01"]["assertion_changed"] = 1
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "candidate differs"):
                registry.verify(ROOT, json.dumps(document).encode())

    def test_attachment_declaration_requires_explicit_revision_and_unambiguous_proofs(self):
        declaration = ("下列1个 V302-CP 文本 ID 由attachment-r1引入，本修订保留，"
                       "semantic_revision=v0.30.2-attachment-r1，全部 status=NOT_RUN。")
        title = "V302-CP06 在途与未知义务"
        assertion = "适用证明：S、M、Q、A（相关硬件证明适用时）。验收断言：未终结义务不得回收。"
        paragraphs = [declaration, title, assertion]
        row = registry.new_cases(paragraphs, {"V302-CP06"})["V302-CP06"]
        self.assertEqual(row["semantic_revision"], "v0.30.2-attachment-r1")
        self.assertEqual(row["conditional_proof_classes"], ["ARCH_A53"])
        for modified in (
            paragraphs[1:],
            [declaration.replace("下列1个", "下列2个"), title, assertion],
            [declaration.replace("由attachment-r1引入", "由attachment-r2引入"), title, assertion],
            [declaration.replace("由attachment-r1引入，本修订保留", "为本次新增"), title, assertion],
            [declaration.replace("v0.30.2-attachment-r1", "v0.30.2"), title, assertion],
            [declaration.replace("NOT_RUN", "PASS"), title, assertion],
            [declaration, declaration, title, assertion],
        ):
            with self.subTest(paragraphs=modified), self.assertRaisesRegex(ValueError, "semantic revision"):
                registry.new_cases(modified, {"V302-CP06"})
        for proof in ("S、S、Q", "S、Q（相关硬件证明适用时）",
                      "S、A、Q（能力适用时）", "S、Q、A（自行选择）", "S、X、Q"):
            with self.subTest(proof=proof), self.assertRaises(ValueError):
                registry.new_cases([declaration, title, f"适用证明：{proof}。"], {"V302-CP06"})

    def test_current_mandatory_proofs_cannot_be_dropped(self):
        mapping = registry.strict_json((HISTORY / registry.custody.DESIGN / registry.custody.ATTACH
                                        / "文档映射.json").read_bytes())
        f15 = next(d for d in mapping["documents"] if d["module"] == "F15")
        current = (HISTORY / registry.custody.DESIGN / f15["docx_path"]).read_bytes()
        proof_table = registry.review.proof_table
        for test_id, proof in (("M14", "ARCH_A53"), ("P10", "STATIC_EL1")):
            def missing_proof(raw, expected):
                result, paragraphs = proof_table(raw, expected)
                if raw == current:
                    result[test_id].remove(proof)
                return result, paragraphs
            with self.subTest(test_id=test_id, proof=proof), \
                    patch.object(registry.review, "proof_table", side_effect=missing_proof):
                with self.assertRaisesRegex(ValueError, "requires? reconciliation"):
                    registry.build_registry(ROOT)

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

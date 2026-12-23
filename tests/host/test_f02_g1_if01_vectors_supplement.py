"""Host test for the closure-only supplemental G1-IF-01 vectors.

Does not change canonical vectors/spec/oracle bindings.  It invokes the
closure validator which reuses the canonical pure-Python evaluator for five
additional negative cases and proves evaluation does not read the source tree.
"""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "docs/implementation/f02-g1-if01-v1-closure/verify_vectors_supplement.py"
SUPPLEMENT = ROOT / "docs/implementation/f02-g1-if01-v1-closure/vectors_supplement.json"


class SupplementalVectorsTests(unittest.TestCase):
    def test_supplement_closes_tag_level_negative_coverage_without_touching_canonical(self):
        run = subprocess.run(
            [sys.executable, "-B", str(VALIDATOR)], cwd=ROOT, text=True,
            capture_output=True, timeout=120,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        result = json.loads(run.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["canonical_case_count"], 111)
        self.assertEqual(result["canonical_allow_count"], 22)
        self.assertEqual(result["canonical_reject_count"], 89)
        self.assertEqual(result["supplement_case_count"], 5)
        self.assertEqual(result["union_case_count"], 116)
        self.assertTrue(result["evaluation_without_source_tree"])
        self.assertEqual(result["supplement_case_ids"], [
            "supp_neg_one_cpu_cpu0_offline",
            "supp_neg_two_cpu_sparse_stale_generation",
            "supp_neg_four_cpu_cpu0_not_admitted",
            "supp_neg_max_u32_cpu_suspect",
            "supp_neg_cpu0_isa_incompatible",
        ])

    def test_supplement_declares_canonical_binding_and_negative_outcomes(self):
        data = json.loads(SUPPLEMENT.read_text(encoding="utf-8"))
        self.assertTrue(data["canonical_vectors_unchanged"])
        self.assertEqual(data["supplements_canonical_vectors"]["case_count"], 111)
        self.assertEqual(data["supplements_canonical_vectors"]["allow"], 22)
        self.assertEqual(data["supplements_canonical_vectors"]["reject"], 89)
        self.assertEqual(data["allow_count"], 0)
        self.assertEqual(data["reject_count"], 5)
        self.assertEqual(set(data["fill_targets"]), {
            "one_cpu", "two_cpu", "four_cpu", "cpu0", "max_cpu_id",
        })
        self.assertTrue(all(c["kind"] == "negative" for c in data["cases"]))
        self.assertTrue(all(c["gap"] == "positive_negative_vectors" for c in data["cases"]))


if __name__ == "__main__":
    unittest.main()

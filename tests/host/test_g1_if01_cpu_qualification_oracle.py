"""G1-IF-01 preparation-only vectors/oracle host test.

Runs the independent Python qualification oracle only.  No kernel build, QEMU,
device, registry, or formal verdict is involved.  Exit 0 from the oracle proves
only that the pinned preparation material is internally consistent; G1 stays
NOT_READY and both covered gaps stay OPEN in the design register.
"""
from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "g1_if01_cpu_qualification_oracle.py"
VECTORS = ROOT / "tools" / "g1_if01_cpu_qualification_vectors.json"
PROFILE = ROOT / "docs" / "design" / "v0.30.3" / "contracts" / "g1" / "profile_candidate.json"

REQUIRED_LABELS = (
    "single_core",
    "cpu0_business",
    "sparse_cpu_id",
    "empty_eligibility",
    "generation_exhaustion",
    "guest_pause",
    "unknown_health_online_admission",
    "unaffinity",
    "partition_rejection",
    "unique_owner",
    "cpu_billing_conservation",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class G1If01QualificationOracleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))

    def run_oracle(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", str(TOOL), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def write_temp_vectors(self, mutate) -> tuple[tempfile.TemporaryDirectory, Path]:
        tmp = tempfile.TemporaryDirectory()
        data = json.loads(VECTORS.read_text(encoding="utf-8"))
        mutate(data)
        path = Path(tmp.name) / "vectors.json"
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return tmp, path

    def make_design_root(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        bound = self.vectors["source_bindings"]
        paths = [bound["freeze_register"]["path"], bound["profile_candidate"]["path"],
                 bound["design_manifest"]["path"]]
        paths += [entry["path"] for entry in bound["design_sources"]]
        for rel in paths:
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dest)
        return tmp, root

    # --- the checked-in artifact must pass and must not claim any gate ---------

    def test_check_exit_zero_and_reports_preparation_only(self):
        proc = self.run_oracle()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "PREPARATION_ONLY")
        self.assertEqual(result["formal_verdict"], "NOT_RUN")
        self.assertEqual(result["formal_gate_effect"], "none")
        self.assertEqual(result["g1_gate"], "NOT_READY")
        self.assertTrue(result["not_a_formal_registry"])
        self.assertTrue(result["independent_of_rust_candidate"])
        self.assertTrue(result["source_binding"]["ok"])
        self.assertEqual(result["source_binding"]["register"]["family_g1_status"], "NOT_READY")
        for kind in ("positive_negative_vectors", "independent_oracle"):
            self.assertEqual(result["source_binding"]["register"]["gap_states"][kind], "OPEN")
        self.assertEqual(result["deployment_profile"]["status"], "UNBOUND")
        self.assertFalse(result["deployment_profile"]["values_used_by_vectors"])
        self.assertTrue(result["summary"]["all_case_expectations_met"])
        self.assertEqual(
            result["summary"]["coverage_labels"],
            list(REQUIRED_LABELS),
        )
        self.assertGreaterEqual(result["summary"]["qualification_cases"], 30)
        self.assertGreaterEqual(result["summary"]["owner_trace_cases"], 15)
        self.assertGreaterEqual(result["summary"]["billing_trace_cases"], 12)

    def test_required_coverage_labels_and_polarity(self):
        coverage = self.vectors["coverage"]
        all_cases = {}
        for section in ("qualification_cases", "owner_trace_cases", "billing_trace_cases"):
            for case in self.vectors[section]:
                self.assertNotIn(case["id"], all_cases)
                all_cases[case["id"]] = case
        positives = negatives = 0
        for label in REQUIRED_LABELS:
            self.assertIn(label, coverage)
            entry = coverage[label]
            self.assertTrue(entry["case_ids"], label)
            actual = {"positive": 0, "negative": 0}
            for case_id in entry["case_ids"]:
                self.assertIn(case_id, all_cases, f"{label}: {case_id}")
                actual[all_cases[case_id]["kind"]] += 1
            self.assertEqual(entry["polarity"], actual, label)
            positives += actual["positive"]
            negatives += actual["negative"]
        self.assertGreater(positives, 0)
        self.assertGreater(negatives, 0)

        # Every negative vector must expect a rejection / error, not a pass.
        for section in ("owner_trace_cases", "billing_trace_cases"):
            for case in self.vectors[section]:
                if case["kind"] == "negative":
                    expect = case["expect"]
                    self.assertFalse(expect["valid"], case["id"])
                    if section == "owner_trace_cases":
                        self.assertTrue(expect.get("error_code"), case["id"])
                    else:
                        self.assertTrue(expect.get("error_codes"), case["id"])
        for case in self.vectors["qualification_cases"]:
            if case["kind"] == "negative":
                self.assertEqual(case["expect"]["eligible_ids"], [], case["id"])
                self.assertEqual(case["expect"]["decision"], "REJECT_EMPTY_ELIGIBILITY")

    def test_vector_declarations_forbid_formal_claims(self):
        self.assertEqual(
            self.vectors["artifact_kind"],
            "g1_if01_qualification_preparation_vectors_not_verdict",
        )
        self.assertEqual(self.vectors["formal_verdict"], "NOT_RUN")
        self.assertEqual(self.vectors["gate_effect"], "none")
        self.assertIs(self.vectors["not_a_formal_registry"], True)
        self.assertIs(self.vectors["independent_of_rust_candidate"], True)
        self.assertEqual(self.vectors["parameters_from_profile_used"], [])

    def test_profile_parameters_are_unbound_and_not_used(self):
        profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        names = self.vectors["source_bindings"]["profile_candidate"]["parameter_names"]
        self.assertEqual(
            names,
            ["eligible_cpu_count", "accounting_period_ns", "cpu_budget_total_ns",
             "recovery_cpu_reserve_ns"],
        )
        for name in names:
            self.assertEqual(profile["parameters"][name]["status"], "UNBOUND", name)
            self.assertIsNone(profile["parameters"][name]["value"], name)
        self.assertEqual(self.vectors["parameters_from_profile_used"], [])

    def test_oracle_imports_are_stdlib_only(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(
            roots,
            {"__future__", "argparse", "collections", "hashlib", "json", "pathlib", "sys"},
        )

    # --- negative controls: tampering must make the oracle exit 2 -------------

    def test_mutated_positive_expectation_is_rejected(self):
        def mutate(data):
            case = next(c for c in data["qualification_cases"] if c["id"] == "PN-SINGLE-01")
            case["expect"]["eligible_ids"] = [0, 999]

        tmp, path = self.write_temp_vectors(mutate)
        try:
            proc = self.run_oracle("--vectors", str(path))
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["error_code"], "ORACLE_EXPECTATION_FAILED")
            self.assertIn("PN-SINGLE-01", proc.stdout)
        finally:
            tmp.cleanup()

    def test_mutated_negative_expectation_is_rejected(self):
        def mutate(data):
            case = next(c for c in data["owner_trace_cases"] if c["id"] == "OT-DUP-01")
            case["expect"]["error_code"] = "NOT_THE_REAL_ERROR"

        tmp, path = self.write_temp_vectors(mutate)
        try:
            proc = self.run_oracle("--vectors", str(path))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "ORACLE_EXPECTATION_FAILED")
            self.assertIn("OT-DUP-01", proc.stdout)
        finally:
            tmp.cleanup()

    def test_mutated_negative_billing_expectation_is_rejected(self):
        def mutate(data):
            case = next(c for c in data["billing_trace_cases"] if c["id"] == "BT-DOUBLE-TICK-03")
            case["expect"]["error_codes"] = ["NOT_THE_REAL_ERROR"]

        tmp, path = self.write_temp_vectors(mutate)
        try:
            proc = self.run_oracle("--vectors", str(path))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "ORACLE_EXPECTATION_FAILED")
        finally:
            tmp.cleanup()

    def test_missing_anchor_is_rejected(self):
        def mutate(data):
            data["source_bindings"]["design_sources"][0]["anchors"][0] = "THIS ANCHOR DOES NOT EXIST"

        tmp, path = self.write_temp_vectors(mutate)
        try:
            proc = self.run_oracle("--vectors", str(path))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "DESIGN_ANCHOR_MISSING")
        finally:
            tmp.cleanup()

    def test_design_doc_drift_is_rejected(self):
        tmp, root = self.make_design_root()
        try:
            doc = next(iter((sorted(root.glob("docs/design/v0.30.3/分册/*.md")))))
            doc.write_text(doc.read_text(encoding="utf-8") + "\ndrift\n", encoding="utf-8")
            proc = self.run_oracle("--design-root", str(root))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "DESIGN_SOURCE_HASH_MISMATCH")
        finally:
            tmp.cleanup()

    def test_bound_profile_value_is_rejected_even_when_re_pinned(self):
        """A reviewed re-pin still cannot silently consume a bound profile value."""
        tmp, root = self.make_design_root()
        try:
            profile_path = root / self.vectors["source_bindings"]["profile_candidate"]["path"]
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
            profile["parameters"]["eligible_cpu_count"]["value"] = 4
            profile["parameters"]["eligible_cpu_count"]["status"] = "BOUND"
            profile_path.write_text(
                json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            manifest_path = root / self.vectors["source_bindings"]["design_manifest"]["path"]
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            rel_profile = "contracts/g1/profile_candidate.json"
            for item in manifest["files"]:
                if item["path"] == rel_profile:
                    item["sha256"] = sha256(profile_path)
            manifest_path.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            data = json.loads(VECTORS.read_text(encoding="utf-8"))
            data["source_bindings"]["profile_candidate"]["sha256"] = sha256(profile_path)
            data["source_bindings"]["design_manifest"]["sha256"] = sha256(manifest_path)
            vectors_path = Path(tmp.name) / "vectors.json"
            vectors_path.write_text(
                json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            proc = self.run_oracle("--design-root", str(root), "--vectors", str(vectors_path))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(
                json.loads(proc.stdout)["error_code"], "PROFILE_PARAMETER_NO_LONGER_UNBOUND"
            )
        finally:
            tmp.cleanup()

    def test_formal_verdict_claim_is_rejected(self):
        def mutate(data):
            data["formal_verdict"] = "PASS"

        tmp, path = self.write_temp_vectors(mutate)
        try:
            proc = self.run_oracle("--vectors", str(path))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "VECTOR_DECLARATION_INVALID")
            self.assertIn("FORMAL_VERDICT_FORBIDDEN", proc.stderr)
        finally:
            tmp.cleanup()

    # --- the same oracle can judge an externally supplied single trace --------

    def test_judge_external_owner_trace(self):
        positive = next(c for c in self.vectors["owner_trace_cases"] if c["id"] == "OT-MIGRATE-01")
        negative = next(c for c in self.vectors["owner_trace_cases"] if c["id"] == "OT-STOP-01")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.json"
            path.write_text(json.dumps(positive, ensure_ascii=False), encoding="utf-8")
            proc = self.run_oracle("--judge-owner-trace", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["valid"])
            self.assertEqual(payload["status"], "PREPARATION_ONLY")
            self.assertEqual(payload["formal_gate_effect"], "none")
            path.write_text(json.dumps(negative, ensure_ascii=False), encoding="utf-8")
            proc = self.run_oracle("--judge-owner-trace", str(path))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "STOP_NOT_PROVEN")

    def test_judge_external_billing_trace(self):
        positive = next(
            c for c in self.vectors["billing_trace_cases"] if c["id"] == "BT-MIGRATE-ACCUM-02"
        )
        negative = next(
            c for c in self.vectors["billing_trace_cases"] if c["id"] == "BT-MISSING-13"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.json"
            path.write_text(json.dumps(positive, ensure_ascii=False), encoding="utf-8")
            proc = self.run_oracle("--judge-billing-trace", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["valid"])
            path.write_text(json.dumps(negative, ensure_ascii=False), encoding="utf-8")
            proc = self.run_oracle("--judge-billing-trace", str(path))
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["valid"])
            self.assertEqual(payload["error_codes"], ["SETTLEMENT_CONSUMED_MISMATCH"])


if __name__ == "__main__":
    unittest.main()

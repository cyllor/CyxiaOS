#!/usr/bin/env python3
"""Closure-only supplemental vectors check for G1-IF-01.

This does not alter canonical vectors/spec/oracle bindings.  It:
  * verifies the canonical vectors file still matches its pinned sha256;
  * reuses the canonical pure-Python oracle evaluator for five supplemental
    negative cases that close tag-level positive/negative coverage gaps;
  * re-evaluates all 111 canonical + 5 supplemental cases with the evaluator's
    ROOT pointed at a non-existent path, proving case evaluation does not read
    Rust sources, build outputs, QEMU, or registries;
  * reports the union outcome matrix for the required-artifact categories.

Status: CANDIDATE_SUPPLEMENT_ONLY / NOT an independent review / gate_effect=none.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CLOSURE = ROOT / "docs/implementation/f02-g1-if01-v1-closure"
CANONICAL = ROOT / "docs/implementation/f02-g1-if01-v1/vectors.json"
SUPPLEMENT = CLOSURE / "vectors_supplement.json"
ORACLE = ROOT / "tools/verify_f02_g1_if01_vectors.py"
# Categories called out by the G1-IF-01 positive_negative_vectors required_artifact.
REQUIRED_ARTIFACT_TAGS = [
    "one_cpu", "cpu0", "sparse_cpu_id", "empty_eligibility",
    "generation_exhaustion", "guest_pause",
]
# These five tags had only positive canonical cases before the supplement.
MUST_NOW_HAVE_BOTH = ["one_cpu", "two_cpu", "four_cpu", "cpu0", "max_cpu_id"]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit("FAIL: " + message)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_oracle():
    spec = importlib.util.spec_from_file_location("cyxia_g1_if01_oracle_t", ORACLE)
    require(spec is not None and spec.loader is not None, "oracle spec")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def outcome_matrix(cases, tags):
    matrix = {tag: {"ALLOW": 0, "REJECT": 0} for tag in tags}
    for case in cases:
        for tag in case["covers"]:
            if tag in matrix:
                matrix[tag][case["expected"]["outcome"]] += 1
    return matrix


def main() -> int:
    oracle = load_oracle()
    canonical = json.loads(CANONICAL.read_text(encoding="utf-8"))
    supplement = json.loads(SUPPLEMENT.read_text(encoding="utf-8"))
    required_tags = set(oracle.REQUIRED_COVERAGE)

    # 1. Canonical file hash is pinned and unchanged.
    pinned = supplement["supplements_canonical_vectors"]
    require(pinned["path"] == "docs/implementation/f02-g1-if01-v1/vectors.json",
            "supplement canonical path")
    require(pinned["sha256"] == sha256(CANONICAL),
            "canonical vectors hash changed; supplement must be rebound")
    require(supplement.get("canonical_vectors_unchanged") is True,
            "canonical_vectors_unchanged flag")

    # 2. Canonical oracle still accepts all 111 canonical cases.
    summary, mismatches = oracle.run_vectors(canonical)
    require(summary["ok"] and not mismatches, "canonical oracle mismatches")
    require(summary["case_count"] == 111 and summary["allow_count"] == 22
            and summary["reject_count"] == 89, "canonical counts changed")

    # 3. Supplemental cases validate and recompute with the same evaluator.
    cases = supplement["cases"]
    require(supplement["case_count"] == len(cases) == 5, "supplement count")
    require(supplement["allow_count"] == 0 and supplement["reject_count"] == 5,
            "supplement outcome counts")
    ids = {c["id"] for c in canonical["cases"]}
    for index, case in enumerate(cases):
        oracle._validate_case(case, 1000 + index)
        require(case["id"] not in ids, "supplement id collides with canonical: " + case["id"])
        ids.add(case["id"])
        outcome, reason, post = oracle.evaluate_case(case)
        expected = case["expected"]
        require(outcome == expected["outcome"], "outcome mismatch: " + case["id"])
        require(reason == expected.get("reason"), "reason mismatch: " + case["id"])
        require("post" not in expected or post == expected["post"], "post mismatch: " + case["id"])
        require(case["gap"] == "positive_negative_vectors", "supplement gap tag")
        require(case["kind"] == "negative", "supplement kind must be negative")

    union = canonical["cases"] + cases
    coverage = {tag for c in union for tag in c["covers"]}
    require(coverage == required_tags, "union coverage differs from oracle coverage")
    matrix = outcome_matrix(union, required_tags)
    for tag in MUST_NOW_HAVE_BOTH:
        require(matrix[tag]["ALLOW"] > 0 and matrix[tag]["REJECT"] > 0,
                f"tag {tag} still lacks a positive/negative pair")
    # Empty eligibility is a rejection predicate by definition; no ALLOW is expected.
    require(matrix["empty_eligibility"]["REJECT"] > 0 and matrix["empty_eligibility"]["ALLOW"] == 0,
            "empty_eligibility outcome matrix")

    # 4. Evaluation is independent of the source tree: point ROOT at a missing
    # path and recompute canonical/supplement cases. Only evaluator logic runs.
    old_root = oracle.ROOT
    oracle.ROOT = Path("/nonexistent/cyxia-g1-if01-source-tree")
    try:
        rerun, rerun_mismatches = oracle.run_vectors(copy.deepcopy(canonical))
        rerun_ok = rerun["ok"] and not rerun_mismatches
        for case in cases:
            outcome, reason, _ = oracle.evaluate_case(copy.deepcopy(case))
            rerun_ok = rerun_ok and outcome == case["expected"]["outcome"]
            if outcome == "REJECT":
                rerun_ok = rerun_ok and reason == case["expected"].get("reason")
    finally:
        oracle.ROOT = old_root
    require(rerun_ok, "case evaluation read a source-tree path")

    # 5. Static independence check of the oracle source imports.
    tree = ast.parse(ORACLE.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    allowed = {"__future__", "argparse", "hashlib", "json", "struct", "sys", "pathlib"}
    require(imported <= allowed, "oracle imports non-stdlib modules: " + str(imported))

    out = {
        "ok": True,
        "canonical_case_count": summary["case_count"],
        "canonical_allow_count": summary["allow_count"],
        "canonical_reject_count": summary["reject_count"],
        "supplement_case_count": len(cases),
        "union_case_count": len(union),
        "supplement_case_ids": [c["id"] for c in cases],
        "canonical_vectors_sha256": sha256(CANONICAL),
        "supplement_sha256": sha256(SUPPLEMENT),
        "oracle_sha256": sha256(ORACLE),
        "required_artifact_outcome_matrix": matrix,
        "mixed_outcome_required_categories": [
            t for t in REQUIRED_ARTIFACT_TAGS if matrix[t]["ALLOW"] and matrix[t]["REJECT"]
        ],
        "empty_eligibility_note": "negative-only by definition (no ALLOW case is semantically possible)",
        "evaluation_without_source_tree": True,
        "oracle_imports": sorted(imported),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

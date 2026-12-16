#!/usr/bin/env python3
"""Project and verify the F15 text test registry candidate."""

import argparse
import json
from pathlib import Path
import re
import sys

from . import design_archive
from . import reconcile_v0302_proof_review as review
from . import verify_v0302_design_custody as custody
from . import v0302_registry_r3 as r3
from .verify_v0199_verdicts import STABLE_CASES, strict_json

CANDIDATE = Path("docs/design/v0.30.2-test-registry-candidate.json")
CLASSES = {"Q": "RUNTIME_QEMU", "S": "STATIC_EL1", "M": "MODEL_CHECK", "A": "ARCH_A53"}
DECLARATION = re.compile(r"适用证明：([SQMA](?:、[SQMA])*)(（(?:能力|相关硬件证明)适用时）)?。")
ATTACHMENT_REVISION = "v0.30.2-attachment-r1"
ATTACHMENT_DECLARATION = re.compile(
    r"下列([1-9]\d*)个 V302-CP 文本 ID 由attachment-r1引入，本修订保留，"
    r"semantic_revision=([^，]+)，全部 status=NOT_RUN。"
)


def new_cases(paragraphs, expected):
    attachment_ids = {test_id for test_id in expected if test_id.startswith("V302-CP")}
    if attachment_ids:
        revisions = [match for paragraph in paragraphs
                     if (match := ATTACHMENT_DECLARATION.match(paragraph))]
        custody.require(len(revisions) == 1 and int(revisions[0][1]) == len(attachment_ids)
                        and revisions[0][2] == ATTACHMENT_REVISION,
                        "attachment test semantic revision declaration differs")
    cases = {}
    for index, paragraph in enumerate(paragraphs):
        test_id, _, title = paragraph.partition(" ")
        if test_id not in expected:
            continue
        custody.require(title and test_id not in cases and index + 1 < len(paragraphs),
                        f"{test_id}: ambiguous test declaration")
        assertion = paragraphs[index + 1]
        declaration = DECLARATION.match(assertion)
        custody.require(declaration is not None, f"{test_id}: missing proof declaration")
        classes = declaration[1].split("、")
        custody.require(len(classes) == len(set(classes)), f"{test_id}: duplicate proof class")
        custody.require(not declaration[2] or classes[-1] == "A",
                        f"{test_id}: ambiguous conditional proof")
        cases[test_id] = {
            "id": test_id,
            "source_module": "F15",
            "introduced_in": ATTACHMENT_REVISION if test_id in attachment_ids else "v0.30.2",
            "title": title,
            "assertion_sha256": custody.digest(assertion.encode("utf-8")),
            "declared_proof_classes": [CLASSES[label] for label in classes],
            "conditional_proof_classes": ["ARCH_A53"] if declaration[2] else [],
        }
        if test_id in attachment_ids:
            cases[test_id]["semantic_revision"] = ATTACHMENT_REVISION
    custody.require(cases.keys() == expected, "new case declaration set differs")
    return cases


def build_registry(root):
    verified = custody.review(root)
    package = design_archive.archived_root(root) / custody.DESIGN
    mapping = strict_json((package / custody.ATTACH / "文档映射.json").read_bytes())
    f15 = next(document for document in mapping["documents"] if document["module"] == "F15")
    f15_bytes = (package / f15["docx_path"]).read_bytes()
    expected_legacy = set(STABLE_CASES.values())
    declared, paragraphs = review.proof_table(f15_bytes, expected_legacy)
    explicit, revision_digest = review.explicit_revisions(paragraphs, expected_legacy)
    previous_design, direct_source = review.historical_proof_tables(root, mapping)
    old_inventory = (root / review.historical.INVENTORY).read_bytes()
    old_inventory_digest = custody.digest(old_inventory)
    lock = review.historical_lock(root)
    inventory_path = review.historical.INVENTORY
    frozen_digest = lock["sources"][inventory_path]
    custody.require(old_inventory_digest in (frozen_digest, review.M14_INVENTORY_SHA256),
                    "historical inventory differs from the frozen V0.20 or recorded R11 source")
    legacy = review.legacy_proofs(old_inventory)
    observed = review.historical.source_hashes(
        lambda path: old_inventory if path == inventory_path else design_archive.legacy_file(root, path).read_bytes()
    )
    delta = review.source_differences(lock["sources"], observed)
    if old_inventory_digest == frozen_digest:
        custody.require(not delta and review.differences(declared, legacy) == [
                            {"id": "M14", "design_missing_in_legacy": ["ARCH_A53"],
                             "legacy_additional_preserve": []}],
                        "frozen historical sources or proof declarations require reconciliation")
    else:
        # attachment-r1 now lists the R11 M14 ARCH_A53 obligation. Exact
        # equality preserves every other proof, while historical attribution
        # remains pending and the frozen V0.20 lock is not rewritten.
        custody.require(delta == [{"path": inventory_path, "locked": frozen_digest,
                                  "observed": review.M14_INVENTORY_SHA256}]
                        and legacy == declared,
                        "recorded R11 source or proof delta requires reconciliation")
    old_numbers = {name: number for number, name in STABLE_CASES.items()}
    cases = {}
    for test_id, row in custody.stable_matrix_rows(root, package, mapping).items():
        legacy_name = test_id.removeprefix("SEC-")
        cases[test_id] = {
            "id": test_id,
            "source_module": row[0],
            "legacy_v4_test_id": old_numbers[legacy_name],
            "assertion_changed": row[1] == "修订断言",
            "semantic_revision": "v0.30.2" if legacy_name in explicit else None,
            "assertion_sha256": custody.digest(row[3].encode("utf-8")),
            "declared_proof_classes": sorted(declared[legacy_name]),
        }
    cases.update(new_cases(paragraphs, set(mapping["new_v302_test_ids"])))
    pending = review.historical_preservation_review(declared, legacy, direct_source, previous_design)
    base_registry = {
        "schema": "cyxia-v0302-test-registry-candidate/v1",
        "status": "DRAFT",
        "G0": "REVIEW_PENDING",
        "G1": "NOT_READY",
        "runtime_status": "NOT_RUN",
        "document_revision": verified["document_revision"],
        "source_commit": verified["source_commit"],
        "initial_design_commit": verified["initial_design_commit"],
        "initial_manifest_sha256": verified["initial_manifest_sha256"],
        "design_manifest_sha256": verified["manifest_sha256"],
        "f15_sha256": custody.digest(f15_bytes),
        "explicit_revision_source_sha256": revision_digest,
        "legacy_inventory_sha256": old_inventory_digest,
        "pending_historical_proofs": [dict(row, id=f"SEC-{row['id']}") for row in pending],
        "cases": [cases[test_id] for test_id in sorted(cases)],
    }
    return r3.extend(root, base_registry, CLASSES)


def verify(root, raw):
    observed = strict_json(raw)
    expected = build_registry(root)
    # JSON separates integers from booleans, which compare equal in Python.
    custody.require(json.dumps(observed, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    "test registry candidate differs from the verified F15 declarations")
    return expected


def check_summary(verified):
    """Describe a design consistency check without implying runtime execution."""
    return {
        "scope": "design_registry_consistency",
        "status": "PASS",
        "cases": len(verified["cases"]),
        "formal_acceptance": {
            key: verified[key] for key in ("G0", "G1", "runtime_status")
        },
        "runtime_execution": "NOT_ASSESSED",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify the checked-in registry candidate")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        if args.check:
            verified = verify(root, design_archive.legacy_file(root, CANDIDATE).read_bytes())
            print(json.dumps(check_summary(verified)))
        else:
            print(json.dumps(build_registry(root), ensure_ascii=False, indent=2))
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"test registry candidate rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

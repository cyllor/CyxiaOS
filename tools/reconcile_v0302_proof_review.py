#!/usr/bin/env python3
"""Review-only F15 proof reconciliation; never a TestRegistry or gate verdict."""
import argparse
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from . import design_archive
from . import verify_v0302_design_custody as custody
from . import verify_v020_g0_freeze as historical
from .verify_v0199_verdicts import STABLE_CASES, strict_json

HEADER = ["全部运行ID", "STATIC_EL1", "ARCH_A53（G5专用）", "MODEL_CHECK"]
CLASSES = ("STATIC_EL1", "ARCH_A53", "MODEL_CHECK")
DESIGN_SOURCE = "c6c50c6ef227f4a54a08c4cc1ed51a524ca38b07"
DIRECT_SOURCE = "37599d65c8f9a9deb98c39bc001d4713a56d094d"
DIRECT_SOURCE_ROOT = Path("CyxiaOS_V0.30.1_模块化设计文档")
LEGACY_LOCK_SHA256 = "c96d3bfcb006436eb9f10778dee23baf3860905dffeb9ad29624d927fc8afe2b"
M14_SOURCE = "55c28a93df085dc74eea465e11a748a06adeb569"
M14_INVENTORY_SHA256 = "78d79b0933f23433c105a03f6fcbdb121059ad8459834ab6ce6832edc507ac53"
require = custody.require


def expand(expr):
    if expr == "—":
        return set()
    result = set()
    for part in expr.split(","):
        match = re.fullmatch(r"([PFMNDSJAEH])(\d{2})(?:–([PFMNDSJAEH])(\d{2}))?", part)
        require(match is not None, "invalid stable ID expression: " + part)
        family, low, last_family, high = match.groups()
        lo, hi = int(low), int(high or low)
        require(0 < lo <= hi and last_family in (None, family), "invalid stable ID range")
        ids = {f"{family}{n:02d}" for n in range(lo, hi + 1)}
        require(not result & ids, "duplicate stable ID in range")
        result.update(ids)
    return result


def stable_proofs(rows, expected):
    require(rows and rows[0] == HEADER, "unknown F15 proof table header")
    result = {}
    for row in rows[1:]:
        require(len(row) == 4, "invalid F15 proof table width")
        ids = expand(row[0])
        subsets = [expand(cell) for cell in row[1:]]
        require(ids and not ids & result.keys() and all(s <= ids for s in subsets),
                "duplicate or cross-row proof ID")
        for test in ids:
            result[test] = {"RUNTIME_QEMU"} | {c for c, s in zip(CLASSES, subsets) if test in s}
    require(result.keys() == expected, "F15 stable proof identities differ from mapping")
    return result


def legacy_proofs(raw):
    obj = strict_json(raw)
    require(obj["schema"] == "cyxia-v0199-required-proof-inventory/v1", "invalid legacy inventory schema")
    require(type(obj["required_ids"]) is int and obj["required_ids"] == len(obj["cases"]) == len(STABLE_CASES),
            "invalid legacy inventory count")
    result = {}
    for case in obj["cases"]:
        test, numeric = case["id"], case["test_id"]
        require(type(numeric) is int and STABLE_CASES.get(numeric) == test and test not in result,
                "duplicate or mismatched legacy test identity")
        g4, g5 = case["g4_required"], case["g5_additional"]
        require(isinstance(g4, list) and g4.count("RUNTIME_QEMU") == 1
                and all(c in ("RUNTIME_QEMU", "STATIC_EL1", "MODEL_CHECK") for c in g4)
                and len(g4) == len(set(g4)) and g5 in ([], ["ARCH_A53"]), "invalid legacy proof classes")
        result[test] = set(g4 + g5)
    require(result.keys() == set(STABLE_CASES.values()), "legacy ID set mismatch")
    return result


def differences(design, legacy):
    require(design.keys() == legacy.keys(), "proof review identity mismatch")
    return [{"id": test, "design_missing_in_legacy": sorted(design[test] - legacy[test]),
             "legacy_additional_preserve": sorted(legacy[test] - design[test])}
            for test in sorted(design) if design[test] != legacy[test]]


def historical_preservation_review(design, legacy, direct_source, previous_design=None):
    test, proof = "M14", "ARCH_A53"
    record = {"id": test, "proof_class": proof,
              "source_commit": M14_SOURCE,
              "source_inventory_sha256": M14_INVENTORY_SHA256,
              "inventory_status": "PRESENT_PENDING_REVIEW" if proof in legacy[test]
                                  else "MISSING_PENDING_REVIEW",
              "design_table_lists_proof": proof in design[test],
              "current_design_status": "PRESENT_PENDING_REVIEW" if proof in design[test]
                                       else "MISSING_PENDING_REVIEW",
              "v0301_direct_source_table_lists_proof": proof in direct_source[test],
              "source_attribution_status": "REVIEW_REQUIRED"}
    if previous_design is not None:
        record["previous_v0302_table_lists_proof"] = proof in previous_design[test]
    return [record]


def historical_lock(root):
    raw = design_archive.legacy_file(root, historical.LOCK).read_bytes()
    require(custody.digest(raw) == LEGACY_LOCK_SHA256, "unapproved historical lock identity")
    lock = strict_json(raw)
    require(lock["schema"] == "cyxia-v020-g0-baseline-lock/v1", "unknown historical lock")
    digest = historical.freeze_digest(lock["sources"])
    require(digest == lock["baseline_sha256"]
            and lock["security_tracks"] == dict.fromkeys(historical.TRACKS, digest), "inconsistent historical lock")
    return lock


def source_differences(locked, observed):
    return [{"path": p, "locked": locked.get(p), "observed": observed.get(p)}
            for p in sorted(observed.keys() | locked.keys()) if observed.get(p) != locked.get(p)]


def historical_sources(root):
    lock = historical_lock(root)
    observed = historical.source_hashes(lambda path: design_archive.legacy_file(root, path).read_bytes())
    return {"source_commit": lock["source_commit"], "baseline_sha256": lock["baseline_sha256"],
            "observed_baseline_sha256": historical.freeze_digest(observed),
            "source_digest_differences": source_differences(lock["sources"], observed)}


def node_text(node):
    return "".join(t.text or "" for t in node.findall(".//w:t", custody.NS))


def proof_table_body(body, expected):
    require(body is not None, "missing F15 document body")
    tables = [[[node_text(c) for c in r.findall("w:tc", custody.NS)] for r in t.findall("w:tr", custody.NS)]
              for t in body.findall(".//w:tbl", custody.NS)]
    matches = [table for table in tables if table and table[0] == HEADER]
    require(len(matches) == 1, "ambiguous F15 proof table")
    return stable_proofs(matches[0], expected), [node_text(p) for p in body.findall(".//w:p", custody.NS)]


def proof_table(raw, expected):
    with ZipFile(BytesIO(raw)) as archive:
        body = ET.fromstring(archive.read("word/document.xml")).find("w:body", custody.NS)
    return proof_table_body(body, expected)


def historical_proof_tables(root, mapping):
    """Read the two custody-checked histories without reopening the current path.

    The attachment mapping's source_path names the previous V0.30.2 path,
    which now contains the revised package. Its old body is reconstructed by
    custody from the pinned V0.30.1 input and initial paragraph mapping; this
    is a proof-table projection, not a claim to reconstruct old DOCX bytes.
    Call after custody.review has verified both mapping generations.
    """
    package = design_archive.archived_root(root) / custody.DESIGN
    expected = {i.removeprefix("SEC-") for i in mapping["original_stable_test_ids"]}
    require(expected == set(STABLE_CASES.values()), "historical and mapped stable identities differ")
    f15 = next(d for d in mapping["documents"] if d["module"] == "F15")
    previous, _ = proof_table_body(custody.direct_source_body(root, package, mapping, f15), expected)
    direct, _ = proof_table(
        custody.historical_source_path(root, package, mapping, f15).read_bytes(), expected
    )
    return previous, direct


def explicit_revisions(paragraphs, expected):
    revision = [p for p in paragraphs if "以上 semantic_revision=v0.30.2" in p]
    require(len(revision) == 1, "ambiguous F15 semantic revision declaration")
    revised = set(re.findall(r"\b[AEJ]\d{2}\b", revision[0].split("以上 semantic_revision=")[0]))
    require(revised and revised <= expected, "invalid explicit semantic revision IDs")
    return revised, custody.digest(revision[0].encode())


def git_object(root, kind, name):
    checked = subprocess.run(
        ["git", "-C", str(root), "cat-file", kind, name], capture_output=True, check=False
    )
    require(checked.returncode == 0, f"missing or invalid local Git {kind}: {name}")
    return checked.stdout


def review_revision_input(root, mapping):
    """Bind this revision's actual input to Git, separately from the cumulative map."""
    source = mapping.get("revision_source")
    require(source == custody.revision_source_identity(), "revision input identity mismatch")
    documents = mapping["documents"]
    require(len(documents) == len(custody.MODULES)
            and {d["module"] for d in documents} == custody.MODULES,
            "revision input module set mismatch")
    previous = custody.previous_mapping(design_archive.archived_root(root) / custody.DESIGN)
    manifest = git_object(root, "blob", f'{source["commit"]}:{custody.DESIGN}/{custody.MANIFEST}')
    require(custody.digest(manifest) == custody.PREVIOUS_MANIFEST_SHA256,
            "revision input manifest differs from the previous package")
    for document in documents:
        custody.previous_document(previous, document)
        raw = git_object(root, "blob", f'{source["commit"]}:{custody.DESIGN}/{document["docx_path"]}')
        require(custody.digest(raw) == document["revision_source_sha256"],
                f'{document["module"]}: revision input DOCX differs')
    return {"revision_source_commit": source["commit"],
            "revision_source_document_revision": source["document_revision"],
            "revision_source_manifest_sha256": source["manifest_sha256"],
            "revision_source_documents": len(documents)}


def review_reference_commits(root, development_commit, mapping):
    require(re.fullmatch(r"[0-9a-f]{40}", development_commit), "development commit must be a full Git SHA")
    require(git_object(root, "-t", development_commit).strip() == b"commit",
            "development SHA does not name a commit")
    package_manifest = f"{custody.DESIGN}/{custody.MANIFEST}"
    manifest_at_source = git_object(root, "blob", f"{DESIGN_SOURCE}:{package_manifest}")
    require(custody.digest(manifest_at_source) == custody.INITIAL_MANIFEST_SHA256
            and git_object(root, "tree", f"{DESIGN_SOURCE}:{custody.DESIGN}")
            == git_object(root, "tree", f"{custody.INITIAL_DESIGN_COMMIT}:{custody.DESIGN}"),
            "design source and merge package differ")
    payloads = custody.parse_manifest(manifest_at_source)
    for path, sha256 in payloads.items():
        raw = git_object(root, "blob", f"{DESIGN_SOURCE}:{custody.DESIGN}/{path}")
        require(custody.digest(raw) == sha256, f"design source payload differs: {path}")
    initial = custody.initial_mapping(design_archive.archived_root(root) / custody.DESIGN)
    for document in initial["documents"]:
        path = DIRECT_SOURCE_ROOT / document["docx_path"]
        raw = git_object(root, "blob", f"{DIRECT_SOURCE}:{path}")
        require(custody.digest(raw) == document["source_sha256"],
                f"{document['module']}: direct source DOCX differs")
    require(mapping["source_commit"] == custody.SOURCE_COMMIT,
            "unapproved revision source commit")
    source_manifest = git_object(root, "blob", f"{mapping['source_commit']}:{package_manifest}")
    require(custody.digest(source_manifest) == custody.INITIAL_MANIFEST_SHA256,
            "revision source manifest differs from the initial package")
    for document in mapping["documents"]:
        raw = git_object(root, "blob", f"{mapping['source_commit']}:{document['source_path']}")
        require(custody.digest(raw) == document["source_sha256"],
                f"{document['module']}: revision source DOCX differs")
    revision_input = review_revision_input(root, mapping)
    lock = historical_lock(root)
    frozen = historical.source_hashes(
        lambda path: git_object(root, "blob", f"{lock['source_commit']}:{path}")
    )
    require(frozen == lock["sources"], "historical source commit disagrees with its frozen lock")
    r11_raw = git_object(root, "blob", f"{M14_SOURCE}:{historical.INVENTORY}")
    require(custody.digest(r11_raw) == M14_INVENTORY_SHA256, "R11 proof inventory digest mismatch")
    original = legacy_proofs(git_object(root, "blob", f"{M14_SOURCE}^:{historical.INVENTORY}"))
    added = legacy_proofs(r11_raw)
    r11_delta = differences(added, original)
    require(r11_delta == [{"id": "M14", "design_missing_in_legacy": ["ARCH_A53"],
                           "legacy_additional_preserve": []}], "unexpected R11 proof changes")
    observed = historical.source_hashes(
        lambda path: git_object(root, "blob", f"{development_commit}:{path}")
    )
    development_inventory = legacy_proofs(
        git_object(root, "blob", f"{development_commit}:{historical.INVENTORY}")
    )
    development_changes = [
        {"id": row["id"], "added": row["design_missing_in_legacy"],
         "removed": row["legacy_additional_preserve"]}
        for row in differences(development_inventory, original)
    ]
    return {"status": "GIT_OBJECTS_VERIFIED", "development_commit": development_commit,
            "initial_design_source_commit": DESIGN_SOURCE,
            "initial_design_commit": custody.INITIAL_DESIGN_COMMIT,
            "initial_manifest_sha256": custody.INITIAL_MANIFEST_SHA256,
            "design_source_payloads": len(payloads),
            "direct_source_path": DIRECT_SOURCE_ROOT.as_posix(),
            "direct_source_documents": len(initial["documents"]),
            "cumulative_mapping_source_commit": mapping["source_commit"],
            **revision_input,
            "frozen_source_commit": lock["source_commit"],
            "development_common_sha256": historical.freeze_digest(observed),
            "frozen_common_sha256": lock["baseline_sha256"],
            "development_source_digest_differences": source_differences(frozen, observed),
            "development_proof_differences_from_r11_parent": development_changes,
            "r11_introduced_proofs": [{"id": "M14", "proof_class": "ARCH_A53"}]}


def report(root, development_commit=None):
    verified = custody.review(root)
    package = design_archive.archived_root(root) / custody.DESIGN
    mapping = strict_json((package / custody.ATTACH / "文档映射.json").read_bytes())
    expected = {i.removeprefix("SEC-") for i in mapping["original_stable_test_ids"]}
    require(expected == set(STABLE_CASES.values()), "historical and mapped stable identities differ")
    f15 = next(d for d in mapping["documents"] if d["module"] == "F15")
    raw = (package / f15["docx_path"]).read_bytes()
    design, paragraphs = proof_table(raw, expected)
    previous_design, direct_source = historical_proof_tables(root, mapping)
    revised, revision_digest = explicit_revisions(paragraphs, expected)
    changed_rows = {i for i, row in custody.stable_matrix_rows(root, package, mapping).items()
                    if row[1] == "修订断言"}
    require(revised <= changed_rows, "explicitly revised ID has no revised matrix assertion")
    legacy_raw = (root / historical.INVENTORY).read_bytes()
    legacy = legacy_proofs(legacy_raw)
    return {"kind": "REVIEW_ONLY_NOT_FROZEN",
            "document_revision": verified["document_revision"],
            "source_commit": verified["source_commit"],
            "initial_design_commit": verified["initial_design_commit"],
            "initial_design_source_commit": DESIGN_SOURCE,
            "initial_manifest_sha256": verified["initial_manifest_sha256"],
            "v0301_direct_source_commit": DIRECT_SOURCE,
            "manifest_sha256": verified["manifest_sha256"], "f15_sha256": custody.digest(raw),
            "historical_inventory_sha256": custody.digest(legacy_raw),
            "historical_lock_review": historical_sources(root), "stable_ids": len(design),
            "stable_design_counts": dict(sorted(Counter(c for s in design.values() for c in s).items())),
            "explicit_revision_v0302_ids": sorted(revised),
            "revision_source_paragraph_sha256": revision_digest,
            "stable_matrix_revised_rows": verified["stable_revised_rows"],
            "revised_rows_without_explicit_revision": sorted(changed_rows - revised),
            "legacy_discrepancies": differences(design, legacy),
            "previous_v0302_design_discrepancies": differences(design, previous_design),
            "historical_preservation_review": historical_preservation_review(
                design, legacy, direct_source, previous_design),
            "reference_review": (review_reference_commits(root, development_commit, mapping)
                                 if development_commit else {"status": "NOT_COMPARED"}),
            "new_id_count": verified["new_test_ids"], "conditional_arch_rows": verified["conditional_arch_rows"],
            "G0": "REVIEW_PENDING", "G1": "NOT_READY", "runtime_status": "NOT_RUN",
            "verdicts_created": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development-commit", help="Compare an exact, locally present development Git commit")
    args = parser.parse_args()
    try:
        result = report(Path(__file__).resolve().parents[1], args.development_commit)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as exc:
        print(f"proof review rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

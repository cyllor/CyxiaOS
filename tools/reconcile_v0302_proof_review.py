#!/usr/bin/env python3
"""Review-only F15 proof reconciliation; never a TestRegistry or gate verdict."""
from collections import Counter
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from . import verify_v0302_design_custody as custody
from . import verify_v020_g0_freeze as historical
from .verify_v0199_verdicts import STABLE_CASES, strict_json

HEADER = ["全部运行ID", "STATIC_EL1", "ARCH_A53（G5专用）", "MODEL_CHECK"]
CLASSES = ("STATIC_EL1", "ARCH_A53", "MODEL_CHECK")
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


def historical_preservation_review(design, legacy):
    # Review observation pinned to R11's actual inventory bytes, independent of
    # the currently observed inventory. Both v0.30.1 and v0.30.2 F15 table 14
    # omit M14 from ARCH_A53: the R11 source attribution needs formal review.
    # This records a historical obligation without freezing a new contract.
    test, proof = "M14", "ARCH_A53"
    return [{"id": test, "proof_class": proof,
             "source_commit": "55c28a93df085dc74eea465e11a748a06adeb569",
             "source_inventory_sha256": "78d79b0933f23433c105a03f6fcbdb121059ad8459834ab6ce6832edc507ac53",
             "inventory_status": "PRESENT_PENDING_REVIEW" if proof in legacy[test]
                                 else "MISSING_PENDING_REVIEW",
             "design_table_lists_proof": proof in design[test],
             "source_attribution_status": "REVIEW_REQUIRED"}]


def historical_sources(root):
    lock = strict_json((root / historical.LOCK).read_bytes())
    require(lock["schema"] == "cyxia-v020-g0-baseline-lock/v1", "unknown historical lock")
    digest = historical.freeze_digest(lock["sources"])
    require(digest == lock["baseline_sha256"]
            and lock["security_tracks"] == dict.fromkeys(historical.TRACKS, digest), "inconsistent historical lock")
    observed = historical.source_hashes(lambda path: (root / path).read_bytes())
    return {"source_commit": lock["source_commit"], "baseline_sha256": digest,
            "source_digest_differences": [{"path": p, "locked": lock["sources"].get(p), "observed": observed.get(p)}
                for p in sorted(observed.keys() | lock["sources"].keys()) if observed.get(p) != lock["sources"].get(p)]}


def report(root):
    verified = custody.review(root)
    package = root / custody.DESIGN
    mapping = strict_json((package / custody.ATTACH / "文档映射.json").read_bytes())
    expected = {i.removeprefix("SEC-") for i in mapping["original_stable_test_ids"]}
    require(expected == set(STABLE_CASES.values()), "historical and mapped stable identities differ")
    f15 = next(d for d in mapping["documents"] if d["module"] == "F15")
    raw = (package / f15["docx_path"]).read_bytes()
    with ZipFile(package / f15["docx_path"]) as archive:
        body = ET.fromstring(archive.read("word/document.xml")).find("w:body", custody.NS)
    def txt(node):
        return "".join(t.text or "" for t in node.findall(".//w:t", custody.NS))
    tables = [[[txt(c) for c in r.findall("w:tc", custody.NS)] for r in t.findall("w:tr", custody.NS)]
              for t in body.findall(".//w:tbl", custody.NS)]
    matches = [table for table in tables if table and table[0] == HEADER]
    require(len(matches) == 1, "ambiguous F15 proof table")
    design = stable_proofs(matches[0], expected)
    revision = [txt(p) for p in body.findall(".//w:p", custody.NS) if "以上 semantic_revision=v0.30.2" in txt(p)]
    require(len(revision) == 1, "ambiguous F15 semantic revision declaration")
    revised = set(re.findall(r"\b[AEJ]\d{2}\b", revision[0].split("以上 semantic_revision=")[0]))
    require(revised and revised <= expected, "invalid explicit semantic revision IDs")
    legacy_raw = (root / historical.INVENTORY).read_bytes()
    legacy = legacy_proofs(legacy_raw)
    return {"kind": "REVIEW_ONLY_NOT_FROZEN", "design_commit": verified["design_commit"],
            "manifest_sha256": verified["manifest_sha256"], "f15_sha256": custody.digest(raw),
            "historical_inventory_sha256": custody.digest(legacy_raw),
            "historical_lock_review": historical_sources(root), "stable_ids": len(design),
            "stable_design_counts": dict(sorted(Counter(c for s in design.values() for c in s).items())),
            "explicit_revision_v0302_ids": sorted(revised),
            "revision_source_paragraph_sha256": custody.digest(revision[0].encode()),
            "stable_matrix_revised_rows": verified["stable_revised_rows"],
            "legacy_discrepancies": differences(design, legacy),
            "historical_preservation_review": historical_preservation_review(design, legacy),
            "new_id_count": verified["new_test_ids"], "conditional_arch_rows": verified["conditional_arch_rows"],
            "G0": "REVIEW_PENDING", "G1": "NOT_READY", "verdicts_created": 0}


if __name__ == "__main__":
    try:
        print(json.dumps(report(Path(__file__).resolve().parents[1]), ensure_ascii=False, indent=2))
    except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as exc:
        print(f"proof review rejected: {exc}", file=sys.stderr)
        sys.exit(1)

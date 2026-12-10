#!/usr/bin/env python3
"""Aggregate the LAC gap3 10-lane CANDIDATE/NOT_RUN evidence into a structured
summary. Static aggregation only: it does not execute tests, approve a gate, or
prove native behavior.

Governance (bound by the gap3 plan):
* It NEVER claims an LA-R requirement or a G gate has passed. Every gate is
  reported NOT_RUN, and any input that asserts a gate PASS is recorded as a
  governance violation (lane marked INVALID) rather than propagated.
* A lane with no evidence is NOT_RUN, never fabricated.
* Malformed evidence (bad JSON, duplicate keys, unknown anchor, illegal status)
  fails closed to INVALID.

Python 3.10+ standard library only. Importable for the host test; also a CLI:
    python3 tools/verify_lac_gap3_evidence.py --evidence-dir DIR [--out FILE]
                                              [--strict]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

INITIATIVE = "lac-gap3"
LANES = ["L" + str(n) for n in range(1, 11)]
ANCHORS = {"LA-T" + str(n).zfill(2) for n in range(1, 20)}
REQUIREMENTS = ["LA-R" + str(n).zfill(2) for n in range(1, 11)]
GATES = ["G0", "G1", "G2", "G3", "G4-QEMU", "G5-ARCH", "MODEL_CHECK"]
# Gates are never claimed; this is the only gate verdict the tool will emit.
GATE_VERDICT = "NOT_RUN"
VALID_STATUS = {"CANDIDATE", "NOT_RUN"}

ANCHOR_RE = re.compile(r"LA-T\d{2}")
# A gate identifier followed by PASS on the same line is a forbidden gate claim.
GATE_CLAIM_RE = re.compile(r"\b(LA-R\d{2}|G[0-5](?:-[A-Z]+)?|MODEL_CHECK)\b[^\n]*\bPASS\b")
# Compliance phrasing that negates a claim; never treated as a gate claim.
GATE_NEGATION_RE = re.compile(r"NOT_RUN|不宣称|no[_ ]gate|never", re.IGNORECASE)
JSON_NAME_RE = re.compile(r"lane-(L\d+)-evidence\.json\Z")
MD_NAME_RE = re.compile(r"lane-(L\d+)-report\.md\Z")


def _is_gate_claim(line: str) -> bool:
    return bool(GATE_CLAIM_RE.search(line)) and not GATE_NEGATION_RE.search(line)


class EvidenceError(ValueError):
    pass


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate_json_key: " + key)
        result[key] = value
    return result


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm_anchor(token: str) -> str:
    return token.upper()


def _check_anchor(token: str) -> str:
    anchor = _norm_anchor(token)
    if anchor not in ANCHORS:
        raise EvidenceError("unknown_anchor: " + token)
    return anchor


def _empty_record(lane: str) -> dict:
    return {
        "lane": lane,
        "status": "NOT_RUN",
        "present": False,
        "anchors_candidate": [],
        "anchors_not_run": [],
        "gate_claims": [],
        "evidence": [],
        "source": None,
        "source_sha256": None,
        "violations": [],
    }


def parse_json_evidence(text: str, lane: str, source: str, digest: str) -> dict:
    """Parse a structured lane evidence document. Fails closed to INVALID."""
    record = _empty_record(lane)
    record["source"] = source
    record["source_sha256"] = digest
    try:
        data = json.loads(text, object_pairs_hook=_unique_keys)
    except (EvidenceError, json.JSONDecodeError) as exc:
        record["status"] = "INVALID"
        record["present"] = True
        record["violations"].append({"code": "malformed_json", "detail": str(exc)})
        return record
    if not isinstance(data, dict):
        record["status"] = "INVALID"
        record["present"] = True
        record["violations"].append({"code": "not_an_object", "detail": type(data).__name__})
        return record

    record["present"] = True
    declared_lane = data.get("lane")
    if declared_lane is not None and declared_lane != lane:
        record["violations"].append(
            {"code": "lane_mismatch", "detail": f"{declared_lane} != {lane}"}
        )
    status = data.get("status", "NOT_RUN")
    if status not in VALID_STATUS:
        record["violations"].append({"code": "illegal_status", "detail": str(status)})

    anchors_candidate = set()
    anchors_not_run = set()
    for token in data.get("anchors", []):
        try:
            anchor = _check_anchor(token)
        except EvidenceError as exc:
            record["violations"].append({"code": "unknown_anchor", "detail": str(exc)})
            continue
        anchors_candidate.add(anchor)
    for token in data.get("anchors_not_run", []):
        try:
            anchors_not_run.add(_check_anchor(token))
        except EvidenceError as exc:
            record["violations"].append({"code": "unknown_anchor", "detail": str(exc)})

    gate_claims = data.get("gate_claims", [])
    if not isinstance(gate_claims, list):
        record["violations"].append({"code": "gate_claims_not_list", "detail": str(gate_claims)})
        gate_claims = []
    for claim in gate_claims:
        record["violations"].append({"code": "gate_claim", "detail": str(claim)})

    evidence = data.get("evidence", [])
    if isinstance(evidence, list):
        for item in evidence:
            if isinstance(item, dict) and "path" in item:
                record["evidence"].append(
                    {
                        "path": item["path"],
                        "kind": item.get("kind", "unspecified"),
                        "sha256": item.get("sha256"),
                    }
                )
            else:
                record["violations"].append({"code": "bad_evidence_entry", "detail": str(item)})
    else:
        record["violations"].append({"code": "evidence_not_list", "detail": str(evidence)})

    record["anchors_candidate"] = sorted(anchors_candidate)
    record["anchors_not_run"] = sorted(anchors_not_run - anchors_candidate)
    record["gate_claims"] = [str(c) for c in gate_claims]
    if record["violations"]:
        record["status"] = "INVALID"
    else:
        record["status"] = status
    return record


def parse_markdown_report(text: str, lane: str, source: str, digest: str) -> dict:
    """Scan a lane report for CANDIDATE/NOT_RUN anchor tags and gate claims.

    A line's status token (CANDIDATE or NOT_RUN) applies to the LA-T anchors on
    that same line. Untagged anchors are ignored (never fabricated). Any gate
    identifier followed by PASS on a line is a governance violation.
    """
    record = _empty_record(lane)
    record["source"] = source
    record["source_sha256"] = digest
    record["present"] = True
    anchors_candidate = set()
    anchors_not_run = set()
    for line in text.splitlines():
        if _is_gate_claim(line):
            record["violations"].append({"code": "gate_claim", "detail": line.strip()})
        anchors = {_norm_anchor(t) for t in ANCHOR_RE.findall(line)}
        if not anchors:
            continue
        for anchor in anchors:
            if anchor not in ANCHORS:
                record["violations"].append({"code": "unknown_anchor", "detail": anchor})
        upper = line.upper()
        if "CANDIDATE" in upper:
            anchors_candidate |= {a for a in anchors if a in ANCHORS}
        elif "NOT_RUN" in upper:
            anchors_not_run |= {a for a in anchors if a in ANCHORS}
    record["anchors_candidate"] = sorted(anchors_candidate)
    record["anchors_not_run"] = sorted(anchors_not_run - anchors_candidate)
    if record["violations"]:
        record["status"] = "INVALID"
    elif anchors_candidate:
        record["status"] = "CANDIDATE"
    else:
        record["status"] = "NOT_RUN"
    return record


def load_lane(evidence_dir: Path, lane: str) -> dict:
    """Prefer structured JSON evidence; fall back to the markdown report."""
    json_path = evidence_dir / f"lane-{lane}-evidence.json"
    md_path = evidence_dir / f"lane-{lane}-report.md"
    if json_path.is_file():
        data = json_path.read_bytes()
        return parse_json_evidence(data.decode("utf-8"), lane, str(json_path), sha256_bytes(data))
    if md_path.is_file():
        data = md_path.read_bytes()
        return parse_markdown_report(data.decode("utf-8"), lane, str(md_path), sha256_bytes(data))
    return _empty_record(lane)


def aggregate(evidence_dir: Path) -> dict:
    """Build the structured summary. Gates are always NOT_RUN; no gate claims."""
    lanes = {}
    anchor_coverage = {anchor: [] for anchor in sorted(ANCHORS)}
    totals = {"candidate": 0, "not_run": 0, "invalid": 0, "missing": 0}
    violations = []
    for lane in LANES:
        record = load_lane(evidence_dir, lane)
        lanes[lane] = record
        if not record["present"]:
            totals["missing"] += 1
            totals["not_run"] += 1
        elif record["status"] == "CANDIDATE":
            totals["candidate"] += 1
        elif record["status"] == "INVALID":
            totals["invalid"] += 1
        else:
            totals["not_run"] += 1
        for anchor in record["anchors_candidate"]:
            anchor_coverage[anchor].append(lane)
        for violation in record["violations"]:
            violations.append({"lane": lane, **violation})
    gates = {name: GATE_VERDICT for name in REQUIREMENTS + GATES}
    return {
        "initiative": INITIATIVE,
        "generated_by": "verify_lac_gap3_evidence",
        "no_gate_claims": True,
        "gates": gates,
        "lanes": lanes,
        "anchor_coverage": anchor_coverage,
        "totals": totals,
        "violations": violations,
    }


def render(summary: dict) -> str:
    lines = [
        f"LAC gap3 evidence summary ({summary['initiative']})",
        "gate claims: NONE (all LA-R/G gates NOT_RUN)",
    ]
    totals = summary["totals"]
    lines.append(
        "lanes: candidate={candidate} not_run={not_run} invalid={invalid} missing={missing}".format(
            **totals
        )
    )
    for lane in LANES:
        record = summary["lanes"][lane]
        anchors = ",".join(record["anchors_candidate"]) or "-"
        lines.append(f"  {lane}: {record['status']} anchors=[{anchors}]")
    if summary["violations"]:
        lines.append("violations:")
        for violation in summary["violations"]:
            lines.append(f"  {violation['lane']}: {violation['code']}: {violation['detail']}")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=None, help="write JSON summary here")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit nonzero if any lane is INVALID or a governance violation exists",
    )
    args = parser.parse_args(argv)
    summary = aggregate(args.evidence_dir)
    text = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8")
    sys.stdout.write(render(summary))
    if args.strict and (summary["violations"] or summary["totals"]["invalid"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

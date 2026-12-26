#!/usr/bin/env python3
"""R7.12 supplemental offline CPU scope diagnostics, not an acceptance gate.

Keep the documented existing-platform-I/O fixture unchanged. Check the
separate explicitly absent PLATFORM_IO scope against frozen design bytes.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DESIGN = ROOT / "docs/design/v0.4/r7.12"
REFERENCE_COMMIT = "62ee8052ed50bf9027f4b8d84787e17ca6b41acb"
MANIFEST_SHA256 = "cb6c71048bbb7a001db0bbd904bd830c289b92ca3ae5708f2ed0f3cdf1a6a4f9"
INPUTS = (
    "00_Contract.md", "16_Integration.md", "verify_r712.py",
    "r710_schema.json", "r712_schema.json", "implementation_map.csv",
    "cross_module_cases.csv",
)
EXPECTED = {
    "CPU_EXISTING_PLATFORM_IO": (True, 44, 266, ("F08-D1.1", "F08-D2.1", "F08-D3.1")),
    "CPU_EXPLICIT_NO_PLATFORM_IO": (False, 41, 242, ()),
}
UNBOUND_EDGES = {
    (src, dst) for src in ("F05-D1.1", "F05-D4.1")
    for dst in ("F08-D1.1", "F08-D2.1")
}
DEVICE_MISSING = "R7-F08-D1-T02-DEVICE-MISSING"
QUEUE_RESERVE = "R7-F04-D4-T01-QUEUE-RESERVE"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def eval3(predicate, facts):
    # Same strong-Kleene semantics as pinned verify_r712.py:16-23.
    # Do not import that module: its top-level executes the whole package check.
    require(isinstance(predicate, dict) and len(predicate) == 1,
            "invalid design predicate")
    if "fact" in predicate:
        value = facts.get(predicate["fact"])
        require(value is None or type(value) is bool, "invalid fact value")
        return value
    if "not" in predicate:
        value = eval3(predicate["not"], facts)
        return None if value is None else not value
    operator, parts = next(iter(predicate.items()))
    require(operator in ("all", "any") and isinstance(parts, list),
            "unknown predicate operator")
    values = [eval3(part, facts) for part in parts]
    if operator == "all":
        return False if False in values else None if None in values else True
    return True if True in values else None if None in values else False


def table(raw):
    return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline="")))


def unique(rows, key):
    indexed = {r[key]: r for r in rows}
    require(len(indexed) == len(rows), "duplicate " + key)
    return indexed


def load_exact(design=DESIGN):
    raw_manifest = (design / "manifest.json").read_bytes()
    require(digest(raw_manifest) == MANIFEST_SHA256, "R7.12 manifest digest mismatch")
    manifest = json.loads(raw_manifest)
    indexed = unique(manifest["files"], "path")
    raw = {}
    for name in INPUTS:
        data = (design / name).read_bytes()
        record = indexed[name]
        require(len(data) == record["bytes"] and digest(data) == record["sha256"],
                "R7.12 input digest mismatch: " + name)
        raw[name] = data
    require(manifest["design"] == "V0.4-R7.12-LLD-DRAFT"
            and manifest["runtime_status"] == "NOT_RUN"
            and manifest["formal_verdict"] is False,
            "manifest makes a runtime claim")
    require(manifest["r710_static_check"]["configs"]["CPU-only"] == {
        "slices": 44, "required_edges": 266, "conditional_unbound": 4,
        "scope_compatible_cases": 69,
    }, "documented CPU-only baseline changed")
    r710 = json.loads(raw["r710_schema.json"])
    r712 = json.loads(raw["r712_schema.json"])
    slices = unique([s for row in table(raw["implementation_map.csv"])
                     for s in json.loads(row["r710_effective_slices"])], "key")
    cases = unique(table(raw["cross_module_cases.csv"]), "case_id")
    return {
        "r710": r710, "r712": r712, "slices": slices, "cases": cases,
        "source_sha256": {"manifest.json": MANIFEST_SHA256,
                          **{name: digest(data) for name, data in raw.items()}},
    }


def profile_facts(r710, io_selected):
    names = set(r710["feature_facts"]) | {"CPU"}
    require("PLATFORM_IO" in names and r710["feature_facts"]["PLATFORM_IO"]["parents"] == ["CPU"],
            "PLATFORM_IO contract changed")
    return {name: name == "CPU" or (name == "PLATFORM_IO" and io_selected)
            for name in sorted(names)}


def case_diagnostic(cases, case_id, facts, device_value):
    require(case_id in cases, "missing original case: " + case_id)
    row = cases[case_id]
    selection = json.loads(row["r710_selection"])
    consumer = json.loads(row["r712_consumer"])
    require(consumer["role"] == "NON_RT_INHERITED" and consumer["field"] == "r710_selection",
            "case is no longer inherited non-RT: " + case_id)
    require(row["status"] == "NOT_RUN" and selection["runtime"] == "NOT_RUN"
            and selection["readiness"] == "UNBOUND" and selection["actual_judge"] is None
            and selection["support_observation"] is None
            and all(s["actual_symbol"] is None and s["binding"].startswith("UNBOUND")
                    for s in selection["selected_required_semantics"]),
            "original case readiness/result changed: " + case_id)
    if case_id == DEVICE_MISSING:
        require(selection["role"] == "NEGATIVE_CONTRACT_ANCHOR"
                and selection["anchor_does_not_enable_feature"] is True,
                "device diagnostic must not enable its feature")
    else:
        require(selection["role"] == "ATOMIC_SELECTED_ONLY",
                "queue-reserve diagnostic scope changed")
    fixture = {**facts, "DEVICE": device_value, "case_scope:" + case_id: True}
    require(eval3(selection["predicate"], fixture) is True
            and eval3(selection["profile_requirements"], fixture) is True,
            "original diagnostic lost selection: " + case_id)
    return {"case": case_id, "device_fact": device_value,
            "role": selection["role"], "selection": "SELECTED_UNBOUND",
            "readiness": "UNBOUND", "actual_judge": None, "runtime": "NOT_RUN"}


def analyze(inputs, profiles=None):
    r710, r712 = inputs["r710"], inputs["r712"]
    slices, cases = inputs["slices"], inputs["cases"]
    require(r710["runtime_status"] == "NOT_RUN" and r710["formal_gate_changes"] == 0
            and r710["actual_registry"] is None and r710["actual_judge"] is None
            and r712["revision"] == "R7.12" and r712["runtime"] == "NOT_RUN"
            and r712["formal_verdict"] is False and r712["new_formal_ids"] == 0
            and r712["actual_registry"] is None and r712["actual_judge"] is None,
            "original design asserts readiness or result")
    require(len(slices) == 115 and len(cases) == 502,
            "original slice/case inventory changed")
    require(all(s["actual_binding"] == "UNBOUND" and s["exit_status"] == "NOT_RUN"
                for s in slices.values()), "slice readiness/result changed")
    fixed_profiles = {name: profile_facts(r710, config[0])
                      for name, config in EXPECTED.items()}
    if profiles is not None:
        require(profiles == fixed_profiles, "explicit CPU profile facts changed")
    report = {}
    for name, facts in fixed_profiles.items():
        _, want_slices, want_edges, want_f08 = EXPECTED[name]
        chosen = {key for key, s in slices.items()
                  if s["stage"] in ("M0", "M1") and eval3(s["selection"], facts) is True}
        required, unresolved = [], []
        for key in sorted(chosen):
            for edge in slices[key]["contracts"]:
                target = edge["slice"]
                result = eval3(edge["when"], facts)
                if result is True:
                    require(target in chosen and eval3(edge["target_selection"], facts) is True,
                            "missing required target: " + key + " -> " + target)
                    required.append((key, target))
                elif result is None:
                    require(edge["necessity"] == "CONDITIONAL_DIRECT_CONSUMPTION"
                            and edge["binding"] == "UNBOUND" and edge["proof_identity"] is None,
                            "conditional obligation changed: " + key + " -> " + target)
                    unresolved.append((key, target))
        require(len(chosen) == want_slices and len(required) == want_edges,
                "CPU configuration closure changed: " + name)
        require(tuple(sorted(x for x in chosen if x.startswith("F08-"))) == want_f08,
                "F08 selection differs: " + name)
        require(len(unresolved) == len(UNBOUND_EDGES) and set(unresolved) == UNBOUND_EDGES,
                "original unresolved conditionals changed: " + name)
        report[name] = {
            "facts": facts, "selected_slices": sorted(chosen),
            "required_edge_count": len(required),
            "unbound_conditional_edges": sorted(unresolved),
            "case_diagnostics": [
                case_diagnostic(cases, DEVICE_MISSING, facts, False),
                case_diagnostic(cases, DEVICE_MISSING, facts, None),
                case_diagnostic(cases, QUEUE_RESERVE, facts, False),
            ],
        }
    return report


def verify(design=DESIGN):
    inputs = load_exact(design)
    return {
        "status": "PASS_OFFLINE_CPU_SCOPE_SUPPLEMENT",
        "scope": "offline-selection-only", "reference_commit": REFERENCE_COMMIT,
        "source_sha256": inputs["source_sha256"], "actual_profile": None,
        "actual_registry": None, "actual_judge": None,
        "new_formal_ids": 0, "runtime": "NOT_RUN", "formal_verdict": False,
        "profiles": analyze(inputs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--design", type=Path, default=DESIGN)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.design), indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

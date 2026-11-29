#!/usr/bin/env python3
"""Verify the resolved *active* CyxiaOS single-device Cargo dependency graph.

This is narrower than G0/G4 native acceptance. Historical crates can still
exist in the repository/lockfile; the inspected graph must not load them or
activate their implementation through features on otherwise allowed crates.
Input: cargo tree --prefix none --format '{p} [{f}]'.
"""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

PACKAGE_RE = re.compile(r"^([A-Za-z0-9_-]+) v[0-9]+(?:\.[0-9]+){2}(?:[+-][^ ]+)?(?: |$)", re.M)

PROHIBITED = frozenset(
    {"cyxia-cluster-transport", "cyxia-peer-billing", "cyxia-prototype-cluster"}
)
REQUIRED = frozenset(
    {"cyxia-kernel", "cyxia-kernel-core", "cyxia-prototype"}
)


# Match the explicit feature suffix, including Cargo's duplicate-node marker.
# An absent suffix is not evidence of an empty feature set.
FEATURE_RE = re.compile(r" \[([^\[\]]*)\](?: \(\*\))?$")
FEATURE_NAME_RE = re.compile(r"[\w.+-]+")
PROHIBITED_FEATURES = {
    "cyxia-kernel": frozenset({"unified-runtime", "tcp-v13-selftest"}),
    "cyxia-kernel-core": frozenset({"legacy-cluster"}),
    "cyxia-prototype": frozenset({"legacy-cluster", "cluster-engine", "legacy-d16-decode"}),
}


def inspect_tree(text: str) -> dict[str, object]:
    packages = set()
    missing_features = set()
    forbidden_features = set()
    for row in text.splitlines():
        package = PACKAGE_RE.match(row)
        if package is None:
            continue
        name = package[1]
        packages.add(name)
        suffix = FEATURE_RE.search(row)
        if suffix is None:
            missing_features.add(name)
            continue
        features = suffix[1].split(",") if suffix[1] else []
        if any(FEATURE_NAME_RE.fullmatch(f) is None for f in features):
            missing_features.add(name)
            continue
        forbidden_features.update(
            f"{name}/{feature}" for feature in set(features) & PROHIBITED_FEATURES.get(name, frozenset())
        )
    missing = sorted(REQUIRED - packages)
    forbidden = sorted(packages & PROHIBITED)
    failed = bool(missing or forbidden or missing_features or forbidden_features)
    return {
        "status": "FAIL" if failed else "PASS",
        "package_count": len(packages),
        "required_missing": missing,
        "prohibited_active": forbidden,
        "prohibited_features": sorted(forbidden_features),
        "missing_feature_evidence": sorted(missing_features),
        "native_network_independent": not failed,
        "rule": "Inspected active Cargo package/feature closure only; not all profiles, source deletion or hardware validation",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("cargo_tree", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = inspect_tree(args.cargo_tree.read_text(encoding="utf-8"))
    body = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(body, encoding="utf-8")
    print(body, end="")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

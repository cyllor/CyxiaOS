#!/usr/bin/env python3
"""Verify a resolved single-device Cargo profile or the complete workspace."""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

PACKAGE_RE = re.compile(r"^([A-Za-z0-9_-]+) v[0-9]+(?:\.[0-9]+){2}(?:[+-][^ ]+)?(?: |$)")
# Parse the complete cargo tree row, rather than accepting a package-name
# prefix and arbitrary intervening text. The optional source is Cargo's
# parenthesized path or URL; the final (*) denotes a repeated node.
ROW_RE = re.compile(
    r"^([A-Za-z0-9_-]+) v[0-9]+(?:\.[0-9]+){2}"
    r"(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?"
    r"(?: \([^()\r\n]+\))? \[([^\[\]]*)\](?: \(\*\))?$"
)

PROHIBITED = frozenset(
    {"cyxia-cluster-transport", "cyxia-peer-billing", "cyxia-prototype-cluster"}
)
PROFILES = {
    "kernel": (
        "cyxia-kernel",
        {"cyxia-kernel", "cyxia-kernel-core", "cyxia-prototype"},
        set(),
    ),
    "local-echo": (
        "cyxia-local-echo",
        {"cyxia-local-echo", "cyxia-net-transport", "cyxia-contracts"},
        {"cyxia-local-echo/guest", "cyxia-net-transport/tls"},
    ),
}


FEATURE_NAME_RE = re.compile(r"[\w.+-]+")
PROHIBITED_FEATURES = {
    "cyxia-kernel": frozenset({"unified-runtime", "tcp-v13-selftest"}),
    "cyxia-kernel-core": frozenset({"legacy-cluster"}),
    "cyxia-net-transport": frozenset({"legacy-cluster-tls"}),
    "cyxia-prototype": frozenset({"legacy-cluster", "cluster-engine", "legacy-d16-decode"}),
}


def inspect_tree(text: str, *, profile: str = "kernel") -> dict[str, object]:
    expected_root, required_packages, required_features = PROFILES[profile]
    root_package = None
    packages = set()
    enabled_features = set()
    missing_features = set()
    forbidden_features = set()
    malformed_rows = []
    for number, row in enumerate(text.splitlines(), 1):
        if not row.strip():
            continue
        package = PACKAGE_RE.match(row)
        if package is None:
            malformed_rows.append(number)
            continue
        name = package[1]
        if root_package is None:
            root_package = name
        packages.add(name)
        suffix = ROW_RE.fullmatch(row)
        if suffix is None:
            missing_features.add(name)
            malformed_rows.append(number)
            continue
        features = suffix[2].split(",") if suffix[2] else []
        if any(FEATURE_NAME_RE.fullmatch(f) is None for f in features):
            missing_features.add(name)
            continue
        enabled_features.update(f"{name}/{feature}" for feature in features)
        forbidden_features.update(
            f"{name}/{feature}" for feature in set(features) & PROHIBITED_FEATURES.get(name, frozenset())
        )
    missing = sorted(required_packages - packages)
    missing_required_features = sorted(required_features - enabled_features)
    forbidden = sorted(packages & PROHIBITED)
    failed = bool(
        root_package != expected_root or missing or missing_required_features
        or forbidden or missing_features or forbidden_features or malformed_rows
    )
    return {
        "status": "FAIL" if failed else "PASS",
        "profile": profile,
        "root_package": root_package,
        "expected_root_package": expected_root,
        "package_count": len(packages),
        "required_missing": missing,
        "required_features_missing": missing_required_features,
        "prohibited_active": forbidden,
        "prohibited_features": sorted(forbidden_features),
        "missing_feature_evidence": sorted(missing_features),
        "malformed_rows": malformed_rows,
        "native_network_independent": not failed,
        "rule": "Resolved package and feature closure for the selected Cargo profile",
    }


def inspect_workspace(metadata: dict) -> dict[str, object]:
    """Check every manifest edge, including optional dependencies and features."""
    try:
        packages = metadata["packages"]
        ids = {package["id"]: package["name"] for package in packages}
        members = {ids[member] for member in metadata["workspace_members"]}
        resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
        if metadata["version"] != 1 or not resolved or not resolved <= ids.keys():
            raise ValueError
        if not set(metadata["workspace_members"]) <= resolved:
            raise ValueError
        required = set().union(*(profile[1] for profile in PROFILES.values()))
        missing = sorted(required - members)
        forbidden = sorted(set(ids.values()) & PROHIBITED)
        dependencies = sorted({
            f"{package['name']}/{dependency['name']}"
            for package in packages
            for dependency in package["dependencies"]
            if dependency["name"] in PROHIBITED
        })
        features = sorted({
            f"{package['name']}/{feature}"
            for package in packages
            for feature in package["features"]
            if feature in PROHIBITED_FEATURES.get(package["name"], ())
        })
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("expected resolved Cargo workspace metadata") from error

    return {
        "status": "FAIL" if missing or forbidden or dependencies or features else "PASS",
        "profile": "workspace",
        "package_count": len(ids),
        "required_missing": missing,
        "prohibited_active": forbidden,
        "prohibited_dependencies": dependencies,
        "prohibited_features": features,
        "rule": "Resolved Cargo workspace and declared package, dependency and feature names",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("cargo_graph", type=Path,
                        help="cargo tree rows, or cargo metadata --all-features JSON for workspace")
    parser.add_argument("--profile", choices=[*PROFILES, "workspace"], default="kernel")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    raw = args.cargo_graph.read_text(encoding="utf-8")
    try:
        if args.profile == "workspace":
            report = inspect_workspace(json.loads(raw))
        else:
            report = inspect_tree(raw, profile=args.profile)
    except ValueError as error:
        parser.error(str(error))
    body = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(body, encoding="utf-8")
    print(body, end="")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

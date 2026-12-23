"""Validate the T10 native-runtime gap register (candidate-only, fail-closed).

The register in ports/chromium/native_runtime_gap_register.json records the
three production gaps left after the other NATIVE work:

  NATIVE_PROCESS_SANDBOX_UNBOUND
  NATIVE_JIT_PUBLICATION_UNBOUND
  BROWSER_PHYSICAL_PAGE_TABLE_METADATA_BUDGETS_UNBOUND

This module is a host-side evidence-register checker. It never clears a
blocker and never edits the frozen design package or verification plan: a
blocker stays OPEN until target evidence bound to exact kernel/input digests
satisfies every closure condition. Source anchors must still resolve to the
current worktree, so the register cannot silently rot into stale claims.

Run ``python3 -B tools/chromium_native_runtime_gaps.py --check`` to validate
structure and anchors. The companion test also feeds the register the
production_gaps map computed from a linked-profile analysis and rejects drift.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTER_PATH = ROOT / "ports/chromium/native_runtime_gap_register.json"
T10_BLOCKERS = (
    "NATIVE_PROCESS_SANDBOX_UNBOUND",
    "NATIVE_JIT_PUBLICATION_UNBOUND",
    "BROWSER_PHYSICAL_PAGE_TABLE_METADATA_BUDGETS_UNBOUND",
)
OUT_OF_SCOPE = ("NATIVE_LINUX_VM_CONTRACT_UNBOUND",)
ALLOWED_ROLES = frozenset({"definition", "mechanism", "gap", "acceptance_source"})
ALLOWED_SEVERITY = frozenset({"blocking", "non_blocking"})
ALLOWED_SLICE_STATE = frozenset(
    {"PROPOSED_NOT_IMPLEMENTED", "IMPLEMENTED_IN_WORKTREE", "TARGET_EVIDENCED"}
)
LINE_TOLERANCE = 30
REQUIRED_SLICE_KEYS = (
    "id", "title", "why_smallest", "implementation_status", "files", "tests",
    "target_fixture", "acceptance", "negative_controls", "dependencies",
    "does_not_close",
)


class GapRegisterError(ValueError):
    """A register, anchor or claimed closure is not acceptable."""


def require(condition, message):
    if not condition:
        raise GapRegisterError(message)


def load_register(path=REGISTER_PATH):
    path = Path(path)
    raw = path.read_text(encoding="utf-8")
    value = json.loads(raw)
    require(isinstance(value, dict), "Gap register must be a JSON object")
    return value


def _text(value, name):
    require(isinstance(value, str) and value.strip(), f"{name} must be a non-empty string")
    return value


def _list(value, name):
    require(isinstance(value, list) and value, f"{name} must be a non-empty list")
    return value


def walk_anchors(node):
    """Yield every anchor object nested below ``node``."""
    if isinstance(node, dict):
        anchors = node.get("anchors")
        if anchors is not None:
            require(isinstance(anchors, list), "anchors must be a list")
            for anchor in anchors:
                yield anchor
        for key, value in node.items():
            if key == "anchors":
                continue
            yield from walk_anchors(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk_anchors(value)


def _validate_anchor(anchor, root, where):
    require(isinstance(anchor, dict), f"{where}: anchor must be an object")
    path = _text(anchor.get("path"), f"{where}.path")
    token = _text(anchor.get("token"), f"{where}.token")
    role = anchor.get("role")
    require(role in ALLOWED_ROLES, f"{where}: role {role!r} is not an allowed evidence role")
    line_hint = anchor.get("line_hint")
    require(isinstance(line_hint, int) and line_hint >= 0, f"{where}: line_hint must be a non-negative int")
    require(not Path(path).is_absolute() and ".." not in Path(path).parts,
            f"{where}: anchor path must stay inside the worktree")
    target = Path(root) / path
    require(target.is_file(), f"{where}: anchor path does not exist: {path}")
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    hits = [number + 1 for number, line in enumerate(lines) if token in line]
    require(hits, f"{where}: token not found in {path}: {token[:80]!r}")
    if line_hint:
        nearest = min(abs(hit - line_hint) for hit in hits)
        require(nearest <= LINE_TOLERANCE,
                f"{where}: anchor drifted in {path}: expected near line {line_hint}, "
                f"token found at {hits[:6]}")


def _validate_entry(entry, kind, where, root):
    require(isinstance(entry, dict), f"{where}: {kind} entry must be an object")
    _text(entry.get("id"), f"{where}.id")
    _text(entry.get("summary"), f"{where}.summary")
    if kind == "gap":
        require(entry.get("severity") in ALLOWED_SEVERITY,
                f"{where}: severity must be one of {sorted(ALLOWED_SEVERITY)}")
    anchors = _list(entry.get("anchors"), f"{where}.anchors")
    for index, anchor in enumerate(anchors):
        _validate_anchor(anchor, root, f"{where}.anchors[{index}]")


def _validate_next_slice(slice_, where, root):
    require(isinstance(slice_, dict), f"{where}: next_slice must be an object")
    for key in REQUIRED_SLICE_KEYS:
        require(key in slice_, f"{where}: next_slice is missing {key}")
    for key in ("id", "title", "why_smallest", "target_fixture", "does_not_close"):
        _text(slice_[key], f"{where}.next_slice.{key}")
    require(slice_["implementation_status"] in ALLOWED_SLICE_STATE,
            f"{where}: unexpected implementation_status {slice_['implementation_status']!r}")
    for key in ("files", "tests", "acceptance", "negative_controls", "dependencies"):
        _list(slice_[key], f"{where}.next_slice.{key}")
    for index, item in enumerate(slice_["files"]):
        require(isinstance(item, dict), f"{where}.next_slice.files[{index}] must be an object")
        _text(item.get("path"), f"{where}.next_slice.files[{index}].path")
        _text(item.get("change"), f"{where}.next_slice.files[{index}].change")
    # Paths are proposed changes, so they need not exist yet, but they must
    # stay inside this worktree.
    for index, item in enumerate(slice_["files"]):
        path = Path(item["path"])
        require(not path.is_absolute() and ".." not in path.parts,
                f"{where}.next_slice.files[{index}] escapes the worktree")


def validate_register(register, *, root=ROOT, production_gaps=None):
    """Validate the register; return a bounded summary. Raises GapRegisterError."""
    require(isinstance(register, dict), "Gap register must be an object")
    require(register.get("schema_version") == 1, "Unsupported gap register schema_version")
    require(register.get("artifact_kind") == "CYXIOS_NATIVE_RUNTIME_GAP_REGISTER_CANDIDATE",
            "Unexpected gap register artifact_kind")
    require(register.get("status") == "CANDIDATE_OPEN",
            "Gap register must stay CANDIDATE_OPEN; host-side evidence cannot close a production gap")
    require(register.get("runtime_validation") == "NOT_RUN",
            "Gap register runtime_validation must stay NOT_RUN")
    _text(register.get("generated_by"), "generated_by")
    baseline = register.get("baseline")
    require(isinstance(baseline, dict), "Missing baseline")
    for key in ("worktree", "branch", "commit", "design_package"):
        _text(baseline.get(key), f"baseline.{key}")
    scope = register.get("scope")
    require(isinstance(scope, dict), "Missing scope")
    require(scope.get("blockers") == list(T10_BLOCKERS),
            f"scope.blockers must be exactly {list(T10_BLOCKERS)}")
    require(scope.get("out_of_scope_in_same_map") == list(OUT_OF_SCOPE),
            f"scope.out_of_scope_in_same_map must be exactly {list(OUT_OF_SCOPE)}")
    _text(scope.get("production_gap_source"), "scope.production_gap_source")
    require(scope.get("l1_profile_revalidatable") is False,
            "L1 profile evidence must be recorded as not revalidatable at f8331418")
    _text(scope.get("l1_profile_revalidation_reason"), "scope.l1_profile_revalidation_reason")
    governance = register.get("governance")
    require(isinstance(governance, dict), "Missing governance")
    require(governance.get("host_evidence_never_closes") is True,
            "governance.host_evidence_never_closes must remain true")
    require(governance.get("no_design_gate_edits") is True,
            "governance.no_design_gate_edits must remain true")
    _text(governance.get("closure_rule"), "governance.closure_rule")

    blockers = register.get("blockers")
    require(isinstance(blockers, dict), "Missing blockers object")
    require(set(blockers) == set(T10_BLOCKERS),
            f"blockers must be exactly {sorted(T10_BLOCKERS)}")
    anchors_checked = 0
    summary = {"blockers": {}, "anchors_checked": 0, "candidate_only": True}
    for name in T10_BLOCKERS:
        entry = blockers[name]
        where = f"blockers.{name}"
        require(isinstance(entry, dict), f"{where}: must be an object")
        require(entry.get("id") == name, f"{where}: id mismatch")
        _text(entry.get("scope_owner"), f"{where}.scope_owner")
        _text(entry.get("production_gap_missing"), f"{where}.production_gap_missing")
        _text(entry.get("closure_status"), f"{where}.closure_status")
        require(entry["closure_status"] == "OPEN",
                f"{where}: must stay OPEN; no target evidence exists and host evidence cannot close it")
        _list(entry.get("acceptance_sources"), f"{where}.acceptance_sources")
        _list(entry.get("required_for_closure"), f"{where}.required_for_closure")
        _list(entry.get("existing_mechanisms"), f"{where}.existing_mechanisms")
        _list(entry.get("evidence_gaps"), f"{where}.evidence_gaps")
        definition = entry.get("design_requirement_anchor")
        require(isinstance(definition, dict), f"{where}: missing design_requirement_anchor")
        _validate_anchor(definition, root, f"{where}.design_requirement_anchor")
        anchors_checked += 1
        for index, item in enumerate(entry["existing_mechanisms"]):
            _validate_entry(item, "mechanism", f"{where}.existing_mechanisms[{index}]", root)
        for index, item in enumerate(entry["evidence_gaps"]):
            _validate_entry(item, "gap", f"{where}.evidence_gaps[{index}]", root)
        for index, item in enumerate(entry.get("stale_or_superseded_evidence", [])):
            require(isinstance(item, dict), f"{where}.stale_or_superseded_evidence[{index}] must be an object")
            _text(item.get("summary"), f"{where}.stale_or_superseded_evidence[{index}].summary")
            for anchor_index, anchor in enumerate(_list(
                    item.get("anchors"), f"{where}.stale_or_superseded_evidence[{index}].anchors")):
                _validate_anchor(anchor, root,
                                 f"{where}.stale_or_superseded_evidence[{index}].anchors[{anchor_index}]")
        _validate_next_slice(entry.get("next_slice"), where, root)
        anchors_checked += sum(1 for _ in walk_anchors(entry))
        summary["blockers"][name] = {
            "closure_status": entry["closure_status"],
            "gaps": len(entry["evidence_gaps"]),
            "next_slice": entry["next_slice"]["id"],
        }
    summary["anchors_checked"] = anchors_checked

    if production_gaps is not None:
        require(isinstance(production_gaps, dict), "production_gaps must be a mapping")
        expected = set(T10_BLOCKERS) | set(OUT_OF_SCOPE)
        require(set(production_gaps) == expected,
                f"linked profile production_gaps keys drifted: {sorted(production_gaps)}")
        for name in T10_BLOCKERS:
            gap = production_gaps[name]
            require(isinstance(gap, dict) and "missing" in gap,
                    f"production_gaps[{name}] must carry missing text")
            require(blockers[name]["production_gap_missing"] == gap["missing"],
                    f"production_gaps[{name}].missing drifted from the register")
        summary["production_gaps_checked"] = True
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--register", type=Path, default=REGISTER_PATH)
    parser.add_argument("--check", action="store_true", help="Validate register structure and source anchors")
    parser.add_argument("--json", action="store_true", help="Print the bounded summary as JSON")
    args = parser.parse_args(argv)
    register = load_register(args.register)
    try:
        summary = validate_register(register)
    except GapRegisterError as error:
        parser.exit(1, f"chromium-native-runtime-gaps: {error}\n")
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"native runtime gap register: CANDIDATE_OPEN ({len(summary['blockers'])} blockers, "
              f"{summary['anchors_checked']} anchors current)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

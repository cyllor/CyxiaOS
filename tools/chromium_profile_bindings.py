#!/usr/bin/env python3
"""Classify and check the 38 B0 browser-profile binding candidates (WP-02).

CANDIDATE only: this tool never writes the frozen design package and never
claims a formal gate. Values are candidates pending G1, not frozen bindings.

null != 0 != unlimited:
  * UNBOUND is expressed by ``classification=STILL_UNBOUND`` with a null
    ``candidate_value`` and a recorded blocking reason -- never by a zero or
    an "unlimited" fill inside a candidate.
  * A numeric 0 inside a candidate is allowed only with an explicit
    ``zero_semantics`` justification (a real derived source value, not a fill).
  * Negative limits, non-integer numbers, null leaves and unlimited sentinels
    inside a candidate value are always rejected.

Evidence references are sha256-pinned to the exact artifact bytes the candidate
was derived from; any drift fails closed and requires a re-bind (SG-1 lesson).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys

if __package__:
    from . import design_archive
else:
    import design_archive

ROOT = Path(__file__).resolve().parents[1]
DESIGN_DIR = "docs/design/v0.30.3"
FROZEN_PROFILE = DESIGN_DIR + "/contracts/browser/profile_candidate.json"
FROZEN_PLAN = DESIGN_DIR + "/verification/browser/verification_plan.json"
PLAN_MD = DESIGN_DIR + "/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md"
DEFAULT_CANDIDATES = "ports/chromium/profile_binding_candidates.json"
LOCK = "ports/chromium/upstream.lock.json"
PROFILES = "ports/chromium/sandbox_profiles.json"
BROWSER_LAYOUT = "crates/kernel-core/src/security/memory/browser_layout.rs"
VM_BUDGET = "crates/kernel-core/src/security/memory/vm_budget.rs"
VM_CAPACITY = "crates/kernel-core/src/security/memory/vm_capacity.rs"
TABLE_BUDGET = "crates/kernel-core/src/security/memory/table_budget.rs"
VIRTUAL_RANGES = "crates/kernel-core/src/security/memory/virtual_ranges.rs"
CATALOG_PROFILE = "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs"
TASK_VM = "kernel/src/arch/aarch64/production/signed_business/task_vm.rs"
PLACEMENT = "crates/kernel-core/src/control_plane/pie_image_v0199/placement.rs"
LAC_CHECK = "docs/implementation/v0303-browser-integration-lac-check.json"
GAP_REGISTER = "docs/implementation/v0303-chromium-gap-register.md"

CANDIDATE = "CANDIDATE"
STILL_UNBOUND = "STILL_UNBOUND"
EXPECTED_KEYS = 38
GIB = 1 << 30
PAGE_BYTES = 4096

# Strings that would smuggle "unlimited"/"unbound" into a bound candidate value.
UNLIMITED_SENTINELS = {
    "unlimited", "unbounded", "infinity", "infinite", "none", "null",
    "no_limit", "nolimit", "not_applicable", "n/a", "无限", "无限制",
}


class BindingError(ValueError):
    """A binding-candidate contract cannot be satisfied."""


def require(condition, message):
    if not condition:
        raise BindingError(message)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "Duplicate JSON key: " + name)
        result[name] = value
    return result


def load_json(path: Path):
    require(path.is_file(), "Missing artifact: " + str(path))
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)


def walk_leaves(value, trail="$"):
    """Yield (jsonpath, key_name, leaf) for every scalar leaf of a structure."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from walk_leaves(item, trail + "." + str(name))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from walk_leaves(item, trail + "[" + str(index) + "]")
    else:
        key = trail.rsplit(".", 1)[-1].split("[", 1)[0]
        yield trail, key, value


def check_null_semantics(binding_key, entry):
    """Enforce null != 0 != unlimited inside one CANDIDATE value."""
    value = entry.get("candidate_value")
    require(value is not None,
            binding_key + ": CANDIDATE must carry a non-null candidate_value")
    zero_semantics = entry.get("zero_semantics", {})
    require(isinstance(zero_semantics, dict),
            binding_key + ": zero_semantics must be an object")
    for jsonpath, name, leaf in walk_leaves(value):
        require(leaf is not None,
                binding_key + ": null leaf inside candidate at " + jsonpath
                + " (null means UNBOUND, not a bound value)")
        if isinstance(leaf, bool):
            continue
        if isinstance(leaf, str):
            require(leaf.strip().lower() not in UNLIMITED_SENTINELS,
                    binding_key + ": unlimited/unbound sentinel at " + jsonpath)
            continue
        if isinstance(leaf, (int, float)):
            require(not isinstance(leaf, float) and math.isfinite(leaf),
                    binding_key + ": non-integer/infinite number at " + jsonpath)
            require(leaf >= 0,
                    binding_key + ": negative limit at " + jsonpath)
            if leaf == 0:
                justification = zero_semantics.get(name)
                require(isinstance(justification, str) and justification.strip(),
                        binding_key + ": zero at " + jsonpath
                        + " needs an explicit zero_semantics justification "
                        + "(0 must not fill an unbound field)")
            continue
        raise BindingError(binding_key + ": unsupported leaf type at " + jsonpath)


def _extract(pattern, text, label):
    match = re.search(pattern, text)
    require(match is not None, "Stale evidence: cannot extract " + label)
    return int(match.group(1))


def rust_constants(root: Path):
    """Narrow extraction of the load-bearing native constants.

    Runs only after the sha256 freshness pin matched, so the regexes always
    see the exact bytes the candidate was derived from.
    """
    layout = (root / BROWSER_LAYOUT).read_text(encoding="utf-8")
    task_vm = (root / TASK_VM).read_text(encoding="utf-8")
    catalog = (root / CATALOG_PROFILE).read_text(encoding="utf-8")
    capacity = (root / VM_CAPACITY).read_text(encoding="utf-8")
    # The candidate describes the unchanged default slice. The expanded
    # profile appears first in the Rust source and must not be inherited by
    # a broad field search or by treating one transition batch as capacity.
    selector = (r'const CAPACITY_PROFILE: DeploymentProfile = if cfg!\(feature = '
                r'"v0303-group-arena-trial"\)\s*\{\s*'
                r'DeploymentProfile::browser_group_capacity_trial_v3\(\)\s*\} else if cfg!\(all\(\s*'
                r'feature = "v0303-browser-image-trial",\s*'
                r'not\(feature = "v0303-native-fork-vm-trial"\)\s*\)\)\s*\{\s*'
                r'DeploymentProfile::browser_image_v6\(\)\s*\} else if cfg!\(feature = '
                r'"v0303-browser-runtime-trial"\)\s*\{\s*'
                r'DeploymentProfile::browser_resident_trial_v5\(\)\s*\} else if cfg!\(feature = '
                r'"v0303-browser-capacity-trial"\)\s*\{\s*'
                r'DeploymentProfile::browser_capacity_trial_v2\(\)\s*\} else \{\s*'
                r'DeploymentProfile::bounded_trial_v1\(\)\s*\};')
    require(re.search(selector, task_vm) is not None,
            "Stale evidence: CAPACITY_PROFILE default selector changed")
    for declaration in (
        "const VM_METADATA_LIMIT_BYTES: u64 = CAPACITY_PROFILE.vm.metadata_bytes;",
        "const REGION_SLOTS: usize = CAPACITY_PROFILE.region_slots as usize;",
        "const RECEIPTS: usize = CAPACITY_PROFILE.receipt_slots as usize;",
        "pub(super) const SPARSE_PAGE_SLOTS: usize = CAPACITY_PROFILE.sparse_pages as usize;",
    ):
        require(declaration in task_vm, "Stale evidence: default capacity consumer changed: " + declaration)
    default = re.search(r"pub const fn bounded_trial_v1\(\) -> Self \{(.*?)\n    \}",
                        capacity, re.DOTALL)
    require(default is not None, "Stale evidence: cannot extract bounded_trial_v1")
    default = default.group(1)
    return {
        "user_va_bytes": _extract(r"pub const USER_VA_BYTES: u64 = (\d+) \* GIB;", layout, "USER_VA_BYTES") * GIB,
        "v8_reservation_bytes": _extract(r"pub const V8_RESERVATION_BYTES: u64 = (\d+) \* GIB;", layout, "V8_RESERVATION_BYTES") * GIB,
        "v8_guard_bytes": _extract(r"pub const V8_GUARD_BYTES: u64 = (\d+) \* GIB;", layout, "V8_GUARD_BYTES") * GIB,
        "v8_sandbox_bytes": _extract(r"pub const V8_SANDBOX_BYTES: u64 = (\d+) \* GIB;", layout, "V8_SANDBOX_BYTES") * GIB,
        "v8_alignment_bytes": _extract(r"pub const V8_ALIGNMENT_BYTES: u64 = (\d+) \* GIB;", layout, "V8_ALIGNMENT_BYTES") * GIB,
        "region_count": _extract(r"pub const REGION_COUNT: usize = (\d+);", layout, "REGION_COUNT"),
        "group_table_pages": _extract(r"pub const PAGE_TABLE_PAGES_PER_GROUP: u16 = (\d+);", catalog, "PAGE_TABLE_PAGES_PER_GROUP"),
        "fixed_table_pages": _extract(r"const FIXED_TABLE_PAGES_PER_SUBJECT: u16 = (\d+);", task_vm, "FIXED_TABLE_PAGES_PER_SUBJECT"),
        "metadata_bytes": _extract(r"metadata_bytes: (\d+) \* 1024,", default, "bounded_trial_v1.metadata_bytes") * 1024,
        "region_slots": _extract(r"region_slots: (\d+),", default, "bounded_trial_v1.region_slots"),
        "receipts": _extract(r"receipt_slots: (\d+),", default, "bounded_trial_v1.receipt_slots"),
        "sparse_pages": _extract(r"sparse_pages: (\d+),", default, "bounded_trial_v1.sparse_pages"),
        "max_pages": _extract(r"pub\(super\) const MAX_PAGES: usize = (\d+);", task_vm, "MAX_PAGES"),
    }


def check_frozen_untouched(root, candidates, frozen):
    """The frozen design package must remain all-null/UNBOUND and byte-pinned."""
    design = candidates.get("design_source", {})
    require(design.get("path") == FROZEN_PROFILE, "design_source.path must point at the frozen profile")
    require(design.get("sha256") == sha256_file(root / FROZEN_PROFILE),
            "Frozen profile_candidate.json bytes drifted from design_source.sha256")
    require(design.get("binding_count") == EXPECTED_KEYS, "design_source.binding_count must be 38")
    bindings = frozen.get("bindings", {})
    require(len(bindings) == EXPECTED_KEYS, "Frozen profile must hold exactly 38 bindings")
    for key, item in bindings.items():
        require(item.get("value") is None,
                "Frozen profile binding " + key + " was assigned a value (must stay null)")
        require(item.get("binding_status") == "UNBOUND",
                "Frozen profile binding " + key + " must stay UNBOUND")
    plan_pin = candidates.get("design_plan", {})
    require(plan_pin.get("path") == FROZEN_PLAN, "design_plan.path must point at the frozen plan")
    require(plan_pin.get("sha256") == sha256_file(root / FROZEN_PLAN),
            "Frozen verification_plan.json bytes drifted from design_plan.sha256")


def check_governance(candidates):
    require(candidates.get("status") == CANDIDATE, "Top-level status must be CANDIDATE")
    require(candidates.get("runtime_validation") == "NOT_RUN", "runtime_validation must stay NOT_RUN")
    require(candidates.get("gate_claims") == "NONE", "No gate claims are permitted")
    require(candidates.get("candidate_only") is True, "candidate_only must be true")
    require(candidates.get("frozen_design_package_untouched") is True,
            "frozen_design_package_untouched must be true")
    require(candidates.get("pending_gate") == "G1", "Candidates are pending G1")
    semantics = candidates.get("null_semantics", {})
    require(semantics.get("rule") == "null≠0≠unlimited", "null_semantics.rule must be null≠0≠unlimited")


def check_evidence(root, key, entry, archive_digests):
    refs = entry.get("evidence_refs")
    require(isinstance(refs, list) and refs, key + ": evidence_refs must be a non-empty list")
    for ref in refs:
        path = ref.get("path")
        require(isinstance(path, str) and path, key + ": evidence ref needs a path")
        target = root / path
        require(target.is_file(), key + ": evidence path missing: " + path)
        if path == design_archive.ARCHIVE.as_posix():
            require(ref.get("archive_member") == PLAN_MD, key + ": wrong archived plan")
            if PLAN_MD not in archive_digests:
                raw = design_archive.read_member(target.read_bytes(), PLAN_MD)
                archive_digests[PLAN_MD] = hashlib.sha256(raw).hexdigest()
            observed = archive_digests[PLAN_MD]
        else:
            require("archive_member" not in ref, key + ": unexpected archive member")
            observed = sha256_file(target)
        require(ref.get("sha256") == observed,
                key + ": stale evidence sha256 for " + path + " (re-bind required)")


def check_structure(candidates, frozen, root):
    archive_digests = {}
    bindings = candidates.get("bindings", {})
    frozen_bindings = frozen.get("bindings", {})
    require(set(bindings) == set(frozen_bindings),
            "Candidate key set must equal the frozen 38 keys exactly")
    require(len(bindings) == EXPECTED_KEYS, "Must classify exactly 38 keys")
    for key, entry in bindings.items():
        frozen_item = frozen_bindings[key]
        classification = entry.get("classification")
        require(classification in (CANDIDATE, STILL_UNBOUND),
                key + ": classification must be CANDIDATE or STILL_UNBOUND")
        # Owner / required_before / evidence_kind are copied verbatim from the
        # frozen design; a candidate may not silently reassign responsibility.
        for field in ("owner", "required_before", "evidence_kind"):
            require(entry.get(field) == frozen_item.get(field),
                    key + ": " + field + " must match the frozen profile verbatim")
        require(entry.get("validation_rule") == frozen_item.get("validation_rule"),
                key + ": validation_rule must match the frozen profile verbatim")
        check_evidence(root, key, entry, archive_digests)
        if classification == CANDIDATE:
            require(entry.get("binding_status") == "CANDIDATE_PENDING_G1",
                    key + ": CANDIDATE binding_status must be CANDIDATE_PENDING_G1 (never BOUND)")
            require(isinstance(entry.get("derivation"), str) and entry["derivation"].strip(),
                    key + ": CANDIDATE needs a derivation note")
            check_null_semantics(key, entry)
        else:
            require(entry.get("binding_status") == "UNBOUND",
                    key + ": STILL_UNBOUND binding_status must be UNBOUND")
            require(entry.get("candidate_value") is None,
                    key + ": STILL_UNBOUND candidate_value must be null")
            reason = entry.get("blocking_reason")
            require(isinstance(reason, str) and reason.strip(),
                    key + ": STILL_UNBOUND needs a recorded blocking_reason")
    summary = candidates.get("summary", {})
    candidate_count = sum(1 for e in bindings.values() if e["classification"] == CANDIDATE)
    unbound_count = len(bindings) - candidate_count
    require(summary.get("total") == EXPECTED_KEYS, "summary.total must be 38")
    require(summary.get("candidate") == candidate_count, "summary.candidate mismatch")
    require(summary.get("still_unbound") == unbound_count, "summary.still_unbound mismatch")
    return candidate_count, unbound_count


def check_ba05_hooks(candidates):
    hooks_section = candidates.get("ba05_web_principal_hooks", {})
    require(hooks_section.get("contract_status") == "DRAFT_INTERFACE_PENDING_WP07_MERGE",
            "BA-05 hooks must be marked as a draft interface pending WP-07")
    hooks = hooks_section.get("hooks", [])
    require(isinstance(hooks, list) and len(hooks) == 5,
            "BA-05 must define the five §6.2 trusted-context hooks")
    ids = [hook.get("hook_id") for hook in hooks]
    require(len(set(ids)) == len(ids), "BA-05 hook_id values must be unique")
    contexts = {hook.get("trusted_context") for hook in hooks}
    require(contexts == {
        "frame_worker_origin", "profile_storage_partition",
        "user_file_permission_decision", "network_factory_endpoint",
        "native_capability_request",
    }, "BA-05 hooks must cover the five §6.2 trusted-context classes")
    for hook in hooks:
        for field in ("authority_source", "invalidation_rule", "native_mapping_target"):
            require(isinstance(hook.get(field), str) and hook[field].strip(),
                    "BA-05 hook " + str(hook.get("hook_id")) + " needs " + field)
    lifecycle = hooks_section.get("lifecycle", [])
    require(len(lifecycle) == 6, "BA-05 request lifecycle must have the six §6.2 stages")
    binding = candidates.get("bindings", {}).get("security.web_principal_binding", {})
    if binding.get("classification") == CANDIDATE:
        value = binding.get("candidate_value", {})
        require(set(value.get("hook_ids", [])) == set(ids),
                "web_principal_binding candidate must reference exactly the BA-05 hook set")


def check_consistency(root, candidates, frozen, lock, profiles, plan):
    """Cross-check candidate numbers against the pinned source artifacts."""
    bindings = candidates["bindings"]
    for key in ("budget.virtual_ranges_and_mappings", "budget.physical_commit_and_metadata"):
        require(VM_CAPACITY in {ref["path"] for ref in bindings[key]["evidence_refs"]},
                key + ": must bind the default capacity source " + VM_CAPACITY)
    consts = rust_constants(root)
    small_va = profiles["profiles"]["cyxiaos-arm64-small-va"]["dimensions"]
    backend = profiles["reference_backend"]["current_backend"]

    def value(key):
        entry = bindings[key]
        require(entry["classification"] == CANDIDATE,
                key + ": expected a derivable CANDIDATE for cross-check")
        return entry["candidate_value"]

    chromium = value("build.chromium_revision")
    for field in ("commit", "tree", "version", "tag", "deps_sha256", "repository_url"):
        require(chromium.get(field) == lock["chromium"].get(field),
                "build.chromium_revision." + field + " must equal upstream.lock.json")

    v8 = value("build.v8_revision")
    require(v8.get("commit") == lock["v8"]["commit"], "build.v8_revision.commit must equal the lock")
    require(v8.get("patches") == lock["v8"]["patches"], "build.v8_revision.patches must equal the lock")

    toolchain = value("build.toolchain_and_arguments")
    require(toolchain["gn"]["git_revision"] == lock["tools"]["gn"]["git_revision"],
                "toolchain gn revision must equal the lock")
    require(toolchain["clang"]["revision"] == lock["tools"]["clang"]["revision"],
                "toolchain clang revision must equal the lock")
    require(toolchain["sysroot_arm64"]["object_name"] == lock["sysroots"]["arm64"]["object_name"],
                "toolchain sysroot object must equal the lock")
    require(toolchain["snapshot_toolchain"] == lock["build_host"]["snapshot_toolchain"],
                "toolchain snapshot_toolchain must equal the lock")

    va = value("platform.va_layout")
    require(va["user_va_bytes"] == consts["user_va_bytes"], "platform.va_layout user_va_bytes mismatch")
    require(va["region_count"] == consts["region_count"], "platform.va_layout region_count mismatch")
    regions = va["regions"]
    require(len(regions) == consts["region_count"], "platform.va_layout must list every region")
    require(sum(r["end_bytes"] - r["start_bytes"] for r in regions) == consts["user_va_bytes"],
                "platform.va_layout regions must partition the whole user VA")
    require(va["anonymous_placement_window_bytes"] == profiles["reference_backend"]["anonymous_placement_window"],
                "platform.va_layout placement window must equal sandbox_profiles")
    require(va["native_runtime_status"] == "BLOCKED_NATIVE_RUNTIME",
                "platform.va_layout must remain BLOCKED_NATIVE_RUNTIME (capacity conflict)")

    reservation = value("v8.reservation_layout")
    require(reservation["sandbox_bytes"] == consts["v8_sandbox_bytes"] == small_va["sandbox_size_bytes"],
                "v8.reservation_layout sandbox must match trial layout and small-va config")
    require(reservation["front_guard_bytes"] == consts["v8_guard_bytes"] == small_va["guard_each_bytes"],
                "v8.reservation_layout front guard mismatch")
    require(reservation["trailing_guard_bytes"] == consts["v8_guard_bytes"],
                "v8.reservation_layout trailing guard mismatch")
    require(reservation["reservation_bytes"] == consts["v8_reservation_bytes"] == small_va["full_reservation_bytes"],
                "v8.reservation_layout reservation must match trial layout and small-va config")
    require(reservation["alignment_bytes"] == consts["v8_alignment_bytes"] == small_va["alignment_bytes"],
                "v8.reservation_layout alignment mismatch")
    require(reservation["cage_bytes"] == small_va["pointer_compression_cage_bytes"],
                "v8.reservation_layout cage mismatch")
    require(reservation["small_va_source_config"] == small_va,
                "v8.reservation_layout small_va_source_config must equal sandbox_profiles verbatim")

    virtual = value("budget.virtual_ranges_and_mappings")
    require(virtual["region_slots"] == consts["region_slots"] == backend["region_slots"],
                "budget.virtual_ranges region_slots mismatch")
    require(virtual["receipt_slots"] == consts["receipts"] == backend["receipt_slots"],
                "budget.virtual_ranges receipt_slots mismatch")
    require(virtual["max_sparse_backing_rows"] == consts["sparse_pages"] == backend["max_reserved_pages"],
                "budget.virtual_ranges sparse rows mismatch")
    require(virtual["default_geometry"]["virtual_pages"] == backend["max_anonymous_committed_pages"],
                "budget.virtual_ranges default virtual_pages mismatch")
    require(virtual["default_geometry"]["aperture_bytes"] == backend["aperture_bytes"],
                "budget.virtual_ranges aperture mismatch")
    require(virtual["trial_geometry"]["virtual_pages"] == consts["v8_reservation_bytes"] // PAGE_BYTES,
                "budget.virtual_ranges trial virtual_pages must equal the 256 GiB reservation in pages")

    physical = value("budget.physical_commit_and_metadata")
    require(physical["page_table_group_limit"] == consts["group_table_pages"],
                "budget.physical group table limit mismatch")
    require(physical["fixed_table_pages_per_subject"] == consts["fixed_table_pages"],
                "budget.physical fixed table pages mismatch")
    require(physical["page_table_owner_limit"] == consts["group_table_pages"] - consts["fixed_table_pages"],
                "budget.physical owner table limit must be group - fixed")
    require(physical["page_table_child_limit"] == consts["fixed_table_pages"],
                "budget.physical child table limit mismatch")
    require(physical["metadata_bytes"] == consts["metadata_bytes"],
                "budget.physical metadata_bytes mismatch")
    require(physical["committed_pages"] == backend["max_anonymous_committed_pages"] + backend["max_owned_page_set_pages"],
                "budget.physical committed_pages must equal vm_pages + owned_pages supply")

    denominator = value("verification.workflows_and_denominator")
    requirements = plan["requirements"]
    groups = plan["test_groups"]
    cases = [case for group in groups for case in group["cases"]]
    required = [case for case in cases if case["obligation"] == "REQUIRED"]
    conditional = [case for case in cases if case["obligation"] == "CONDITIONAL"]
    require(denominator["requirements_total"] == len(requirements) == 28, "requirements denominator mismatch")
    require(all(r["obligation"] == "REQUIRED_FIRST_RELEASE" for r in requirements),
                "all requirements must be REQUIRED_FIRST_RELEASE")
    require(denominator["test_groups_total"] == len(groups) == 28, "test_groups denominator mismatch")
    require(denominator["cases_total"] == len(cases) == 124, "cases denominator mismatch")
    require(denominator["cases_required"] == len(required) == 123, "required cases mismatch")
    require(denominator["cases_conditional"] == len(conditional) == 1, "conditional cases mismatch")
    require(denominator["conditional_case_ids"] == [c["id"] for c in conditional] == ["BP-T17-06"],
                "conditional case must be BP-T17-06")
    require(denominator["result_binding_required_count"] == len(plan["result_binding_required"]) == 15,
                "result_binding_required count mismatch")
    require(all(c["execution_status"] == "NOT_RUN" for c in cases),
                "every frozen case must remain NOT_RUN")
    require(all(g["judge"]["implementation"] is None for g in groups),
                "every frozen judge.implementation must remain null")
    require(all(g["command_status"] == "NOT_IMPLEMENTED" for g in groups),
                "every frozen command_status must remain NOT_IMPLEMENTED")
    require(denominator["execution_status_all"] == "NOT_RUN", "denominator must record NOT_RUN boundary")


def classify(root: Path, candidates_path: Path):
    """Load and fully validate; return (candidates, frozen, report counts)."""
    candidates = load_json(candidates_path)
    frozen = load_json(root / FROZEN_PROFILE)
    lock = load_json(root / LOCK)
    profiles = load_json(root / PROFILES)
    plan = load_json(root / FROZEN_PLAN)
    check_governance(candidates)
    check_frozen_untouched(root, candidates, frozen)
    candidate_count, unbound_count = check_structure(candidates, frozen, root)
    check_ba05_hooks(candidates)
    check_consistency(root, candidates, frozen, lock, profiles, plan)
    return candidates, candidate_count, unbound_count


def build_report(root: Path, candidates_path: Path):
    candidates, candidate_count, unbound_count = classify(root, candidates_path)
    keys = []
    for key, entry in candidates["bindings"].items():
        row = {
            "key": key,
            "classification": entry["classification"],
            "owner": entry["owner"],
            "required_before": entry["required_before"],
            "evidence_refs": len(entry["evidence_refs"]),
        }
        if entry["classification"] == STILL_UNBOUND:
            row["blocking_reason"] = entry["blocking_reason"]
        keys.append(row)
    return {
        "artifact_kind": "browser_profile_binding_candidate_classification_not_formal_verdict",
        "status": CANDIDATE,
        "gate_claims": "NONE",
        "runtime_validation": "NOT_RUN",
        "native_runtime_status": "NOT_RUN",
        "capacity_status": "BLOCKED_NATIVE_RUNTIME",
        "total_keys": EXPECTED_KEYS,
        "candidate": candidate_count,
        "still_unbound": unbound_count,
        "checks_passed": True,
        "frozen_design_package_untouched": True,
        "keys": keys,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", choices=("report", "check"), default="report")
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="Repository root (relocatable for negative fixtures)")
    parser.add_argument("--candidates", type=Path, default=None,
                        help="Candidate file path relative to --root")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    candidates_path = root / (args.candidates or DEFAULT_CANDIDATES)
    try:
        report = build_report(root, candidates_path)
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
        return 0
    except (BindingError, OSError, KeyError, json.JSONDecodeError) as error:
        print("chromium-profile-bindings: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Check the integrated LAC package and explicit verification-plan structure.

Python 3.10+ standard library only. This is a static preparation check: it does
not execute Linux applications, approve an audit finding, or prove that prose,
test implementations, resource bounds, or native behavior are correct.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

if __package__:
    from . import design_archive
else:
    import design_archive

ARCHIVE_ROOT = design_archive.ARCHIVE.as_posix()
PACKAGE = "docs/design/v0.30.3/04_Linux应用兼容"
HISTORICAL_PACKAGE = "docs/design/v0.30.3-linux-app-compatibility"
HISTORICAL_MANIFEST_SHA256 = "414269d79c54acbb24782fd2557f3eb0f71d36c16133d679bbc50c5b8a8c6fdc"
HISTORICAL_CHECKSUMS_SHA256 = "c37f44cf30079976e71f1c2a8f7642770e5b5f28d4c1f7ee949d19196cce2ac6"
INTEGRATION_REVISION = "linux-app-integration-r1"
INTEGRATION_SOURCE_COMMIT = "786c3243b25cfa4c96f4bc5f22876cb4da3dd76e"
CURRENT_REVISION = "0.3"
PROPOSAL = "CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md"
AUDIT = "CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md"
SOURCE_COMMIT = "82081bf009310850100be8c6bddaa1b64631dc67"
SOURCE_HASHES = {
    "history/proposal-r0.1.md": "39494e95309bc2d34c8f7745efe0993c4eda13214430521ac6bb9d8402e6cf8e",
    "history/cyxaudit-r0.1.md": "e63084069dc4e1d67c239297ad9069f3a7335b1d02433eff34cbf58b6fb7198a",
}
INTEGRATION_SOURCE_HASHES = {
    "history/proposal-r0.2.md": "dead27a062f90add8404f22fd240287477f0026c22edeb021fd347d4d35d7abd",
    "history/verification-plan-r0.2.json": "a2d743be426a6ab97a5205eb30aeccc16d58cfcc106ea24b658e55a4aebb81ec",
    "history/manifest-r0.2.json": HISTORICAL_MANIFEST_SHA256,
    "history/SHA256SUMS-r0.2.txt": HISTORICAL_CHECKSUMS_SHA256,
}
FORMAL_GATES = {"G0": "REVIEW_PENDING", "G1": "NOT_READY", "G2": "NOT_RUN",
                "G3": "NOT_RUN", "G4-QEMU": "NOT_RUN", "G5-ARCH": "NOT_RUN",
                "MODEL_CHECK": "NOT_RUN"}
PLUGIN_BINDING = {
    "manifest": "docs/design/v0.30.3/manifest.json",
    "verification_plan": "docs/design/v0.30.3/verification/lac/verification_plan.json",
    "proposal_revision": CURRENT_REVISION, "status": "Proposed", "runtime_validation": "NOT_RUN",
}
DESIGN_INTEGRATION_BINDING = {
    "manifest": "docs/design/v0.30.3/manifest.json",
    "revision": "consolidated-r1",
    "tracking_record": "docs/design/v0.30.3/verification/sources.json",
}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
STAGES = {"L" + str(n) for n in range(7)}
REQUIREMENTS = {"LA-R" + str(n).zfill(2) for n in range(1, 11)}
TEST_GROUPS = {"LA-T" + str(n).zfill(2) for n in range(1, 20)}
PROFILE_STAGES = {"LA64-STATIC-v1": "L1", "LA64-CLI-v1": "L3", "LA64-NET-v1": "L4",
                  "LA64-DESKTOP-v1": "L5", "LX64-CLI-v1": "L6"}
RUNTIME_KINDS = {"NATIVE_RUNTIME", "ISOLATED_PROTOTYPE_RUNTIME"}


class CheckError(ValueError):
    pass


def require(value: bool, code: str, detail: str = "") -> None:
    if not value:
        raise CheckError(code + (": " + detail if detail else ""))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path) -> dict:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate_json_key", key)
            result[key] = value
        return result

    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    require(isinstance(value, dict), "json_object_required", str(path))
    return value


def contained_file(root: Path, relative: str) -> Path:
    require(isinstance(relative, str) and bool(relative), "relative_path_required")
    posix = PurePosixPath(relative)
    require(not posix.is_absolute() and ".." not in posix.parts and "\\" not in relative
            and str(posix) == relative, "unsafe_path", relative)
    path = root.joinpath(*posix.parts).resolve()
    require(path.is_relative_to(root.resolve()), "path_escape", relative)
    require(path.is_file(), "missing_file", relative)
    return path


def string_list(value, context: str, *, nonempty: bool = False) -> list[str]:
    require(isinstance(value, list) and all(isinstance(v, str) and bool(v) for v in value),
            "string_array_required", context)
    require(len(value) == len(set(value)), "duplicate_reference", context)
    require(not nonempty or bool(value), "empty_reference_list", context)
    return value


def indexed(value, context: str, expected: set[str] | None = None) -> dict[str, dict]:
    require(isinstance(value, list) and bool(value), "object_array_required", context)
    rows = {}
    for row in value:
        require(isinstance(row, dict) and isinstance(row.get("id"), str) and bool(row["id"]),
                "row_identity_required", context)
        require(row["id"] not in rows, "duplicate_identity", context + "/" + row["id"])
        rows[row["id"]] = row
    if expected is not None:
        require(set(rows) == expected, "identity_inventory_changed", context)
    return rows


def validate_status(value: dict) -> None:
    require(value.get("schema_version") == 1 and type(value["schema_version"]) is int,
            "unsupported_schema")
    require(value.get("proposal_revision") == CURRENT_REVISION, "wrong_proposal_revision")
    require(value.get("status") == "Proposed", "proposal_status_promotion")
    require(value.get("runtime_validation") == "NOT_RUN", "runtime_status_promotion")


def stage_ancestors(graph: dict[str, set[str]]) -> dict[str, set[str]]:
    """Return transitive predecessors, rejecting cycles (including conditional edges)."""
    visited, visiting, ancestors = set(), set(), {}

    def visit(stage: str) -> set[str]:
        require(stage not in visiting, "stage_dependency_cycle", stage)
        if stage in visited:
            return ancestors[stage]
        visiting.add(stage)
        found = set(graph[stage])
        for previous in sorted(graph[stage]):
            found.update(visit(previous))
        visiting.remove(stage)
        visited.add(stage)
        ancestors[stage] = found
        return found

    for stage in sorted(graph):
        visit(stage)
    return ancestors


def validate_plan(plan: dict) -> dict:
    validate_status(plan)
    require(plan.get("artifact_kind") == "design_verification_plan_not_machine_test_registry"
            and plan.get("source_commit") == SOURCE_COMMIT and plan.get("proposal") == PROPOSAL,
            "wrong_plan_identity")
    prototype = plan.get("prototype_policy")
    require(isinstance(prototype, dict) and prototype.get("configuration_status") == "UNBOUND",
            "prototype_configuration_promoted")
    require(set(string_list(prototype.get("required_before_run"), "prototype/required_before_run")) ==
            {"scope", "direct_interfaces_and_failure_semantics", "finite_resource_limits", "stop_conditions",
             "completion_and_recovery_supply", "measurement_method", "pre_registered_thresholds",
             "source_and_judge_identity"}, "prototype_preconditions_changed")
    stages = indexed(plan.get("stages"), "stages", STAGES)
    requirements = indexed(plan.get("requirements"), "requirements", REQUIREMENTS)
    tests = indexed(plan.get("test_groups"), "test_groups", TEST_GROUPS)
    conditions = indexed(plan.get("conditions"), "conditions")
    profiles = indexed(plan.get("profiles"), "profiles", set(PROFILE_STAGES))
    followups = indexed(plan.get("audit_followups"), "audit_followups", {"V0" + str(n) for n in range(1, 6)})
    graph, conditional_graph = {}, {}
    for identity, stage in stages.items():
        dependencies = set(string_list(stage.get("depends_on"), identity + "/depends_on"))
        optional = set(string_list(stage.get("conditional_depends_on"), identity + "/conditional_depends_on"))
        require(dependencies | optional <= STAGES, "unknown_stage_dependency", identity)
        require(not dependencies & optional, "duplicate_dependency_kind", identity)
        require(stage.get("runtime_validation") == "NOT_RUN", "stage_status_promotion", identity)
        require(isinstance(stage.get("scope"), str) and bool(stage["scope"]), "stage_scope_required", identity)
        graph[identity] = dependencies
        conditional_graph[identity] = dependencies | optional
    possible_ancestors = stage_ancestors(conditional_graph)
    ancestors = stage_ancestors(graph)
    require(not conditional_graph["L0"], "l0_requires_future_stage")
    for stage, predecessor in {"L1": "L0", "L2": "L1", "L3": "L2", "L4": "L3", "L5": "L3"}.items():
        require(predecessor in ancestors[stage], "missing_foundation_dependency", stage)
    for stage in ("L0", "L1", "L2", "L3"):
        require(not ancestors[stage] & {"L4", "L5", "L6"}, "foundation_requires_optional_extension", stage)

    for identity, test in tests.items():
        associated = set(string_list(test.get("requirements"), identity + "/requirements", nonempty=True))
        require(associated <= REQUIREMENTS, "unknown_requirement", identity)
        producers = set(string_list(test.get("producer_stages"), identity + "/producer_stages", nonempty=True))
        require(producers <= STAGES, "unknown_test_producer", identity)
        require(test.get("execution_status") == "NOT_RUN", "test_result_reused_or_promoted", identity)
        require("command" in test and test["command"] is None and test.get("command_status") == "NOT_IMPLEMENTED",
                "unimplemented_test_command_claim", identity)
        string_list(test.get("execution_prerequisites"), identity + "/execution_prerequisites", nonempty=True)
    for identity, requirement in requirements.items():
        mapped = set(string_list(requirement.get("test_groups"), identity + "/test_groups", nonempty=True))
        require(mapped <= TEST_GROUPS, "unknown_test_group", identity)
        reverse = {test_id for test_id, test in tests.items() if identity in test["requirements"]}
        require(mapped == reverse, "nonreciprocal_requirement_mapping", identity)
    require(set(tests["LA-T14"]["producer_stages"]) <= {"L4", "L6"}, "network_produced_before_extension")
    require(set(tests["LA-T15"]["producer_stages"]) <= {"L5", "L6"}, "gui_produced_before_extension")

    def check_test_availability(groups, stage: str, context: str, *, conditional: bool = False):
        names = set(string_list(groups, context))
        require(names <= TEST_GROUPS, "unknown_test_group", context)
        earlier = possible_ancestors[stage] if conditional else ancestors[stage]
        for test_id in names:
            require(bool(set(tests[test_id]["producer_stages"]) & (earlier | {stage})),
                    "test_consumed_before_production", context + "/" + test_id)
        if stage in {"L0", "L1", "L2", "L3"}:
            require(not names & {"LA-T14", "LA-T15"}, "foundation_requires_network_or_gui", context)
        return names

    for identity, stage in stages.items():
        required = check_test_availability(stage.get("required_test_groups"), identity, identity + "/required")
        optional = check_test_availability(stage.get("conditional_test_groups", []), identity,
                                           identity + "/conditional", conditional=True)
        require(not required & optional, "duplicate_test_requirement_kind", identity)
    runtime_exits = set()
    for identity, condition in conditions.items():
        producer, consumer = condition.get("producer_stage"), condition.get("consumer_stage")
        purpose, kind = condition.get("purpose"), condition.get("evidence_kind")
        require(consumer in STAGES and producer in STAGES | {"BASELINE"}, "unknown_condition_stage", identity)
        require(purpose in {"admission", "exit", "activation"}, "unknown_condition_purpose", identity)
        require(kind in RUNTIME_KINDS | {"DESIGN_INPUT", "REFERENCE_MEASUREMENT"},
                "unknown_evidence_kind", identity)
        require(condition.get("status") == ("UNBOUND" if kind == "DESIGN_INPUT" else "NOT_RUN"),
                "condition_evidence_promoted", identity)
        require(isinstance(condition.get("scope"), str) and bool(condition["scope"])
                and isinstance(condition.get("description"), str) and bool(condition["description"]),
                "condition_scope_required", identity)
        string_list(condition.get("required_test_groups"), identity + "/required_test_groups")
        if producer == "BASELINE":
            require(kind == "DESIGN_INPUT", "baseline_runtime_forgery", identity)
            require(not condition.get("required_test_groups"), "baseline_consumes_new_test", identity)
        else:
            require(producer in ancestors[consumer] | {consumer}, "future_evidence_dependency", identity)
            if purpose == "admission" and kind in RUNTIME_KINDS:
                require(producer in ancestors[consumer], "runtime_required_before_implementation", identity)
            check_test_availability(condition.get("required_test_groups"), producer, identity)
        if kind == "NATIVE_RUNTIME":
            require(producer != "L0", "l0_claims_new_native_runtime", identity)
            require(bool(condition.get("required_test_groups")), "runtime_condition_without_tests", identity)
            for test_id in condition["required_test_groups"]:
                require(producer in tests[test_id]["producer_stages"],
                        "native_runtime_test_producer_mismatch", identity + "/" + test_id)
            if purpose in {"exit", "activation"} and producer == consumer:
                runtime_exits.add(consumer)
    require(STAGES - {"L0"} <= runtime_exits, "missing_native_runtime_exit_condition")
    for identity, profile in profiles.items():
        stage = profile.get("target_stage")
        require(stage == PROFILE_STAGES[identity], "profile_stage_rebound", identity)
        require(profile.get("status") == "Proposed" and profile.get("runtime_validation") == "NOT_RUN",
                "profile_status_promoted", identity)
        required = check_test_availability(profile.get("required_test_groups"), stage, identity + "/required")
        optional = check_test_availability(profile.get("conditional_test_groups"), stage,
                                           identity + "/conditional", conditional=True)
        require(not required & optional, "duplicate_test_requirement_kind", identity)
        require(bool(required), "profile_without_required_tests", identity)
    for identity, followup in followups.items():
        require(followup.get("classification") == "VALIDATION_SUGGESTION"
                and followup.get("confirmed_defect") is False, "audit_followup_misclassified", identity)
        require(followup.get("execution_status") == "NOT_RUN", "audit_followup_result_promoted", identity)
        groups = set(string_list(followup.get("test_groups"), identity + "/test_groups", nonempty=True))
        require(groups <= TEST_GROUPS, "unknown_test_group", identity)
    return {"stages": len(stages), "conditions": len(conditions), "requirements": len(requirements),
            "test_groups": len(tests), "profiles": len(profiles), "audit_followups": len(followups),
            "dependency_graph_acyclic": True, "conditional_edges_in_cycle_check": True,
            "requirements_and_tests_reciprocal": True, "test_execution_status": "NOT_RUN",
            "test_commands": "NOT_IMPLEMENTED", "native_runtime_exit_conditions_preserved": True}


def validate_identity(manifest: dict) -> None:
    validate_status(manifest)
    require(manifest.get("artifact_kind") == "linux_application_compatibility_design_chapter"
            and manifest.get("package_id") == "CyxiaOS-V0.30.3-LAC", "wrong_package_identity")
    require(manifest.get("source_commit") == SOURCE_COMMIT, "source_commit_rewritten")
    require(manifest.get("formal_gates") == FORMAL_GATES, "formal_gate_promotion")
    proposal = manifest.get("proposal", {})
    require(isinstance(proposal, dict), "proposal_object_required")
    require(proposal.get("path") == PROPOSAL and proposal.get("revision") == CURRENT_REVISION, "wrong_current_proposal")
    audit = manifest.get("audit", {})
    require(isinstance(audit, dict), "audit_object_required")
    require(audit.get("path") == AUDIT and audit.get("source_history_path") == "history/cyxaudit-r0.1.md"
            and audit.get("source_sha256") == SOURCE_HASHES["history/cyxaudit-r0.1.md"], "wrong_source_audit")
    require(audit.get("reviewed_proposal") == {"path": "history/proposal-r0.1.md", "revision": "0.1",
            "sha256": SOURCE_HASHES["history/proposal-r0.1.md"]}, "audit_object_rebound")
    findings = indexed(audit.get("findings"), "audit/findings", {"LAC-AUD-001"})
    finding = findings["LAC-AUD-001"]
    require(finding.get("severity") == "P2" and finding.get("original_status") == "OPEN"
            and finding.get("revision_status") == "STATIC_CLOSURE_CANDIDATE"
            and finding.get("closure_review") == "PENDING", "audit_finding_self_approved")
    inputs = manifest.get("source_inputs")
    require(isinstance(inputs, list) and len(inputs) == 2, "source_inventory_changed")
    require(all(isinstance(row, dict) for row in inputs), "source_input_object_required")
    require({row.get("history_path") for row in inputs} == set(SOURCE_HASHES), "source_inventory_changed")
    for row in inputs:
        require(row.get("sha256") == SOURCE_HASHES[row["history_path"]], "original_source_hash_rewritten")
        expected_name = PROPOSAL if row["history_path"] == "history/proposal-r0.1.md" else AUDIT
        require(row.get("original_filename") == expected_name, "original_source_name_rebound")


def validate_integration_identity(manifest: dict) -> None:
    integration = manifest.get("integration", {})
    require(isinstance(integration, dict), "integration_object_required")
    expected = {
        "revision": INTEGRATION_REVISION,
        "source_commit": INTEGRATION_SOURCE_COMMIT,
        "original_package_path": HISTORICAL_PACKAGE,
        "original_manifest_sha256": HISTORICAL_MANIFEST_SHA256,
        "parent_package": "docs/design/v0.30.3",
    }
    require(all(integration.get(key) == value for key, value in expected.items()),
            "integration_source_rebound")


def validate_integrated_plan(plan: dict, historical: dict) -> None:
    """Revision 0.3 changes the document/package location, not its test policy."""
    require(historical.get("proposal_revision") == "0.2", "wrong_historical_plan_revision")
    expected = copy.deepcopy(historical)
    expected["proposal_revision"] = CURRENT_REVISION
    require(plan == expected, "integration_plan_semantics_changed")


def verify_historical_package(root: Path) -> dict:
    """Verify the complete immutable pre-integration package, including its README."""
    package = root / HISTORICAL_PACKAGE
    manifest_path = contained_file(package, "manifest.json")
    require(digest(manifest_path) == HISTORICAL_MANIFEST_SHA256,
            "historical_lac_manifest_changed")
    manifest = load(manifest_path)
    paths = set()
    for row in manifest["files"]:
        path = contained_file(package, row["path"])
        require(path.stat().st_size == row["bytes"] and digest(path) == row["sha256"],
                "historical_lac_file_changed", row["path"])
        paths.add(row["path"])
    require(digest(contained_file(package, "SHA256SUMS.txt")) == HISTORICAL_CHECKSUMS_SHA256,
            "historical_lac_checksums_changed")
    require({p.relative_to(package).as_posix() for p in package.rglob("*") if p.is_file()}
            == paths | {"manifest.json", "SHA256SUMS.txt"}, "historical_lac_inventory_changed")
    return {"path": HISTORICAL_PACKAGE, "manifest_sha256": HISTORICAL_MANIFEST_SHA256,
            "files_bound": len(paths) + 2, "role": "immutable pre-integration snapshot"}


def check_links(package: Path, repository: Path, files: set[str]) -> int:
    checked = 0
    for relative in sorted(files):
        if not relative.endswith(".md") or relative.startswith("history/"):
            continue
        path = contained_file(package, relative)
        text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
        targets = re.findall(r"\[[^\]]*\]\(([^)]+)\)", text)
        targets += re.findall(r"^\[[^\]]+\]:\s*(\S+)", text, flags=re.M)
        for target in targets:
            target = target.strip().strip("<>")
            parsed = urlsplit(target)
            require(parsed.scheme not in {"sandbox", "file"}, "nonportable_active_link", relative)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            destination = (path.parent / unquote(parsed.path)).resolve()
            require(destination.is_relative_to(repository.resolve()), "link_escapes_repository", relative)
            require(destination.exists(), "broken_local_link", relative + " -> " + target)
            checked += 1
    return checked


def verify_package(root: Path) -> dict:
    package = root / PACKAGE
    manifest_path = contained_file(package, "manifest.json")
    manifest = load(manifest_path)
    validate_identity(manifest)
    require(manifest.get("excluded_self_referential_files") == ["manifest.json", "SHA256SUMS.txt"],
            "unexpected_manifest_exclusions")
    rows = manifest.get("files")
    require(isinstance(rows, list) and bool(rows), "empty_file_manifest")
    files = {}
    for row in rows:
        require(isinstance(row, dict), "file_manifest_object_required")
        relative = row.get("path")
        path = contained_file(package, relative)
        require(relative not in files, "duplicate_manifest_path", relative)
        require(type(row.get("bytes")) is int and row["bytes"] == path.stat().st_size,
                "file_size_changed", relative)
        require(isinstance(row.get("sha256"), str) and SHA256.fullmatch(row["sha256"]) is not None
                and digest(path) == row["sha256"], "file_hash_changed", relative)
        files[relative] = row["sha256"]
    actual_files = {path.relative_to(package).as_posix() for path in package.rglob("*") if path.is_file()}
    require(actual_files == set(files) | {"manifest.json", "SHA256SUMS.txt"}, "unlisted_package_file")
    require(not set(files) & {"manifest.json", "SHA256SUMS.txt"}, "self_referential_manifest")
    require({PROPOSAL, AUDIT, "verification_plan.json"} | set(SOURCE_HASHES)
            | set(INTEGRATION_SOURCE_HASHES) <= set(files),
            "missing_required_package_file")
    checksums = {}
    for line in contained_file(package, "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "invalid_checksum_line")
        checksum, relative = match.groups()
        require(relative not in checksums, "duplicate_checksum_path", relative)
        checksums[relative] = checksum
    require(checksums == {**files, "manifest.json": digest(manifest_path)}, "checksum_inventory_or_digest_changed")
    for relative, pinned_hash in {**SOURCE_HASHES, **INTEGRATION_SOURCE_HASHES}.items():
        require(files.get(relative) == pinned_hash, "original_source_bytes_changed", relative)
    for row in manifest["source_inputs"]:
        require(contained_file(package, row["history_path"]).stat().st_size == row.get("bytes"),
                "source_input_size_changed", row["history_path"])
    require(manifest["proposal"].get("sha256") == files.get(PROPOSAL), "current_proposal_hash_mismatch")
    plan_ref = manifest.get("verification_plan", {})
    require(isinstance(plan_ref, dict), "plan_reference_object_required")
    require(plan_ref.get("path") == "verification_plan.json"
            and plan_ref.get("sha256") == files.get("verification_plan.json"), "plan_hash_mismatch")
    for finding in manifest["audit"]["findings"]:
        require(finding.get("reference") in files, "missing_finding_revision_reference")
    plan_data = load(contained_file(package, "verification_plan.json"))
    plan = validate_plan(plan_data)
    validate_integration_identity(manifest)
    validate_integrated_plan(plan_data, load(contained_file(package, "history/verification-plan-r0.2.json")))
    historical = verify_historical_package(root)
    return {"manifest": PACKAGE + "/manifest.json", "manifest_sha256": digest(manifest_path),
            "content_files": len(files), "checksum_files": len(checksums),
            "source_commit": SOURCE_COMMIT, "original_sources": SOURCE_HASHES,
            "proposal_revision": CURRENT_REVISION, "audit_reviewed_proposal_revision": "0.1",
            "integration_revision": INTEGRATION_REVISION, "historical_package": historical,
            "integration_source_bytes": INTEGRATION_SOURCE_HASHES,
            "finding_status": "STATIC_CLOSURE_CANDIDATE", "closure_review": "PENDING",
            "local_links_checked": check_links(package, root, set(files)), "verification_plan": plan}


def cli_negative_tests(root: Path) -> dict:
    """Exercise nonzero CLI/report behavior after rebinding mutable input hashes.

    The temporary package keeps original source bytes. Rehashing the deliberately
    changed plan makes these semantic-structure controls reach their intended
    rule, instead of merely failing the package's file-integrity check.
    """
    cases = [("wrong_audit_object", "audit_object_rebound"),
             ("reused_test_pass", "test_result_reused_or_promoted"),
             ("circular_stage_dependency", "stage_dependency_cycle")]
    results = []
    for name, expected in cases:
        with tempfile.TemporaryDirectory(prefix="lac-cli-negative-") as directory:
            temp = Path(directory)
            package = temp / PACKAGE
            shutil.copytree(root / PACKAGE, package)
            manifest = load(package / "manifest.json")
            plan = load(package / "verification_plan.json")
            if name == "wrong_audit_object":
                manifest["audit"]["reviewed_proposal"].update(path=PROPOSAL, revision=CURRENT_REVISION,
                                                              sha256=manifest["proposal"]["sha256"])
            elif name == "reused_test_pass":
                plan["test_groups"][0]["execution_status"] = "PASS"
            else:
                next(row for row in plan["stages"] if row["id"] == "L0")["depends_on"].append("L1")
            (package / "verification_plan.json").write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n",
                                                           encoding="utf-8")
            manifest["verification_plan"]["sha256"] = digest(package / "verification_plan.json")
            for row in manifest["files"]:
                path = contained_file(package, row["path"])
                row.update(bytes=path.stat().st_size, sha256=digest(path))
            (package / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                                   encoding="utf-8")
            sums = [row["sha256"] + "  " + row["path"] for row in manifest["files"]]
            sums.append(digest(package / "manifest.json") + "  manifest.json")
            (package / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
            completed = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()),
                                        "--root", str(temp), "--output", str(temp / "result.json")],
                                       text=True, capture_output=True, check=False, timeout=30)
            report = load(temp / "result.json")
            observed = report.get("error", "").split(":", 1)[0]
            require(completed.returncode == 1 and report.get("checks_passed") is False and observed == expected,
                    "cli_negative_test_failed", name + ": " + str(observed))
            results.append({"name": name, "exit_code": completed.returncode,
                            "expected_error": expected, "observed_error": observed})
    return {"case_count": len(results), "all_expected_nonzero_exits_observed": True, "cases": results}


def self_test(root: Path) -> dict:
    """Mutate real structured inputs; require each rejection to have its intended cause."""
    manifest = load(root / PACKAGE / "manifest.json")
    plan = load(root / PACKAGE / "verification_plan.json")
    results = []

    def case(name, action, expected=None):
        observed = None
        try:
            action()
        except CheckError as exc:
            observed = str(exc).split(":", 1)[0]
        require(observed == expected, "self_test_failed", name + ": " + str(observed))
        results.append({"name": name, "expected_rejection": expected, "matched": True})

    def mutate(value, edit, validate):
        changed = copy.deepcopy(value)
        edit(changed)
        return lambda: validate(changed)

    def stage(value, identity):
        return next(row for row in value["stages"] if row["id"] == identity)

    def runtime_exit(value, identity="L1"):
        return next(row for row in value["conditions"] if row["consumer_stage"] == identity
                    and row["producer_stage"] == identity and row["evidence_kind"] == "NATIVE_RUNTIME")

    def erase_l1_runtime_exit(value):
        for row in value["conditions"]:
            if row["consumer_stage"] == "L1" and row["producer_stage"] == "L1" and row["evidence_kind"] == "NATIVE_RUNTIME":
                row.update(evidence_kind="DESIGN_INPUT", status="UNBOUND")

    case("current_package_control", lambda: verify_package(root))
    case("current_plan_control", lambda: validate_plan(plan))
    case("historical_audit_bound_to_new_revision", mutate(manifest,
         lambda m: m["audit"]["reviewed_proposal"].update(path=PROPOSAL, revision=CURRENT_REVISION, sha256=m["proposal"]["sha256"]),
         validate_identity), "audit_object_rebound")
    case("rewritten_historical_source_hash", mutate(manifest,
         lambda m: m["source_inputs"][0].update(sha256="0" * 64), validate_identity), "original_source_hash_rewritten")
    case("audit_finding_self_closed", mutate(manifest,
         lambda m: m["audit"]["findings"][0].update(closure_review="PASS"), validate_identity), "audit_finding_self_approved")
    case("formal_g1_promoted", mutate(manifest,
         lambda m: m["formal_gates"].update(G1="READY"), validate_identity), "formal_gate_promotion")
    case("proposal_accepted_without_approval", mutate(plan,
         lambda p: p.update(status="Accepted"), validate_plan), "proposal_status_promotion")
    case("native_runtime_pass_reused", mutate(plan,
         lambda p: p.update(runtime_validation="PASS"), validate_plan), "runtime_status_promotion")
    case("historical_test_pass_reused", mutate(plan,
         lambda p: p["test_groups"][0].update(execution_status="PASS"), validate_plan), "test_result_reused_or_promoted")
    case("invented_runtime_command", mutate(plan,
         lambda p: p["test_groups"][0].update(command=["true"], command_status="READY"), validate_plan),
         "unimplemented_test_command_claim")
    case("profile_pass_reused", mutate(plan,
         lambda p: p["profiles"][0].update(runtime_validation="PASS"), validate_plan), "profile_status_promoted")
    case("followup_pass_reused", mutate(plan,
         lambda p: p["audit_followups"][0].update(execution_status="PASS"), validate_plan), "audit_followup_result_promoted")
    case("suggestion_misclassified_as_defect", mutate(plan,
         lambda p: p["audit_followups"][0].update(confirmed_defect=True), validate_plan), "audit_followup_misclassified")
    case("prototype_configuration_marked_frozen", mutate(plan,
         lambda p: p["prototype_policy"].update(configuration_status="FROZEN"), validate_plan),
         "prototype_configuration_promoted")
    case("mandatory_dependency_cycle", mutate(plan,
         lambda p: stage(p, "L0")["depends_on"].append("L1"), validate_plan), "stage_dependency_cycle")
    case("conditional_dependency_cycle", mutate(plan,
         lambda p: stage(p, "L3")["conditional_depends_on"].append("L5"), validate_plan), "stage_dependency_cycle")
    case("unknown_dependency", mutate(plan,
         lambda p: stage(p, "L0")["depends_on"].append("L9"), validate_plan), "unknown_stage_dependency")
    case("same_stage_runtime_required_for_admission", mutate(plan,
         lambda p: runtime_exit(p).update(purpose="admission"), validate_plan), "runtime_required_before_implementation")
    case("future_runtime_required_for_admission", mutate(plan,
         lambda p: runtime_exit(p).update(consumer_stage="L0", purpose="admission"), validate_plan), "future_evidence_dependency")
    case("l6_native_runtime_cannot_reuse_ancestor_glibc_test", mutate(plan,
         lambda p: next(t for t in p["test_groups"] if t["id"] == "LA-T19")["producer_stages"].remove("L6"),
         validate_plan), "native_runtime_test_producer_mismatch")
    case("runtime_exit_replaced_by_design_check", mutate(plan,
         erase_l1_runtime_exit, validate_plan),
         "missing_native_runtime_exit_condition")
    case("requirements_mapping_not_reciprocal", mutate(plan,
         lambda p: p["requirements"][0]["test_groups"].pop(), validate_plan), "nonreciprocal_requirement_mapping")
    case("missing_test_group", mutate(plan,
         lambda p: p["test_groups"].pop(), validate_plan), "identity_inventory_changed")
    case("network_claimed_before_network_stage", mutate(plan,
         lambda p: next(t for t in p["test_groups"] if t["id"] == "LA-T14").update(producer_stages=["L1"]),
         validate_plan), "network_produced_before_extension")
    case("cli_requires_future_network", mutate(plan,
         lambda p: stage(p, "L3")["required_test_groups"].append("LA-T14"), validate_plan), "test_consumed_before_production")
    case("cli_requires_future_gui", mutate(plan,
         lambda p: stage(p, "L3")["required_test_groups"].append("LA-T15"), validate_plan), "test_consumed_before_production")
    case("path_traversal", lambda: contained_file(root, "../outside"), "unsafe_path")
    historical_plan = load(root / PACKAGE / "history/verification-plan-r0.2.json")
    case("integration_source_control", lambda: validate_integration_identity(manifest))
    case("integration_source_rebound", mutate(manifest,
         lambda m: m["integration"].update(original_package_path=PACKAGE), validate_integration_identity),
         "integration_source_rebound")
    case("integration_plan_control", lambda: validate_integrated_plan(plan, historical_plan))
    case("integration_plan_semantics_changed", mutate(plan,
         lambda p: p.update(unapproved_new_policy=True),
         lambda p: validate_integrated_plan(p, historical_plan)), "integration_plan_semantics_changed")
    return {"case_count": len(results), "all_expected_results": True, "cases": results,
            "cli_negative_tests": cli_negative_tests(root),
            "scope": "Static validator controls; none are Linux application or native execution tests."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    report = {"artifact_kind": "linux_app_compatibility_static_preparation_check_not_formal_verdict",
              "checks_passed": False, "proposal_status": "Proposed", "formal_gates": FORMAL_GATES,
              "checker_sha256": digest(Path(__file__)),
              "formal_MODEL_CHECK_status": "NOT_RUN", "native_runtime_status": "NOT_RUN",
              "limitations": ["Checks explicit metadata, source bytes, links, mappings and stage dependencies.",
                              "Does not prove prose semantics, native behavior or compatibility.",
                              "Does not close LAC-AUD-001 or promote any formal gate."]}
    result = 1
    try:
        root = design_archive.archived_root(args.root.resolve(strict=True))
        report["archive_root"] = ARCHIVE_ROOT
        report["package"] = verify_package(root)
        if args.self_test:
            report["self_test"] = self_test(root)
        report["checks_passed"] = True
        result = 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report["error"] = str(exc)
    if args.output:
        output = args.output if args.output.is_absolute() else args.root / args.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return result


if __name__ == "__main__":
    sys.exit(main())

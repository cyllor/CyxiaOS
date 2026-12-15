#!/usr/bin/env python3
"""Verify the separately traced V0.30.3 browser design integration.

Standard-library static checks only. Old LAC integration assertions run against
their pinned, complete pre-browser snapshot; current sources and Word bodies are
checked afresh. No result here is a browser run, a security proof, or a gate PASS.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import contextmanager
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
from unittest.mock import patch
import zipfile

import verify_linux_app_compatibility as lac
import verify_v0303_integration as integration

DESIGN = integration.DESIGN
PACKAGE = DESIGN + "/05_浏览器移植"
PROPOSAL = "CyxiaOS-V0.30.3-Browser-Port-Plan.md"
REVISION = "browser-port-integration-r1"
PROPOSAL_REVISION = "0.2"
SOURCE_COMMIT = "01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567"
RECORD = "03_来源与追溯/浏览器移植合入记录.json"
ARCHIVE = DESIGN + "/03_来源与追溯/浏览器合入前/CyxiaOS-V0.30.3_设计文档包.zip"
ARCHIVE_SHA256 = "6382ad2e336c23b0555774d615669821d7312c0e9fe38f1e092b2f6db3ee09a2"
PREPARATION = "docs/design/v0.30.3-g1-preparation"
PREPARATION_HASHES = {
    "package_manifest.json": "a7ef5ff0acd831115eee9c690e1b52b83596e16f4d5844f5bb501d0ff087373f",
    "SHA256SUMS.txt": "6cb40009594952da3e44ec42702c233355bee200daa94ba9a1c305193276288a",
}
EXCLUSIONS = {"包清单.json", "SHA256SUMS.txt", RECORD}
OWNERS = {"SAD-00", "F01", "F02", "F03", "F04", "F13", "F15"}
APPEND_ONLY = {
    "00_架构总览与版本决策.md",
    "02_架构审核/ICD_跨册接口契约.md",
    "02_架构审核/TM_威胁与故障模型.md",
    "02_架构审核/AVP_架构验证计划.md",
    "02_架构审核/ACM_合规与未决矩阵.md",
}
REQUIREMENTS = {f"BR-{n:02d}" for n in range(1, 29)}
TEST_GROUPS = {f"BP-T{n:02d}" for n in range(1, 29)}
STAGES = {f"B{n}" for n in range(6)}
GATES = {"G0": "REVIEW_PENDING", "G1": "NOT_READY", "G2": "NOT_RUN",
         "G3": "NOT_RUN", "G4-QEMU": "NOT_RUN", "G5-ARCH": "NOT_RUN"}
SOURCE_HASHES = {
    "history/proposal-r0.1.md": "e7fb63745ba9f4b7a5f1db005b19f8ea395dd5f978e3f44d1ad67ba3102b3820",
    "history/cyxaudit-r0.1.md": "739e80b7e71e353aa81075a796892003bdc74d110bbd12399a9d832bfd7cb34d",
    "history/cyxaudit-evidence-r0.1.json": "9d6b0eb60700871d29b82c981937e5c4eeb68ca03b7b640b0f7461e9f997a190",
}
CASE_COUNTS = dict(zip((f"BP-T{n:02d}" for n in range(1, 29)),
                      (6, 5, 3, 3, 3, 3, 3, 3, 4, 5, 4, 4, 4, 4, 4, 5,
                       6, 5, 5, 5, 5, 5, 4, 8, 5, 4, 5, 4)))
PROFILE_BINDINGS = set("""
build.chromium_revision build.v8_revision build.toolchain_and_arguments build.runtime_closure
platform.hal_profile platform.va_layout v8.reservation_layout v8.sandbox_security_profile
v8.jit_write_inventory v8.publication_contract features.wasm_scope security.abi_native_bridge
security.process_templates security.inheritance_matrix security.web_principal_binding
security.revocation_and_retirement ipc.transport_and_schema graphics.backend_and_surface
graphics.session_policy input.font_locale_ime_clipboard network.protocol_dns_proxy_address_family
network.pki_time_entropy storage.profile_and_durability storage.file_selection_authority
update.runtime_and_data_policy budget.processes_and_threads budget.physical_commit_and_metadata
budget.virtual_ranges_and_mappings budget.fd_ipc_and_shared_objects budget.surfaces_and_input
budget.network budget.profile_cache_temp_download budget.completion_and_recovery
budget.pending_results_and_retirement verification.workflows_and_denominator
verification.inputs_and_judges verification.thresholds_and_measurement verification.prior_evidence_selection
""".split())
AUDIT_CORE = {"BA-01": "22", "BA-02": "17", "BA-03": "18", "BA-04": "19",
              "BA-05": "20", "BA-07": "19"}
RESULT_BINDINGS = {
    "CyxiaOS source_commit", "kernel/image digest", "Chromium/V8 revisions and patch digest",
    "build arguments and toolchain", "application/runtime closure digests",
    "ISA/HAL/platform/firmware/device identity", "BrowserProfile revision and digest",
    "applicable schema/interface revisions", "test/case IDs and frozen denominator",
    "input/fault/seed digest", "command and independent judge revision",
    "measurement method and pre_registered thresholds", "raw logs/traces/object states/durable data digests",
    "execution state and actual result", "declared limitation and cleanup/rollback record",
}


class CheckError(ValueError):
    pass


def require(value: bool, code: str, detail: str = "") -> None:
    if not value:
        raise CheckError(code + (": " + detail if detail else ""))


def safe_relative(value: str) -> str:
    require(isinstance(value, str) and bool(value), "browser_relative_path_required")
    path = PurePosixPath(value)
    require(not path.is_absolute() and ".." not in path.parts and "\\" not in value
            and str(path) == value and value != ".", "browser_unsafe_path", value)
    return value


def validate_inventory(directory: Path, manifest_name: str, *, manifest_in_checksums: bool = True) -> dict:
    """Bind every byte and require both inventories, including the manifest hash."""
    manifest_path = lac.contained_file(directory, manifest_name)
    manifest = lac.load(manifest_path)
    rows = manifest.get("files")
    require(isinstance(rows, list) and bool(rows), "browser_empty_inventory")
    files = {}
    for row in rows:
        require(isinstance(row, dict), "browser_inventory_row_required")
        relative = safe_relative(row.get("path"))
        require(relative not in files and relative not in {manifest_name, "SHA256SUMS.txt"},
                "browser_duplicate_or_self_inventory", relative)
        path = lac.contained_file(directory, relative)
        require(type(row.get("bytes")) is int and row["bytes"] == path.stat().st_size,
                "browser_inventory_size_changed", relative)
        require(isinstance(row.get("sha256"), str) and lac.SHA256.fullmatch(row["sha256"])
                and row["sha256"] == lac.digest(path), "browser_inventory_hash_changed", relative)
        files[relative] = row["sha256"]
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
    require(actual == set(files) | {manifest_name, "SHA256SUMS.txt"},
            "browser_inventory_incomplete")
    checksums = {}
    for line in lac.contained_file(directory, "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "browser_checksum_line_invalid")
        checksum, relative = match.groups()
        safe_relative(relative)
        require(relative not in checksums, "browser_checksum_duplicate", relative)
        checksums[relative] = checksum
    expected_checksums = {**files, manifest_name: lac.digest(manifest_path)} if manifest_in_checksums else files
    require(checksums == expected_checksums,
            "browser_checksum_inventory_changed")
    return {"manifest": manifest_name, "manifest_sha256": lac.digest(manifest_path),
            "content_files": len(files), "checksum_files": len(checksums)}


def baseline_files(root: Path) -> dict[str, bytes]:
    archive = lac.contained_file(root, ARCHIVE)
    require(lac.digest(archive) == ARCHIVE_SHA256, "browser_baseline_archive_changed")
    files = {}
    prefix = DESIGN + "/"
    with zipfile.ZipFile(archive) as z:
        require(z.comment == SOURCE_COMMIT.encode("ascii"), "browser_archive_source_changed")
        for member in z.infolist():
            if member.is_dir():
                continue
            require(member.filename.startswith(prefix), "browser_archive_prefix_changed")
            relative = safe_relative(member.filename[len(prefix):])
            require(relative not in files, "browser_archive_duplicate", relative)
            # Do not materialize archive symlinks or special files.
            mode = member.external_attr >> 16
            require((mode & 0o170000) in {0, 0o100000}, "browser_archive_special_file", relative)
            files[relative] = z.read(member)
    require(len(files) == 177, "browser_baseline_inventory_changed")
    return files


def verify_preparation(root: Path) -> dict:
    """The browser design cannot rewrite or add to the 66-file G1 baseline."""
    package = root / PREPARATION
    for relative, digest in PREPARATION_HASHES.items():
        require(lac.digest(lac.contained_file(package, relative)) == digest,
                "browser_g1_preparation_rebound", relative)
    # The historical G1 checksum list covers its 64 content files; the two
    # inventory files are pinned independently above, preserving that format.
    result = validate_inventory(package, "package_manifest.json", manifest_in_checksums=False)
    require(result["content_files"] == 64, "browser_g1_preparation_inventory_changed")
    result["immutable_files_bound"] = 66
    return result


@contextmanager
def historical_root(root: Path, baseline: dict[str, bytes]):
    """Materialize only the pinned historical package and its pinned prerequisite."""
    with tempfile.TemporaryDirectory(prefix="cyxiaos-pre-browser-") as temporary:
        snapshot = Path(temporary).resolve(strict=True)
        design = snapshot / DESIGN
        for relative, contents in baseline.items():
            target = design / safe_relative(relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)
        original = lac.contained_file(root, integration.ARCHIVE)
        require(lac.digest(original) == integration.ARCHIVE_SHA256,
                "browser_original_design_archive_changed")
        target = snapshot / integration.ARCHIVE
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, target)
        yield snapshot


def validate_tracking(design: Path, baseline: dict[str, bytes], record: dict) -> dict:
    require(type(record.get("schema_version")) is int and record["schema_version"] == 1,
            "browser_record_schema_changed")
    require(record.get("integration_revision") == REVISION
            and record.get("source_commit") == SOURCE_COMMIT, "browser_record_source_changed")
    require(record.get("canonical_browser_package") == PACKAGE, "browser_canonical_path_changed")
    require(record.get("baseline_archive_path") == ARCHIVE
            and record.get("baseline_archive_sha256") == ARCHIVE_SHA256
            and record.get("baseline_manifest_sha256") == integration.sha(baseline["包清单.json"]),
            "browser_preimage_identity_changed")
    originals = record.get("baseline_files")
    require(isinstance(originals, list) and len(originals) == len(baseline)
            and all(isinstance(row, dict) for row in originals)
            and {row.get("path") for row in originals} == set(baseline),
            "browser_baseline_sha_map_changed")
    require(all(type(row.get("bytes")) is int and row["bytes"] == len(baseline[row["path"]])
                and row.get("sha256") == integration.sha(baseline[row["path"]]) for row in originals),
            "browser_baseline_sha_map_changed")
    exclusions = lac.string_list(record.get("self_referential_exclusions"), "browser/self_exclusions")
    require(set(exclusions) == EXCLUSIONS, "browser_self_exclusions_changed")
    rows = record.get("changes")
    require(isinstance(rows, list), "browser_changes_array_required")
    changes = {}
    for row in rows:
        require(isinstance(row, dict), "browser_change_row_required")
        relative = safe_relative(row.get("path"))
        require(relative not in changes and relative not in EXCLUSIONS,
                "browser_duplicate_or_self_change", relative)
        current = lac.contained_file(design, relative)
        require(row.get("before_sha256") == (integration.sha(baseline[relative])
                if relative in baseline else None), "browser_change_preimage_mismatch", relative)
        require(row.get("after_sha256") == lac.digest(current), "browser_change_output_mismatch", relative)
        require(isinstance(row.get("change_kind"), str) and bool(row["change_kind"]),
                "browser_change_kind_required", relative)
        changes[relative] = row
    changed = []
    protected_count = 0
    for relative, contents in baseline.items():
        current = lac.contained_file(design, relative).read_bytes()
        protected = (relative.startswith("03_来源与追溯/")
                     or relative.startswith("04_Linux应用兼容/")
                     or relative.startswith("02_架构审核/交付证据/")
                     or relative in {"02_架构审核/继承验收目录_199项.json",
                                     "02_架构审核/新增架构验证候选.json"})
        if protected:
            protected_count += 1
            require(current == contents, "browser_historical_evidence_rebound", relative)
        if current != contents and relative not in EXCLUSIONS:
            changed.append(relative)
    actual = {p.relative_to(design).as_posix(): p for p in design.rglob("*") if p.is_file()}
    expected = {relative for relative, path in actual.items()
                if relative not in EXCLUSIONS
                and (relative not in baseline or path.read_bytes() != baseline[relative])}
    require(set(changes) == expected, "browser_unrecorded_change",
            "missing=" + repr(sorted(expected - set(changes)))
            + "; redundant=" + repr(sorted(set(changes) - expected)))
    scope = record.get("historical_evidence_scope")
    require(isinstance(scope, dict) and all(isinstance(scope.get(k), str) and bool(scope[k]) for k in
            ("original_revision_records", "original_word_reviews", "linux_integration_records")),
            "browser_historical_scope_missing")
    require(record.get("formal_gates") == GATES and record.get("runtime_tests_executed") is False
            and record.get("status") == "DRAFT", "browser_record_gate_promotion")
    return {"baseline_files": len(baseline), "changed_original_files": len(changed),
            "tracked_changes": len(changes), "protected_historical_files": protected_count,
            "historical_reports_rebound": False}


def validate_owner_mapping(design: Path, baseline: dict[str, bytes], record: dict) -> dict:
    rows = record.get("owner_mapping")
    require(isinstance(rows, list), "browser_owner_mapping_required")
    replacements = record.get("scope_replacements")
    require(isinstance(replacements, list) and all(isinstance(row, dict) for row in replacements),
            "browser_scope_replacements_required")
    require(len({(row.get("path"), row.get("before")) for row in replacements}) == len(replacements),
            "browser_duplicate_scope_replacement")
    allowed_paths = APPEND_ONLY | {row.get("path") for row in rows if isinstance(row, dict)}
    require(all(row.get("path") in allowed_paths for row in replacements),
            "browser_scope_replacement_out_of_scope")

    def prefix(relative):
        require(relative in baseline, "browser_owner_without_original_body", relative)
        expected = baseline[relative].decode("utf-8")
        for replacement in (r for r in replacements if r.get("path") == relative):
            before, after = replacement.get("before"), replacement.get("after")
            require(isinstance(before, str) and bool(before) and isinstance(after, str)
                    and expected.count(before) == 1, "browser_scope_preimage_not_unique", relative)
            expected = expected.replace(before, after)
        return expected.rstrip()

    proposal = lac.contained_file(design, "05_浏览器移植/" + PROPOSAL).read_text(encoding="utf-8")
    source_sections = set(re.findall(r"^#{2,6}\s+(\d+(?:\.\d+)*)(?:[.\s]|$)", proposal, re.M))
    owners = {}
    for row in rows:
        require(isinstance(row, dict), "browser_owner_row_required")
        owner = row.get("owner")
        require(owner in OWNERS and owner not in owners, "browser_owner_identity_changed", str(owner))
        path = lac.contained_file(design, row.get("path"))
        relative = path.relative_to(design).as_posix()
        require((owner == "SAD-00" and relative == "SAD-00_总体架构设计.md")
                or (owner != "SAD-00" and path.parent.name == "01_功能设计"
                    and path.name.startswith(owner + "_") and path.suffix == ".md"),
                "browser_owner_path_rebound", owner)
        text, expected = path.read_text(encoding="utf-8"), prefix(relative)
        require(text.startswith(expected), "browser_owner_original_body_changed", owner)
        appended = text[len(expected):]
        require(integration.sha(appended.encode("utf-8")) == row.get("appended_text_sha256"),
                "browser_owner_addendum_changed", owner)
        section = row.get("section")
        require(isinstance(section, str) and bool(section)
                and re.search(r"^#{1,6}\s+.*" + re.escape(section) + r".*$", appended, re.M),
                "browser_owner_section_missing", owner)
        refs = lac.string_list(row.get("source_sections"), owner + "/source_sections", nonempty=True)
        require(set(refs) <= source_sections, "browser_owner_unknown_source_section", owner)
        for field, allowed in (("requirements", REQUIREMENTS), ("test_groups", TEST_GROUPS)):
            refs = lac.string_list(row.get(field), owner + "/" + field, nonempty=True)
            require(set(refs) <= allowed, "browser_owner_unknown_reference", owner + "/" + field)
            require(all(ref in appended for ref in refs), "browser_owner_reference_absent", owner + "/" + field)
        owners[owner] = row
    require(set(owners) == OWNERS, "browser_owner_inventory_changed")
    for relative in APPEND_ONLY:
        require(lac.contained_file(design, relative).read_text(encoding="utf-8").startswith(prefix(relative)),
                "browser_append_only_body_changed", relative)
    return {"owners": len(owners), "other_append_only_sources": len(APPEND_ONLY),
            "scope": "Explicit source sections and BR/BP-T references; not semantic ownership proof."}


def validate_consolidated(design: Path, root: Path, baseline: dict[str, bytes], record: dict) -> dict:
    previous = json.loads(baseline[integration.RECORD])
    required = [row["path"] for row in previous["consolidated"]["sections"]] + ["05_浏览器移植/" + PROPOSAL]
    current = record.get("consolidated", {}).get("sections")
    require(isinstance(current, list) and all(isinstance(row, dict) for row in current)
            and [row.get("path") for row in current] == required,
            "browser_consolidated_inventory_changed")
    return integration.validate_consolidated(design, root, record)


def validate_main_manifest(design: Path, baseline: dict[str, bytes], record: dict, word_count: int) -> None:
    manifest = lac.load(design / "包清单.json")
    previous = json.loads(baseline["包清单.json"])
    require(manifest.get("delivery_revision") == REVISION, "browser_main_revision_changed")
    for field in ("source_commit", "integration", "historical_delivery_summary", "accepted_direction",
                  "complete_volumes", "inherited_design_entries", "new_proposed_candidates", "design_entries_total"):
        require(manifest.get(field) == previous.get(field), "browser_historical_manifest_field_changed", field)
    require(manifest.get("formal_gates") == GATES and manifest.get("runtime_tests_executed") is False
            and manifest.get("status") == "DRAFT", "browser_main_gate_promotion")
    require(manifest.get("word_documents") == word_count, "browser_word_inventory_changed")
    require(type(manifest.get("content_file_count")) is int
            and manifest["content_file_count"] == len(manifest.get("files", [])),
            "browser_main_content_count_changed")
    expected = {
        "source_commit": SOURCE_COMMIT, "canonical_browser_package": "05_浏览器移植",
        "proposal_revision": PROPOSAL_REVISION, "tracking_record": RECORD,
        "baseline_archive_sha256": ARCHIVE_SHA256,
        "baseline_manifest_sha256": integration.sha(baseline["包清单.json"]),
        "proposal_sha256": lac.digest(design / "05_浏览器移植" / PROPOSAL),
        "verification_plan_sha256": lac.digest(design / "05_浏览器移植/verification_plan.json"),
        "profile_candidate_sha256": lac.digest(design / "05_浏览器移植/profile_candidate.json"),
        "browser_requirements": 28, "browser_test_groups": 28,
        "status": "Proposed", "runtime_validation": "NOT_RUN",
    }
    actual = manifest.get("browser_integration")
    require(isinstance(actual, dict) and all(actual.get(k) == v for k, v in expected.items()),
            "browser_main_binding_changed")
    require(not {"rendered_pages_reviewed", "findings", "exact_body_replacements",
                 "compatibility_summary_sync"} & set(manifest), "browser_historical_summary_rebound")


def validate_package(root: Path) -> dict:
    package = root / PACKAGE
    inventory = validate_inventory(package, "manifest.json")
    manifest = lac.load(package / "manifest.json")
    require(type(manifest.get("schema_version")) is int and manifest["schema_version"] == 1
            and manifest.get("package_id") == "CyxiaOS-V0.30.3-BROWSER"
            and manifest.get("source_commit") == SOURCE_COMMIT, "browser_package_identity_changed")
    require(manifest.get("proposal_revision") == PROPOSAL_REVISION
            and manifest.get("status") == "Proposed"
            and manifest.get("runtime_validation") == "NOT_RUN"
            and manifest.get("runtime_tests_executed") is False, "browser_package_status_promoted")
    require(manifest.get("artifact_kind") == "browser_source_port_design_chapter"
            and manifest.get("counts") == {"browser_requirements": 28, "browser_test_groups": 28},
            "browser_package_kind_or_counts_changed")
    require(manifest.get("audit_response") == {"path": "audit_response.json", "status": "STATIC_CLOSURE_CANDIDATE",
            "review_status": "PENDING"} and manifest.get("integration") == {"revision": REVISION,
            "tracking_record": "../" + RECORD}, "browser_package_trace_binding_changed")
    require(manifest.get("excluded_self_referential_files") == ["manifest.json", "SHA256SUMS.txt"],
            "browser_package_exclusions_changed")
    for key, path in (("proposal", PROPOSAL), ("verification_plan", "verification_plan.json"),
                      ("profile_candidate", "profile_candidate.json")):
        ref = manifest.get(key)
        require(isinstance(ref, dict) and ref.get("path") == path
                and ref.get("sha256") == lac.digest(lac.contained_file(package, path)),
                "browser_package_reference_changed", key)
    for path, digest in SOURCE_HASHES.items():
        require(lac.digest(lac.contained_file(package, path)) == digest,
                "browser_original_source_bytes_changed", path)
    plan = lac.load(package / "verification_plan.json")
    profile = lac.load(package / "profile_candidate.json")
    contract = validate_plan(plan, profile)
    audit = validate_audit_response(package, plan)
    prose = (package / PROPOSAL).read_text(encoding="utf-8")
    require(REQUIREMENTS <= set(re.findall(r"\bBR-\d{2}\b", prose))
            and TEST_GROUPS <= set(re.findall(r"\bBP-T\d{2}\b", prose)),
            "browser_prose_requirement_trace_missing")
    json_links = 0
    for label, refs in (("plan/references", plan.get("references")), ("profile/links", profile.get("links"))):
        require(isinstance(refs, dict) and bool(refs), "browser_json_references_missing", label)
        for key, target in refs.items():
            require(isinstance(target, str) and bool(target) and not PurePosixPath(target).is_absolute(),
                    "browser_json_reference_invalid", label + "/" + key)
            resolved = (package / target).resolve()
            require(resolved.is_relative_to(root.resolve()) and resolved.is_file(),
                    "browser_json_reference_missing", label + "/" + key)
            json_links += 1
    files = {row["path"] for row in manifest["files"]}
    links = lac.check_links(package, root, files)
    return {"manifest": PACKAGE + "/manifest.json", "inventory": inventory,
            "proposal_revision": PROPOSAL_REVISION, "status": "Proposed", "runtime_validation": "NOT_RUN",
            "original_sources": SOURCE_HASHES, "local_links_checked": links, "contract": contract,
            "json_file_references_checked": json_links, "audit_response": audit}


def validate_plan(plan: dict, profile: dict) -> dict:
    for label, value in (("plan", plan), ("profile", profile)):
        require(type(value.get("schema_version")) is int and value["schema_version"] == 1,
                "browser_contract_schema_changed", label)
        require(value.get("proposal_revision") == PROPOSAL_REVISION
                and value.get("status") == "Proposed" and value.get("runtime_validation") == "NOT_RUN",
                "browser_contract_status_promoted", label)
        baseline = value.get("baseline", {})
        require(isinstance(baseline, dict) and baseline.get("repository") == "cyllor/CyxiaOS"
                and baseline.get("commit") == SOURCE_COMMIT and baseline.get("version") == "v0.30.3",
                "browser_contract_source_changed", label)
    require(plan.get("artifact_kind") == "design_verification_plan_not_machine_test_registry"
            and plan.get("source_classification") == "SOURCE_PORT"
            and plan["baseline"].get("lac_revision") == lac.CURRENT_REVISION
            and plan.get("proposal") == PROPOSAL and plan.get("profile_candidate") == "profile_candidate.json",
            "browser_plan_identity_changed")
    require(profile.get("artifact_kind") == "browser_profile_design_candidate_not_registered_abi"
            and profile.get("binding_status") == "UNBOUND" and profile.get("official_profile_id") is None,
            "browser_profile_promoted")
    direction = profile.get("candidate_direction")
    require(isinstance(direction, dict) and direction.get("application") == "Chromium"
            and direction.get("source_classification") == "SOURCE_PORT", "browser_profile_route_changed")
    bindings = profile.get("bindings")
    require(isinstance(bindings, dict) and set(bindings) == PROFILE_BINDINGS,
            "browser_profile_inventory_changed")
    for key, value in bindings.items():
        require(isinstance(value, dict) and "value" in value and value["value"] is None
                and value.get("binding_status") == "UNBOUND", "browser_profile_value_bound", key)
        require(all(isinstance(value.get(field), str) and bool(value[field]) for field in
                    ("owner", "required_before", "validation_rule", "evidence_kind")),
                "browser_profile_contract_missing", key)
    runtime = profile.get("runtime_result_fields")
    require(isinstance(runtime, dict) and runtime == {"build_id": None, "platform_measurement_id": None,
            "raw_evidence_manifest": None, "execution_status": "NOT_RUN"}, "browser_profile_runtime_promoted")
    prototype = plan.get("prototype_policy")
    require(isinstance(prototype, dict) and prototype.get("configuration_status") == "UNBOUND"
            and prototype.get("runtime_validation") == "NOT_RUN", "browser_prototype_promoted")
    required = {"current_slice", "direct_interfaces_and_failure_semantics", "source_and_judge_identity",
                "finite_limits", "stop_conditions", "completion_recovery_supply", "pre_registered_measurement_thresholds"}
    require(set(lac.string_list(prototype.get("required_before_run"), "prototype/required_before_run")) == required,
            "browser_prototype_preconditions_changed")
    for field in ("identifier_policy", "formal_gate_policy", "binding_policy", "coverage_policy"):
        require(isinstance(plan.get(field), str) and bool(plan[field]), "browser_policy_missing", field)
    kinds = {"DESIGN_INPUT", "SOURCE_IDENTITY", "PRIOR_NATIVE_RUNTIME", "NEW_NATIVE_RUNTIME",
             "NATIVE_QEMU_RUNTIME", "NATIVE_HARDWARE_RUNTIME", "ISOLATED_PROTOTYPE_RUNTIME"}
    require(isinstance(plan.get("evidence_kind_policy"), dict) and set(plan["evidence_kind_policy"]) == kinds
            and all(isinstance(v, str) and v for v in plan["evidence_kind_policy"].values()),
            "browser_evidence_kinds_changed")
    require(set(lac.string_list(plan.get("result_binding_required"), "result_binding_required")) == RESULT_BINDINGS,
            "browser_result_bindings_changed")

    stages = lac.indexed(plan.get("stages"), "browser/stages", STAGES)
    conditions = lac.indexed(plan.get("conditions"), "browser/conditions", {f"BP-C{n:02d}" for n in range(1, 16)})
    requirements = lac.indexed(plan.get("requirements"), "browser/requirements", REQUIREMENTS)
    tests = lac.indexed(plan.get("test_groups"), "browser/test_groups", TEST_GROUPS)
    followups = lac.indexed(plan.get("audit_followups"), "browser/audit_followups", {f"BA-{n:02d}" for n in range(1, 8)})
    definitions = plan.get("condition_definitions")
    require(isinstance(definitions, dict) and set(definitions) == {"selected_build_enables_wasm"},
            "browser_conditional_scope_changed")
    wasm = definitions["selected_build_enables_wasm"]
    require(isinstance(wasm, dict) and wasm.get("binding_key") == "features.wasm_scope"
            and wasm.get("state") == "UNBOUND" and all(isinstance(wasm.get(k), str) and wasm[k]
            for k in ("when_true", "when_false")), "browser_conditional_binding_changed")
    graph = {stage: set() for stage in STAGES}
    stage_conditions = {stage: {"admission": set(), "exit": set()} for stage in STAGES}
    for key, condition in conditions.items():
        producer, consumer = condition.get("producer_stage"), condition.get("consumer_stage")
        purpose, kind = condition.get("purpose"), condition.get("evidence_kind")
        require(producer in STAGES | {"BASELINE", "LAC_APPLICABLE_EXIT"} and consumer in STAGES,
                "browser_unknown_condition_stage", key)
        require(purpose in {"admission", "formal_admission", "exit", "exit_and_activation"}
                and kind in {"DESIGN_INPUT", "SOURCE_IDENTITY", "PRIOR_NATIVE_RUNTIME", "NEW_NATIVE_RUNTIME"},
                "browser_condition_contract_changed", key)
        require(condition.get("status") == ("UNBOUND" if kind in {"DESIGN_INPUT", "SOURCE_IDENTITY"} else "NOT_RUN"),
                "browser_condition_status_promoted", key)
        require(isinstance(condition.get("description"), str) and bool(condition["description"]),
                "browser_condition_description_missing", key)
        sources = lac.string_list(condition.get("source_stages", []), key + "/source_stages")
        require(set(sources) <= STAGES, "browser_unknown_condition_source", key)
        if purpose in {"admission", "formal_admission"}:
            require(kind != "NEW_NATIVE_RUNTIME", "browser_new_evidence_used_as_admission", key)
            require(producer != consumer and consumer not in sources, "browser_self_admission", key)
            require(kind != "PRIOR_NATIVE_RUNTIME" or consumer != "B0", "browser_b0_runtime_prerequisite", key)
            if producer in STAGES:
                graph[consumer].add(producer)
            graph[consumer].update(sources)
            stage_conditions[consumer]["admission"].add(key)
        else:
            require(producer == consumer and not sources, "browser_exit_producer_changed", key)
            stage_conditions[consumer]["exit"].add(key)
        require(consumer != "B0" or kind in {"DESIGN_INPUT", "SOURCE_IDENTITY"},
                "browser_b0_runtime_prerequisite", key)
    ancestors = lac.stage_ancestors(graph)
    # B labels describe this delivery order. Even an acyclic future-to-past edge
    # would make the advertised stage entry depend on unproduced evidence.
    require(all(int(p[1:]) < int(c[1:]) for c, dependencies in graph.items() for p in dependencies),
            "browser_future_stage_prerequisite")
    for key, stage in stages.items():
        require(stage.get("status") == "Proposed" and stage.get("runtime_validation") == "NOT_RUN",
                "browser_stage_promoted", key)
        for field, purpose in (("admission_conditions", "admission"), ("exit_conditions", "exit")):
            refs = lac.string_list(stage.get(field), key + "/" + field)
            require(set(refs) == stage_conditions[key][purpose], "browser_stage_condition_mapping_changed", key)

    all_cases = {}
    produced = {stage: set() for stage in STAGES}
    requirement_links = set()
    test_links = set()
    audit_links = set()
    for key, row in requirements.items():
        require(row.get("status") == "Proposed" and row.get("obligation") == "REQUIRED_FIRST_RELEASE",
                "browser_required_scope_weakened", key)
        refs = lac.string_list(row.get("test_groups"), key + "/test_groups", nonempty=True)
        require(set(refs) == {"BP-T" + key.removeprefix("BR-")}, "browser_requirement_test_mapping_changed", key)
        require(all(isinstance(row.get(k), str) and bool(row[k]) for k in ("title", "source", "scope_rule")),
                "browser_requirement_contract_missing", key)
        requirement_links.update((key, test) for test in refs)
    for key, group in tests.items():
        refs = lac.string_list(group.get("requirements"), key + "/requirements", nonempty=True)
        require(set(refs) <= REQUIREMENTS, "browser_unknown_requirement", key)
        test_links.update((requirement, key) for requirement in refs)
        producers = lac.string_list(group.get("producer_stages"), key + "/producer_stages", nonempty=True)
        consumers = lac.string_list(group.get("consumer_stages"), key + "/consumer_stages", nonempty=True)
        require(set(producers) <= STAGES and set(consumers) <= STAGES, "browser_unknown_test_stage", key)
        require(all(any(p == c or p in ancestors[c] for p in producers) for c in consumers),
                "browser_test_consumed_before_production", key)
        require(group.get("execution_status") == "NOT_RUN" and group.get("command_status") == "NOT_IMPLEMENTED"
                and "command" in group and group["command"] is None
                and "input_manifest" in group and group["input_manifest"] is None,
                "browser_test_execution_promoted", key)
        judge = group.get("judge")
        require(isinstance(judge, dict) and "implementation" in judge and judge["implementation"] is None
                and judge.get("status") == "NOT_IMPLEMENTED", "browser_judge_implementation_promoted", key)
        require(all(isinstance(judge.get(k), str) and bool(judge[k]) for k in ("positive_oracle", "negative_oracle")),
                "browser_judge_oracle_missing", key)
        required_profile = lac.string_list(group.get("required_profile_bindings"), key + "/profile_bindings", nonempty=True)
        require(set(required_profile) <= PROFILE_BINDINGS
                and {"build.chromium_revision", "build.v8_revision", "platform.hal_profile",
                     "verification.inputs_and_judges", "verification.workflows_and_denominator",
                     "budget.completion_and_recovery"} <= set(required_profile),
                "browser_test_profile_binding_changed", key)
        runtime_kinds = lac.string_list(group.get("evidence_kinds"), key + "/evidence_kinds", nonempty=True)
        require(set(runtime_kinds) <= {"NATIVE_QEMU_RUNTIME", "NATIVE_HARDWARE_RUNTIME"},
                "browser_wrong_test_evidence_kind", key)
        require(all(isinstance(group.get(k), str) and bool(group[k]) for k in
                    ("owner", "title", "finite_resource_rule", "platform_rule", "group_verdict_rule")),
                "browser_test_contract_missing", key)
        audit_refs = lac.string_list(group.get("audit_findings"), key + "/audit_findings")
        require(set(audit_refs) <= set(followups), "browser_unknown_audit_finding", key)
        audit_links.update((finding, key) for finding in audit_refs)
        cases = lac.indexed(group.get("cases"), key + "/cases",
                            {f"{key}-{n:02d}" for n in range(1, CASE_COUNTS[key] + 1)})
        for cid, case in cases.items():
            require(cid not in all_cases, "browser_duplicate_case", cid)
            require(isinstance(case.get("scenario"), str) and bool(case["scenario"])
                    and case.get("producer_stage") in producers, "browser_case_producer_changed", cid)
            require(case.get("execution_status") == "NOT_RUN" and "result" in case and case["result"] is None
                    and case.get("evidence_refs") == [], "browser_case_execution_promoted", cid)
            if cid == "BP-T17-06":
                require(case.get("obligation") == "CONDITIONAL"
                        and case.get("condition") == "selected_build_enables_wasm",
                        "browser_conditional_case_changed", cid)
            else:
                require(case.get("obligation") == "REQUIRED" and "condition" in case and case["condition"] is None,
                        "browser_case_scope_weakened", cid)
            all_cases[cid] = case
            produced[case["producer_stage"]].add(cid)
        require(set(producers) == {case["producer_stage"] for case in cases.values()},
                "browser_test_producer_inventory_changed", key)
        consumption = group.get("case_consumption")
        require(isinstance(consumption, list) and all(isinstance(row, dict) for row in consumption)
                and len(consumption) == len(consumers)
                and {row.get("consumer_stage") for row in consumption} == set(consumers),
                "browser_case_consumption_inventory_changed", key)
        for row in consumption:
            consumer = row["consumer_stage"]
            eligible = {cid: ("exit" if case["producer_stage"] == consumer else "prior_evidence")
                        for cid, case in cases.items()
                        if case["producer_stage"] == consumer or case["producer_stage"] in ancestors[consumer]}
            claimed = row.get("cases")
            require(isinstance(claimed, list) and all(isinstance(c, dict) for c in claimed)
                    and len(claimed) == len(eligible)
                    and {c.get("case_id"): c.get("purpose") for c in claimed} == eligible,
                    "browser_case_consumption_future_or_wrong_purpose", key + "/" + consumer)
        require("B4" in consumers and set(cases) <= produced["B1"] | produced["B2"] | produced["B3"] | produced["B4"],
                "browser_first_release_case_outside_delivery", key)
    require(requirement_links == test_links, "browser_requirement_coverage_asymmetric")
    for key, stage in stages.items():
        cases = lac.string_list(stage.get("case_evidence_produced"), key + "/case_evidence_produced")
        require(set(cases) == produced[key], "browser_stage_case_mapping_changed", key)
    require(len(all_cases) == 124, "browser_case_inventory_changed")
    for key, item in followups.items():
        require(item.get("confirmed_defect") is False and item.get("verification_status") == "NOT_RUN"
                and item.get("design_response") == "ADDRESSED_IN_DESIGN_DRAFT"
                and item.get("finding_status") == ("OPEN" if key <= "BA-05" else "PENDING_DESIGN_RECHECK"),
                "browser_audit_finding_self_approved", key)
        requirements_refs = set(lac.string_list(item.get("requirements"), key + "/requirements", nonempty=True))
        tests_refs = set(lac.string_list(item.get("test_groups"), key + "/test_groups", nonempty=True))
        require(requirements_refs <= REQUIREMENTS and tests_refs <= TEST_GROUPS,
                "browser_audit_reference_unknown", key)
        require(requirements_refs == {req for req, test in requirement_links if test in tests_refs},
                "browser_audit_requirement_mapping_changed", key)
        if key in AUDIT_CORE:
            number = AUDIT_CORE[key]
            require("BR-" + number in requirements_refs and "BP-T" + number in tests_refs,
                    "browser_audit_core_coverage_missing", key)
        if key == "BA-06":
            require(requirements_refs == REQUIREMENTS and tests_refs == TEST_GROUPS,
                    "browser_first_release_coverage_reduced")
    require(all(test in followups[finding]["test_groups"] for finding, test in audit_links),
            "browser_audit_test_mapping_asymmetric")
    policy = plan.get("execution_state_policy")
    require(isinstance(policy, dict) and policy.get("initial") == "NOT_RUN"
            and set(lac.string_list(policy.get("allowed"), "execution_state_policy/allowed")) ==
            {"NOT_RUN", "RUNNING", "PASS", "FAIL", "BLOCKED", "NOT_APPLICABLE"}
            and all(isinstance(policy.get(k), str) and bool(policy[k]) for k in ("not_applicable_rule", "pass_rule")),
            "browser_execution_policy_changed")
    return {"requirements": len(requirements), "test_groups": len(tests), "cases": len(all_cases),
            "stages": len(stages), "conditions": len(conditions), "profile_bindings_unbound": len(bindings),
            "stage_admission_graph_acyclic": True, "first_release_requirements_mandatory": True,
            "all_runtime_not_run": True, "commands_and_judges_not_implemented": True,
            "scope": "Reference integrity and current preparation states; oracle correctness needs independent implementation/review."}


def validate_audit_response(package: Path, plan: dict) -> dict:
    response = lac.load(lac.contained_file(package, "audit_response.json"))
    require(type(response.get("schema_version")) is int and response["schema_version"] == 1
            and response.get("proposal_revision") == PROPOSAL_REVISION, "browser_audit_response_identity_changed")
    require(response.get("status") == "STATIC_CLOSURE_CANDIDATE" and response.get("review_status") == "PENDING"
            and response.get("runtime_validation") == "NOT_RUN", "browser_audit_response_self_approved")
    for key, path in (("audit_object", "history/proposal-r0.1.md"), ("audit_report", "history/cyxaudit-r0.1.md")):
        require(response.get(key) == {"path": path, "sha256": SOURCE_HASHES[path]},
                "browser_audit_object_rebound", key)
    findings = lac.indexed(response.get("findings"), "browser/audit_response", {f"BA-{n:02d}" for n in range(1, 8)})
    followups = lac.indexed(plan.get("audit_followups"), "browser/audit_followups")
    sections = set(re.findall(r"^#{2,6}\s+(\d+(?:\.\d+)*)(?:[.\s]|$)",
                             (package / PROPOSAL).read_text(encoding="utf-8"), re.M))
    for key, item in findings.items():
        require(item.get("design_response") == "IMPLEMENTED_IN_DOCUMENT"
                and item.get("closure_status") == "STATIC_CLOSURE_CANDIDATE" and item.get("review_status") == "PENDING",
                "browser_audit_response_self_approved", key)
        source_sections = lac.string_list(item.get("response_sections"), key + "/response_sections", nonempty=True)
        require(set(source_sections) <= sections, "browser_audit_response_section_missing", key)
        for field in ("requirements", "test_groups"):
            refs = lac.string_list(item.get(field), key + "/" + field, nonempty=True)
            require(set(refs) <= set(followups[key][field]), "browser_audit_response_reference_changed", key)
        if key in AUDIT_CORE:
            number = AUDIT_CORE[key]
            require("BR-" + number in item["requirements"] and "BP-T" + number in item["test_groups"],
                    "browser_audit_response_core_missing", key)
        if key == "BA-06":
            require(set(item["requirements"]) == REQUIREMENTS and set(item["test_groups"]) == TEST_GROUPS,
                    "browser_audit_response_coverage_reduced")
        lac.string_list(item.get("remaining_evidence"), key + "/remaining_evidence", nonempty=True)
    return {"findings": len(findings), "design_response": "STATIC_CLOSURE_CANDIDATE",
            "review_status": "PENDING", "runtime_validation": "NOT_RUN",
            "original_audit_object_revision": "0.1", "original_audit_object_preserved": True}


def verify_integration(root: Path) -> dict:
    design = root / DESIGN
    baseline = baseline_files(root)
    record = lac.load(lac.contained_file(design, RECORD))
    preparation = verify_preparation(root)
    # Re-run the *unmodified* old LAC checks on the full immutable old body.
    with historical_root(root, baseline) as snapshot:
        historical_inventory = validate_inventory(snapshot / DESIGN, "包清单.json")
        historical = integration.verify_lac_integration(snapshot)
    tracking = validate_tracking(design, baseline, record)
    mapping = validate_owner_mapping(design, baseline, record)
    consolidated = validate_consolidated(design, root, baseline, record)
    package = validate_package(root)
    words = integration.verify_word(design)
    inventory = validate_inventory(design, "包清单.json")
    validate_main_manifest(design, baseline, record, words["file_count"])
    preserved_lac = lac.verify_package(root)
    return {"record": DESIGN + "/" + RECORD, "record_sha256": lac.digest(design / RECORD),
            "integration_revision": REVISION, "status": "Proposed", "runtime_validation": "NOT_RUN",
            "original_archive_files_bound": historical["original_archive_files_bound"],
            "pre_browser_archive_files_bound": len(baseline), "pre_browser_archive_sha256": ARCHIVE_SHA256,
            "historical_lac_integration": historical, "historical_inventory": historical_inventory,
            "preserved_g1_preparation": preparation,
            "preserved_lac_package": preserved_lac, "tracking": tracking, "owner_mapping": mapping,
            "consolidated": consolidated, "word": words, "inventory": inventory, "browser_package": package,
            "scope": "Static identities, complete content assembly and contract structure; no runtime or formal gate verdict."}


def self_test(root: Path) -> dict:
    design = root / DESIGN
    package = root / PACKAGE
    record = lac.load(design / RECORD)
    baseline = baseline_files(root)
    plan = lac.load(package / "verification_plan.json")
    profile = lac.load(package / "profile_candidate.json")
    results = []

    def case(name, source, edit, action, expected):
        candidate = copy.deepcopy(source)
        edit(candidate)
        observed = None
        try:
            action(candidate)
        except (CheckError, integration.CheckError, lac.CheckError) as exc:
            observed = str(exc).split(":", 1)[0]
        require(observed == expected, "browser_self_test_failed", name + ": " + str(observed))
        results.append({"name": name, "expected_rejection": expected, "matched": True})

    tracking = lambda candidate: validate_tracking(design, baseline, candidate)
    mapping = lambda candidate: validate_owner_mapping(design, baseline, candidate)
    assembled = lambda candidate: validate_consolidated(design, root, baseline, candidate)
    contract = lambda candidate: validate_plan(candidate, profile)
    case("tracking_control", record, lambda r: None, tracking, None)
    case("contract_control", plan, lambda p: None, contract, None)
    case("wrong_pre_browser_source", record, lambda r: r.update(source_commit="0" * 40), tracking,
         "browser_record_source_changed")
    case("baseline_hash_rebound", record, lambda r: r.update(baseline_archive_sha256="0" * 64), tracking,
         "browser_preimage_identity_changed")
    case("change_preimage_rebound", record, lambda r: r["changes"][0].update(before_sha256="0" * 64), tracking,
         "browser_change_preimage_mismatch")
    case("change_output_rebound", record, lambda r: r["changes"][0].update(after_sha256="0" * 64), tracking,
         "browser_change_output_mismatch")
    def omit_added(candidate):
        row = next(row for row in candidate["changes"] if row["before_sha256"] is None)
        candidate["changes"].remove(row)
    case("added_file_omitted", record, omit_added, tracking, "browser_unrecorded_change")
    case("broadened_self_exclusion", record, lambda r: r["self_referential_exclusions"].append(PROPOSAL),
         tracking, "browser_self_exclusions_changed")
    case("formal_gate_promoted", record, lambda r: r["formal_gates"].update(G1="ACCEPTED"), tracking,
         "browser_record_gate_promotion")
    def alter_historical_report(candidate):
        original_read = Path.read_bytes
        target = lac.contained_file(design, integration.RECORD)
        def read_bytes(path):
            body = original_read(path)
            return body + b"\nHISTORICAL PASS REBOUND\n" if path == target else body
        with patch.object(Path, "read_bytes", read_bytes):
            validate_tracking(design, baseline, candidate)
    case("historical_record_relabelled", record, lambda r: None, alter_historical_report,
         "browser_historical_evidence_rebound")
    def rebind_preparation(_):
        original_read = Path.read_bytes
        target = lac.contained_file(root / PREPARATION, "package_manifest.json")
        def read_bytes(path):
            body = original_read(path)
            return body + b"\n" if path == target else body
        with patch.object(Path, "read_bytes", read_bytes):
            verify_preparation(root)
    case("g1_preparation_identity_rebound", None, lambda r: None, rebind_preparation,
         "browser_g1_preparation_rebound")
    case("owner_omitted", record, lambda r: r["owner_mapping"].pop(), mapping, "browser_owner_inventory_changed")
    case("owner_addendum_hash_rebound", record, lambda r: r["owner_mapping"][0].update(appended_text_sha256="0" * 64),
         mapping, "browser_owner_addendum_changed")
    case("owner_unknown_requirement", record, lambda r: r["owner_mapping"][0]["requirements"].append("BR-99"),
         mapping, "browser_owner_unknown_reference")
    case("owner_nonexistent_source_section", record, lambda r: r["owner_mapping"][0]["source_sections"].append("99.99"),
         mapping, "browser_owner_unknown_source_section")
    case("browser_omitted_from_full_book", record, lambda r: r["consolidated"]["sections"].pop(), assembled,
         "browser_consolidated_inventory_changed")
    def extra_book(candidate):
        original_read = Path.read_text
        target = lac.contained_file(design, candidate["consolidated"]["path"])
        def read_text(path, *args, **kwargs):
            body = original_read(path, *args, **kwargs)
            return "UNTRACKED SECTION\nB4 PASS\n" + body if path == target else body
        with patch.object(Path, "read_text", read_text):
            validate_consolidated(design, root, baseline, candidate)
    case("extra_untracked_full_book_text", record, lambda r: None, extra_book,
         "integration_consolidated_content_changed")
    case("required_requirement_omitted", plan, lambda p: p["requirements"].pop(), contract, "identity_inventory_changed")
    case("required_requirement_optional", plan, lambda p: p["requirements"][0].update(obligation="OPTIONAL"), contract,
         "browser_required_scope_weakened")
    case("negative_oracle_omitted", plan, lambda p: p["test_groups"][0]["judge"].update(negative_oracle=""), contract,
         "browser_judge_oracle_missing")
    case("command_fabricated", plan, lambda p: p["test_groups"][0].update(command="pretend-run-browser"), contract,
         "browser_test_execution_promoted")
    case("case_claimed_pass", plan, lambda p: p["test_groups"][0]["cases"][0].update(execution_status="PASS"), contract,
         "browser_case_execution_promoted")
    case("case_removed_from_denominator", plan, lambda p: p["test_groups"][0]["cases"].pop(), contract,
         "identity_inventory_changed")
    case("condition_falsely_satisfied", plan, lambda p: p["conditions"][0].update(status="BOUND"), contract,
         "browser_condition_status_promoted")
    case("new_runtime_used_as_admission", plan,
         lambda p: p["conditions"][4].update(evidence_kind="NEW_NATIVE_RUNTIME", status="NOT_RUN"), contract,
         "browser_new_evidence_used_as_admission")
    case("b0_requires_runtime", plan,
         lambda p: p["conditions"][0].update(evidence_kind="PRIOR_NATIVE_RUNTIME", status="NOT_RUN"), contract,
         "browser_b0_runtime_prerequisite")
    case("cyclic_stage_dependencies", plan, lambda p: p["conditions"][4].update(producer_stage="B2"), contract,
         "stage_dependency_cycle")
    case("unknown_profile_binding", plan,
         lambda p: p["test_groups"][0]["required_profile_bindings"].append("budget.infinite"), contract,
         "browser_test_profile_binding_changed")
    case("stage_evidence_mapping_omitted", plan,
         lambda p: p["stages"][1]["case_evidence_produced"].pop(), contract, "browser_stage_case_mapping_changed")
    def use_new_case_as_prior(candidate):
        group = candidate["test_groups"][23]
        consumption = next(row for row in group["case_consumption"] if row["consumer_stage"] == "B1")
        consumption["cases"][0]["purpose"] = "prior_evidence"
    case("same_stage_case_used_as_prior_evidence", plan, use_new_case_as_prior, contract,
         "browser_case_consumption_future_or_wrong_purpose")
    def consume_future_case(candidate):
        group = candidate["test_groups"][23]
        consumption = next(row for row in group["case_consumption"] if row["consumer_stage"] == "B1")
        consumption["cases"].append({"case_id": "BP-T24-02", "purpose": "prior_evidence"})
    case("future_case_consumed_early", plan, consume_future_case, contract,
         "browser_case_consumption_future_or_wrong_purpose")
    case("audit_finding_self_closed", plan, lambda p: p["audit_followups"][0].update(finding_status="CLOSED"), contract,
         "browser_audit_finding_self_approved")
    case("deployment_value_bound_without_evidence", profile,
         lambda p: p["bindings"]["platform.va_layout"].update(value={"size": "unlimited"}),
         lambda p: validate_plan(plan, p), "browser_profile_value_bound")
    case("profile_field_deleted", profile, lambda p: p["bindings"].pop("budget.completion_and_recovery"),
         lambda p: validate_plan(plan, p), "browser_profile_inventory_changed")
    response_path = package / "audit_response.json"
    response = lac.load(response_path)
    def audit_response(candidate):
        original_load = lac.load
        with patch.object(lac, "load", lambda path: candidate if path == response_path else original_load(path)):
            validate_audit_response(package, plan)
    case("audit_rebound_to_new_proposal", response, lambda r: r["audit_object"].update(path=PROPOSAL), audit_response,
         "browser_audit_object_rebound")
    case("design_response_self_approved", response, lambda r: r.update(review_status="APPROVED"), audit_response,
         "browser_audit_response_self_approved")
    with historical_root(root, baseline) as snapshot:
        historical = integration.lac_self_test(snapshot)
    return {"case_count": len(results), "all_expected_results": True, "cases": results,
            "historical_lac_controls": historical,
            "scope": "Actual static-validator mutation controls; no native/browser execution or formal gate approval."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    report = {"artifact_kind": "browser_design_integration_check_not_formal_verdict", "checks_passed": False,
              "formal_gates": GATES, "formal_MODEL_CHECK_status": "NOT_RUN", "native_runtime_status": "NOT_RUN",
              "browser_runtime_status": "NOT_RUN"}
    code = 1
    try:
        root = lac.design_archive.archived_root(args.root.resolve(strict=True))
        # Keep the r1 functions and assertions tied to the r1 object. A later
        # revision re-runs them on its pinned reconstruction, then checks its
        # current sources independently; the CLI follows that explicit lineage.
        check, controls = verify_integration, self_test
        manifest = lac.load(lac.contained_file(root / DESIGN, "包清单.json"))
        if manifest.get("delivery_revision") == "browser-lac-candidate-integration-r2":
            import verify_v0303_candidate_integration as candidate
            check, controls = candidate.verify_integration, candidate.self_test
        if args.self_test:
            report["self_test"] = controls(root)
        report["integration"] = check(root)
        report["checks_passed"] = True
        code = 0
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        report["error"] = str(exc)
    if args.output:
        output = args.output if args.output.is_absolute() else args.root / args.output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

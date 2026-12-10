#!/usr/bin/env python3
"""Verify explicit provenance and document assembly for the LAC integration.

Standard-library preparation checks only. The immutable baseline ZIP is the
object of the old review records; current Word text is checked independently.
No static result produced here is a native, application, or formal gate PASS.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit
import zipfile
from unittest.mock import patch

import verify_design_docx_content as word
import verify_linux_app_compatibility as lac

DESIGN = "docs/design/v0.30.3"
ARCHIVE = "docs/design/v0.30.3-g1-preparation/baseline/CyxiaOS-V0.30.3_设计文档包.zip"
ARCHIVE_SHA256 = "43ffa8915acfd3c9af356a15342166fff158c6c8d30f392f5bc7cf23a6c89324"
RECORD = "03_来源与追溯/Linux兼容合入记录.json"
BEFORE = "03_来源与追溯/Linux兼容合入前"
EXCLUSIONS = {"包清单.json", "SHA256SUMS.txt", RECORD}
OWNERS = {"SAD-00"} | {f"F{i:02d}" for i in range(1, 16)}
PROTECTED_TRACE = {
    "03_来源与追溯/文档映射.json", "03_来源与追溯/精确修订记录.json",
    "03_来源与追溯/源文件清单.json", "03_来源与追溯/附件修订记录.json",
}


class CheckError(ValueError):
    pass


def require(value: bool, code: str, detail: str = "") -> None:
    if not value:
        raise CheckError(code + (": " + detail if detail else ""))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def baseline_files(root: Path) -> dict[str, bytes]:
    archive = lac.contained_file(root, ARCHIVE)
    require(lac.digest(archive) == ARCHIVE_SHA256, "integration_baseline_archive_changed")
    files = {}
    with zipfile.ZipFile(archive) as z:
        for item in z.infolist():
            if item.is_dir():
                continue
            prefix = "CyxiaOS-V0.30.3/"
            require(item.filename.startswith(prefix), "integration_archive_prefix_changed")
            relative = item.filename.removeprefix(prefix)
            require(relative not in files, "integration_duplicate_archive_file", relative)
            files[relative] = z.read(item)
    require(len(files) == 155, "integration_original_inventory_changed")
    return files


def validate_tracking(design: Path, baseline: dict[str, bytes], record: dict) -> dict:
    require(record.get("schema_version") == 1 and type(record["schema_version"]) is int,
            "integration_record_schema_changed")
    require(record.get("integration_revision") == lac.INTEGRATION_REVISION
            and record.get("source_commit") == lac.INTEGRATION_SOURCE_COMMIT,
            "integration_record_source_changed")
    require(record.get("baseline_manifest_sha256") == sha(baseline["包清单.json"])
            and record.get("baseline_archive_sha256") == ARCHIVE_SHA256,
            "integration_preimage_identity_changed")
    require(record.get("canonical_lac_package") == lac.PACKAGE, "integration_canonical_path_changed")
    before_rows = record.get("baseline_files")
    require(isinstance(before_rows, list) and len(before_rows) == len(baseline),
            "integration_baseline_sha_map_missing")
    require({row.get("path") for row in before_rows if isinstance(row, dict)} == set(baseline),
            "integration_baseline_sha_map_changed")
    require(all(row.get("sha256") == sha(baseline[row["path"]])
                and row.get("bytes") == len(baseline[row["path"]]) for row in before_rows),
            "integration_baseline_sha_map_changed")
    require(set(record.get("self_referential_exclusions", [])) == EXCLUSIONS,
            "integration_self_exclusions_changed")
    rows = record.get("changes")
    require(isinstance(rows, list), "integration_changes_array_required")
    changes = {}
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("path"), str),
                "integration_change_object_required")
        relative = row["path"]
        require(relative not in changes and relative not in EXCLUSIONS,
                "integration_duplicate_or_self_change", relative)
        current = lac.contained_file(design, relative)
        require(row.get("before_sha256") == (sha(baseline[relative]) if relative in baseline else None),
                "integration_change_preimage_mismatch", relative)
        require(row.get("after_sha256") == lac.digest(current),
                "integration_change_output_mismatch", relative)
        require(isinstance(row.get("change_kind"), str) and bool(row["change_kind"]),
                "integration_change_kind_required", relative)
        changes[relative] = row
    changed, unchanged = [], []
    for relative, original in baseline.items():
        current = lac.contained_file(design, relative)
        protected = (relative.startswith("03_来源与追溯/历史原文/")
                     or relative.startswith("03_来源与追溯/正文差异/")
                     or relative.startswith("02_架构审核/交付证据/")
                     or relative in PROTECTED_TRACE)
        if protected:
            require(current.read_bytes() == original, "integration_historical_evidence_rebound", relative)
        if current.read_bytes() == original:
            unchanged.append(relative)
        elif relative not in EXCLUSIONS:
            require(relative in changes, "integration_unrecorded_change", relative)
            changed.append(relative)
    actual = {path.relative_to(design).as_posix(): path for path in design.rglob("*") if path.is_file()}
    expected_changes = {relative for relative, path in actual.items()
                        if relative not in EXCLUSIONS
                        and (relative not in baseline or path.read_bytes() != baseline[relative])}
    require(set(changes) == expected_changes, "integration_unrecorded_change",
            "missing=" + repr(sorted(expected_changes - set(changes)))
            + "; redundant=" + repr(sorted(set(changes) - expected_changes)))
    for name in ("包清单.json", "SHA256SUMS.txt"):
        require(lac.contained_file(design, BEFORE + "/" + name).read_bytes() == baseline[name],
                "integration_original_manifest_copy_changed", name)
    scope = record.get("historical_evidence_scope", {})
    require(isinstance(scope, dict) and all(scope.get(k) for k in
            ("original_revision_records", "original_word_reviews")),
            "integration_historical_scope_missing")
    return {"baseline_files": len(baseline), "changed_original_files": len(changed),
            "unchanged_original_files": len(unchanged), "tracked_changes": len(changes),
            "original_review_object": "immutable baseline ZIP", "historical_reports_rebound": False}


def validate_owner_mapping(design: Path, record: dict, baseline: dict[str, bytes]) -> dict:
    rows = record.get("owner_mapping")
    require(isinstance(rows, list), "integration_owner_mapping_required")
    replacements = record.get("scope_replacements")
    require(isinstance(replacements, list) and all(isinstance(row, dict) for row in replacements),
            "integration_scope_replacements_required")
    require(len({(row.get("path"), row.get("before")) for row in replacements}) == len(replacements),
            "integration_duplicate_scope_replacement")
    proposal = lac.contained_file(design, "04_Linux应用兼容/" + lac.PROPOSAL).read_text(encoding="utf-8")
    proposal_sections = set(re.findall(r"^#{2,6}\s+(\d+(?:\.\d+)*)(?:[.\s]|$)", proposal, re.M))
    owners = {}
    for row in rows:
        require(isinstance(row, dict), "integration_owner_row_required")
        owner = row.get("owner")
        require(owner in OWNERS and owner not in owners, "integration_owner_identity_changed", str(owner))
        path = lac.contained_file(design, row.get("path"))
        require((owner == "SAD-00" and path.name == "SAD-00_总体架构设计.md")
                or (owner != "SAD-00" and path.parent.name == "01_功能设计"
                    and path.name.startswith(owner + "_") and path.suffix == ".md"),
                "integration_owner_path_rebound", owner)
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(design).as_posix()
        require(relative in baseline, "integration_owner_without_original_body", owner)
        expected_prefix = baseline[relative].decode("utf-8")
        for replacement in (item for item in replacements if item.get("path") == relative):
            before, after = replacement.get("before"), replacement.get("after")
            require(isinstance(before, str) and bool(before) and isinstance(after, str)
                    and expected_prefix.count(before) == 1, "integration_scope_preimage_not_unique", owner)
            expected_prefix = expected_prefix.replace(before, after)
        expected_prefix = expected_prefix.rstrip()
        require(text.startswith(expected_prefix), "integration_owner_original_body_changed", owner)
        appended = text[len(expected_prefix):]
        require(sha(appended.encode("utf-8")) == row.get("appended_text_sha256"),
                "integration_owner_addendum_changed", owner)
        section = row.get("section")
        require(isinstance(section, str) and bool(section)
                and re.search(r"^#{1,6}\s+.*" + re.escape(section) + r".*$", appended, re.M),
                "integration_owner_section_missing", owner)
        require(isinstance(row.get("source_sections"), list) and bool(row["source_sections"])
                and all(isinstance(s, str) and bool(s) for s in row["source_sections"]),
                "integration_owner_source_sections_missing", owner)
        require(set(row["source_sections"]) <= proposal_sections,
                "integration_owner_unknown_source_section", owner)
        for field, allowed in (("requirements", lac.REQUIREMENTS), ("test_groups", lac.TEST_GROUPS)):
            values = row.get(field)
            require(isinstance(values, list) and bool(values) and len(values) == len(set(values))
                    and set(values) <= allowed, "integration_owner_unknown_reference", owner + "/" + field)
            require(all(value in appended for value in values),
                    "integration_owner_reference_absent_from_body", owner + "/" + field)
        owners[owner] = row
    require(set(owners) == OWNERS, "integration_owner_inventory_changed")
    replacement_paths = {row.get("path") for row in replacements}
    require(replacement_paths <= {relative for relative in baseline if relative.endswith(".md")},
            "integration_scope_replacement_without_source")
    # The overview may also clarify which delivery its historical statements
    # described. It has no resource-owner identity, but its preimage is bound.
    for relative in replacement_paths - {row["path"] for row in rows}:
        expected_prefix = baseline[relative].decode("utf-8")
        for replacement in (item for item in replacements if item["path"] == relative):
            before, after = replacement.get("before"), replacement.get("after")
            require(isinstance(before, str) and bool(before) and isinstance(after, str)
                    and expected_prefix.count(before) == 1, "integration_scope_preimage_not_unique", relative)
            expected_prefix = expected_prefix.replace(before, after)
        require(lac.contained_file(design, relative).read_text(encoding="utf-8").startswith(expected_prefix.rstrip()),
                "integration_owner_original_body_changed", relative)
    return {"owners": len(owners), "scope": "Explicit chapter and requirement/test references, not semantic ownership proof."}


def normalized_links(text: str, path: Path, repository: Path) -> str:
    """Compare complete text while allowing correctly rebased local links."""
    def target(value: str) -> str:
        parsed = urlsplit(value.strip().strip("<>"))
        if parsed.scheme or parsed.netloc or not parsed.path:
            return value
        resolved = (path.parent / unquote(parsed.path)).resolve()
        require(resolved.is_relative_to(repository.resolve()), "integration_assembly_link_escape")
        return resolved.relative_to(repository.resolve()).as_posix() + (
            "?" + parsed.query if parsed.query else "") + ("#" + parsed.fragment if parsed.fragment else "")

    parts = re.split(r"(```.*?```)", text, flags=re.S)
    for n in range(0, len(parts), 2):
        parts[n] = re.sub(r"(\[[^\]]*\]\()([^)]+)(\))",
                          lambda m: m[1] + target(m[2]) + m[3], parts[n])
        parts[n] = re.sub(r"(^\[[^\]]+\]:\s*)(\S+)",
                          lambda m: m[1] + target(m[2]), parts[n], flags=re.M)
    return "".join(parts)


def validate_consolidated(design: Path, repository: Path, record: dict) -> dict:
    assembled = record.get("consolidated", {})
    require(isinstance(assembled, dict), "integration_consolidated_object_required")
    book_path = lac.contained_file(design, assembled.get("path"))
    require(book_path.name == "CyxiaOS-V0.30.3_完整合订设计.md", "integration_consolidated_path_changed")
    rows = assembled.get("sections")
    require(isinstance(rows, list) and bool(rows), "integration_consolidated_sections_missing")
    paths = [row.get("path") for row in rows]
    required = {row["path"] for row in record["owner_mapping"]} | {
        "00_架构总览与版本决策.md", "04_Linux应用兼容/" + lac.PROPOSAL,
        "02_架构审核/ADR_架构决策记录.md", "02_架构审核/ICD_跨册接口契约.md",
        "02_架构审核/TM_威胁与故障模型.md", "02_架构审核/AVP_架构验证计划.md",
        "02_架构审核/ACM_合规与未决矩阵.md",
    }
    require(len(paths) == len(set(paths)) and required <= set(paths),
            "integration_consolidated_inventory_changed")
    block_format = "<!-- BEGIN SOURCE: {path} -->\n\n{rebased_content.rstrip()}\n\n<!-- END SOURCE: {path} -->\n\n"
    require(assembled.get("block_format") == block_format
            and assembled.get("link_transform") == "rebase_local_inline_and_reference_links_to_package_root",
            "integration_consolidated_transform_changed")
    header = assembled.get("header")
    require(isinstance(header, str) and bool(header), "integration_consolidated_header_missing")
    book = normalized_links(book_path.read_text(encoding="utf-8"), book_path, repository)
    expected = normalized_links(header, book_path, repository)
    for row in rows:
        path = lac.contained_file(design, row["path"])
        require(row.get("sha256") == lac.digest(path), "integration_consolidated_source_hash_changed", row["path"])
        text = normalized_links(path.read_text(encoding="utf-8"), path, repository).rstrip()
        expected += "<!-- BEGIN SOURCE: " + row["path"] + " -->\n\n" + text + "\n\n"
        expected += "<!-- END SOURCE: " + row["path"] + " -->\n\n"
    require(book == expected, "integration_consolidated_content_changed")
    return {"sections": len(rows), "complete_current_body_text_in_order": True,
            "local_link_targets_compared_after_rebasing": True, "exact_full_assembly_verified": True}


def verify_word(design: Path) -> dict:
    files = sorted(design.rglob("*.docx"))
    require(bool(files), "integration_word_files_missing")
    results = []
    for docx in files:
        md = docx.with_suffix(".md")
        require(md.is_file(), "integration_word_markdown_missing", str(docx))
        result = word.audit(md, docx)
        require(result["passed"], "integration_word_content_mismatch", docx.relative_to(design).as_posix())
        results.append({"markdown": md.relative_to(design).as_posix(),
                        "docx": docx.relative_to(design).as_posix(),
                        "markdown_sha256": result["markdown_sha256"],
                        "docx_sha256": result["docx_sha256"],
                        "text_blocks_equal": True, "table_row_cell_topology_equal": True,
                        "explicit_hyperlink_labels_targets_and_order_preserved": True})
    return {"file_count": len(results), "files": results,
            "scope": "Current ordered Word body/cell text, table topology and explicit links; not page-layout or runtime approval."}


def verify_lac_integration(root: Path) -> dict:
    """Verify the original LAC revision, without accepting later body changes."""
    design = root / DESIGN
    record = lac.load(lac.contained_file(design, RECORD))
    original = baseline_files(root)
    tracking = validate_tracking(design, original, record)
    mapping = validate_owner_mapping(design, record, original)
    consolidated = validate_consolidated(design, root, record)
    words = verify_word(design)
    manifest = lac.load(design / "包清单.json")
    require(manifest.get("delivery_revision") == lac.INTEGRATION_REVISION,
            "integration_manifest_revision_changed")
    current = manifest.get("integration", {})
    expected = {"source_commit": lac.INTEGRATION_SOURCE_COMMIT,
                "canonical_lac_package": "04_Linux应用兼容", "proposal_revision": lac.CURRENT_REVISION,
                "tracking_record": RECORD, "original_manifest_sha256": sha(original["包清单.json"]),
                "proposal_sha256": lac.digest(root / lac.PACKAGE / lac.PROPOSAL),
                "verification_plan_sha256": lac.digest(root / lac.PACKAGE / "verification_plan.json"),
                "lac_requirements": 10, "lac_test_groups": 19}
    require(isinstance(current, dict) and all(current.get(k) == v for k, v in expected.items()),
            "integration_main_manifest_binding_changed")
    original_manifest = json.loads(original["包清单.json"])
    historical_fields = ("rendered_pages_reviewed", "findings", "exact_body_replacements", "compatibility_summary_sync")
    historical = {k: original_manifest[k] for k in historical_fields}
    historical["identity"] = "baseline archive " + ARCHIVE_SHA256
    require(manifest.get("historical_delivery_summary") == historical
            and not set(historical_fields) & set(manifest), "integration_historical_summary_rebound")
    require(manifest.get("word_documents") == words["file_count"]
            and manifest.get("complete_volumes") == 16
            and manifest.get("inherited_design_entries") == 199
            and manifest.get("new_proposed_candidates") == 8
            and manifest.get("design_entries_total") == 207,
            "integration_manifest_inventory_changed")
    require(record.get("formal_gates") == original_manifest["formal_gates"]
            and record.get("runtime_tests_executed") is False and record.get("status") == "DRAFT",
            "integration_record_gate_promotion")
    return {"record": DESIGN + "/" + RECORD, "record_sha256": lac.digest(design / RECORD),
            "integration_revision": lac.INTEGRATION_REVISION,
            "original_archive_files_bound": len(original), "tracking": tracking,
            "owner_mapping": mapping, "consolidated": consolidated, "word": words}


def lac_self_test(root: Path) -> dict:
    design = root / DESIGN
    record = lac.load(design / RECORD)
    baseline = baseline_files(root)
    results = []

    def case(name, edit, action, expected):
        candidate = copy.deepcopy(record)
        edit(candidate)
        observed = None
        try:
            action(candidate)
        except (CheckError, lac.CheckError) as exc:
            observed = str(exc).split(":", 1)[0]
        require(observed == expected, "integration_self_test_failed", name + ": " + str(observed))
        results.append({"name": name, "expected_rejection": expected, "matched": True})

    tracking = lambda candidate: validate_tracking(design, baseline, candidate)
    owners = lambda candidate: validate_owner_mapping(design, candidate, baseline)
    assembled = lambda candidate: validate_consolidated(design, root, candidate)
    case("integration_tracking_control", lambda r: None, tracking, None)
    case("wrong_preintegration_source", lambda r: r.update(source_commit="0" * 40), tracking,
         "integration_record_source_changed")
    case("canonical_legacy_path_reused", lambda r: r.update(canonical_lac_package=lac.HISTORICAL_PACKAGE),
         tracking, "integration_canonical_path_changed")
    case("change_preimage_rebound", lambda r: r["changes"][0].update(before_sha256="0" * 64), tracking,
         "integration_change_preimage_mismatch")
    case("change_output_rebound", lambda r: r["changes"][0].update(after_sha256="0" * 64), tracking,
         "integration_change_output_mismatch")
    def omit_added_file(candidate):
        added = next(row for row in candidate["changes"] if row["before_sha256"] is None)
        candidate["changes"].remove(added)
    case("added_file_missing_from_tracking", omit_added_file, tracking, "integration_unrecorded_change")
    case("self_exclusion_broadened", lambda r: r["self_referential_exclusions"].append("SAD-00_总体架构设计.md"),
         tracking, "integration_self_exclusions_changed")
    case("owner_missing", lambda r: r["owner_mapping"].pop(), owners, "integration_owner_inventory_changed")
    case("unknown_owner_requirement", lambda r: r["owner_mapping"][0]["requirements"].append("LA-R99"),
         owners, "integration_owner_unknown_reference")
    case("owner_addendum_rebound", lambda r: r["owner_mapping"][0].update(appended_text_sha256="0" * 64),
         owners, "integration_owner_addendum_changed")
    case("nonexistent_proposal_section", lambda r: r["owner_mapping"][0]["source_sections"].append("99.99"),
         owners, "integration_owner_unknown_source_section")
    case("consolidated_lac_section_omitted", lambda r: r["consolidated"].update(sections=[
         s for s in r["consolidated"]["sections"] if s["path"] != "04_Linux应用兼容/" + lac.PROPOSAL]),
         assembled, "integration_consolidated_inventory_changed")
    def extra_book_text(candidate):
        original_read = Path.read_text
        book = design / candidate["consolidated"]["path"]
        def read_text(path, *args, **kwargs):
            content = original_read(path, *args, **kwargs)
            return "UNTRACKED CONTRADICTORY SECTION\nG1 ACCEPTED\n" + content if path == book else content
        with patch.object(Path, "read_text", read_text):
            validate_consolidated(design, root, candidate)
    case("consolidated_untracked_text", lambda r: None, extra_book_text,
         "integration_consolidated_content_changed")
    return {"case_count": len(results), "all_expected_results": True, "cases": results,
            "word_link_controls": word.self_test(),
            "scope": "Integration-record negative controls, not application or kernel tests."}


def verify_integration(root: Path) -> dict:
    """Select a traced revision; each revision retains its own strict checks."""
    manifest = lac.load(lac.contained_file(root / DESIGN, "包清单.json"))
    if manifest.get("delivery_revision") == "browser-lac-candidate-integration-r2":
        import verify_v0303_candidate_integration as candidate
        return candidate.verify_integration(root)
    if manifest.get("delivery_revision") == "browser-port-integration-r1":
        import verify_v0303_browser_integration as browser
        return browser.verify_integration(root)
    return verify_lac_integration(root)


def self_test(root: Path) -> dict:
    manifest = lac.load(lac.contained_file(root / DESIGN, "包清单.json"))
    if manifest.get("delivery_revision") == "browser-lac-candidate-integration-r2":
        import verify_v0303_candidate_integration as candidate
        return candidate.self_test(root)
    if manifest.get("delivery_revision") == "browser-port-integration-r1":
        import verify_v0303_browser_integration as browser
        return browser.self_test(root)
    return lac_self_test(root)

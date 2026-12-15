#!/usr/bin/env python3
"""Check the separately traced browser/LAC candidate design revision.

The small pinned archive stores only r1 preimages that r2 changes, plus its
original inventories and two external navigation targets. All other r1 bytes
are reused only after checking the original r1 manifest. The complete r1 tree
is then reconstructed for the unchanged historical validators. Current r2
inventory, complete assembly and Word bodies are independently checked.
These are static provenance checks, never native execution or gate approval.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import tempfile
from unittest.mock import patch
import zipfile

import verify_linux_app_compatibility as lac
import verify_v0303_browser_integration as browser
import verify_v0303_integration as integration

DESIGN = integration.DESIGN
REVISION = "browser-lac-candidate-integration-r2"
SOURCE_COMMIT = "cadbc662ec3982f4d369f2379088a3c6668abc23"
BASELINE_COMMIT = "e4b3e6fe4312ca62be312966eca81dadcffadf99"
RECORD = "03_来源与追溯/浏览器与LAC候选合入记录.json"
NOTES = "03_来源与追溯/候选合入前/README.md"
ARCHIVE_REL = "03_来源与追溯/候选合入前/browser-r1-preimages.zip"
ARCHIVE = DESIGN + "/" + ARCHIVE_REL
ARCHIVE_SHA256 = "751fc677c92f354a6d478f6a4d5b639373e5eb6ac094ac02bda3acce70c57b70"
BASELINE_MANIFEST_SHA256 = "85f475c1ed95706119d6729567303cb7c750b97a8e246ed72d86ceb474eaf457"
LAC_PROPOSAL = "04_Linux应用兼容/" + lac.PROPOSAL
BROWSER_PROPOSAL = "05_浏览器移植/" + browser.PROPOSAL
BUNDLE = "04_Linux应用兼容/runtime_bundle_candidate.json"
BOOK = "CyxiaOS-V0.30.3_完整合订设计.md"
EXCLUSIONS = {"包清单.json", "SHA256SUMS.txt", RECORD}
# This successor edits only current candidate prose and its derived inventory.
# Existing audit records, owners, histories, plans and profile freeze states are
# not in this set and must remain byte-identical to the pinned r1 package.
PREIMAGES = {
    "包清单.json", "SHA256SUMS.txt", BOOK, "README_设计文档索引.md",
    LAC_PROPOSAL, LAC_PROPOSAL[:-3] + ".docx",
    "04_Linux应用兼容/INTEGRATION_NOTES.md", "04_Linux应用兼容/README.md",
    "04_Linux应用兼容/REVISION_NOTES.md", "04_Linux应用兼容/manifest.json",
    "04_Linux应用兼容/SHA256SUMS.txt",
    BROWSER_PROPOSAL, BROWSER_PROPOSAL[:-3] + ".docx",
    "05_浏览器移植/manifest.json", "05_浏览器移植/SHA256SUMS.txt",
}
SUPPORTING_INPUTS = {
    "docs/implementation/v0303-linux-compatibility-recheck.md",
    "docs/implementation/v0303-linux-compatibility-sync.md",
}
ALLOWED_CHANGES = PREIMAGES | {BUNDLE, ARCHIVE_REL, NOTES, RECORD}
HEADER = (
    "# CyxiaOS V0.30.3 完整合订设计\n\n"
    "当前合入日期：2026-12-10。主包整合修订：" + REVISION + "。DRAFT；"
    "统一 CPU 调度、控制面可选接入继续成立。G0 REVIEW_PENDING；G1 NOT_READY；"
    "G2/G3/G4-QEMU/G5-ARCH NOT_RUN。本文完整收录总览、SAD-00、F01–F15、"
    "治理附件、Linux 应用兼容及浏览器移植专章，保留独立来源标记。"
    "本修订收录 LAC 生产准入候选和浏览器路径 A 容量正文；Linux 专章机器修订 "
    "0.3、浏览器专章 0.2 及原验证计划身份保留。原 r1 合入、审计、Word 渲染"
    "证据继续只对应其原始字节；当前内容以新增候选合入记录和本次清单为准。"
    "技术选择 Proposed，运行 NOT_RUN；文档同步不授予生产准入、B0 冻结或门通过。\n\n"
)


class CheckError(ValueError):
    pass


def require(value: bool, code: str, detail: str = "") -> None:
    if not value:
        raise CheckError(code + (": " + detail if detail else ""))


def archived_preimages(root: Path) -> dict[str, bytes]:
    archive = lac.contained_file(root, ARCHIVE)
    require(lac.digest(archive) == ARCHIVE_SHA256, "candidate_baseline_archive_changed")
    expected = {DESIGN + "/" + p for p in PREIMAGES} | SUPPORTING_INPUTS
    result = {}
    with zipfile.ZipFile(archive) as source:
        require(source.comment == BASELINE_COMMIT.encode("ascii"), "candidate_baseline_source_changed")
        require(len(source.infolist()) == len(expected), "candidate_preimage_inventory_changed")
        total = 0
        for member in source.infolist():
            path = browser.safe_relative(member.filename)
            require(path in expected and path not in result and not member.is_dir(),
                    "candidate_preimage_inventory_changed", path)
            mode = member.external_attr >> 16
            total += member.file_size
            require((mode & 0o170000) in {0, 0o100000} and member.file_size <= 2_000_000
                    and total <= 4_000_000, "candidate_preimage_bounds_changed", path)
            result[path] = source.read(member)
    require(set(result) == expected, "candidate_preimage_inventory_changed")
    return result


def baseline_files(root: Path, preimages: dict[str, bytes]) -> dict[str, bytes]:
    """Reconstruct every r1 byte from pinned preimages or verified unchanged files."""
    prefix = DESIGN + "/"
    manifest_bytes = preimages[prefix + "包清单.json"]
    require(integration.sha(manifest_bytes) == BASELINE_MANIFEST_SHA256,
            "candidate_baseline_manifest_changed")
    manifest = json.loads(manifest_bytes)
    require(manifest.get("delivery_revision") == browser.REVISION
            and manifest.get("content_file_count") == 190, "candidate_baseline_revision_changed")
    result = {"包清单.json": manifest_bytes,
              "SHA256SUMS.txt": preimages[prefix + "SHA256SUMS.txt"]}
    for row in manifest["files"]:
        relative = browser.safe_relative(row["path"])
        require(relative not in result, "candidate_baseline_duplicate", relative)
        data = (preimages[prefix + relative] if prefix + relative in preimages
                else lac.contained_file(root / DESIGN, relative).read_bytes())
        require(len(data) == row["bytes"] and integration.sha(data) == row["sha256"],
                "candidate_baseline_reused_file_changed", relative)
        result[relative] = data
    require(len(result) == 192 and PREIMAGES <= set(result), "candidate_baseline_inventory_changed")
    return result


@contextmanager
def historical_root(root: Path, baseline: dict[str, bytes], preimages: dict[str, bytes]):
    # Both prerequisites retain their original complete, pinned inventories.
    browser.verify_preparation(root)
    lac.verify_historical_package(root)
    with tempfile.TemporaryDirectory(prefix="cyxiaos-browser-r1-") as temporary:
        snapshot = Path(temporary).resolve(strict=True)
        for relative, contents in baseline.items():
            target = snapshot / DESIGN / browser.safe_relative(relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)
        for relative in SUPPORTING_INPUTS:
            target = snapshot / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(preimages[relative])
        for relative in (browser.PREPARATION, lac.HISTORICAL_PACKAGE):
            shutil.copytree(root / relative, snapshot / relative)
        yield snapshot


def validate_tracking(design: Path, baseline: dict[str, bytes], record: dict) -> dict:
    require(type(record.get("schema_version")) is int and record["schema_version"] == 1
            and record.get("integration_revision") == REVISION
            and record.get("source_commit") == SOURCE_COMMIT, "candidate_record_identity_changed")
    require(record.get("baseline_source_commit") == BASELINE_COMMIT
            and record.get("baseline_archive_path") == ARCHIVE
            and record.get("baseline_archive_sha256") == ARCHIVE_SHA256
            and record.get("baseline_manifest_sha256") == BASELINE_MANIFEST_SHA256,
            "candidate_preimage_identity_changed")
    require(set(lac.string_list(record.get("self_referential_exclusions"), "candidate/exclusions"))
            == EXCLUSIONS, "candidate_self_exclusions_changed")
    require(record.get("status") == "DRAFT" and record.get("formal_gates") == browser.GATES
            and record.get("runtime_tests_executed") is False,
            "candidate_record_gate_promotion")
    actual = {p.relative_to(design).as_posix(): p for p in design.rglob("*") if p.is_file()}
    require(set(baseline) <= set(actual), "candidate_original_file_deleted")
    changed = set()
    protected = 0
    for relative, current in actual.items():
        if relative in EXCLUSIONS:
            continue
        different = relative not in baseline or current.read_bytes() != baseline[relative]
        if relative not in ALLOWED_CHANGES:
            require(not different, "candidate_historical_evidence_rebound", relative)
            protected += 1
        if different:
            changed.add(relative)
    rows = record.get("changes")
    require(isinstance(rows, list), "candidate_changes_required")
    seen = set()
    for row in rows:
        require(isinstance(row, dict), "candidate_change_row_required")
        relative = browser.safe_relative(row.get("path"))
        require(relative in ALLOWED_CHANGES - EXCLUSIONS and relative not in seen,
                "candidate_change_scope_changed", relative)
        require(row.get("before_sha256") == (integration.sha(baseline[relative])
                if relative in baseline else None), "candidate_change_preimage_mismatch", relative)
        require(row.get("after_sha256") == lac.digest(lac.contained_file(design, relative)),
                "candidate_change_output_mismatch", relative)
        require(row.get("change_kind") == ("MODIFIED" if relative in baseline else "ADDED"),
                "candidate_change_kind_changed", relative)
        seen.add(relative)
    require(seen == changed, "candidate_unrecorded_change")
    return {"baseline_files": len(baseline), "tracked_changes": len(seen),
            "protected_historical_files": protected, "historical_reports_rebound": False}


def validate_consolidated(design: Path, root: Path, baseline: dict[str, bytes], record: dict) -> dict:
    old = json.loads(baseline[browser.RECORD])
    current = record.get("consolidated", {})
    require(record.get("owner_mapping") == old["owner_mapping"], "candidate_owner_mapping_changed")
    require(current.get("header") == HEADER
            and [r.get("path") for r in current.get("sections", [])]
            == [r["path"] for r in old["consolidated"]["sections"]],
            "candidate_consolidated_inventory_changed")
    return integration.validate_consolidated(design, root, record)


def candidate_binding(design: Path) -> dict:
    return {
        "revision": REVISION, "date": "2026-12-10", "source_commit": SOURCE_COMMIT,
        "baseline_source_commit": BASELINE_COMMIT, "tracking_record": RECORD,
        "baseline_archive_sha256": ARCHIVE_SHA256,
        "baseline_manifest_sha256": BASELINE_MANIFEST_SHA256,
        "lac_proposal_sha256": lac.digest(design / LAC_PROPOSAL),
        "browser_proposal_sha256": lac.digest(design / BROWSER_PROPOSAL),
        "runtime_bundle_candidate_sha256": lac.digest(design / BUNDLE),
        "consolidated_sha256": lac.digest(design / BOOK),
        "status": "Proposed", "runtime_validation": "NOT_RUN",
        "historical_integration_fields": "r1 identities preserved; current sources bound here",
    }


def validate_main_manifest(design: Path, baseline: dict[str, bytes], manifest: dict, word_count: int) -> None:
    previous = json.loads(baseline["包清单.json"])
    require(set(manifest) == set(previous) | {"candidate_integration"}, "candidate_main_fields_changed")
    for key in set(previous) - {"delivery_revision", "files", "content_file_count"}:
        require(manifest.get(key) == previous[key], "candidate_historical_manifest_field_changed", key)
    require(manifest.get("delivery_revision") == REVISION
            and manifest.get("candidate_integration") == candidate_binding(design),
            "candidate_main_binding_changed")
    require(manifest.get("word_documents") == word_count
            and type(manifest.get("content_file_count")) is int
            and manifest["content_file_count"] == len(manifest.get("files", [])),
            "candidate_main_inventory_changed")


def validate_runtime_candidate(bundle: dict) -> dict:
    require(bundle.get("candidate_id") == "LA64-STATIC-musl-1.2.6-arm64-candidate-r1"
            and bundle.get("status") == "CANDIDATE" and bundle.get("freeze_status") == "NOT_FROZEN"
            and bundle.get("runtime_validation") == "NOT_RUN", "candidate_runtime_promoted")
    governance = bundle.get("governance", {})
    flags = {"candidate_not_run", "no_gate_claim", "no_fabricated_hashes", "enosys_until_verified_loader",
             "no_fallback_to_native_v3_or_nativeos", "personality_not_switchable_by_request",
             "default_build_closure_unchanged", "opt_in_feature_gated"}
    require(all(governance.get(k) is True for k in flags), "candidate_admission_boundary_changed")
    admission = bundle.get("admission_gate", {})
    require(admission.get("production_admission") == "BLOCKED"
            and admission.get("linux_abi_branch_current_behavior") == "ENOSYS (-38)"
            and admission.get("required_la_t_first_slice_status") == "NOT_RUN",
            "candidate_admission_boundary_changed")
    freeze = bundle.get("required_freeze_fields", {})
    require(set(freeze) == {"immutable_digest", "snapshot_date", "package_version",
            "source_signature_verification", "byte_hashes", "loader_libc_library_data_manifest",
            "dependencies_and_licenses", "layout", "fallback_relation"}
            and all(isinstance(v, dict) and v.get("value") is None
                    and v.get("status") in {"NOT_RUN", "UNBOUND"} for v in freeze.values()),
            "candidate_runtime_freeze_fabricated")
    closure = bundle.get("closure", {})
    libc = closure.get("libc", {})
    signature = libc.get("source_signature_verification", {})
    hashes = libc.get("byte_hashes", {})
    linker = closure.get("static_linker", {})
    require(signature.get("status") == "NOT_RUN"
            and all(signature.get(k) is None for k in ("method", "signer_identity", "result"))
            and hashes.get("status") == "NOT_RUN" and hashes.get("algorithm") == "sha256"
            and hashes.get("libc_archive_sha256") is None
            and all(libc.get(k) is None and libc.get(k + "_status") == "UNBOUND"
                    for k in ("package_version", "snapshot_date", "license"))
            and all(linker.get(k) is None and linker.get(k + "_status") == "UNBOUND"
                    for k in ("name", "version"))
            and linker.get("byte_hashes") == {"status": "NOT_RUN", "sha256": None}
            and closure.get("shared_libraries") == [] and closure.get("data_files") == []
            and closure.get("dependency_closure_status") == "UNBOUND"
            and closure.get("dependencies_and_licenses_status") == "UNBOUND",
            "candidate_runtime_freeze_fabricated")
    provenance = bundle.get("provenance", {})
    require(provenance.get("external_package_downloaded") is False
            and provenance.get("runtime_tests_executed") is False,
            "candidate_runtime_promoted")
    return {"status": "CANDIDATE", "freeze_status": "NOT_FROZEN",
            "production_admission": "BLOCKED", "runtime_validation": "NOT_RUN"}


def verify_integration(root: Path) -> dict:
    design = root / DESIGN
    preimages = archived_preimages(root)
    baseline = baseline_files(root, preimages)
    with historical_root(root, baseline, preimages) as snapshot:
        historical = browser.verify_integration(snapshot)
    record = lac.load(lac.contained_file(design, RECORD))
    tracking = validate_tracking(design, baseline, record)
    consolidated = validate_consolidated(design, root, baseline, record)
    current_browser = browser.validate_package(root)
    current_lac = lac.verify_package(root)
    for chapter in (browser.PACKAGE, lac.PACKAGE):
        manifest = lac.load(root / chapter / "manifest.json")
        require(manifest.get("current_integration") == {
                "revision": REVISION, "tracking_record": "../" + RECORD,
                "status": "Proposed", "runtime_validation": "NOT_RUN"},
                "candidate_chapter_trace_changed", chapter)
    bundle = validate_runtime_candidate(lac.load(design / BUNDLE))
    words = integration.verify_word(design)
    inventory = browser.validate_inventory(design, "包清单.json")
    validate_main_manifest(design, baseline, lac.load(design / "包清单.json"), words["file_count"])
    return {"record": DESIGN + "/" + RECORD, "record_sha256": lac.digest(design / RECORD),
            "integration_revision": REVISION, "status": "Proposed", "runtime_validation": "NOT_RUN",
            "original_archive_files_bound": historical["original_archive_files_bound"],
            "historical_browser_integration": historical,
            "baseline_reconstruction": {"complete_files": len(baseline),
                "archived_design_preimages": len(PREIMAGES),
                "reused_files_with_original_digest": len(baseline) - len(PREIMAGES),
                "supporting_navigation_files": len(SUPPORTING_INPUTS)},
            "tracking": tracking, "consolidated": consolidated, "word": words, "inventory": inventory,
            "browser_package": current_browser, "lac_package": current_lac, "runtime_candidate": bundle,
            "scope": "Static current identities and complete assembly; old r1 checks remain unchanged. No gate or runtime verdict."}


def self_test(root: Path) -> dict:
    design = root / DESIGN
    preimages = archived_preimages(root)
    baseline = baseline_files(root, preimages)
    record = lac.load(design / RECORD)
    results = []

    def case(name, source, edit, action, expected):
        value = copy.deepcopy(source)
        edit(value)
        observed = None
        try:
            action(value)
        except (CheckError, browser.CheckError, integration.CheckError, lac.CheckError) as exc:
            observed = str(exc).split(":", 1)[0]
        require(observed == expected, "candidate_self_test_failed", name + ": " + str(observed))
        results.append({"name": name, "expected_rejection": expected, "matched": True})

    tracking = lambda value: validate_tracking(design, baseline, value)
    assembly = lambda value: validate_consolidated(design, root, baseline, value)
    case("tracking_control", record, lambda r: None, tracking, None)
    case("assembly_control", record, lambda r: None, assembly, None)
    case("wrong_baseline_source", record, lambda r: r.update(baseline_source_commit="0" * 40),
         tracking, "candidate_preimage_identity_changed")
    case("change_preimage_rebound", record, lambda r: r["changes"][0].update(before_sha256="0" * 64),
         tracking, "candidate_change_preimage_mismatch")
    case("change_output_rebound", record, lambda r: r["changes"][0].update(after_sha256="0" * 64),
         tracking, "candidate_change_output_mismatch")
    case("changed_file_omitted", record, lambda r: r["changes"].pop(), tracking, "candidate_unrecorded_change")
    case("broadened_exclusion", record, lambda r: r["self_referential_exclusions"].append(BUNDLE),
         tracking, "candidate_self_exclusions_changed")
    case("formal_gate_promoted", record, lambda r: r["formal_gates"].update(G1="PASS"),
         tracking, "candidate_record_gate_promotion")

    def tampered_bytes(target: Path, action):
        original = Path.read_bytes
        def read_bytes(path):
            value = original(path)
            return value + b"\nTAMPERED\n" if path == target else value
        with patch.object(Path, "read_bytes", read_bytes):
            action()

    case("preimage_archive_tampered", None, lambda r: None,
         lambda r: tampered_bytes(lac.contained_file(root, ARCHIVE), lambda: archived_preimages(root)),
         "candidate_baseline_archive_changed")
    target = lac.contained_file(design, integration.RECORD)
    case("old_lac_record_relabelled", record, lambda r: None,
         lambda r: tampered_bytes(target, lambda: validate_tracking(design, baseline, r)),
         "candidate_historical_evidence_rebound")
    case("borrowed_historical_byte_tampered", None, lambda r: None,
         lambda r: tampered_bytes(target, lambda: baseline_files(root, preimages)),
         "candidate_baseline_reused_file_changed")
    case("current_source_hash_stale", record,
         lambda r: r["consolidated"]["sections"][-1].update(sha256="0" * 64),
         assembly, "integration_consolidated_source_hash_changed")
    case("missing_lac_book_section", record,
         lambda r: r["consolidated"]["sections"].__setitem__(slice(None),
             [s for s in r["consolidated"]["sections"] if s["path"] != LAC_PROPOSAL]),
         assembly, "candidate_consolidated_inventory_changed")

    def tampered_text(target: Path, action):
        original = Path.read_text
        def read_text(path, *args, **kwargs):
            value = original(path, *args, **kwargs)
            return value + "\nUNTRACKED CANDIDATE TEXT\n" if path == target else value
        with patch.object(Path, "read_text", read_text):
            action()

    case("full_book_body_inconsistent", record, lambda r: None,
         lambda r: tampered_text(lac.contained_file(design, BOOK), lambda: assembly(r)),
         "integration_consolidated_content_changed")
    case("source_body_not_in_full_book", record, lambda r: None,
         lambda r: tampered_text(lac.contained_file(design, LAC_PROPOSAL), lambda: assembly(r)),
         "integration_consolidated_content_changed")
    manifest = lac.load(design / "包清单.json")
    case("historical_main_binding_rebound", manifest,
         lambda m: m["browser_integration"].update(proposal_sha256="0" * 64),
         lambda m: validate_main_manifest(design, baseline, m, 20),
         "candidate_historical_manifest_field_changed")
    bundle = lac.load(design / BUNDLE)
    case("runtime_candidate_claimed_pass", bundle, lambda b: b.update(runtime_validation="PASS"),
         validate_runtime_candidate, "candidate_runtime_promoted")
    case("production_admission_unblocked", bundle,
         lambda b: b["admission_gate"].update(production_admission="ENABLED"),
         validate_runtime_candidate, "candidate_admission_boundary_changed")
    case("runtime_hash_fabricated", bundle,
         lambda b: b["required_freeze_fields"]["immutable_digest"].update(value="0" * 64, status="BOUND"),
         validate_runtime_candidate, "candidate_runtime_freeze_fabricated")
    case("libc_archive_hash_fabricated", bundle,
         lambda b: b["closure"]["libc"]["byte_hashes"].update(libc_archive_sha256="0" * 64),
         validate_runtime_candidate, "candidate_runtime_freeze_fabricated")
    case("libc_signature_result_fabricated", bundle,
         lambda b: b["closure"]["libc"]["source_signature_verification"].update(result="PASS"),
         validate_runtime_candidate, "candidate_runtime_freeze_fabricated")
    with historical_root(root, baseline, preimages) as snapshot:
        historical = browser.self_test(snapshot)
    return {"case_count": len(results), "all_expected_results": True, "cases": results,
            "historical_browser_controls": historical,
            "scope": "Static mutation controls on current and reconstructed historical revisions; no runtime or gate approval."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    result = {"status": "FAIL", "runtime_validation": "NOT_RUN"}
    try:
        if args.self_test:
            result["self_test"] = self_test(lac.design_archive.archived_root(args.root.resolve()))
        result["integration"] = verify_integration(lac.design_archive.archived_root(args.root.resolve()))
        result["status"] = "STATIC_CHECKS_PASSED"
    except (CheckError, browser.CheckError, integration.CheckError, lac.CheckError,
            OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        result["error"] = str(exc)
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if result["status"] == "STATIC_CHECKS_PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())

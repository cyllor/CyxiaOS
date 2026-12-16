#!/usr/bin/env python3
"""Check V0.30.3 document/skill synchronization, without approving a formal gate.

Python 3.10+ standard library only. The skill frontmatter validator intentionally
accepts the repository's two single-line scalar fields, not general YAML.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
from urllib.parse import unquote, urlsplit
import zipfile

import verify_linux_app_compatibility as lac
import verify_v0303_integration as integration
import verify_v0303_consolidated as consolidated

DESIGN = "docs/design/v0.30.3"
PREPARATION = "docs/design/v0.30.3-g1-preparation"
PLUGIN_ROOT = "plugins/cyx"
BASELINE_ARCHIVE_SHA256 = "43ffa8915acfd3c9af356a15342166fff158c6c8d30f392f5bc7cf23a6c89324"
SOURCE_COMMIT = "b06c713e544daf81187bd61d62436b00780cc599"
PLUGIN_COUNTS = {"cyxarch": 17, "cyxaudit": 17, "cyxdev": 12,
                 "cyxdiag": 14, "cyxreview": 7, "cyxiadep": 13}
GATES = {"G0": "REVIEW_PENDING", "G1": "NOT_READY", "G2": "NOT_RUN",
         "G3": "NOT_RUN", "G4-QEMU": "NOT_RUN", "G5-ARCH": "NOT_RUN"}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
SEMVER = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:[-+][A-Za-z0-9.-]+)?\Z")
# This is a regression guard for observed obsolete policy wording, not an NLP proof.
DEDICATED_CORE = re.compile(
    r"固定(?:使用|占用)?\s*[1一]\s*个?\s*专用(?:\s*CPU\s*)?\s*(?:控制)?核"
    r"|固定(?:单核|单专用核|单专用\s*CPU\s*核)|专用单核|固定\s*[1一]\s*核"
    r"|单(?:个)?专用\s*CPU\s*核|单核(?:专用)?\s*AI\s*控制面|AI\s*单核预算|实际单核预算"
    r"|单专核预算|专核(?:拓扑|预算)|固定(?:的)?控制核|固定\s*AI\s*专用核"
    r"|控制(?:面)?核(?:预算|争用)|控制核数量|控制面动态增核|动态扩展控制核|动态增加\s*AI\s*控制核"
    r"|不通过增加控制核|dedicated\s+(?:control\s+)?CPU"
    r"|fixed\s+one[- ]core\s+requirement|dynamic\s+(?:control\s+CPU|AI\s+core)\s+scaling",
    re.I,
)
HISTORICAL_MARKERS = ("历史", "旧约束", "旧 skills", "旧记忆", "superseded", "已废弃", "已废止")


def obsolete_core_policy(line: str) -> bool:
    """Recognize observed stale wording; allow explicitly historical/negated uses.

    Negation must precede the matched policy, so an unrelated later '不得' does
    not hide a positive requirement earlier on the line. This remains a lexical
    regression check, not a natural-language policy proof.
    """
    for match in DEDICATED_CORE.finditer(line):
        if any(marker in line.lower() for marker in HISTORICAL_MARKERS):
            continue
        prefix = line[:match.start()]
        if re.search(r"(?:不再|不得|不要求|不强制|不以|禁止|废止).{0,8}$", prefix):
            continue
        return True
    return False


class CheckError(ValueError):
    pass


def require(value: bool, message: str) -> None:
    if not value:
        raise CheckError(message)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def contained_file(root: Path, relative: str) -> Path:
    require(isinstance(relative, str) and bool(relative), "Missing relative file path")
    posix = PurePosixPath(relative)
    require(not posix.is_absolute() and ".." not in posix.parts and "\\" not in relative,
            "Unsafe relative file path: " + relative)
    path = root.joinpath(*posix.parts).resolve()
    require(path.is_relative_to(root.resolve()), "File escapes root: " + relative)
    require(path.is_file(), "Missing file: " + relative)
    return path


def verify_manifest(root: Path, name: str, *, exact_inventory: bool = False) -> dict:
    manifest = load(contained_file(root, name))
    rows = manifest.get("files")
    require(isinstance(rows, list) and bool(rows), "Empty manifest: " + name)
    seen = set()
    for row in rows:
        require(isinstance(row, dict), "Manifest row is not an object")
        relative = row.get("path")
        require(relative not in seen, "Duplicate manifest path: " + str(relative))
        path = contained_file(root, relative)
        require(type(row.get("bytes")) is int and row["bytes"] >= 0, "Invalid byte count: " + relative)
        require(isinstance(row.get("sha256"), str) and SHA256.fullmatch(row["sha256"]) is not None,
                "Invalid digest: " + relative)
        require(path.stat().st_size == row["bytes"] and digest(path) == row["sha256"],
                "File identity differs: " + relative)
        seen.add(relative)
    checksums = {}
    for line in contained_file(root, "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "Malformed checksum row")
        checksum, relative = match.groups()
        require(relative not in checksums, "Duplicate checksum path: " + relative)
        require(digest(contained_file(root, relative)) == checksum, "Checksum mismatch: " + relative)
        checksums[relative] = checksum
    require(seen <= set(checksums), "Manifest entry omitted from checksum list")
    require(set(checksums) <= seen | {name}, "Unexpected checksum entry")
    if exact_inventory:
        actual = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
        require(actual == seen | {name, "SHA256SUMS.txt"}, "Unlisted integrated design file")
    return {"manifest": name, "manifest_sha256": digest(root / name),
            "content_files": len(seen), "checksum_files": len(checksums)}


def validate_gates(gates: dict) -> None:
    require(gates == GATES, "Preparation cannot change formal gates: " + str(gates))


def validate_catalog(inherited: dict, candidates: dict) -> None:
    old = inherited.get("inherited_ids", []) + inherited.get("r3_candidate_ids", [])
    newer = [item.get("id") for item in candidates.get("cases", [])]
    require(len(old) == 199 and len(set(old)) == 199, "Inherited 199 identities are incomplete or duplicated")
    require(newer == ["V303-ARCH-" + str(n) for n in range(101, 109)], "New candidate identities changed")
    require(len(set(old + newer)) == 207, "Design identities overlap")
    require(inherited.get("runtime_status") == "NOT_RUN" and inherited.get("G1") == "NOT_READY",
            "Inherited design inventory overclaims readiness")
    require(candidates.get("runtime_status") == "NOT_RUN" and candidates.get("status") == "Proposed",
            "Candidate inventory overclaims readiness")
    require(all(c.get("status") == "NOT_RUN" and c.get("design_status") == "Proposed"
                for c in candidates["cases"]), "A new candidate has a formal runtime claim")


def check_link_text(text: str, path: Path, root: Path, *, allow_directories: bool = False) -> int:
    count = 0
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", text):
        target = target.strip()
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1]
        # Local links in these authored documents do not carry title strings.
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or not parsed.path:
            continue
        destination = (path.parent / unquote(parsed.path)).resolve()
        require(destination.is_relative_to(root.resolve()), "Link escapes repository: " + str(path))
        require(destination.is_file() or (allow_directories and destination.is_dir()),
                "Broken local link: " + str(path) + " -> " + target)
        count += 1
    return count


def check_links(files: list[Path], root: Path) -> int:
    return sum(check_link_text(path.read_text(encoding="utf-8"), path, root) for path in files)


def version_navigation(text: str) -> str:
    """Select the V0.30.3 section and versioned navigation lines, not old sections."""
    selected = []
    active_level = None
    for line in text.splitlines():
        heading = re.match(r"^(#{1,6})\s+(.+)", line)
        if heading and active_level is not None and len(heading[1]) <= active_level:
            active_level = None
        if heading and "V0.30.3" in heading[2]:
            active_level = len(heading[1])
        if active_level is not None or "V0.30.3" in line:
            selected.append(line)
    require(bool(selected), "Missing V0.30.3 navigation section")
    return "\n".join(selected)


def verify_navigation(root: Path) -> dict:
    rows = []
    shared = ("README.md", "docs/README.md", "docs/design/README.md")
    current = ("docs/archive/design/README.md",
               "docs/implementation/v0303-consolidated-audit-20261214.md",
               "docs/implementation/v0303-design-skills-ci-sync.md",
               "docs/implementation/v0303-linux-compatibility-sync.md",
               "docs/implementation/v0303-linux-compatibility-task-refresh.md",
               "docs/implementation/v0303-linux-compatibility-integration.md",
               "plugins/cyx/README.md")
    for relative in shared + current:
        path = contained_file(root, relative)
        text = path.read_text(encoding="utf-8")
        if relative in shared:
            text = version_navigation(text)
        count = check_link_text(text, path, root, allow_directories=True)
        require(count > 0, "Missing navigation links: " + relative)
        rows.append({"path": relative, "local_links_checked": count,
                     "scope": "V0.30.3 section/navigation lines" if relative in shared else "current sync document"})
    return {"files": rows, "local_links_checked": sum(row["local_links_checked"] for row in rows),
            "in_repository_directory_targets_allowed": True}


def validate_frontmatter(path: Path) -> dict:
    lines = path.read_text(encoding="utf-8").splitlines()
    require(lines and lines[0] == "---", "Missing frontmatter: " + str(path))
    try:
        end = lines.index("---", 1)
    except ValueError as exc:
        raise CheckError("Unclosed frontmatter: " + str(path)) from exc
    values = {}
    for line in lines[1:end]:
        match = re.fullmatch(r"(name|description):[ \t]+(.+)", line)
        require(match is not None, "Unsupported frontmatter; use single-line name/description: " + str(path))
        key, scalar = match.groups()
        require(key not in values, "Duplicate frontmatter field: " + str(path))
        if scalar.startswith('"'):
            try:
                scalar = json.loads(scalar)
            except json.JSONDecodeError as exc:
                raise CheckError("Invalid quoted scalar: " + str(path)) from exc
        elif scalar.startswith("'"):
            require(scalar.endswith("'") and len(scalar) >= 2, "Unclosed single-quoted scalar")
            inner = scalar[1:-1]
            require("'" not in inner.replace("''", ""), "Invalid single-quoted scalar")
            scalar = inner.replace("''", "'")
        else:
            require(scalar not in ("true", "false", "null", "~", "|", ">") and ": " not in scalar
                    and " #" not in scalar and not scalar.startswith(("[", "{", "&", "*", "!", "#")),
                    "Frontmatter must use plain string scalars: " + str(path))
        require(isinstance(scalar, str) and bool(scalar.strip()), "Empty/non-string frontmatter value")
        values[key] = scalar
    require(set(values) == {"name", "description"}, "Required frontmatter fields missing")
    require(NAME.fullmatch(values["name"]) is not None and len(values["name"]) <= 64,
            "Invalid skill name: " + str(path))
    require(path.parent.name == values["name"], "Skill name differs from directory: " + str(path))
    return values


def validate_baseline(text: str) -> None:
    for term in ("统一 CPU 调度", "控制面可选接入", "G1", "NOT_READY", "原生运行 CyxiaOS",
                 "运营", "安全", "隔离", "建议", "同等架构地位"):
        require(term in text, "Skill baseline missing current constraint: " + term)
    require(re.search(r"(?:无|不具有|不得拥有|没有).{0,8}(?:最终授权|最终裁决|执行权)", text) is not None,
            "Skill baseline must state that AI advice has no final authority")
    for line in text.splitlines():
        require(not obsolete_core_policy(line), "Obsolete positive dedicated-control-core policy: " + line)


def verify_documents(root: Path) -> dict:
    design, prep = root / DESIGN, root / PREPARATION
    design_result = verify_manifest(design, "包清单.json", exact_inventory=True)
    preparation_result = verify_manifest(prep, "package_manifest.json")
    dm = load(design / "包清单.json")
    pm = load(prep / "package_manifest.json")
    require(dm.get("source_commit") == SOURCE_COMMIT and pm.get("source_commit") == SOURCE_COMMIT,
            "Historical design source commit was rewritten")
    require(dm.get("runtime_tests_executed") is False, "Design package overclaims runtime execution")
    validate_gates(dm.get("formal_gates"))
    require(pm.get("formal_G1") == "NOT_READY" and pm.get("formal_MODEL_CHECK") == "NOT_RUN"
            and pm.get("native_runtime") == "NOT_RUN", "Preparation manifest overclaims formal evidence")
    archive = contained_file(prep, "baseline/CyxiaOS-V0.30.3_设计文档包.zip")
    require(digest(archive) == BASELINE_ARCHIVE_SHA256, "Original design archive changed")
    # The immutable ZIP remains the original review object. The current package
    # is a separately traced integration revision, not a re-label of that PASS.
    integration_result = integration.verify_integration(root)
    bound = integration_result["original_archive_files_bound"]
    expected_catalogs = [
        ("contracts/inherited_199.json", "02_架构审核/继承验收目录_199项.json"),
        ("contracts/candidates_8.json", "02_架构审核/新增架构验证候选.json"),
    ]
    for pp, dd in expected_catalogs:
        require(contained_file(prep, pp).read_bytes() == contained_file(design, dd).read_bytes(),
                "Preparation/design identity catalogs diverged")
    inherited = load(prep / expected_catalogs[0][0])
    candidates = load(prep / expected_catalogs[1][0])
    validate_catalog(inherited, candidates)
    register = load(prep / "contracts/freeze_register.json")
    validate_gates(register.get("formal_gates"))
    require(len(register.get("families", [])) == 9 and
            sum(len(f.get("gaps", [])) for f in register["families"]) == 72,
            "Freeze check inventory changed without a new preparation baseline")
    require(all(g.get("status") == "OPEN" for f in register["families"] for g in f["gaps"]),
            "Preparation cannot close a freeze check item")
    parameters = load(prep / "contracts/profile_candidate.json").get("parameters", {})
    require(len(parameters) == 14 and all(p.get("value") is None and p.get("status") == "UNBOUND"
                                        for p in parameters.values()), "Deployment values require separate evidence")
    docs = [f for folder in (design, prep) for f in folder.rglob("*.md")
            if "历史原文" not in f.parts and "source_snapshot" not in f.parts
            and not f.is_relative_to(design / "04_Linux应用兼容" / "history")
            # The browser verifier pins these original bytes and their audit
            # object; historical relative links are not current navigation.
            and not f.is_relative_to(design / "05_浏览器移植" / "history")]
    return {"design": design_result, "preparation": preparation_result,
            "integration": integration_result,
            "original_archive_files_bound": bound, "identity_count": 207,
            "local_links_checked": check_links(docs, root), "formal_gates": GATES,
            "formal_MODEL_CHECK_status": "NOT_RUN", "native_runtime_status": "NOT_RUN"}


def verify_plugins(root: Path) -> dict:
    index = load(root / PLUGIN_ROOT / "index.json")
    require(isinstance(index, dict) and index.get("linux_app_compatibility") == lac.PLUGIN_BINDING,
            "Plugin index must bind the current Proposed/NOT_RUN LAC package")
    require(index.get("design_integration") == lac.DESIGN_INTEGRATION_BINDING,
            "Plugin index must bind the integrated V0.30.3 design package")
    rows = index.get("plugins") if isinstance(index, dict) else index
    require(isinstance(rows, list), "Plugin index requires a plugins array")
    require(len(rows) == len(PLUGIN_COUNTS) and {p.get("name") for p in rows} == set(PLUGIN_COUNTS),
            "The six cyx plugins are incomplete or duplicated")
    results = []
    for row in rows:
        require(set(row) == {"name", "path", "version", "skill_count"}, "Unexpected plugin index fields")
        name = row["name"]
        require(row["path"] == PLUGIN_ROOT + "/" + name, "Plugin path differs from index convention")
        require(isinstance(row["version"], str) and SEMVER.fullmatch(row["version"]) is not None,
                "Invalid plugin version")
        base = root / row["path"]
        manifest = load(contained_file(base, ".codex-plugin/plugin.json"))
        require(manifest.get("name") == name and manifest.get("version") == row["version"],
                "Plugin manifest/index identity differs: " + name)
        require(manifest.get("skills") == "./skills/", "Unexpected plugin skill root: " + name)
        skills = sorted((base / "skills").glob("*/SKILL.md"))
        require(row["skill_count"] == PLUGIN_COUNTS[name] == len(skills), "Missing/unindexed skills: " + name)
        references = 0
        all_markdown = list(base.rglob("*.md"))
        entry = contained_file(base, "skills/" + name + "/SKILL.md")
        require("references/linux-app-compatibility.md" in entry.read_text(encoding="utf-8"),
                "Plugin entry does not load its LAC design boundary: " + name)
        for skill in skills:
            validate_frontmatter(skill)
            text = skill.read_text(encoding="utf-8")
            required = "references/architecture-baseline.md"
            require(required in text, "Skill does not load its architecture baseline: " + str(skill))
            baseline = contained_file(skill.parent, required)
            baseline_text = baseline.read_text(encoding="utf-8")
            validate_baseline(baseline_text)
            require(lac.PLUGIN_BINDING["verification_plan"] in baseline_text,
                    "Skill baseline does not bind the integrated LAC design: " + str(skill))
            for relative in re.findall(r"\x60((?:references|scripts|assets)/[^\x60\s]+)\x60", text):
                contained_file(skill.parent, relative)
                references += 1
        # Detect regressions in domain checklists/templates too, not only shared baselines.
        for path in all_markdown:
            for line in path.read_text(encoding="utf-8").splitlines():
                require(not obsolete_core_policy(line),
                        "Obsolete dedicated-core policy in " + str(path) + ": " + line)
        results.append({"name": name, "version": row["version"], "skills": len(skills),
                        "skill_local_references": references,
                        "markdown_links": check_links(all_markdown, root)})
    return {"plugins": results, "plugin_count": len(results),
            "skill_count": sum(p["skills"] for p in results),
            "linux_app_compatibility": index["linux_app_compatibility"],
            "design_integration": index["design_integration"],
            "scope": "Exact file/reference checks and current-baseline wording guards, not a semantic proof of skill behavior."}


def validate_run_summary(summary: dict) -> None:
    require(summary.get("artifact_kind") == "preparation_run_not_formal_verdict", "Wrong run artifact kind")
    require(summary.get("auxiliary_execution_succeeded") is True, "Auxiliary execution did not succeed")
    require(summary.get("preparation_metadata_valid") is True, "Preparation metadata rejected")
    validate_gates(summary.get("formal_gates"))
    require(summary.get("formal_MODEL_CHECK_status") == "NOT_RUN" and
            summary.get("native_runtime_status") == "NOT_RUN", "Auxiliary run overclaims formal/native verification")
    require(summary.get("identity_count") == 207 and summary.get("models") == 6,
            "Incomplete preparation run")
    require(summary.get("validator_fixture_count") == 28 and summary.get("cli_negative_cases") == 3,
            "Incomplete validation controls")


def self_test() -> dict:
    results = []

    def case(name, action, should_reject=False):
        try:
            action()
            rejected = False
        except CheckError:
            rejected = True
        require(rejected == should_reject, "Self-test failed: " + name)
        results.append({"name": name, "expected_rejection": should_reject, "matched": True})

    good = "统一 CPU 调度，控制面可选接入；正式成员原生运行 CyxiaOS。运营与安全大脑隔离，仅建议，无最终授权。所有领域同等架构地位。G1 NOT_READY。"
    case("current_baseline", lambda: validate_baseline(good))
    case("dedicated_core_regression", lambda: validate_baseline(good + "\nAI 控制平面固定使用 1 个专用 CPU 核。"), True)
    case("english_dedicated_cpu_regression", lambda: validate_baseline(good + '\ndescription: "Use for dedicated control CPU isolation."'), True)
    case("single_core_template_regression", lambda: validate_baseline(good + "\n组件职责：单核 AI 控制面。"), True)
    case("dedicated_budget_regression", lambda: validate_baseline(good + "\n核对 AI 控制面单专核预算；不得伪造性能结论。"), True)
    case("missing_optional_attachment", lambda: validate_baseline(good.replace("控制面可选接入", "控制面必须启动")), True)
    case("g1_ready_promotion", lambda: validate_gates({**GATES, "G1": "READY"}), True)
    sample = {"inherited_ids": ["OLD-" + str(i) for i in range(171)],
              "r3_candidate_ids": ["R3-" + str(i) for i in range(28)],
              "runtime_status": "NOT_RUN", "G1": "NOT_READY"}
    candidates = {"cases": [{"id": "V303-ARCH-" + str(i), "status": "NOT_RUN", "design_status": "Proposed"}
                             for i in range(101, 109)], "runtime_status": "NOT_RUN", "status": "Proposed"}
    case("complete_identity_control", lambda: validate_catalog(sample, candidates))
    missing = copy.deepcopy(sample)
    missing["inherited_ids"].pop()
    case("missing_inherited_identity", lambda: validate_catalog(missing, candidates), True)
    duplicate = copy.deepcopy(sample)
    duplicate["inherited_ids"][0] = duplicate["inherited_ids"][1]
    case("duplicate_inherited_identity", lambda: validate_catalog(duplicate, candidates), True)
    forged = copy.deepcopy(candidates)
    forged["cases"][0]["status"] = "PASS"
    case("candidate_pass_forgery", lambda: validate_catalog(sample, forged), True)
    with tempfile.TemporaryDirectory(prefix="v0303-sync-check-") as temp:
        root = Path(temp)
        folder = root / "sample-skill"
        folder.mkdir()
        skill = folder / "SKILL.md"
        skill.write_text('---\nname: sample-skill\ndescription: "A valid control"\n---\n', encoding="utf-8")
        case("frontmatter_control", lambda: validate_frontmatter(skill))
        skill.write_text('---\nname: sample-skill\nname: sample-skill\ndescription: ok\n---\n', encoding="utf-8")
        case("duplicate_frontmatter_key", lambda: validate_frontmatter(skill), True)
        case("path_escape", lambda: contained_file(root, "../outside"), True)
        link = root / "link.md"
        link.write_text('[missing](absent.md)\n', encoding="utf-8")
        case("missing_local_link", lambda: check_links([link], root), True)
        case("navigation_directory_control", lambda: check_link_text('[skill directory](sample-skill/)\n', link, root, allow_directories=True))
        case("navigation_directory_escape", lambda: check_link_text('[outside](../)\n', link, root, allow_directories=True), True)
    return {"case_count": len(results), "all_expected_results": True, "cases": results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--run-summary", type=Path, help="Optional fresh auxiliary run summary to check after running models")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    report = {"artifact_kind": "repository_preparation_sync_check_not_formal_verdict", "checks_passed": False,
              "formal_gates": GATES, "formal_MODEL_CHECK_status": "NOT_RUN", "native_runtime_status": "NOT_RUN"}
    code = 1
    try:
        root = args.root.resolve(strict=True)
        historical = lac.design_archive.archived_root(root)
        if args.self_test:
            report["self_test"] = self_test()
            report["integration_self_test"] = integration.self_test(historical)
        report["consolidated"] = consolidated.verify(root)
        report["archive_root"] = lac.ARCHIVE_ROOT
        report["documents"] = verify_documents(historical)
        report["linux_application_compatibility"] = lac.verify_package(historical)
        report["skills"] = verify_plugins(root)
        report["navigation"] = verify_navigation(root)
        if args.run_summary:
            summary_path = args.run_summary if args.run_summary.is_absolute() else root / args.run_summary
            validate_run_summary(load(summary_path))
            report["fresh_run_summary_sha256"] = digest(summary_path)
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

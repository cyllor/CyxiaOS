#!/usr/bin/env python3
"""Reproduce preparation evidence; never approve a formal CyxiaOS gate.

Python 3.10+ standard library. Run from any directory. --output is relative to
the unpacked preparation package and must be a new/empty directory within it.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BASELINE_SHA256 = "43ffa8915acfd3c9af356a15342166fff158c6c8d30f392f5bc7cf23a6c89324"
SOURCE_COMMIT = "b06c713e544daf81187bd61d62436b00780cc599"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path: Path, value) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def canonical_digest(value) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def require(condition: bool, explanation: str) -> None:
    if not condition:
        raise ValueError(explanation)


def verify_inputs(register: dict) -> dict:
    archive = ROOT / "baseline/CyxiaOS-V0.30.3_设计文档包.zip"
    require(digest(archive) == BASELINE_SHA256, "The previously delivered baseline archive changed.")
    checked = []
    with zipfile.ZipFile(archive) as original:
        for item in register["source_documents"]:
            path = item["path"]
            content = original.read("CyxiaOS-V0.30.3/" + path)
            actual = hashlib.sha256(content).hexdigest()
            require(actual == item["sha256"], "Design source binding differs: " + path)
            checked.append({"path": path, "sha256": actual})
    snapshot = load(ROOT / "source_snapshot/source_manifest.json")
    require(snapshot["source_commit"] == SOURCE_COMMIT, "Unexpected source snapshot commit.")
    for item in snapshot["selected_files"]:
        data = (ROOT / "source_snapshot/git" / item["path"]).read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(blob == item["git_blob_sha1"], "Git blob mismatch: " + item["path"])
        require(len(data) == item["bytes"] and hashlib.sha256(data).hexdigest() == item["sha256"],
                "Source bytes mismatch: " + item["path"])
    profile = load(ROOT / "contracts/profile_candidate.json")
    require(profile["status"] == "Proposed" and profile["G1"] == "NOT_READY", "Profile status changed.")
    unbound = [key for key, row in profile["parameters"].items() if row["value"] is None]
    require(len(unbound) == 14 and len(profile["parameters"]) == 14,
            "This package only checks the explicitly unbound preparation profile; a deployment needs a separate freeze.")
    return {"baseline_archive_sha256": BASELINE_SHA256,
            "design_documents_checked": checked,
            "selected_repository_files_checked": len(snapshot["selected_files"]),
            "source_commit": SOURCE_COMMIT,
            "unbound_profile_parameters": unbound,
            "profile_sha256": digest(ROOT / "contracts/profile_candidate.json"),
            "runtime_implementation_executed": False}


def execute(argv: list[str], directory: Path, name: str) -> dict:
    completed = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=False)
    (directory / (name + ".stdout.txt")).write_text(completed.stdout, encoding="utf-8")
    (directory / (name + ".stderr.txt")).write_text(completed.stderr, encoding="utf-8")
    return {"stage": name, "argv": argv, "returncode": completed.returncode,
            "stdout_sha256": digest(directory / (name + ".stdout.txt")),
            "stderr_sha256": digest(directory / (name + ".stderr.txt"))}


def model_records(group: str, report: dict, report_path: Path, register: dict, run_id: str) -> list[dict]:
    code = ROOT / "models" / (group + "_models.py")
    require(report["script_sha256"] == digest(code), "Model result is bound to different code.")
    require(report["native_runtime_status"] == "NOT_RUN", "Model result overclaims native execution.")
    design_map = {item["path"]: item["sha256"] for item in register["source_documents"]}
    owner_files = {
        "timer_work_shutdown": "01_功能设计/F09_时钟与定时器.md",
        "durable_admit_bound_unknown": "01_功能设计/F05_文件系统与持久事务.md",
        "layered_resource_and_record_retirement": "01_功能设计/F08_设备驱动中断与IO.md",
        "optional_source_gate": "01_功能设计/F11_AI控制平面与策略闭环.md",
        "independent_brain_epochs": "01_功能设计/F13_统一安全底座与审计.md",
        "bounded_suggestion_retirement": "01_功能设计/F11_AI控制平面与策略闭环.md",
    }
    records = []
    for model in report["models"]:
        name = model["model"]
        passed = model["host_exercise_succeeded"] if group == "core" else model["all_expected_checks_met"]
        bounds = model["finite_domain"] if group == "core" else model["model_only_bounds_not_deployment_values"]
        ids = model["mapped_test_ids"] if group == "core" else model["associated_existing_test_ids"]
        profile = {"id": "finite-design-" + name, "kind": "ABSTRACT_MODEL_BOUND",
                   "bounds": bounds, "parameters_encoded_in_model_script": True,
                   "deployment_profile": False}
        profile["sha256"] = canonical_digest(profile)
        owner = owner_files[name]
        records.append({
            "record_id": "HOST-" + name, "run_id": run_id, "test_ids": ids,
            "evidence_kind": "HOST_ABSTRACT_MODEL", "result": "PASS" if passed else "FAIL",
            "formal_verdict": "NOT_RUN", "proof_class": None, "contract_frozen": False,
            "source_commit": SOURCE_COMMIT,
            "reason": "实际运行有限抽象设计模型及故意错误变异；未执行内核源码。",
            "claim_scope": "模型 " + name + " 的有限原子交错、边不变量与所列覆盖。参数与同文件辅助判定器均编码在脚本内；不是正式独立 Judge。V303-ARCH-108 的关联仅是抽象拒绝策略，不覆盖真实隔离或共同代码故障。",
            "checker_path": str(code.relative_to(ROOT)), "checker_sha256": digest(code),
            "input_path": str(code.relative_to(ROOT)), "input_sha256": digest(code),
            "input_description": "The actual transition system, invariants and finite input domain are encoded in this script.",
            "design_ref": {"path": owner, "sha256": design_map[owner]},
            "profile": profile,
            "artifacts": [{"path": str(report_path.relative_to(ROOT)), "sha256": digest(report_path)}],
        })
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="results/reproduced")
    args = parser.parse_args()
    out = Path(args.output)
    if not out.is_absolute():
        out = ROOT / out
    out = out.resolve()
    try:
        out.relative_to(ROOT)
        require(out != ROOT, "Output must be a separate subdirectory.")
        require(not out.exists() or not any(out.iterdir()), "Output directory is not empty; choose another run directory.")
    except (ValueError, OSError) as exc:
        print("Preparation run rejected: " + str(exc), file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    run_id = "V303-preparation-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    journal = []
    try:
        register = load(ROOT / "contracts/freeze_register.json")
        inputs = verify_inputs(register)
        save(out / "input_verification.json", inputs)
        reports = {}
        for group in ("core", "security"):
            target = out / (group + "_model_results.json")
            argv = [sys.executable, "-B", str(ROOT / "models" / (group + "_models.py")), "--output", str(target)]
            journal.append(execute(argv, out, group))
            require(journal[-1]["returncode"] == 0, group + " model exploration did not complete successfully; see raw result/log.")
            reports[group] = load(target)
        records = load(ROOT / "contracts/records.json")
        for group in ("core", "security"):
            records["records"].extend(model_records(group, reports[group], out / (group + "_model_results.json"), register, run_id))
        save(out / "preparation_records.json", records)
        argv = [sys.executable, "-B", str(ROOT / "tools/validate_preparation.py"),
                "--register", str(ROOT / "contracts/freeze_register.json"),
                "--inventory", str(ROOT / "contracts/inherited_199.json"),
                "--candidates", str(ROOT / "contracts/candidates_8.json"),
                "--records", str(out / "preparation_records.json"),
                "--evidence-root", str(ROOT), "--self-test", str(ROOT / "contracts/fixtures.json"),
                "--output", str(out / "preparation_validation.json")]
        journal.append(execute(argv, out, "preparation_validator"))
        require(journal[-1]["returncode"] == 0, "Preparation validation rejected inputs; see report.")
        validation = load(out / "preparation_validation.json")
        require(validation["structure_valid"] is True and validation["gate"] == "NOT_READY", "Unexpected validator gate semantics.")
        argv = [sys.executable, "-B", str(ROOT / "tools/check_cli_fail_closed.py"),
                "--inputs-dir", str(ROOT / "contracts"),
                "--validator", str(ROOT / "tools/validate_preparation.py"),
                "--output", str(out / "cli_negative_results.json")]
        journal.append(execute(argv, out, "cli_negative_checks"))
        require(journal[-1]["returncode"] == 0, "Validator CLI did not reject a deliberate bad input.")
        cli_checks = load(out / "cli_negative_results.json")
        require(cli_checks["all_expected_nonzero_exits_observed"] is True, "CLI failure evidence is incomplete.")
        core = reports["core"]["models"]
        security = reports["security"]["models"]
        states = sum(m["baseline"]["reachable_states"] for m in core) + sum(m["baseline"]["reachable_states_discovered"] for m in security)
        edges = sum(m["baseline"]["examined_edges"] for m in core) + sum(m["baseline"]["transitions_checked"] for m in security)
        mutants = sum(len(m["negative_controls"]) for m in core) + sum(len(m["guard_mutations"]) for m in security)
        summary = {"artifact_kind": "preparation_run_not_formal_verdict", "run_id": run_id,
                   "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
                   "python_version": platform.python_version(), "runner_sha256": digest(Path(__file__)),
                   "auxiliary_execution_succeeded": True, "models": len(core) + len(security),
                   "finite_reachable_states": states, "finite_edges_checked": edges,
                   "deliberate_mutations_detected": mutants,
                   "preparation_metadata_valid": validation["structure_valid"],
                   "validator_fixture_count": validation["validator_selftest"]["case_count"],
                   "cli_negative_cases": cli_checks["case_count"],
                   "identity_count": validation["identity_count"],
                   "open_freeze_check_items": validation["open_freeze_gap_count"],
                   "unbound_deployment_parameters": len(inputs["unbound_profile_parameters"]),
                   "formal_MODEL_CHECK_status": "NOT_RUN", "native_runtime_status": "NOT_RUN",
                   "formal_gates": register["formal_gates"], "commands": journal,
                   "notes": ["State/edge counts describe six reduced models, not system performance or proof at arbitrary scale.",
                             "The 72 open entries are nine interface families times eight check dimensions, not 72 distinct defects.",
                             "Model and property checker share a file; formal independent-oracle and native evidence remain open."]}
        save(out / "run_summary.json", summary)
        print(json.dumps({k: summary[k] for k in ("auxiliary_execution_succeeded", "models", "finite_reachable_states", "finite_edges_checked", "deliberate_mutations_detected", "validator_fixture_count", "identity_count", "open_freeze_check_items", "native_runtime_status")}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        save(out / "run_summary.json", {"auxiliary_execution_succeeded": False, "error": str(exc),
             "commands": journal, "formal_gates_unchanged": True, "native_runtime_status": "NOT_RUN"})
        print("Preparation run failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

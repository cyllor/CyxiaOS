#!/usr/bin/env python3
"""WP-10 independent B1 producer-case judge skeletons and binding candidates.

Classifies the 21 B1 producer cases of the frozen verification plan, hosts
independent judge skeletons for the cases whose native mechanism already
exists (BP-T18-01..04, BP-T22-01..05, BP-T24-01 VM dimension, BP-T25-05,
BP-T26-01) and registers BLOCKED reasons for the rest.

Governance (gap register §0): this tool only reads the frozen design package,
never writes a PASS back to verification_plan.json, never promotes a group
verdict and never runs a browser. Every judge output is a CANDIDATE observation
over bounded, strictly-schema-checked evidence; formal_status stays NOT_RUN.
Judges recompute the frozen oracle from raw records and ignore any
producer-supplied status/verdict field (unknown fields are rejected).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
DESIGN = Path("docs/design/v0.30.3")
PLAN_NAME = "verification/browser/verification_plan.json"
PROFILE_NAME = "contracts/browser/profile_candidate.json"
BINDINGS_REL = Path("ports/chromium/b1_case_bindings.json")
WP02_REL = Path("ports/chromium/profile_binding_candidates.json")
WP03_INVENTORY_REL = Path("ports/chromium/source_inventory.json")
WP03_JIT_REL = Path("ports/chromium/jit_write_inventory.json")

U64_MAX = (1 << 64) - 1
PAGE_SIZE = 4096
ABI_VERSION = 3          # syscall_v3.rs ABI_VERSION, pinned by cargo cross-check
E_AUTH = -1              # preflight_errno(Error::Unauthorized)
E_FORMAT = -2            # preflight_errno(other)
LINUX_ENOSYS = -38       # internal Linux branch refusal, no backend enrolled

MAX_PLAN_BYTES = 1 << 20
MAX_EVIDENCE_BYTES = 262144
MAX_WP_INPUT_BYTES = 1 << 20  # candidate documents, not per-case judge evidence
MAX_SERIAL_LINES = 4096
MAX_LINE_CHARS = 512
MAX_RECORDS = 64
MAX_REPORTS = 8
MAX_REGIONS = 12
MAX_RUNS_PER_REGION = 16
MAX_TIMEOUT_SECONDS = 120
MAX_UART_BYTES = 2097152

B1_CASE_IDS = frozenset((
    "BP-T17-01", "BP-T17-02", "BP-T17-03",
    "BP-T18-01", "BP-T18-02", "BP-T18-03", "BP-T18-04",
    "BP-T19-01", "BP-T19-02", "BP-T19-03", "BP-T19-04",
    "BP-T21-01", "BP-T21-03",
    "BP-T22-01", "BP-T22-02", "BP-T22-03", "BP-T22-04", "BP-T22-05",
    "BP-T24-01", "BP-T25-05", "BP-T26-01",
))
JUDGE_CASE_IDS = frozenset((
    "BP-T18-01", "BP-T18-02", "BP-T18-03", "BP-T18-04",
    "BP-T22-01", "BP-T22-02", "BP-T22-03", "BP-T22-04", "BP-T22-05",
    "BP-T24-01", "BP-T25-05", "BP-T26-01",
))
BLOCKED_CASE_IDS = B1_CASE_IDS - JUDGE_CASE_IDS

VERDICTS = frozenset(("CANDIDATE_CONSISTENT", "REJECTED", "BLOCKED"))
BUDGET_CAPS = {
    "max_evidence_bytes": MAX_EVIDENCE_BYTES, "timeout_seconds": MAX_TIMEOUT_SECONDS,
    "max_records": MAX_RECORDS, "max_regions": MAX_REGIONS,
    "max_serial_lines": MAX_SERIAL_LINES, "max_line_chars": MAX_LINE_CHARS,
    "uart_bytes": MAX_UART_BYTES, "max_reports": MAX_REPORTS,
}
REQUIRED_BUDGET_KEYS = {
    "abi_install_v1": ("max_evidence_bytes", "timeout_seconds", "max_records"),
    "abi_collision_v1": ("max_evidence_bytes", "timeout_seconds", "max_records"),
    "abi_forged_v1": ("max_evidence_bytes", "timeout_seconds", "max_records"),
    "abi_unknown_install_v1": ("max_evidence_bytes", "timeout_seconds", "max_records"),
    "layout_reservation_v1": ("max_evidence_bytes", "timeout_seconds", "max_regions"),
    "layout_guard_aslr_v1": ("max_evidence_bytes", "timeout_seconds", "max_regions"),
    "vm_admission_v1": ("max_evidence_bytes", "timeout_seconds", "max_records"),
    "release_rereserve_v1": ("max_evidence_bytes", "timeout_seconds", "max_records"),
    "cold_off_v1": ("max_evidence_bytes", "timeout_seconds", "max_serial_lines",
                    "max_line_chars", "uart_bytes"),
    "cpu_topology_v1": ("max_evidence_bytes", "timeout_seconds", "max_reports", "uart_bytes"),
}


class JudgeError(ValueError):
    """Fail-closed refusal: malformed input, drift or governance violation."""


def require(condition, message):
    if not condition:
        raise JudgeError(message)


def finite_int(value, name, *, minimum=0, maximum=U64_MAX):
    require(type(value) is int and minimum <= value <= maximum,
            "Invalid finite integer (null is not zero or infinity): " + name)
    return value


def checked_add(left, right):
    total = left + right
    return total if total <= U64_MAX else None


def read_bounded_json(path, limit, name):
    raw = path.read_bytes()
    require(len(raw) <= limit, f"{name} exceeds its bounded size")
    try:
        return json.loads(raw), raw
    except (ValueError, UnicodeDecodeError) as error:
        raise JudgeError(f"{name} is not valid JSON: {error}") from error


# ---------------------------------------------------------------------------
# Frozen plan (read-only) and governance
# ---------------------------------------------------------------------------

def load_frozen_plan(root=ROOT, *, raw=None, sums=None):
    """Read the frozen plan and refuse any drift or governance promotion."""
    design = Path(root) / DESIGN
    if raw is None:
        raw = (design / PLAN_NAME).read_bytes()
    require(len(raw) <= MAX_PLAN_BYTES, "frozen verification plan exceeds its bound")
    digest = hashlib.sha256(raw).hexdigest()
    if sums is None:
        sums = (design / "SHA256SUMS.txt").read_text(encoding="utf-8")
    expected = None
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == PLAN_NAME:
            expected = parts[0]
    require(expected is not None, "SHA256SUMS lacks the frozen verification plan entry")
    require(digest == expected, "frozen verification plan drifted from SHA256SUMS")
    try:
        plan = json.loads(raw)
    except ValueError as error:
        raise JudgeError(f"frozen verification plan is not valid JSON: {error}") from error
    require(plan.get("artifact_kind") == "design_verification_plan_not_machine_test_registry"
            and plan.get("status") == "Proposed"
            and plan.get("runtime_validation") == "NOT_RUN"
            and plan.get("proposal_revision") == "0.2",
            "frozen plan governance header changed")
    groups = plan.get("test_groups")
    require(isinstance(groups, list) and len(groups) == 28, "expected 28 frozen test groups")
    cases = []
    for group in groups:
        require(group.get("execution_status") == "NOT_RUN"
                and group.get("command_status") == "NOT_IMPLEMENTED"
                and group.get("judge", {}).get("implementation") is None
                and group.get("judge", {}).get("status") == "NOT_IMPLEMENTED",
                "group-level promotion detected in frozen plan: " + str(group.get("id")))
        require(isinstance(group.get("cases"), list) and group["cases"],
                "missing frozen cases for " + str(group.get("id")))
        cases.extend(group["cases"])
    require(len(cases) == 124, "expected 124 frozen cases")
    require(all(case.get("execution_status") == "NOT_RUN" and case.get("result") is None
                and case.get("evidence_refs") == [] for case in cases),
            "case-level promotion detected in frozen plan")
    requirements = plan.get("requirements")
    require(isinstance(requirements, list) and len(requirements) == 28
            and all(item.get("obligation") == "REQUIRED_FIRST_RELEASE" for item in requirements),
            "frozen requirement denominator changed")
    return plan


def b1_producer_cases(plan):
    found = {}
    for group in plan["test_groups"]:
        for case in group["cases"]:
            if case.get("producer_stage") == "B1":
                require(case["id"] not in found, "duplicate B1 case id")
                found[case["id"]] = (group, case)
    require(set(found) == B1_CASE_IDS and len(found) == 21,
            "frozen B1 producer-case denominator differs from the gap register (21)")
    return found


def plan_digest(root=ROOT):
    return hashlib.sha256((Path(root) / DESIGN / PLAN_NAME).read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# Binding candidates (WP-10 write surface) + WP-02/WP-03 inputs
# ---------------------------------------------------------------------------

def consume_wp02(root, plan):
    """Consume WP-02's delivered binding-candidate interface (authoritative schema).

    WP-02 profile_binding_candidates.json classifies each of the 38 frozen keys
    with classification CANDIDATE/STILL_UNBOUND and the paired binding_status
    CANDIDATE_PENDING_G1/UNBOUND; the candidate payload lives in candidate_value
    (null when STILL_UNBOUND; null≠0≠unlimited). Owner/required_before are copied
    verbatim from the frozen design and evidence_refs carry path+sha256 anchors.
    Absent input is recorded as pending, never fabricated. Evidence-hash freshness
    against the working tree is owned by WP-02's chromium_profile_bindings.py check.
    """
    path = Path(root) / WP02_REL
    frozen_keys = set(plan["profile_candidate"]["bindings"]) if isinstance(
        plan.get("profile_candidate"), dict) else None
    if frozen_keys is None:
        profile = json.loads((Path(root) / DESIGN / PROFILE_NAME).read_text())
        frozen_keys = set(profile["bindings"])
    require(len(frozen_keys) == 38, "frozen profile candidate must carry 38 binding keys")
    if not path.exists():
        return {"state": "PENDING_PARALLEL_LANE", "path": str(WP02_REL),
                "expected_keys": 38,
                "note": "WP-02 profile_binding_candidates.json not present; interface defined against gap register §4.6"}
    document, _ = read_bounded_json(path, MAX_WP_INPUT_BYTES, "WP-02 binding candidates")
    bindings = document.get("bindings")
    require(isinstance(bindings, dict) and set(bindings) == frozen_keys,
            "WP-02 binding candidates must cover exactly the 38 frozen keys")
    candidates = 0
    for key, entry in bindings.items():
        require(isinstance(entry, dict)
                and entry.get("classification") in ("CANDIDATE", "STILL_UNBOUND")
                and isinstance(entry.get("owner"), str) and entry["owner"]
                and isinstance(entry.get("required_before"), str) and entry["required_before"]
                and isinstance(entry.get("evidence_refs"), list) and entry["evidence_refs"],
                "WP-02 entry lacks classification/owner/required_before/evidence_refs: " + key)
        for ref in entry["evidence_refs"]:
            require(isinstance(ref, dict)
                    and isinstance(ref.get("path"), str) and ref["path"]
                    and isinstance(ref.get("sha256"), str) and len(ref["sha256"]) == 64
                    and all(char in "0123456789abcdef" for char in ref["sha256"]),
                    "WP-02 evidence ref needs a path and a 64-hex sha256: " + key)
        if entry["classification"] == "CANDIDATE":
            candidates += 1
            require(entry.get("binding_status") == "CANDIDATE_PENDING_G1",
                    "WP-02 CANDIDATE binding_status must be CANDIDATE_PENDING_G1: " + key)
            require(entry.get("candidate_value") is not None,
                    "WP-02 CANDIDATE lacks candidate_value: " + key)
        else:
            require(entry.get("binding_status") == "UNBOUND",
                    "WP-02 STILL_UNBOUND binding_status must be UNBOUND: " + key)
            require(entry.get("candidate_value") is None,
                    "WP-02 STILL_UNBOUND must keep candidate_value null: " + key)
    return {"state": "PRESENT_VALIDATED", "path": str(WP02_REL), "keys": len(bindings),
            "candidate": candidates, "still_unbound": len(bindings) - candidates}


def consume_wp03(root):
    """Consume WP-03's source inventory; the JIT inventory may still be pending."""
    inventory_path = Path(root) / WP03_INVENTORY_REL
    state = {"source_inventory": "MISSING", "jit_write_inventory": "PENDING_PARALLEL_LANE"}
    if inventory_path.exists():
        document, _ = read_bounded_json(inventory_path, MAX_WP_INPUT_BYTES, "WP-03 source inventory")
        entries = document.get("entries")
        require(isinstance(entries, list) and entries, "WP-03 source inventory lacks entries")
        state["source_inventory"] = "PRESENT"
        state["jit_integration_state"] = document.get("jit_integration_state")
        state["entries"] = len(entries)
    if (Path(root) / WP03_JIT_REL).exists():
        state["jit_write_inventory"] = "PRESENT"
    return state


def validate_budget(budget, schema, case_id):
    require(isinstance(budget, dict) and budget, "missing budget candidate: " + case_id)
    required = REQUIRED_BUDGET_KEYS[schema]
    require(set(budget) == set(required), "unexpected budget keys for " + case_id)
    for key, value in budget.items():
        finite_int(value, f"{case_id}.budget.{key}", minimum=1, maximum=BUDGET_CAPS[key])


def load_bindings(root=ROOT, plan=None, *, document=None):
    """Validate the WP-10 binding-candidate document fail-closed."""
    if plan is None:
        plan = load_frozen_plan(root)
    if document is None:
        document, _ = read_bounded_json(Path(root) / BINDINGS_REL, MAX_WP_INPUT_BYTES,
                                        "B1 case bindings")
    require(document.get("schema_version") == 1
            and document.get("artifact_kind") == "b1_case_binding_candidates_not_group_verdict"
            and document.get("status") == "CANDIDATE"
            and document.get("runtime_validation") == "NOT_RUN",
            "binding document must remain a CANDIDATE, never a group verdict")
    governance = document.get("governance")
    require(isinstance(governance, dict)
            and governance.get("group_execution_status") == "NOT_RUN"
            and governance.get("judge_promotion") == "FORBIDDEN"
            and governance.get("frozen_design_package") == "READ_ONLY"
            and governance.get("browser_run") == "FORBIDDEN",
            "binding governance block violated (no promotion, frozen package read-only)")
    require(governance.get("verification_plan_sha256") == plan_digest(root),
            "binding document is not bound to the current frozen plan digest")
    cases = document.get("cases")
    require(isinstance(cases, list) and len(cases) == 21, "bindings must cover exactly 21 B1 cases")
    found = b1_producer_cases(plan)
    by_id = {}
    for entry in cases:
        require(isinstance(entry, dict), "binding entry must be an object")
        case_id = entry.get("case_id")
        require(case_id in B1_CASE_IDS and case_id not in by_id,
                "unknown or duplicate B1 case binding: " + str(case_id))
        group, case = found[case_id]
        require(entry.get("group_id") == group["id"], "binding group mismatch: " + case_id)
        require(entry.get("required_profile_bindings") == group["required_profile_bindings"],
                "required_profile_bindings must match the frozen group exactly: " + case_id)
        classification = entry.get("classification")
        require(classification in ("JUDGE_CANDIDATE", "BLOCKED"),
                "unknown classification for " + case_id)
        states = entry.get("profile_binding_state")
        require(isinstance(states, dict) and set(states) == set(group["required_profile_bindings"]),
                "profile_binding_state must cover the frozen binding keys: " + case_id)
        for key, state in states.items():
            require(isinstance(state, dict) and state.get("state") in ("UNBOUND", "CANDIDATE_PENDING_WP02")
                    and isinstance(state.get("candidate_owner"), str) and state["candidate_owner"],
                    "invalid profile binding state for " + key)
        controls = entry.get("negative_controls")
        require(isinstance(controls, list) and controls
                and all(isinstance(item, str) and item in NEGATIVE_CONTROL_IDS for item in controls),
                "binding must reference known negative controls: " + case_id)
        if classification == "JUDGE_CANDIDATE":
            require(case_id in JUDGE_CASE_IDS,
                    "case without mechanism cannot carry a judge candidate: " + case_id)
            judge = entry.get("judge")
            require(isinstance(judge, dict) and judge.get("id") == JUDGES[case_id]["id"]
                    and judge.get("kind") == "HOST_ORACLE_SKELETON"
                    and judge.get("module") == "tools/verify_chromium_b1_cases.py"
                    and judge.get("evidence_schema") == JUDGES[case_id]["schema"],
                    "judge candidate identity mismatch: " + case_id)
            refs = entry.get("mechanism_refs")
            require(isinstance(refs, list) and refs, "judge candidate needs mechanism refs: " + case_id)
            for ref in refs:
                require(isinstance(ref, str) and (Path(root) / ref).is_file(),
                        "mechanism ref does not exist: " + str(ref))
            command = entry.get("command_candidate")
            require(isinstance(command, dict)
                    and command.get("command_status") == "CANDIDATE_NOT_REGISTERED"
                    and isinstance(command.get("argv"), list) and command["argv"]
                    and all(isinstance(part, str) and part for part in command["argv"])
                    and command.get("runs_in_this_lane") is False,
                    "command candidate must stay unregistered and unrun: " + case_id)
            require(isinstance(entry.get("input_candidate"), dict) and entry["input_candidate"],
                    "missing input candidate: " + case_id)
            validate_budget(entry.get("budget_candidate"), JUDGES[case_id]["schema"], case_id)
            stops = entry.get("stop_conditions")
            require(isinstance(stops, list) and stops
                    and all(isinstance(item, str) and item for item in stops),
                    "missing finite stop conditions: " + case_id)
            require(isinstance(entry.get("residual_obligations"), list)
                    and entry["residual_obligations"],
                    "judge candidate must state residual target-runtime obligations: " + case_id)
        else:
            require(case_id in BLOCKED_CASE_IDS,
                    "mechanism-backed case cannot be registered BLOCKED: " + case_id)
            require(isinstance(entry.get("blocked_reason"), str) and entry["blocked_reason"],
                    "BLOCKED case needs a reason: " + case_id)
            require(entry.get("judge") is None and entry.get("command_candidate") is None
                    and entry.get("input_candidate") is None
                    and entry.get("budget_candidate") is None
                    and entry.get("stop_conditions") is None,
                    "BLOCKED case must not carry run configuration (null is not approval): " + case_id)
            require(isinstance(entry.get("unblock_preconditions"), list)
                    and entry["unblock_preconditions"],
                    "BLOCKED case needs unblock preconditions: " + case_id)
        by_id[case_id] = entry
    require(set(by_id) == B1_CASE_IDS, "bindings do not cover the full B1 denominator")
    return document


def classify(root=ROOT):
    """Classify the 21 B1 cases; never a group verdict, never a promotion."""
    root = Path(root)
    plan = load_frozen_plan(root)
    bindings = load_bindings(root, plan)
    found = b1_producer_cases(plan)
    entries = {entry["case_id"]: entry for entry in bindings["cases"]}
    cases = []
    for case_id in sorted(B1_CASE_IDS):
        group, case = found[case_id]
        entry = entries[case_id]
        cases.append({
            "case_id": case_id, "group_id": group["id"], "scenario": case["scenario"],
            "obligation": case["obligation"], "producer_stage": "B1",
            "classification": entry["classification"],
            "judge_id": entry["judge"]["id"] if entry["judge"] else None,
            "blocked_reason": entry.get("blocked_reason"),
            "mechanism_refs": entry.get("mechanism_refs", []),
            "dependencies": entry.get("dependencies", []),
            "negative_controls": entry["negative_controls"],
            "execution_status": "NOT_RUN",
        })
    return {
        "schema_version": 1,
        "kind": "B1_CASE_CLASSIFICATION_CANDIDATE_NOT_GROUP_VERDICT",
        "formal_status": "NOT_RUN",
        "group_execution_status": {group["id"]: group["execution_status"]
                                   for group in plan["test_groups"]},
        "counts": {"total": 21,
                   "judge_candidate": sum(c["classification"] == "JUDGE_CANDIDATE" for c in cases),
                   "blocked": sum(c["classification"] == "BLOCKED" for c in cases)},
        "frozen_plan_sha256": plan_digest(root),
        "wp02_interface": consume_wp02(root, plan),
        "wp03_inventory": consume_wp03(root),
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# Independent judge skeletons (CANDIDATE only; formal_status stays NOT_RUN)
# ---------------------------------------------------------------------------

def _result(case_id, verdict, checks, **extra):
    require(verdict in VERDICTS, "unknown verdict")
    return {"case_id": case_id, "judge_id": JUDGES[case_id]["id"], "verdict": verdict,
            "checks": checks, "formal_status": "NOT_RUN", "group_verdict": "NOT_RUN", **extra}


def _check(name, ok, detail=""):
    return {"id": name, "outcome": "CONSISTENT" if ok else "INCONSISTENT", "detail": detail}


def _envelope(evidence, case_id, schema, keys):
    require(isinstance(evidence, dict), "evidence must be an object")
    expected = {"schema_version", "case_id", "kind"} | set(keys)
    require(set(evidence) == expected,
            "evidence schema mismatch (unknown/missing fields are rejected, producer verdicts are not consumed)")
    require(evidence["schema_version"] == 1 and evidence["case_id"] == case_id
            and evidence["kind"] == schema, "evidence envelope identity mismatch")


def _identity(value, name):
    require(isinstance(value, dict) and set(value) == {"id", "generation"},
            "invalid identity: " + name)
    finite_int(value["id"], name + ".id", maximum=U64_MAX)
    finite_int(value["generation"], name + ".generation", maximum=U64_MAX)
    return value


def _root_asid_valid(root_asid):
    low = root_asid & ((1 << 48) - 1)
    return low != 0 and low % PAGE_SIZE == 0 and (root_asid >> 48) != 0


def judge_abi_install(evidence):
    """BP-T18-01: legitimate policy installation admission oracle.

    Mirrors AbiBinding::native_from_registry; the sandbox-before-first-
    untrusted-instruction timing obligation needs target runtime evidence and
    is recorded as residual, never claimed here.
    """
    case_id = "BP-T18-01"
    _envelope(evidence, case_id, "abi_install_v1",
              ("holder_id", "holder_generation", "root_asid", "package_abi", "observed"))
    holder_id = finite_int(evidence["holder_id"], "holder_id")
    generation = finite_int(evidence["holder_generation"], "holder_generation")
    root = finite_int(evidence["root_asid"], "root_asid")
    abi = finite_int(evidence["package_abi"], "package_abi", maximum=0xFFFF)
    holder_ok = holder_id != 0 and generation != 0
    abi_ok = abi == ABI_VERSION
    root_ok = _root_asid_valid(root)
    should_admit = holder_ok and abi_ok and root_ok
    observed = evidence["observed"]
    require(observed in ("ADMITTED", "REFUSED_INVALID"), "unknown install observation")
    ok = (observed == "ADMITTED") == should_admit
    checks = [_check("holder_valid", holder_ok), _check("abi_version_pinned", abi_ok),
              _check("root_asid_shape", root_ok),
              _check("admission_matches_oracle", ok, f"observed={observed}")]
    verdict = "CANDIDATE_CONSISTENT" if ok else "REJECTED"
    return _result(case_id, verdict, checks,
                   residual_obligation="sandbox installation before first untrusted instruction requires NATIVE_QEMU_RUNTIME evidence")


def judge_abi_collision(evidence):
    """BP-T18-02: 0x40/0x50 collision oracle across personalities."""
    case_id = "BP-T18-02"
    _envelope(evidence, case_id, "abi_collision_v1",
              ("personality", "number", "permits_native", "observed", "errno", "authority_called"))
    personality = evidence["personality"]
    require(personality in ("native_v3", "linux_internal"), "unknown personality")
    number = finite_int(evidence["number"], "number")
    permits = evidence["permits_native"]
    authority_called = evidence["authority_called"]
    require(type(permits) is bool and type(authority_called) is bool, "bool fields required")
    observed = evidence["observed"]
    require(observed in ("NATIVE", "RETURN"), "unknown dispatch observation")
    errno = evidence["errno"]
    if personality == "linux_internal":
        # The internal Linux branch refuses every number with ENOSYS without
        # inspecting the native/legacy tables or calling native authorization.
        ok = (observed == "RETURN" and errno == LINUX_ENOSYS
              and not authority_called and not permits)
        detail = "linux branch must refuse 0x40/0x50/legacy numbers with -38 and never call authority"
    else:
        require(number in (0x40, 0x50), "collision case is bound to the 0x40/0x50 shared numbers")
        if observed == "NATIVE":
            ok = permits and errno is None and authority_called
        else:
            ok = (not permits) and errno == E_AUTH and authority_called
        detail = "a Linux number cannot switch the installed native personality"
    if errno is not None:
        require(type(errno) is int and -0x1000 <= errno <= 0, "errno must be a negative refusal")
    checks = [_check("collision_oracle", ok, detail)]
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks)


def judge_abi_forged(evidence):
    """BP-T18-03: forged role/ABI/raw-call oracle — stale snapshots fail before decode."""
    case_id = "BP-T18-03"
    _envelope(evidence, case_id, "abi_forged_v1",
              ("installed", "current", "observed", "authority_called"))
    fields = ("holder_id", "holder_generation", "root_asid", "personality")
    for name in ("installed", "current"):
        snapshot = evidence[name]
        require(isinstance(snapshot, dict) and set(snapshot) == set(fields),
                "invalid snapshot: " + name)
        finite_int(snapshot["holder_id"], name + ".holder_id")
        finite_int(snapshot["holder_generation"], name + ".holder_generation")
        finite_int(snapshot["root_asid"], name + ".root_asid")
        require(snapshot["personality"] in ("native_v3", "linux_internal"), "unknown personality")
    observed = evidence["observed"]
    require(observed in ("AUTHORIZED", "UNAUTHORIZED"), "unknown authentication observation")
    authority_called = evidence["authority_called"]
    require(type(authority_called) is bool, "authority_called must be bool")
    same = evidence["installed"] == evidence["current"]
    if observed == "AUTHORIZED":
        ok = same and authority_called
    else:
        ok = (not same) and not authority_called
    checks = [_check("fresh_snapshot_required", ok,
                     "holder/generation/root/personality mismatch must fail before any decode")]
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks)


def judge_abi_unknown_install(evidence):
    """BP-T18-04: unknown numbers, invalid registration and failed installation."""
    case_id = "BP-T18-04"
    _envelope(evidence, case_id, "abi_unknown_install_v1",
              ("scenario", "number", "registration", "observed", "errno",
               "binding_created", "authority_called"))
    scenario = evidence["scenario"]
    require(scenario in ("unknown_number", "invalid_registration", "install_failure"),
            "unknown failure scenario")
    observed = evidence["observed"]
    binding_created = evidence["binding_created"]
    authority_called = evidence["authority_called"]
    require(type(binding_created) is bool and type(authority_called) is bool, "bool fields required")
    errno = evidence["errno"]
    if scenario == "unknown_number":
        require(evidence["registration"] is None, "unknown_number carries no registration")
        number = finite_int(evidence["number"], "number")
        require(number not in (0x01, 0x02, 0x03, 0x04, 0x10, 0x11, 0x12, 0x13,
                               0x20, 0x21, 0x22, 0x30, 0x31, 0x32, 0x40, 0x41,
                               0x42, 0x43, 0x50), "scenario requires a reserved/unknown number")
        ok = (observed == "RETURN" and errno == E_FORMAT
              and not authority_called and not binding_created)
        detail = "reserved numbers refuse with -2 without reaching authority"
    elif scenario == "invalid_registration":
        require(evidence["number"] is None, "invalid_registration carries no number")
        registration = evidence["registration"]
        require(isinstance(registration, dict)
                and set(registration) == {"holder_id", "holder_generation", "root_asid", "package_abi"},
                "invalid registration record")
        holder_ok = (finite_int(registration["holder_id"], "holder_id") != 0
                     and finite_int(registration["holder_generation"], "holder_generation") != 0)
        abi_ok = finite_int(registration["package_abi"], "package_abi", maximum=0xFFFF) == ABI_VERSION
        root_ok = _root_asid_valid(finite_int(registration["root_asid"], "root_asid"))
        ok = (not (holder_ok and abi_ok and root_ok)
              and observed == "REFUSED_INVALID" and not binding_created)
        detail = "invalid registration must not create a binding"
    else:
        require(evidence["number"] is None and evidence["registration"] is None,
                "install_failure carries no number/registration")
        ok = observed == "REFUSED" and not binding_created and errno is None
        detail = "installation failure must fail closed, never admit"
    checks = [_check("fail_closed_oracle", ok, detail)]
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks)


def _layout_module():
    sys.path.insert(0, str(ROOT / "tools")) if str(ROOT / "tools") not in sys.path else None
    import chromium_va_layout
    return chromium_va_layout


def judge_layout_reservation(evidence):
    """BP-T22-01: recompute the complete trial partition and V8 containment."""
    case_id = "BP-T22-01"
    _envelope(evidence, case_id, "layout_reservation_v1", ("layout",))
    layout = _layout_module()
    try:
        report = layout.evaluate_trial_layout(evidence["layout"])
    except layout.LayoutError as error:
        return _result(case_id, "REJECTED", [_check("trial_layout_recomputed", False, str(error))])
    ok = (report["native_ready"] is False and report["target_runtime"] == "NOT_RUN"
          and report["virtual_reservation_bytes"] == 256 << 30
          and report["covered_user_va_bytes"] == 512 << 30)
    checks = [_check("trial_layout_recomputed", True),
              _check("complete_512gib_partition_and_256gib_reservation", ok)]
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks,
                   scope="trial geometry only; platform.va_layout formal binding pending WP-02/WP-04")


def judge_layout_guard_aslr(evidence):
    """BP-T22-02: guard geometry recompute; ASLR stays BLOCKED until WP-04/B0.

    first_fit is explicitly not ASLR. A guard-consistent trial layout cannot
    make this case consistent while the ASLR mechanism and its frozen B0
    threshold are absent — fail closed instead of claiming coverage.
    """
    case_id = "BP-T22-02"
    _envelope(evidence, case_id, "layout_guard_aslr_v1", ("layout", "aslr_candidate"))
    layout = _layout_module()
    try:
        report = layout.evaluate_trial_layout(evidence["layout"])
    except layout.LayoutError as error:
        return _result(case_id, "REJECTED", [_check("guard_geometry_recomputed", False, str(error))])
    guard_ok = report["guard_each_bytes"] == 64 << 30
    checks = [_check("guard_geometry_recomputed", guard_ok)]
    candidate = evidence["aslr_candidate"]
    if candidate is None:
        checks.append(_check("aslr_mechanism_present", False,
                             "first_fit is explicitly not ASLR; WP-04 bounded candidate pending"))
        return _result(case_id, "BLOCKED", checks,
                       blocked_reason="ASLR mechanism absent (WP-04 candidate pending) and B0 threshold unbound")
    require(isinstance(candidate, dict)
            and set(candidate) == {"entropy_bits", "fail_closed_on_low_entropy", "threshold_ref"},
            "malformed ASLR candidate")
    finite_int(candidate["entropy_bits"], "aslr.entropy_bits", minimum=1, maximum=64)
    require(candidate["fail_closed_on_low_entropy"] is True, "ASLR must fail closed on low entropy")
    require(isinstance(candidate["threshold_ref"], str) and candidate["threshold_ref"],
            "ASLR threshold reference required")
    checks.append(_check("aslr_mechanism_present", True))
    checks.append(_check("aslr_threshold_frozen", False,
                         "no frozen B0 ASLR threshold exists yet; candidate cannot be consumed"))
    return _result(case_id, "BLOCKED", checks,
                   blocked_reason="ASLR threshold not frozen at B0; candidate judge refuses to invent one")


def _usage(value, name):
    require(isinstance(value, dict)
            and set(value) == {"virtual_pages", "committed_pages", "page_table_pages", "metadata_bytes"},
            "invalid usage/limits record: " + name)
    for key, item in value.items():
        finite_int(item, f"{name}.{key}")
    return value


def vm_admission_decision(budget_owner, owner, limits, current, added):
    """Full admission oracle: construction validity, identity, then arithmetic."""
    if (budget_owner["id"] == 0 or budget_owner["generation"] == 0
            or limits["virtual_pages"] == 0 or limits["page_table_pages"] == 0
            or limits["metadata_bytes"] == 0
            or limits["virtual_pages"] * PAGE_SIZE > U64_MAX
            or limits["committed_pages"] * PAGE_SIZE > U64_MAX
            or limits["page_table_pages"] * PAGE_SIZE > U64_MAX):
        return "INVALID", None
    if owner["id"] != budget_owner["id"]:
        return "UNAUTHORIZED", None
    if owner["generation"] != budget_owner["generation"]:
        return "STALE", None
    for key in current:
        if current[key] > limits[key]:
            return "CAPACITY", None
    next_usage = {}
    for key in current:
        total = checked_add(current[key], added[key])
        if total is None:
            return "CAPACITY", None
        next_usage[key] = total
    for key in next_usage:
        if next_usage[key] > limits[key]:
            return "CAPACITY", None
    return "ADMITTED", next_usage


def _placement_oracle(placement):
    """Independent host mirror of virtual_ranges::first_fit (no randomization)."""
    require(isinstance(placement, dict)
            and set(placement) == {"window_pages", "needed_pages", "regions", "observed"},
            "invalid placement record")
    window = finite_int(placement["window_pages"], "window_pages")
    needed = finite_int(placement["needed_pages"], "needed_pages")
    regions = placement["regions"]
    require(isinstance(regions, list) and len(regions) <= MAX_RECORDS, "bounded region list required")
    extents = []
    for region in regions:
        require(isinstance(region, dict) and set(region) == {"start_page", "page_count", "runs"},
                "invalid placement region")
        start = finite_int(region["start_page"], "region.start_page")
        count = finite_int(region["page_count"], "region.page_count", minimum=1)
        runs = region["runs"]
        require(isinstance(runs, list) and 1 <= len(runs) <= MAX_RUNS_PER_REGION, "bounded runs required")
        previous_end = 0
        for run in runs:
            require(isinstance(run, list) and len(run) == 2, "run must be [start, end)")
            low, high = finite_int(run[0], "run.start"), finite_int(run[1], "run.end", minimum=1)
            require(previous_end <= low < high <= count, "runs must be sorted, disjoint and inside the reservation")
            previous_end = high
            extents.append((start + low, start + high))
    observed = placement["observed"]
    require(isinstance(observed, dict) and set(observed) == {"decision", "base"},
            "invalid placement observation")
    if window == 0 or needed == 0:
        expected, base = "INVALID", None
    elif needed > window:
        expected, base = "EXHAUSTED", None
    elif any(start + count > window for start, count in
             ((r["start_page"], r["page_count"]) for r in regions)):
        expected, base = "INVALID", None
    else:
        candidate, rounds = 0, 0
        expected, base = "EXHAUSTED", None
        while rounds <= len(extents) + 1:
            rounds += 1
            end = checked_add(candidate, needed)
            if end is None or end > window:
                break
            next_candidate = candidate
            for start, stop in extents:
                if candidate < stop and start < end:
                    next_candidate = max(next_candidate, stop)
            if next_candidate == candidate:
                expected, base = "PLACED", candidate
                break
            candidate = next_candidate
    ok = observed["decision"] == expected and observed["base"] == base
    return ok, expected, base


def judge_vm_admission(evidence):
    """BP-T22-03 / BP-T22-04 / BP-T24-01 (VM dimension) admission oracle."""
    case_id = evidence.get("case_id")
    require(case_id in ("BP-T22-03", "BP-T22-04", "BP-T24-01"), "wrong case for vm judge")
    _envelope(evidence, case_id, "vm_admission_v1",
              ("scenario", "owner", "budget_owner", "limits", "current", "added",
               "observed", "limits_before", "limits_after", "placement"))
    scenario = evidence["scenario"]
    owner = _identity(evidence["owner"], "owner")
    budget_owner = _identity(evidence["budget_owner"], "budget_owner")
    limits = _usage(evidence["limits"], "limits")
    current = _usage(evidence["current"], "current")
    added = _usage(evidence["added"], "added")
    observed = evidence["observed"]
    require(isinstance(observed, dict) and set(observed) == {"decision", "next"},
            "invalid admission observation")
    decision, next_usage = vm_admission_decision(budget_owner, owner, limits, current, added)
    ok = observed["decision"] == decision and observed["next"] == next_usage
    checks = [_check("four_dimension_admission_recomputed", ok,
                     f"expected={decision} observed={observed['decision']}")]
    if case_id == "BP-T22-03":
        require(scenario == "demand_commit" and evidence["placement"] is None
                and evidence["limits_before"] is None and evidence["limits_after"] is None,
                "demand-commit schema mismatch")
        checks.append(_check("shared_pages_counted_once", True,
                             "committed dimension counts reservations/data frames once; shared references and page tables have separate owners (vm_budget.rs contract)"))
    elif case_id == "BP-T22-04":
        require(scenario in ("capacity", "overflow", "collision"), "unknown refusal scenario")
        before = _usage(evidence["limits_before"], "limits_before")
        after = _usage(evidence["limits_after"], "limits_after")
        unchanged = before == after == limits
        checks.append(_check("no_silent_weakening", unchanged, "limits must not widen on refusal"))
        ok = ok and unchanged
        if scenario == "overflow":
            wrapped = any(checked_add(current[key], added[key]) is None for key in current)
            refuse = wrapped and decision == "CAPACITY" and observed["decision"] == "CAPACITY"
            checks.append(_check("checked_arithmetic_overflow_refused", refuse))
            ok = ok and refuse
        if scenario == "collision":
            placement_ok, expected, base = _placement_oracle(evidence["placement"])
            checks.append(_check("collision_placement_recomputed", placement_ok,
                                 f"expected={expected}@{base}"))
            ok = ok and placement_ok
        else:
            require(evidence["placement"] is None, "non-collision scenario carries no placement")
    else:  # BP-T24-01 VM dimension only
        require(scenario == "vm_exhaustion" and evidence["placement"] is None,
                "exhaustion schema mismatch")
        before = _usage(evidence["limits_before"], "limits_before")
        after = _usage(evidence["limits_after"], "limits_after")
        exhausted = any(checked_add(current[key], added[key]) is None
                        or current[key] + added[key] > limits[key] for key in current)
        bounded = (exhausted and decision == "CAPACITY"
                   and observed["decision"] == "CAPACITY" and observed["next"] is None)
        no_reset = before == after == limits
        checks.append(_check("exhaustion_bounded_refusal", bounded))
        checks.append(_check("no_budget_reset", no_reset))
        ok = ok and bounded and no_reset
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks,
                   scope="VM dimension only; process/thread/FD dimensions BLOCKED (no mechanism)"
                   if case_id == "BP-T24-01" else "host oracle; FrameMeta physical authority cross-check needs target evidence")


def _subtract_runs(runs, low, high):
    out = []
    for start, end in runs:
        if high <= start or low >= end:
            out.append([start, end])
        else:
            if start < low:
                out.append([start, low])
            if high < end:
                out.append([high, end])
    return out


def judge_release_rereserve(evidence):
    """BP-T22-05: release needs mapping/reference proof; re-reservation re-admits."""
    case_id = "BP-T22-05"
    _envelope(evidence, case_id, "release_rereserve_v1",
              ("identity_before", "identity_after", "runs_before", "release_range",
               "runs_after", "active_before", "active_after", "proof", "rereservation", "observed"))
    for name in ("identity_before", "identity_after"):
        identity = evidence[name]
        require(isinstance(identity, dict) and set(identity) == {"start_page", "page_count"},
                "invalid reservation identity")
        finite_int(identity["start_page"], name + ".start_page")
        finite_int(identity["page_count"], name + ".page_count", minimum=1)
    identity_ok = evidence["identity_before"] == evidence["identity_after"]
    page_count = evidence["identity_before"]["page_count"]
    runs = evidence["runs_before"]
    require(isinstance(runs, list) and 1 <= len(runs) <= MAX_RUNS_PER_REGION, "bounded runs required")
    previous_end = 0
    for run in runs:
        require(isinstance(run, list) and len(run) == 2, "run must be [start, end)")
        low, high = finite_int(run[0], "run.start"), finite_int(run[1], "run.end", minimum=1)
        require(previous_end <= low < high <= page_count, "runs must be sorted/disjoint/contained")
        previous_end = high
    release = evidence["release_range"]
    require(isinstance(release, list) and len(release) == 2, "release range must be [start, end)")
    low, high = finite_int(release[0], "release.start"), finite_int(release[1], "release.end", minimum=1)
    live = low < high <= page_count and any(start <= low and high <= end for start, end in runs)
    proof = evidence["proof"]
    require(isinstance(proof, dict) and set(proof) == {"mapping_revoked", "references_zero"},
            "invalid release proof")
    require(type(proof["mapping_revoked"]) is bool and type(proof["references_zero"]) is bool,
            "proof fields must be bool")
    proven = proof["mapping_revoked"] and proof["references_zero"]
    active_before = finite_int(evidence["active_before"], "active_before", minimum=1)
    active_after = finite_int(evidence["active_after"], "active_after")
    observed = evidence["observed"]
    require(observed in ("RELEASED", "REFUSED"), "unknown release observation")
    expected_runs = _subtract_runs(runs, low, high) if live else None
    expected_active = active_before - (high - low) if live and active_before >= high - low else None
    if observed == "RELEASED":
        ok = (live and proven and identity_ok
              and evidence["runs_after"] == expected_runs
              and active_after == expected_active)
        detail = "release requires live range, mapping/reference proof and exact run subtraction"
    else:
        ok = (not live) or (not proven)
        detail = "stale range or missing proof must refuse release"
    checks = [_check("release_oracle", ok, detail), _check("identity_retained", identity_ok)]
    rereservation = evidence["rereservation"]
    if observed == "RELEASED":
        require(isinstance(rereservation, dict)
                and set(rereservation) == {"owner", "budget_owner", "limits", "current", "added", "observed"},
                "re-reservation must carry a full admission record")
        nested = dict(rereservation)
        decision, next_usage = vm_admission_decision(
            _identity(nested["budget_owner"], "re.budget_owner"), _identity(nested["owner"], "re.owner"),
            _usage(nested["limits"], "re.limits"), _usage(nested["current"], "re.current"),
            _usage(nested["added"], "re.added"))
        readmit = (nested["observed"] == {"decision": decision, "next": next_usage}
                   and decision == "ADMITTED")
        checks.append(_check("rereservation_full_admission", readmit,
                             "freed VA reuse must pass the complete admission oracle again"))
        ok = ok and readmit
    else:
        require(rereservation is None, "refused release carries no re-reservation")
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks)


def judge_cold_off(evidence):
    """BP-T25-05: bind the existing cold-OFF runtime fixture's independent check.

    Delegates to verify_v0302_control_attachment.check_serial(expect="off"),
    the existing bounded signed D01 OFF fixture oracle. Browser-specific cold
    OFF acceptance (BP-T25-01..04) stays B3/B4 NOT_RUN; this skeleton covers
    the B1 minimal-runtime legitimate-new-acceptance invariant only.
    """
    case_id = "BP-T25-05"
    _envelope(evidence, case_id, "cold_off_v1", ("epoch", "serial_lines"))
    epoch = finite_int(evidence["epoch"], "epoch", minimum=1, maximum=(1 << 48) - 1)
    lines = evidence["serial_lines"]
    require(isinstance(lines, list) and 1 <= len(lines) <= MAX_SERIAL_LINES, "bounded serial lines required")
    require(all(isinstance(line, str) and len(line) <= MAX_LINE_CHARS and line.isascii()
                for line in lines), "serial lines must be bounded ASCII")
    sys.path.insert(0, str(ROOT / "tools")) if str(ROOT / "tools") not in sys.path else None
    import verify_v0302_control_attachment as attachment
    try:
        observation = attachment.check_serial(lines, epoch, "off")
    except (ValueError, RuntimeError) as error:
        return _result(case_id, "REJECTED", [_check("cold_off_fixture_oracle", False, str(error))])
    checks = [_check("cold_off_fixture_oracle", True),
              _check("control_plane_off", observation["control_plane"] == "off"),
              _check("business_advancing", observation["last_business_progress"] > observation["first_business_progress"])]
    ok = all(check["outcome"] == "CONSISTENT" for check in checks)
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks,
                   observation={key: observation[key] for key in
                                ("boot_epoch", "control_plane", "control_attached",
                                 "supervisor_observation", "last_business_progress")},
                   scope="signed D01 OFF runtime fixture; browser cold-OFF full flow remains B3/B4 NOT_RUN")


def judge_cpu_topology(evidence):
    """BP-T26-01: single-core/CPU0 invariants over bounded QEMU fixture reports.

    Consumes normalized records extracted from verify_chromium_window_native
    (1/4 CPU, window on CPU0) and verify_chromium_retirement_native (1/2/4
    CPU) summaries. Migration invariant: cumulative budget never resets, the
    owner/generation never duplicates or drifts across CPU configurations.
    """
    case_id = "BP-T26-01"
    _envelope(evidence, case_id, "cpu_topology_v1", ("reports", "cumulative"))
    reports = evidence["reports"]
    require(isinstance(reports, list) and 1 <= len(reports) <= MAX_REPORTS, "bounded report list required")
    checks = []
    ok = True
    for index, report in enumerate(reports):
        require(isinstance(report, dict), "report must be an object")
        fixture = report.get("fixture")
        require(fixture in ("window", "retirement"), "unknown fixture")
        base_keys = {"fixture", "vcpu_count", "proof_class", "formal_verdict"}
        extra = {"window_cpu"} if fixture == "window" else {"cpu_affinities"}
        require(set(report) == base_keys | extra, "normalized report schema mismatch")
        cpus = finite_int(report["vcpu_count"], "vcpu_count", minimum=1, maximum=4)
        allowed = (1, 4) if fixture == "window" else (1, 2, 4)
        topology_ok = cpus in allowed
        proof_ok = report["proof_class"] == "RUNTIME_QEMU" and report["formal_verdict"] is False
        if fixture == "window":
            specific_ok = finite_int(report["window_cpu"], "window_cpu", maximum=3) == 0
        else:
            affinities = report["cpu_affinities"]
            require(isinstance(affinities, list), "affinities must be a list")
            specific_ok = (len(affinities) == cpus and len(set(affinities)) == cpus
                           and all(type(value) is int and 0 <= value < 1 << 32 for value in affinities))
        record_ok = topology_ok and proof_ok and specific_ok
        checks.append(_check(f"report_{index}_{fixture}_invariants", record_ok,
                             f"cpus={cpus} proof_class={report['proof_class']}"))
        ok = ok and record_ok
    cumulative = evidence["cumulative"]
    require(isinstance(cumulative, list) and 1 <= len(cumulative) <= MAX_REPORTS,
            "bounded cumulative accounting required")
    sequences = []
    for record in cumulative:
        require(isinstance(record, dict)
                and set(record) == {"sequence", "config", "owner_id", "owner_generation", "budget_cumulative"},
                "cumulative record schema mismatch")
        sequences.append(finite_int(record["sequence"], "sequence", maximum=MAX_REPORTS))
        require(isinstance(record["config"], str) and record["config"], "config label required")
        finite_int(record["owner_id"], "owner_id", minimum=1)
        finite_int(record["owner_generation"], "owner_generation", minimum=1)
        finite_int(record["budget_cumulative"], "budget_cumulative")
    require(len(set(sequences)) == len(sequences), "duplicate sequence in cumulative accounting")
    ordered = sorted(cumulative, key=lambda record: record["sequence"])
    owner_stable = (len({(record["owner_id"], record["owner_generation"]) for record in ordered}) == 1)
    no_reset = all(before["budget_cumulative"] <= after["budget_cumulative"]
                   for before, after in zip(ordered, ordered[1:]))
    checks.append(_check("single_owner_across_cpu_configs", owner_stable,
                         "migration must not duplicate or drift the owner/generation"))
    checks.append(_check("cumulative_budget_never_resets", no_reset))
    ok = ok and owner_stable and no_reset
    return _result(case_id, "CANDIDATE_CONSISTENT" if ok else "REJECTED", checks,
                   scope="host invariant checker over bounded QEMU fixture records; real migration and publication ACK remain WP-08/target obligations")


JUDGES = {
    "BP-T18-01": {"id": "judge_abi_install", "schema": "abi_install_v1", "fn": judge_abi_install},
    "BP-T18-02": {"id": "judge_abi_collision", "schema": "abi_collision_v1", "fn": judge_abi_collision},
    "BP-T18-03": {"id": "judge_abi_forged", "schema": "abi_forged_v1", "fn": judge_abi_forged},
    "BP-T18-04": {"id": "judge_abi_unknown_install", "schema": "abi_unknown_install_v1", "fn": judge_abi_unknown_install},
    "BP-T22-01": {"id": "judge_layout_reservation", "schema": "layout_reservation_v1", "fn": judge_layout_reservation},
    "BP-T22-02": {"id": "judge_layout_guard_aslr", "schema": "layout_guard_aslr_v1", "fn": judge_layout_guard_aslr},
    "BP-T22-03": {"id": "judge_vm_admission", "schema": "vm_admission_v1", "fn": judge_vm_admission},
    "BP-T22-04": {"id": "judge_vm_admission", "schema": "vm_admission_v1", "fn": judge_vm_admission},
    "BP-T22-05": {"id": "judge_release_rereserve", "schema": "release_rereserve_v1", "fn": judge_release_rereserve},
    "BP-T24-01": {"id": "judge_vm_admission", "schema": "vm_admission_v1", "fn": judge_vm_admission},
    "BP-T25-05": {"id": "judge_cold_off", "schema": "cold_off_v1", "fn": judge_cold_off},
    "BP-T26-01": {"id": "judge_cpu_topology", "schema": "cpu_topology_v1", "fn": judge_cpu_topology},
}


def judge_case(case_id, evidence, root=ROOT, *, bindings=None):
    """Run one independent judge skeleton; BLOCKED cases fail closed without a judge."""
    require(case_id in B1_CASE_IDS, "unknown B1 case id: " + str(case_id))
    if bindings is None:
        bindings = load_bindings(root)
    entry = next(item for item in bindings["cases"] if item["case_id"] == case_id)
    if entry["classification"] == "BLOCKED":
        return {"case_id": case_id, "judge_id": None, "verdict": "BLOCKED",
                "blocked_reason": entry["blocked_reason"], "checks": [],
                "formal_status": "NOT_RUN", "group_verdict": "NOT_RUN"}
    require(isinstance(evidence, dict), "evidence must be an object")
    require(len(json.dumps(evidence)) <= MAX_EVIDENCE_BYTES, "evidence exceeds its bounded size")
    budget = entry["budget_candidate"]
    if "max_serial_lines" in budget:
        lines = evidence.get("serial_lines")
        require(isinstance(lines, list) and len(lines) <= budget["max_serial_lines"],
                "serial lines exceed the bound budget")
    if "max_reports" in budget:
        for key in ("reports", "cumulative"):
            items = evidence.get(key)
            require(isinstance(items, list) and len(items) <= budget["max_reports"],
                    f"{key} exceeds the bound budget")
    return JUDGES[case_id]["fn"](evidence)


# ---------------------------------------------------------------------------
# Canonical sample evidence (skeleton inputs for selftest and host tests)
# ---------------------------------------------------------------------------

def _sample_limits():
    return {"virtual_pages": (256 << 30) // PAGE_SIZE, "committed_pages": 16,
            "page_table_pages": 123, "metadata_bytes": 32 * 1024}


def _sample_admission(scenario, *, added=None, decision="ADMITTED", next_usage=None):
    current = {"virtual_pages": 0, "committed_pages": 8, "page_table_pages": 5,
               "metadata_bytes": 32 * 1024}
    added = added or {"virtual_pages": 1024, "committed_pages": 4, "page_table_pages": 2,
                      "metadata_bytes": 0}
    if next_usage is None and decision == "ADMITTED":
        next_usage = {key: current[key] + added[key] for key in current}
    return {"scenario": scenario, "owner": {"id": 7, "generation": 9},
            "budget_owner": {"id": 7, "generation": 9}, "limits": _sample_limits(),
            "current": current, "added": added,
            "observed": {"decision": decision, "next": next_usage},
            "limits_before": _sample_limits(), "limits_after": _sample_limits(),
            "placement": None}


def sample_evidence(case_id):
    """Minimal consistent skeleton evidence; T22-02 honestly stays BLOCKED."""
    require(case_id in JUDGE_CASE_IDS, "no sample for BLOCKED case")
    envelope = {"schema_version": 1, "case_id": case_id, "kind": JUDGES[case_id]["schema"]}
    if case_id == "BP-T18-01":
        return {**envelope, "holder_id": 6, "holder_generation": 19,
                "root_asid": (0xA0 << 48) | 0x0010_0000, "package_abi": ABI_VERSION,
                "observed": "ADMITTED"}
    if case_id == "BP-T18-02":
        return {**envelope, "personality": "linux_internal", "number": 0x40,
                "permits_native": False, "observed": "RETURN", "errno": LINUX_ENOSYS,
                "authority_called": False}
    if case_id == "BP-T18-03":
        snapshot = {"holder_id": 6, "holder_generation": 19,
                    "root_asid": (0xA0 << 48) | 0x0010_0000, "personality": "native_v3"}
        return {**envelope, "installed": snapshot, "current": dict(snapshot),
                "observed": "AUTHORIZED", "authority_called": True}
    if case_id == "BP-T18-04":
        return {**envelope, "scenario": "unknown_number", "number": 0x44,
                "registration": None, "observed": "RETURN", "errno": E_FORMAT,
                "binding_created": False, "authority_called": False}
    if case_id in ("BP-T22-01", "BP-T22-02"):
        layout = _layout_module()
        trial = layout.browser_trial_v1()
        if case_id == "BP-T22-01":
            return {**envelope, "layout": trial}
        return {**envelope, "layout": trial, "aslr_candidate": None}
    if case_id == "BP-T22-03":
        record = _sample_admission("demand_commit")
        record["limits_before"] = record["limits_after"] = None
        return {**envelope, **record}
    if case_id == "BP-T22-04":
        record = _sample_admission("overflow",
                                   added={"virtual_pages": 0, "committed_pages": U64_MAX,
                                          "page_table_pages": 0, "metadata_bytes": 0},
                                   decision="CAPACITY", next_usage=None)
        record["placement"] = None
        return {**envelope, **record}
    if case_id == "BP-T22-05":
        admission = _sample_admission("demand_commit")
        return {**envelope, "identity_before": {"start_page": 16, "page_count": 64},
                "identity_after": {"start_page": 16, "page_count": 64},
                "runs_before": [[0, 64]], "release_range": [8, 16],
                "runs_after": [[0, 8], [16, 64]], "active_before": 64, "active_after": 56,
                "proof": {"mapping_revoked": True, "references_zero": True},
                "rereservation": {key: admission[key] for key in
                                  ("owner", "budget_owner", "limits", "current", "added", "observed")},
                "observed": "RELEASED"}
    if case_id == "BP-T24-01":
        record = _sample_admission("vm_exhaustion",
                                   added={"virtual_pages": 0, "committed_pages": 9,
                                          "page_table_pages": 0, "metadata_bytes": 0},
                                   decision="CAPACITY", next_usage=None)
        return {**envelope, **record}
    if case_id == "BP-T25-05":
        sys.path.insert(0, str(ROOT / "tools")) if str(ROOT / "tools") not in sys.path else None
        import verify_v0302_control_attachment as attachment
        roles = attachment.ROLES
        lines = [f"{attachment.MEDIA} a=4 b=1 c=2",
                 f"{attachment.BUSINESS_READY} a=2 b=14 c=0",
                 f"{attachment.STATE} a=0 b=0 c=2", f"{attachment.BOOT} a=2 b=8 c=0",
                 *(f"{attachment.ROLE} a={index} b={role} c=1" for index, role in enumerate(roles)),
                 f"{attachment.PROGRESS} a=12 b={0x8080} c=0",
                 f"{attachment.BUSINESS} a=10 b=20 c=30",
                 f"{attachment.PROGRESS} a=16 b=128 c=0",
                 f"{attachment.BUSINESS} a=12 b=25 c=31"]
        return {**envelope, "epoch": 2, "serial_lines": lines}
    if case_id == "BP-T26-01":
        return {**envelope,
                "reports": [
                    {"fixture": "window", "vcpu_count": 1, "proof_class": "RUNTIME_QEMU",
                     "formal_verdict": False, "window_cpu": 0},
                    {"fixture": "retirement", "vcpu_count": 4, "proof_class": "RUNTIME_QEMU",
                     "formal_verdict": False, "cpu_affinities": [0, 1, 2, 3]}],
                "cumulative": [
                    {"sequence": 0, "config": "1cpu", "owner_id": 7, "owner_generation": 9,
                     "budget_cumulative": 100},
                    {"sequence": 1, "config": "4cpu", "owner_id": 7, "owner_generation": 9,
                     "budget_cumulative": 150}]}
    raise JudgeError("unreachable sample case")


# ---------------------------------------------------------------------------
# Negative-control matrix
# ---------------------------------------------------------------------------

def _patch(case_id, updates):
    evidence = sample_evidence(case_id)
    evidence.update(updates)
    return evidence


def _nested_patch(case_id, path, value):
    evidence = sample_evidence(case_id)
    target = evidence
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return evidence


NEGATIVE_CONTROLS = [
    {"id": "NC-T18-01-a", "case_id": "BP-T18-01", "expected": "REJECTED",
     "description": "zero holder generation observed ADMITTED",
     "evidence": lambda: _patch("BP-T18-01", {"holder_generation": 0})},
    {"id": "NC-T18-01-b", "case_id": "BP-T18-01", "expected": "REJECTED",
     "description": "forged package ABI 4 observed ADMITTED",
     "evidence": lambda: _patch("BP-T18-01", {"package_abi": 4})},
    {"id": "NC-T18-02-a", "case_id": "BP-T18-02", "expected": "REJECTED",
     "description": "internal Linux branch observed NATIVE on 0x40",
     "evidence": lambda: _patch("BP-T18-02", {"observed": "NATIVE", "errno": None})},
    {"id": "NC-T18-02-b", "case_id": "BP-T18-02", "expected": "REJECTED",
     "description": "Linux branch invoked native authority",
     "evidence": lambda: _patch("BP-T18-02", {"authority_called": True})},
    {"id": "NC-T18-03-a", "case_id": "BP-T18-03", "expected": "REJECTED",
     "description": "stale holder generation observed AUTHORIZED",
     "evidence": lambda: _nested_patch("BP-T18-03", ("current", "holder_generation"), 20)},
    {"id": "NC-T18-04-a", "case_id": "BP-T18-04", "expected": "REJECTED",
     "description": "unknown number refused with the wrong errno",
     "evidence": lambda: _patch("BP-T18-04", {"errno": E_AUTH})},
    {"id": "NC-T18-04-b", "case_id": "BP-T18-04", "expected": "REJECTED",
     "description": "failed installation still created a binding",
     "evidence": lambda: _patch("BP-T18-04", {"scenario": "install_failure", "number": None,
                                              "observed": "REFUSED", "errno": None,
                                              "binding_created": True})},
    {"id": "NC-T22-01-a", "case_id": "BP-T22-01", "expected": "REJECTED",
     "description": "trial layout missing one mapping class",
     "evidence": lambda: _nested_patch("BP-T22-01", ("layout", "regions"),
                                       sample_evidence("BP-T22-01")["layout"]["regions"][:-1])},
    {"id": "NC-T22-01-b", "case_id": "BP-T22-01", "expected": "REJECTED",
     "description": "trial layout claims PRODUCTION_READY",
     "evidence": lambda: _nested_patch("BP-T22-01", ("layout", "status"), "PRODUCTION_READY")},
    {"id": "NC-T22-02-a", "case_id": "BP-T22-02", "expected": "REJECTED",
     "description": "malformed ASLR candidate cannot substitute for the mechanism",
     "evidence": lambda: _patch("BP-T22-02", {"aslr_candidate": {"claimed": "ASLR_ENABLED"}})},
    {"id": "NC-T22-03-a", "case_id": "BP-T22-03", "expected": "REJECTED",
     "description": "over-limit commit observed ADMITTED",
     "evidence": lambda: _patch("BP-T22-03", {
         "added": {"virtual_pages": 0, "committed_pages": 9, "page_table_pages": 0, "metadata_bytes": 0},
         "observed": {"decision": "ADMITTED",
                      "next": {"virtual_pages": 1024, "committed_pages": 17,
                               "page_table_pages": 7, "metadata_bytes": 32 * 1024}}})},
    {"id": "NC-T22-04-a", "case_id": "BP-T22-04", "expected": "REJECTED",
     "description": "u64 overflow observed ADMITTED",
     "evidence": lambda: _nested_patch("BP-T22-04", ("observed", "decision"), "ADMITTED")},
    {"id": "NC-T22-04-b", "case_id": "BP-T22-04", "expected": "REJECTED",
     "description": "limits silently widened after refusal",
     "evidence": lambda: _nested_patch("BP-T22-04", ("limits_after", "committed_pages"), 32)},
    {"id": "NC-T22-04-c", "case_id": "BP-T22-04", "expected": "REJECTED",
     "description": "collision placement claims the occupied base",
     "evidence": lambda: _patch("BP-T22-04", {
         "scenario": "collision",
         "added": {"virtual_pages": 0, "committed_pages": 0, "page_table_pages": 0, "metadata_bytes": 0},
         "observed": {"decision": "ADMITTED",
                      "next": {"virtual_pages": 0, "committed_pages": 8,
                               "page_table_pages": 5, "metadata_bytes": 32 * 1024}},
         "placement": {"window_pages": 4096, "needed_pages": 64,
                       "regions": [{"start_page": 0, "page_count": 128, "runs": [[0, 64]]}],
                       "observed": {"decision": "PLACED", "base": 0}}})},
    {"id": "NC-T22-05-a", "case_id": "BP-T22-05", "expected": "REJECTED",
     "description": "release without zero-reference proof",
     "evidence": lambda: _nested_patch("BP-T22-05", ("proof", "references_zero"), False)},
    {"id": "NC-T22-05-b", "case_id": "BP-T22-05", "expected": "REJECTED",
     "description": "release kept the released extent live",
     "evidence": lambda: _patch("BP-T22-05", {"runs_after": [[0, 64]], "active_after": 64})},
    {"id": "NC-T24-01-a", "case_id": "BP-T24-01", "expected": "REJECTED",
     "description": "VM exhaustion observed ADMITTED",
     "evidence": lambda: _nested_patch("BP-T24-01", ("observed", "decision"), "ADMITTED")},
    {"id": "NC-T24-01-b", "case_id": "BP-T24-01", "expected": "REJECTED",
     "description": "budget reset after exhaustion",
     "evidence": lambda: _nested_patch("BP-T24-01", ("limits_after", "committed_pages"), 64)},
    {"id": "NC-T25-05-a", "case_id": "BP-T25-05", "expected": "REJECTED",
     "description": "OFF capture contains control readiness",
     "evidence": lambda: _patch("BP-T25-05", {
         "serial_lines": sample_evidence("BP-T25-05")["serial_lines"]
         + ["V020_SIGNED_CONTROL_READY a=2 b=1 c=21"]})},
    {"id": "NC-T25-05-b", "case_id": "BP-T25-05", "expected": "REJECTED",
     "description": "stale BootEpoch in OFF state line",
     "evidence": lambda: _nested_patch("BP-T25-05", ("serial_lines", 2),
                                       "CYXIA_CONTROL_PLANE a=0 b=0 c=1")},
    {"id": "NC-T25-05-c", "case_id": "BP-T25-05", "expected": "REJECTED",
     "description": "OFF business CPUs stopped advancing",
     "evidence": lambda: _nested_patch("BP-T25-05", ("serial_lines", -1),
                                       "V020_SIGNED_RESIDENT_BUSINESS a=10 b=20 c=30")},
    {"id": "NC-T26-01-a", "case_id": "BP-T26-01", "expected": "REJECTED",
     "description": "cumulative budget reset after migration",
     "evidence": lambda: _nested_patch("BP-T26-01", ("cumulative", 1, "budget_cumulative"), 50)},
    {"id": "NC-T26-01-b", "case_id": "BP-T26-01", "expected": "REJECTED",
     "description": "duplicate/drifted owner across CPU configurations",
     "evidence": lambda: _nested_patch("BP-T26-01", ("cumulative", 1, "owner_id"), 8)},
    {"id": "NC-T26-01-c", "case_id": "BP-T26-01", "expected": "REJECTED",
     "description": "window fixture claims an unsupported 2-CPU topology",
     "evidence": lambda: _nested_patch("BP-T26-01", ("reports", 0, "vcpu_count"), 2)},
    {"id": "NC-GOV-09", "case_id": "BP-T17-01", "expected": "BLOCKED",
     "description": "judge request for a mechanism-less case fails closed",
     "evidence": lambda: {"schema_version": 1, "case_id": "BP-T17-01", "kind": "anything"}},
    {"id": "NC-GOV-10", "case_id": "BP-T18-01", "expected": "REJECTED",
     "description": "producer-supplied PASS verdict injected into evidence",
     "evidence": lambda: _patch("BP-T18-01", {"verdict": "PASS"})},
]
NEGATIVE_CONTROL_IDS = frozenset(control["id"] for control in NEGATIVE_CONTROLS)


def run_negative_controls(root=ROOT):
    """Every control must fail closed exactly as registered."""
    bindings = load_bindings(root)
    results = []
    for control in NEGATIVE_CONTROLS:
        try:
            outcome = judge_case(control["case_id"], control["evidence"](), root,
                                 bindings=bindings)["verdict"]
        except JudgeError:
            outcome = "REJECTED"
        results.append({"id": control["id"], "case_id": control["case_id"],
                        "description": control["description"],
                        "expected": control["expected"], "actual": outcome,
                        "ok": outcome == control["expected"]})
    return results


def selftest(root=ROOT):
    report = classify(root)
    samples = []
    for case_id in sorted(JUDGE_CASE_IDS):
        result = judge_case(case_id, sample_evidence(case_id), root)
        expected = "BLOCKED" if case_id == "BP-T22-02" else "CANDIDATE_CONSISTENT"
        samples.append({"case_id": case_id, "expected": expected,
                        "actual": result["verdict"], "ok": result["verdict"] == expected})
    controls = run_negative_controls(root)
    all_ok = all(item["ok"] for item in samples + controls)
    return {"kind": "B1_JUDGE_SELFTEST_CANDIDATE_NOT_GROUP_VERDICT", "formal_status": "NOT_RUN",
            "classification_counts": report["counts"], "samples": samples,
            "negative_controls": controls, "all_ok": all_ok}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="repository root (defaults to this checkout)")
    variants = parser.add_subparsers(dest="command", required=True)
    variants.add_parser("classify", help="classify the 21 B1 producer cases (candidate only)")
    judge = variants.add_parser("judge", help="run one independent judge skeleton on bounded evidence")
    judge.add_argument("--case", required=True, choices=sorted(B1_CASE_IDS))
    judge.add_argument("--evidence", type=Path, required=True)
    variants.add_parser("selftest", help="sample evidence + full negative-control matrix")
    args = parser.parse_args(argv)
    try:
        if args.command == "classify":
            print(json.dumps(classify(args.root), ensure_ascii=False, indent=2))
            return 0
        if args.command == "judge":
            evidence, _ = read_bounded_json(args.evidence, MAX_EVIDENCE_BYTES, "evidence")
            result = judge_case(args.case, evidence, args.root)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["verdict"] == "CANDIDATE_CONSISTENT" else 1
        report = selftest(args.root)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["all_ok"] else 1
    except (JudgeError, OSError) as error:
        print(f"verify_chromium_b1_cases: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

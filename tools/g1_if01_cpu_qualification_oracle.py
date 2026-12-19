#!/usr/bin/env python3
"""G1-IF-01 preparation-only, independent CPU-qualification oracle.

This is a *preparation candidate*, not a formal TestRegistry / Verdict and not
an approved G1 oracle.  It does not read, import, or mirror any Rust candidate
implementation.  Its only authority is the literal design text and JSON pinned
by `tools/g1_if01_cpu_qualification_vectors.json`.

It exercises three small, explicitly synthetic models:

  * CPU qualification / eligible-set computation (F02 Eligible(t) formula);
  * owner trace: dispatch, reservation, source close, stop-proof token, owner
    commit, owner_epoch monotonicity, CPU generation revalidation;
  * CPU billing: per-CPU tick intervals, per-task wall overlap, per-grant
    consumption, cross-CPU accumulation, unknown metering retention.

The synthetic ids, generations and accounting units in the vector file are
finite model symbols, not DeploymentProfile values.  The referenced
`contracts/g1/profile_candidate.json` parameters are read only to confirm that
they are all UNBOUND/null; none of their values is used.

Exit codes
  0  preparation material and oracle vectors internally consistent (gate is
     still NOT_READY; exit 0 is not a formal PASS)
  2  input invalid, source binding drift, or an oracle expectation failed
  3  unexpected internal oracle behaviour (should not happen)

Python 3.10+ standard library only.  No kernel build, QEMU, or device access.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

EXIT_OK = 0
EXIT_INVALID = 2
EXIT_SELFTEST = 3

TOOL_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VECTORS = TOOL_ROOT / "tools" / "g1_if01_cpu_qualification_vectors.json"

ORACLE_ID = "cyxia-g1-if01-cpu-qualification-oracle"
ORACLE_VERSION = "preparation-0.1"
ARTIFACT_KIND = "g1_if01_qualification_preparation_vectors_not_verdict"

ONLINE_VALUES = {"ONLINE", "DRAINING", "OFFLINE", "UNKNOWN"}
HEALTH_VALUES = {"HEALTHY", "SUSPECT", "UNHEALTHY", "QUARANTINED", "UNKNOWN"}
ADMISSION_VALUES = {"ADMITTED", "REJECTED", "UNKNOWN"}
PAUSE_VALUES = {"RUNNING", "PAUSED", "UNKNOWN"}
BILLING_PHASES = {"EXEC", "WAIT", "STEAL"}
METERING_VALUES = {"MEASURED", "UNKNOWN"}

CPU_FIELDS = (
    "cpu_id", "generation", "generation_slot_exhausted", "online", "health",
    "admission", "pause", "revalidation_pending", "code_acks", "features",
    "partitions",
)
TASK_FIELDS = (
    "task_id", "affinity", "required_features", "required_code_generation",
    "partition",
)


class OracleInputError(Exception):
    """Input cannot be evaluated; maps to exit code 2."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise OracleInputError("INPUT_FILE_MISSING", str(path))
    except json.JSONDecodeError as exc:
        raise OracleInputError("INPUT_JSON_INVALID", f"{path}: {exc}")


# ---------------------------------------------------------------------------
# Source binding: every field name / rule used below is pinned to a literal
# anchor in the current design text or JSON.  A change in the design invalidates
# this preparation artifact and must be re-bound and re-reviewed.
# ---------------------------------------------------------------------------

def verify_source_bindings(design_root: Path, vectors: dict) -> dict:
    bindings = vectors.get("source_bindings")
    if not isinstance(bindings, dict):
        raise OracleInputError("SOURCE_BINDINGS_MISSING", "source_bindings object missing")

    def check_one(label: str, entry: dict, anchors: list[str]) -> dict:
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel:
            raise OracleInputError("SOURCE_PATH_MISSING", label)
        path = design_root / rel
        if not path.is_file():
            raise OracleInputError("DESIGN_SOURCE_MISSING", rel)
        actual = sha256_file(path)
        if actual != entry.get("sha256"):
            raise OracleInputError(
                "DESIGN_SOURCE_HASH_MISMATCH",
                f"{rel}: pinned {entry.get('sha256')} != actual {actual}; re-bind needed",
            )
        text = path.read_text(encoding="utf-8")
        for anchor in anchors:
            if anchor not in text:
                raise OracleInputError(
                    "DESIGN_ANCHOR_MISSING", f"{rel}: anchor not found: {anchor[:80]!r}"
                )
        return {"path": rel, "sha256": actual, "anchors_checked": len(anchors)}

    checked = []
    for src in bindings.get("design_sources", []):
        checked.append(check_one("design_source", src, src.get("anchors", [])))
    if not checked:
        raise OracleInputError("DESIGN_SOURCE_MISSING", "no design_sources bound")

    manifest_entry = bindings.get("design_manifest")
    if not isinstance(manifest_entry, dict):
        raise OracleInputError("SOURCE_BINDINGS_MISSING", "design_manifest binding missing")
    checked.append(check_one("design_manifest", manifest_entry, manifest_entry.get("anchors", [])))
    manifest = load_json(design_root / manifest_entry["path"])
    expected = manifest_entry.get("expected", {})
    for key in ("version", "revision", "status"):
        if manifest.get(key) != expected.get(key):
            raise OracleInputError(
                "DESIGN_MANIFEST_MISMATCH",
                f"manifest {key}={manifest.get(key)!r}, pinned {expected.get(key)!r}",
            )
    manifest_files = {f.get("path"): f.get("sha256") for f in manifest.get("files", [])}
    prefix = manifest_entry["path"].rsplit("/", 1)[0] + "/"

    def check_manifest_member(src: dict):
        rel = src.get("path", "")
        if rel.startswith(prefix):
            listed = manifest_files.get(rel[len(prefix):])
            if listed is not None and listed != src.get("sha256"):
                raise OracleInputError(
                    "DESIGN_MANIFEST_MISMATCH",
                    f"{rel}: manifest digest {listed} != bound digest {src.get('sha256')}",
                )

    for src in bindings.get("design_sources", []):
        check_manifest_member(src)

    register_entry = bindings.get("freeze_register")
    if not isinstance(register_entry, dict):
        raise OracleInputError("SOURCE_BINDINGS_MISSING", "freeze_register binding missing")
    checked.append(check_one("freeze_register", register_entry, register_entry.get("anchors", [])))
    check_manifest_member(register_entry)
    register = load_json(design_root / register_entry["path"])

    exp = bindings.get("register_expectations", {})
    family_id = exp.get("family_id", "G1-IF-01")
    families = register.get("families", [])
    family = next((f for f in families if f.get("id") == family_id), None)
    if family is None:
        raise OracleInputError("REGISTER_FAMILY_MISSING", family_id)
    if family.get("g1_status") != exp.get("family_g1_status", "NOT_READY"):
        raise OracleInputError(
            "REGISTER_STATE_DRIFT",
            f"{family_id} g1_status={family.get('g1_status')!r} differs from pinned preparation state",
        )
    gaps = family.get("gaps", [])
    if len(gaps) != exp.get("gap_count", len(gaps)):
        raise OracleInputError("REGISTER_STATE_DRIFT", "gap count differs from pinned preparation state")
    gap_states = {g.get("kind"): g.get("status") for g in gaps}
    for kind in exp.get("gap_kinds_open", []):
        if gap_states.get(kind) != "OPEN":
            raise OracleInputError(
                "REGISTER_STATE_DRIFT",
                f"{family_id} gap {kind!r} is {gap_states.get(kind)!r}, pinned OPEN",
            )
    if any(state != "OPEN" for state in gap_states.values()):
        raise OracleInputError("REGISTER_STATE_DRIFT", "not all pinned gaps are OPEN")
    formal = register.get("formal_gates", {})
    for gate, value in exp.get("formal_gates", {}).items():
        if formal.get(gate) != value:
            raise OracleInputError(
                "REGISTER_STATE_DRIFT", f"formal gate {gate}={formal.get(gate)!r}, pinned {value!r}"
            )

    profile_entry = bindings.get("profile_candidate")
    if not isinstance(profile_entry, dict):
        raise OracleInputError("SOURCE_BINDINGS_MISSING", "profile_candidate binding missing")
    checked.append(check_one("profile_candidate", profile_entry, []))
    check_manifest_member(profile_entry)
    profile = load_json(design_root / profile_entry["path"])
    params = profile.get("parameters", {})
    bound_params = sorted(
        name for name in profile_entry.get("parameter_names", [])
        if not (
            name in params
            and params[name].get("status") == "UNBOUND"
            and params[name].get("value") is None
        )
    )
    if bound_params:
        raise OracleInputError(
            "PROFILE_PARAMETER_NO_LONGER_UNBOUND",
            f"profile parameters changed from UNBOUND/null: {bound_params}",
        )
    return {
        "ok": True,
        "files_checked": len(checked),
        "anchors_checked": sum(c["anchors_checked"] for c in checked),
        "register": {
            "version": register.get("version"),
            "design_status": register.get("design_status"),
            "family_id": family_id,
            "family_g1_status": family.get("g1_status"),
            "gap_states": gap_states,
            "formal_gates": formal,
        },
        "profile": {
            "status": "UNBOUND",
            "parameters_checked": sorted(profile_entry.get("parameter_names", [])),
            "values_used_by_vectors": False,
        },
        "files": checked,
    }


# ---------------------------------------------------------------------------
# CPU qualification model (from F02 Eligible(t) and the pinned anchors)
# ---------------------------------------------------------------------------

def _bad_schema(msg: str):
    raise OracleInputError("VECTOR_SCHEMA_INVALID", msg)


def validate_cpu(cpu: dict):
    if not isinstance(cpu, dict):
        _bad_schema("cpu must be an object")
    for key in CPU_FIELDS:
        if key not in cpu:
            _bad_schema(f"cpu missing field {key!r}")
    cid = cpu["cpu_id"]
    if not isinstance(cid, int) or isinstance(cid, bool) or cid < 0:
        _bad_schema(f"cpu_id must be a non-negative integer: {cid!r}")
    if not isinstance(cpu["generation"], int) or isinstance(cpu["generation"], bool):
        _bad_schema("generation must be an integer (0 = invalid, negative = invalid)")
    if not isinstance(cpu["generation_slot_exhausted"], bool):
        _bad_schema("generation_slot_exhausted must be boolean")
    if not isinstance(cpu["revalidation_pending"], bool):
        _bad_schema("revalidation_pending must be boolean")
    for key, allowed in (
        ("online", ONLINE_VALUES), ("health", HEALTH_VALUES),
        ("admission", ADMISSION_VALUES), ("pause", PAUSE_VALUES),
    ):
        if cpu[key] not in allowed:
            _bad_schema(f"cpu {key}={cpu[key]!r} not in {sorted(allowed)}")
    for key in ("code_acks", "features", "partitions"):
        if not isinstance(cpu[key], list) or not all(
            isinstance(v, (int, str)) and not isinstance(v, bool) for v in cpu[key]
        ):
            _bad_schema(f"cpu {key} must be a list of non-boolean scalars")


def validate_task(task: dict):
    if not isinstance(task, dict):
        _bad_schema("task must be an object")
    for key in TASK_FIELDS:
        if key not in task:
            _bad_schema(f"task missing field {key!r}")
    aff = task["affinity"]
    if aff is not None and (
        not isinstance(aff, list)
        or not all(isinstance(v, int) and not isinstance(v, bool) for v in aff)
    ):
        _bad_schema("affinity must be null (no constraint) or a list of integer cpu ids")
    if not isinstance(task["required_features"], list) or not all(
        isinstance(v, str) for v in task["required_features"]
    ):
        _bad_schema("required_features must be a list of strings")
    if not isinstance(task["required_code_generation"], int) or isinstance(
        task["required_code_generation"], bool
    ):
        _bad_schema("required_code_generation must be an integer")
    if not isinstance(task["partition"], str):
        _bad_schema("partition must be a string")


def cpu_exclusion_reasons(cpu: dict, task: dict) -> list[str]:
    """Return every failing qualification predicate, fail-closed on UNKNOWN.

    F02: A = online ∩ healthy ∩ admitted, Eligible(t) =
    A ∩ affinity(t) ∩ feature_compatible(t) ∩ partition_allowed(t).
    F01 adds code-generation ACK, pause/steal UNKNOWN (never zero/false), and
    revalidation after resume.  F12 adds generation exhaustion without wrap.
    """
    reasons: list[str] = []
    if cpu["online"] == "UNKNOWN":
        reasons.append("ONLINE_UNKNOWN")
    elif cpu["online"] != "ONLINE":
        reasons.append("NOT_ONLINE")
    if cpu["health"] == "UNKNOWN":
        reasons.append("HEALTH_UNKNOWN")
    elif cpu["health"] != "HEALTHY":
        reasons.append("NOT_HEALTHY")
    if cpu["admission"] == "UNKNOWN":
        reasons.append("ADMISSION_UNKNOWN")
    elif cpu["admission"] != "ADMITTED":
        reasons.append("NOT_ADMITTED")
    if cpu["pause"] == "UNKNOWN":
        reasons.append("PAUSE_UNKNOWN")
    elif cpu["pause"] == "PAUSED":
        reasons.append("GUEST_PAUSED")
    if cpu["revalidation_pending"]:
        reasons.append("REVALIDATION_REQUIRED")
    if cpu["generation"] <= 0:
        reasons.append("GENERATION_INVALID")
    if cpu["generation_slot_exhausted"]:
        reasons.append("GENERATION_EXHAUSTED")
    if task["required_code_generation"] not in cpu["code_acks"]:
        reasons.append("CODE_GENERATION_ACK_MISSING")
    have = set(cpu["features"])
    if any(feat not in have for feat in task["required_features"]):
        reasons.append("FEATURE_INCOMPATIBLE")
    if task["affinity"] is not None and cpu["cpu_id"] not in task["affinity"]:
        reasons.append("AFFINITY_EXCLUDED")
    if task["partition"] not in cpu["partitions"]:
        reasons.append("PARTITION_REJECTED")
    return reasons


def evaluate_qualification(cpus: list[dict], task: dict) -> dict:
    validate_task(task)
    seen = set()
    for cpu in cpus:
        validate_cpu(cpu)
        if cpu["cpu_id"] in seen:
            _bad_schema(f"duplicate cpu_id in case: {cpu['cpu_id']}")
        seen.add(cpu["cpu_id"])
    eligible = []
    excluded = []
    for cpu in cpus:
        reasons = cpu_exclusion_reasons(cpu, task)
        if reasons:
            excluded.append({"cpu_id": cpu["cpu_id"], "reasons": reasons})
        else:
            eligible.append(cpu["cpu_id"])
    eligible.sort()
    return {
        "eligible_ids": eligible,
        "decision": "ELIGIBLE" if eligible else "REJECT_EMPTY_ELIGIBILITY",
        "excluded": excluded,
    }


def check_qualification_case(case: dict) -> list[str]:
    label = case.get("id", "<missing-id>")
    try:
        result = evaluate_qualification(case.get("cpus", []), case.get("task", {}))
    except OracleInputError as exc:
        return [f"{label}: {exc.code}: {exc.message}"]
    exp = case.get("expect", {})
    failures = []
    if exp.get("eligible_ids") != result["eligible_ids"]:
        failures.append(
            f"{label}: expected eligible_ids={exp.get('eligible_ids')} actual={result['eligible_ids']}"
        )
    if exp.get("decision") != result["decision"]:
        failures.append(
            f"{label}: expected decision={exp.get('decision')} actual={result['decision']}"
        )
    actual_reasons = {e["cpu_id"]: e["reasons"] for e in result["excluded"]}
    for cpu_id_text, wanted in exp.get("excluded_reasons_include", {}).items():
        got = actual_reasons.get(int(cpu_id_text), [])
        missing = [r for r in wanted if r not in got]
        if missing:
            failures.append(
                f"{label}: cpu {cpu_id_text} missing exclusion reasons {missing}; got {got}"
            )
    return failures


# ---------------------------------------------------------------------------
# Owner trace model (single-task state machine; unique-owner invariant)
# ---------------------------------------------------------------------------

def _owner_fail(code: str, detail: str):
    return False, code, detail


def evaluate_owner_trace(case: dict) -> tuple[bool, str | None, str]:
    """Validate one owner trace; fail-fast at the first violated transition.

    The state machine holds exactly one owner field per task.  A second owner can
    only appear through a `dispatch` while owned or a migration commit; both
    predicates are checked, so "unique owner" is enforced by construction in
    this model.  `stop_proof` is only a synthetic logical token: physical stop is
    explicitly out of scope (the gap text says 实体停止另证).
    """
    try:
        task = case["task"]
        validate_task(task)
        cpus = {}
        for cpu in case.get("cpus", []):
            validate_cpu(cpu)
            if cpu["cpu_id"] in cpus:
                _bad_schema(f"duplicate cpu_id in trace: {cpu['cpu_id']}")
            cpus[cpu["cpu_id"]] = dict(cpu)
    except OracleInputError as exc:
        raise

    task_id = task["task_id"]
    owner = None
    owner_epoch = 0
    pending = None  # {"target_cpu": int, "target_cpu_generation": int}
    source_closed = False
    stop_proven = False
    max_simultaneous_owners = 0

    for index, ev in enumerate(case.get("events", [])):
        op = ev.get("op")
        prefix = f"event[{index}] {op}: "
        if "task" in ev and ev["task"] != task_id:
            return _owner_fail("UNKNOWN_TASK", prefix + f"task={ev['task']!r}")

        if op == "dispatch":
            if owner is not None:
                return _owner_fail("DUPLICATE_OWNER", prefix + f"owner already {owner}")
            cpu = cpus.get(ev.get("cpu"))
            if cpu is None:
                return _owner_fail("UNKNOWN_CPU", prefix + str(ev.get("cpu")))
            if cpu["generation"] != ev.get("cpu_generation"):
                return _owner_fail(
                    "CPU_GENERATION_MISMATCH",
                    prefix + f"cpu gen {cpu['generation']} != event {ev.get('cpu_generation')}",
                )
            reasons = cpu_exclusion_reasons(cpu, task)
            if reasons:
                return _owner_fail("INELIGIBLE_CPU", prefix + ",".join(reasons))
            if ev.get("new_owner_epoch") != owner_epoch + 1:
                return _owner_fail(
                    "OWNER_EPOCH_NOT_MONOTONIC",
                    prefix + f"expected owner_epoch {owner_epoch + 1}, got {ev.get('new_owner_epoch')}",
                )
            owner = cpu["cpu_id"]
            owner_epoch = ev["new_owner_epoch"]
            max_simultaneous_owners = max(max_simultaneous_owners, 1)

        elif op == "reserve_migration":
            if owner is None or owner != ev.get("from_cpu"):
                return _owner_fail("OWNER_MISMATCH", prefix + f"owner={owner} from_cpu={ev.get('from_cpu')}")
            if pending is not None:
                return _owner_fail("MIGRATION_ALREADY_PENDING", prefix + "pending migration exists")
            target = cpus.get(ev.get("target_cpu"))
            if target is None:
                return _owner_fail("UNKNOWN_CPU", prefix + str(ev.get("target_cpu")))
            if target["cpu_id"] == owner:
                return _owner_fail("MIGRATION_TARGET_IS_OWNER", prefix + "target equals current owner")
            if target["generation"] != ev.get("target_cpu_generation"):
                return _owner_fail(
                    "CPU_GENERATION_MISMATCH",
                    prefix + f"target gen {target['generation']} != event {ev.get('target_cpu_generation')}",
                )
            reasons = cpu_exclusion_reasons(target, task)
            if reasons:
                return _owner_fail("MIGRATION_TARGET_INELIGIBLE", prefix + ",".join(reasons))
            pending = {
                "target_cpu": target["cpu_id"],
                "target_cpu_generation": target["generation"],
            }
            source_closed = False
            stop_proven = False

        elif op == "close_source":
            if pending is None:
                return _owner_fail("MIGRATION_NOT_RESERVED", prefix + "no pending migration")
            if owner != ev.get("cpu"):
                return _owner_fail("OWNER_MISMATCH", prefix + f"owner={owner} cpu={ev.get('cpu')}")
            source_closed = True

        elif op == "stop_proof":
            if pending is None:
                return _owner_fail("MIGRATION_NOT_RESERVED", prefix + "no pending migration")
            if owner != ev.get("cpu"):
                return _owner_fail("OWNER_MISMATCH", prefix + f"owner={owner} cpu={ev.get('cpu')}")
            if not source_closed:
                return _owner_fail("SOURCE_NOT_CLOSED", prefix + "stop proof before source close")
            stop_proven = True

        elif op == "commit_owner":
            if pending is None:
                return _owner_fail("MIGRATION_NOT_RESERVED", prefix + "no pending migration")
            if owner != ev.get("from_cpu") or pending["target_cpu"] != ev.get("to_cpu"):
                return _owner_fail(
                    "OWNER_MISMATCH",
                    prefix + f"owner={owner} pending={pending} event={ev}",
                )
            if not source_closed:
                return _owner_fail("SOURCE_NOT_CLOSED", prefix + "source not closed")
            if not stop_proven:
                return _owner_fail("STOP_NOT_PROVEN", prefix + "no reliable stop proof token")
            target = cpus.get(pending["target_cpu"])
            if target is None:
                return _owner_fail("UNKNOWN_CPU", prefix + str(pending["target_cpu"]))
            if target["generation"] != pending["target_cpu_generation"]:
                return _owner_fail(
                    "CPU_GENERATION_MISMATCH",
                    prefix + "target generation changed after reservation",
                )
            reasons = cpu_exclusion_reasons(target, task)
            if reasons:
                return _owner_fail("MIGRATION_TARGET_INELIGIBLE", prefix + ",".join(reasons))
            if ev.get("new_owner_epoch") != owner_epoch + 1:
                return _owner_fail(
                    "OWNER_EPOCH_NOT_MONOTONIC",
                    prefix + f"expected owner_epoch {owner_epoch + 1}, got {ev.get('new_owner_epoch')}",
                )
            owner = target["cpu_id"]
            owner_epoch = ev["new_owner_epoch"]
            pending = None
            source_closed = False
            stop_proven = False

        elif op == "release":
            if owner != ev.get("cpu"):
                return _owner_fail("OWNER_MISMATCH", prefix + f"owner={owner} cpu={ev.get('cpu')}")
            if pending is not None:
                return _owner_fail("MIGRATION_PENDING", prefix + "release during pending migration")
            owner = None
            source_closed = False
            stop_proven = False

        elif op == "set_cpu":
            cpu = cpus.get(ev.get("cpu"))
            if cpu is None:
                return _owner_fail("UNKNOWN_CPU", prefix + str(ev.get("cpu")))
            fields = ev.get("fields", {})
            if not isinstance(fields, dict) or not fields:
                return _owner_fail("VECTOR_SCHEMA_INVALID", prefix + "set_cpu needs fields")
            for key, value in fields.items():
                if key not in CPU_FIELDS or key == "cpu_id":
                    return _owner_fail("VECTOR_SCHEMA_INVALID", prefix + f"field {key!r}")
                cpu[key] = value
            try:
                validate_cpu(cpu)
            except OracleInputError as exc:
                return _owner_fail("VECTOR_SCHEMA_INVALID", prefix + exc.message)

        else:
            return _owner_fail("UNKNOWN_EVENT_OP", prefix + repr(op))

        # invariant checkpoint: never more than one owner for the task
        if owner is not None:
            live = 1
        else:
            live = 0
        max_simultaneous_owners = max(max_simultaneous_owners, live)

    return True, None, f"max_simultaneous_owners={max_simultaneous_owners}"


def check_owner_trace_case(case: dict) -> list[str]:
    label = case.get("id", "<missing-id>")
    expect = case.get("expect", {})
    try:
        ok, code, detail = evaluate_owner_trace(case)
    except OracleInputError as exc:
        return [f"{label}: {exc.code}: {exc.message}"]
    failures = []
    if ok != bool(expect.get("valid")):
        failures.append(
            f"{label}: expected valid={expect.get('valid')} actual valid={ok} code={code} detail={detail}"
        )
    elif not ok and code != expect.get("error_code"):
        failures.append(
            f"{label}: expected error_code={expect.get('error_code')} actual={code} detail={detail}"
        )
    return failures


# ---------------------------------------------------------------------------
# CPU billing conservation model
# ---------------------------------------------------------------------------

def _intervals_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    # Touch-only boundaries are allowed; only a positive-length intersection is
    # double execution / double charge.
    return a[0] < b[1] and b[0] < a[1] and a[1] > a[0] and b[1] > b[0]


def evaluate_billing_case(case: dict) -> tuple[bool, list[str], dict]:
    errors: set[str] = set()
    grants = case.get("grants", [])
    charges = case.get("charges", [])
    settlement = case.get("settlement", {})
    if not isinstance(grants, list) or not isinstance(charges, list):
        _bad_schema("grants/charges must be lists")

    grant_by_id = {}
    pair_count: dict[tuple, int] = defaultdict(int)
    grant_pairs: dict[tuple, list[dict]] = defaultdict(list)
    for g in grants:
        gid = g.get("grant_id")
        if not isinstance(gid, str) or not gid:
            _bad_schema("grant_id must be a non-empty string")
        if gid in grant_by_id:
            errors.add("DUPLICATE_GRANT_ID")
        grant_by_id[gid] = g
        key = (g.get("task"), g.get("period"))
        pair_count[key] += 1
        grant_pairs[key].append(g)
        if not isinstance(g.get("authorized_units"), int) or isinstance(
            g.get("authorized_units"), bool
        ) or g["authorized_units"] < 0:
            _bad_schema("grant authorized_units must be a non-negative integer")
    if any(n > 1 for n in pair_count.values()):
        errors.add("GRANT_REPLACED_ON_MIGRATION")

    exhausted = set()
    for item in case.get("exhausted_generations", []):
        if not (isinstance(item, list) and len(item) == 2):
            _bad_schema("exhausted_generations entries must be [cpu_id, generation]")
        exhausted.add((item[0], item[1]))

    known_by_grant: dict[str, int] = defaultdict(int)
    unknown_by_grant: dict[str, int] = defaultdict(int)
    known_by_task_period: dict[tuple, int] = defaultdict(int)
    unknown_by_task_period: dict[tuple, int] = defaultdict(int)
    cpu_intervals: dict[tuple, list[tuple[int, int]]] = defaultdict(list)
    task_wall_intervals: dict[tuple, list[tuple[int, int]]] = defaultdict(list)

    for c in charges:
        gid = c.get("grant_id")
        grant = grant_by_id.get(gid)
        key = (c.get("task"), c.get("period"))
        if grant is None:
            errors.add("UNKNOWN_GRANT")
            continue
        if key != (grant.get("task"), grant.get("period")):
            errors.add("GRANT_BINDING_MISMATCH")
        phase = c.get("phase")
        metering = c.get("metering")
        units = c.get("units")
        if phase not in BILLING_PHASES or metering not in METERING_VALUES:
            _bad_schema("unknown phase/metering value")
        cpu_gen = c.get("cpu_generation")
        if not isinstance(cpu_gen, int) or isinstance(cpu_gen, bool) or cpu_gen <= 0:
            errors.add("GENERATION_INVALID")
        elif (c.get("cpu"), cpu_gen) in exhausted:
            errors.add("GENERATION_EXHAUSTED")

        cs, ce = c.get("cpu_tick_start"), c.get("cpu_tick_end")
        ws, we = c.get("wall_tick_start"), c.get("wall_tick_end")
        for s, e in ((cs, ce), (ws, we)):
            if s is not None and e is not None:
                if not isinstance(s, int) or not isinstance(e, int) or isinstance(s, bool) or isinstance(e, bool):
                    _bad_schema("tick bounds must be integers or null")
                if e < s:
                    errors.add("MEASUREMENT_INCONSISTENT")

        if phase == "EXEC":
            if metering == "UNKNOWN":
                if units is not None:
                    errors.add("MEASUREMENT_INCONSISTENT")
            else:
                if (
                    not isinstance(units, int)
                    or isinstance(units, bool)
                    or units != (ce - cs if isinstance(cs, int) and isinstance(ce, int) else None)
                ):
                    errors.add("MEASUREMENT_INCONSISTENT")
        else:  # WAIT / STEAL are wall-side facts and must never be Guest CPU
            if units != 0:
                errors.add("NON_EXECUTION_BILLED_AS_CPU")

        if phase == "EXEC" and metering == "MEASURED" and isinstance(units, int):
            if units >= 0:
                known_by_grant[gid] += units
                known_by_task_period[key] += units
            else:
                errors.add("MEASUREMENT_INCONSISTENT")
        elif metering == "UNKNOWN":
            unknown_by_grant[gid] += 1
            unknown_by_task_period[key] += 1

        if (
            isinstance(cs, int) and isinstance(ce, int) and not isinstance(cs, bool)
            and not isinstance(ce, bool) and ce > cs
        ):
            cpu_intervals[(c.get("cpu"), cpu_gen)].append((cs, ce))
        if (
            isinstance(ws, int) and isinstance(we, int) and not isinstance(ws, bool)
            and not isinstance(we, bool) and we > ws
        ):
            task_wall_intervals[(c.get("task"), c.get("period"))].append((ws, we))

    for cpu_key, intervals in cpu_intervals.items():
        for i in range(len(intervals)):
            for j in range(i + 1, len(intervals)):
                if _intervals_overlap(intervals[i], intervals[j]):
                    errors.add("CPU_TICK_DOUBLE_CHARGE")
    for task_key, intervals in task_wall_intervals.items():
        for i in range(len(intervals)):
            for j in range(i + 1, len(intervals)):
                if _intervals_overlap(intervals[i], intervals[j]):
                    errors.add("WALL_OVERLAP_DOUBLE_EXECUTION")

    # settlement.by_grant: exact coverage, consumed conservation, unknown hold
    by_grant_list = settlement.get("by_grant", [])
    declared_by_grant = {}
    for entry in by_grant_list:
        gid = entry.get("grant_id")
        if gid in declared_by_grant:
            errors.add("DUPLICATE_SETTLEMENT_ENTRY")
        declared_by_grant[gid] = entry
    if set(declared_by_grant) != set(grant_by_id):
        errors.add("SETTLEMENT_GRANT_COVERAGE")
    for gid, grant in grant_by_id.items():
        entry = declared_by_grant.get(gid)
        if entry is None:
            continue
        measured = known_by_grant.get(gid, 0)
        unknown_count = unknown_by_grant.get(gid, 0)
        if entry.get("known_consumed_units") != measured:
            errors.add("SETTLEMENT_CONSUMED_MISMATCH")
        if measured > grant["authorized_units"]:
            errors.add("GRANT_OVERCHARGE")
        if unknown_count > 0:
            if (
                entry.get("retained_unknown_charges") != unknown_count
                or entry.get("available_units") != 0
                or entry.get("safe_to_reissue") is not False
            ):
                errors.add("UNKNOWN_METERING_RELEASED")
        else:
            if (
                entry.get("retained_unknown_charges") != 0
                or entry.get("safe_to_reissue") is not True
            ):
                errors.add("UNKNOWN_METERING_STATE_INVALID")
            if entry.get("known_consumed_units", -1) + entry.get("available_units", -1) != grant[
                "authorized_units"
            ]:
                errors.add("SETTLEMENT_REMAINING_MISMATCH")

    # settlement.by_task_period: cross-CPU accumulation under the same task and
    # period, independent of the per-grant statement.  A migration must not
    # create a fresh window or reset consumed units.
    by_task_period_list = settlement.get("by_task_period", [])
    declared_by_tp = {}
    for entry in by_task_period_list:
        key = (entry.get("task"), entry.get("period"))
        if key in declared_by_tp:
            errors.add("DUPLICATE_SETTLEMENT_ENTRY")
        declared_by_tp[key] = entry
        if not isinstance(entry.get("authorized_units"), int) or entry["authorized_units"] < 0:
            _bad_schema("task-period authorized_units must be a non-negative integer")
    expected_keys = set(pair_count)
    if set(declared_by_tp) != expected_keys:
        errors.add("SETTLEMENT_TASK_PERIOD_COVERAGE")
    for key, entry in declared_by_tp.items():
        measured = known_by_task_period.get(key, 0)
        unknown_count = unknown_by_task_period.get(key, 0)
        if entry.get("known_consumed_units") != measured:
            errors.add("SETTLEMENT_CONSUMED_MISMATCH")
        if len(grant_pairs.get(key, [])) == 1:
            if entry.get("authorized_units") != grant_pairs[key][0]["authorized_units"]:
                errors.add("SETTLEMENT_AUTHORIZED_MISMATCH")
        if measured > entry.get("authorized_units", -1):
            errors.add("GRANT_OVERCHARGE")
        if unknown_count > 0:
            if (
                entry.get("retained_unknown_charges") != unknown_count
                or entry.get("available_units") != 0
            ):
                errors.add("UNKNOWN_METERING_RELEASED")
        else:
            if entry.get("retained_unknown_charges") != 0:
                errors.add("UNKNOWN_METERING_STATE_INVALID")
            if entry.get("known_consumed_units", -1) + entry.get("available_units", -1) != entry.get(
                "authorized_units", -2
            ):
                errors.add("SETTLEMENT_REMAINING_MISMATCH")

    return len(errors) == 0, sorted(errors), {
        "known_by_grant": dict(known_by_grant),
        "unknown_by_grant": dict(unknown_by_grant),
        "known_by_task_period": {
            f"{k[0]}/{k[1]}": v for k, v in known_by_task_period.items()
        },
    }


def check_billing_case(case: dict) -> list[str]:
    label = case.get("id", "<missing-id>")
    expect = case.get("expect", {})
    try:
        ok, codes, detail = evaluate_billing_case(case)
    except OracleInputError as exc:
        return [f"{label}: {exc.code}: {exc.message}"]
    failures = []
    if ok != bool(expect.get("valid")):
        failures.append(
            f"{label}: expected valid={expect.get('valid')} actual valid={ok} codes={codes}"
        )
    elif not ok and codes != sorted(expect.get("error_codes", [])):
        failures.append(
            f"{label}: expected error_codes={sorted(expect.get('error_codes', []))} actual={codes}"
        )
    return failures


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

REQUIRED_COVERAGE = (
    "single_core", "cpu0_business", "sparse_cpu_id", "empty_eligibility",
    "generation_exhaustion", "guest_pause", "unknown_health_online_admission",
    "unaffinity", "partition_rejection", "unique_owner", "cpu_billing_conservation",
)


def validate_artifact_declarations(vectors: dict) -> list[str]:
    failures = []
    if vectors.get("artifact_kind") != ARTIFACT_KIND:
        failures.append(f"artifact_kind must be {ARTIFACT_KIND!r}")
    if vectors.get("formal_verdict") not in (None, "NOT_RUN"):
        failures.append("FORMAL_VERDICT_FORBIDDEN: preparation vectors cannot carry a formal verdict")
    if vectors.get("gate_effect") not in (None, "none"):
        failures.append("GATE_EFFECT_FORBIDDEN: preparation vectors cannot affect a gate")
    if vectors.get("not_a_formal_registry") is not True:
        failures.append("FORMAL_REGISTRY_CLAIM_FORBIDDEN: not_a_formal_registry must be true")
    if vectors.get("independent_of_rust_candidate") is not True:
        failures.append("INDEPENDENCE_DECLARATION_MISSING")
    return failures


def validate_coverage(vectors: dict) -> tuple[list[str], dict]:
    failures = []
    coverage = vectors.get("coverage", {})
    all_ids = {}
    for section in ("qualification_cases", "owner_trace_cases", "billing_trace_cases"):
        for case in vectors.get(section, []):
            cid = case.get("id")
            if not isinstance(cid, str) or not cid:
                failures.append(f"{section}: case without id")
                continue
            if cid in all_ids:
                failures.append(f"duplicate case id {cid!r}")
            all_ids[cid] = section
    by_id = {}
    for section in ("qualification_cases", "owner_trace_cases", "billing_trace_cases"):
        for case in vectors.get(section, []):
            by_id[case.get("id")] = case
    total_positive = total_negative = 0
    for label in REQUIRED_COVERAGE:
        entry = coverage.get(label)
        if not isinstance(entry, dict) or not entry.get("case_ids"):
            failures.append(f"coverage label {label!r} missing or empty")
            continue
        actual_positive = actual_negative = 0
        for cid in entry["case_ids"]:
            if cid not in all_ids:
                failures.append(f"coverage label {label!r} references unknown case {cid!r}")
                continue
            kind = by_id.get(cid, {}).get("kind")
            if kind == "positive":
                actual_positive += 1
            elif kind == "negative":
                actual_negative += 1
            else:
                failures.append(f"case {cid!r} has invalid kind {kind!r}")
        declared = entry.get("polarity", {})
        if declared.get("positive") != actual_positive or declared.get("negative") != actual_negative:
            failures.append(f"coverage label {label!r} polarity count disagrees with case kinds")
        total_positive += actual_positive
        total_negative += actual_negative
    if total_positive == 0 or total_negative == 0:
        failures.append("vector suite must contain both positive and negative vectors")
    return failures, all_ids


def run_check(vectors_path: Path, design_root: Path) -> int:
    try:
        vectors = load_json(vectors_path)
        failures = validate_artifact_declarations(vectors)
        if failures:
            raise OracleInputError("VECTOR_DECLARATION_INVALID", "; ".join(failures))
        binding = verify_source_bindings(design_root, vectors)
        coverage_failures, _ = validate_coverage(vectors)
        if coverage_failures:
            raise OracleInputError("VECTOR_COVERAGE_INVALID", "; ".join(coverage_failures))
    except OracleInputError as exc:
        print(json.dumps({
            "ok": False, "error_code": exc.code, "message": exc.message,
            "status": "PREPARATION_ONLY", "formal_gate_effect": "none",
            "exit_code": EXIT_INVALID,
        }, ensure_ascii=False, indent=2))
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return EXIT_INVALID

    failures: list[str] = []
    q_total = len(vectors.get("qualification_cases", []))
    o_total = len(vectors.get("owner_trace_cases", []))
    b_total = len(vectors.get("billing_trace_cases", []))
    for case in vectors.get("qualification_cases", []):
        failures.extend(check_qualification_case(case))
    for case in vectors.get("owner_trace_cases", []):
        failures.extend(check_owner_trace_case(case))
    for case in vectors.get("billing_trace_cases", []):
        failures.extend(check_billing_case(case))

    if failures:
        print(json.dumps({
            "ok": False, "error_code": "ORACLE_EXPECTATION_FAILED",
            "failures": failures, "status": "PREPARATION_ONLY",
            "formal_gate_effect": "none", "exit_code": EXIT_INVALID,
        }, ensure_ascii=False, indent=2))
        for failure in failures:
            print("FAIL " + failure, file=sys.stderr)
        return EXIT_INVALID

    result = {
        "ok": True,
        "artifact_kind": "g1_if01_qualification_oracle_result_not_verdict",
        "oracle_id": ORACLE_ID,
        "oracle_version": ORACLE_VERSION,
        "status": "PREPARATION_ONLY",
        "formal_verdict": "NOT_RUN",
        "formal_gate_effect": "none",
        "g1_gate": binding["register"]["formal_gates"].get("G1"),
        "not_a_formal_registry": True,
        "test_registry_effect": "none; no formal test id or Verdict record is created",
        "independent_of_rust_candidate": True,
        "source_binding": {
            "ok": True,
            "files_checked": binding["files_checked"],
            "anchors_checked": binding["anchors_checked"],
            "register": binding["register"],
            "profile": binding["profile"],
        },
        "deployment_profile": {
            "status": "UNBOUND",
            "parameters_checked": binding["profile"]["parameters_checked"],
            "values_used_by_vectors": False,
            "synthetic_model_note": vectors.get("synthetic_model", {}),
        },
        "summary": {
            "qualification_cases": q_total,
            "owner_trace_cases": o_total,
            "billing_trace_cases": b_total,
            "total_cases": q_total + o_total + b_total,
            "coverage_labels": list(REQUIRED_COVERAGE),
            "all_case_expectations_met": True,
        },
        "residual_gaps": [
            "positive_negative_vectors: OPEN (owner approval/hash-bound acceptance not present)",
            "independent_oracle: OPEN (host model only; 实体停止另证; formal TestRegistry/Verdict not frozen)",
            "deployment profile finite values: UNBOUND",
        ],
        "exit_code": EXIT_OK,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return EXIT_OK


def run_judge(kind: str, path: Path) -> int:
    try:
        case = load_json(path)
        if kind == "owner":
            ok, code, detail = evaluate_owner_trace(case)
            payload = {
                "ok": True, "valid": ok, "error_code": code, "detail": detail,
                "kind": "owner_trace", "oracle_id": ORACLE_ID,
                "oracle_version": ORACLE_VERSION, "status": "PREPARATION_ONLY",
                "formal_verdict": "NOT_RUN", "formal_gate_effect": "none",
            }
        else:
            ok, codes, detail = evaluate_billing_case(case)
            payload = {
                "ok": True, "valid": ok, "error_codes": codes, "detail": detail,
                "kind": "billing_trace", "oracle_id": ORACLE_ID,
                "oracle_version": ORACLE_VERSION, "status": "PREPARATION_ONLY",
                "formal_verdict": "NOT_RUN", "formal_gate_effect": "none",
            }
    except OracleInputError as exc:
        print(json.dumps({
            "ok": False, "error_code": exc.code, "message": exc.message,
            "status": "PREPARATION_ONLY", "formal_gate_effect": "none",
        }, ensure_ascii=False, indent=2))
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return EXIT_INVALID
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return EXIT_OK if ok else EXIT_INVALID


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="G1-IF-01 preparation-only independent CPU qualification oracle (not a formal verdict)"
    )
    parser.add_argument("--vectors", default=str(DEFAULT_VECTORS))
    parser.add_argument("--design-root", default=str(TOOL_ROOT))
    parser.add_argument("--judge-owner-trace", help="judge one owner trace case JSON")
    parser.add_argument("--judge-billing-trace", help="judge one billing case JSON")
    args = parser.parse_args(argv)
    try:
        if args.judge_owner_trace and args.judge_billing_trace:
            print("choose only one --judge-* flag", file=sys.stderr)
            return EXIT_INVALID
        if args.judge_owner_trace:
            return run_judge("owner", Path(args.judge_owner_trace))
        if args.judge_billing_trace:
            return run_judge("billing", Path(args.judge_billing_trace))
        return run_check(Path(args.vectors), Path(args.design_root))
    except OracleInputError as exc:
        print(json.dumps({"ok": False, "error_code": exc.code, "message": exc.message},
                         ensure_ascii=False, indent=2))
        return EXIT_INVALID
    except Exception as exc:  # pragma: no cover - internal failure path
        print(f"ORACLE_INTERNAL_ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_SELFTEST


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""V0.30.3 G1-IF-01 implementation-candidate vectors oracle, version 1.

Status: CANDIDATE_IMPLEMENTATION_SPEC.  This is preparation material, not an
independent review, not a formal freeze and not a formal gate verdict.  A zero
exit code means only that the checked-in vector file is internally consistent
with the candidate semantics published in
``docs/implementation/f02-g1-if01-v1/spec.md``; G1 stays NOT_READY and all
eight G1-IF-01 gaps stay OPEN.

The oracle recomputes every expected decision with the Python standard
library from the value-level rules in the spec.  It never imports, parses,
compiles or executes Rust code and never invokes a compiler, emulator, device
or registry.  The only Rust-source access is reading file bytes to report a
SHA-256 digest for evidence binding.

Exit codes:
  0  every vector recomputes to its declared expectation (preparation only)
  2  vector file is missing, malformed, under-covered or has a bad boundary
  3  at least one vector recomputes to a different decision or denial reason

Python 3.10+ standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_INVALID = 2
EXIT_MISMATCH = 3

ROOT = Path(__file__).resolve().parents[1]
SPEC_REL = "docs/implementation/f02-g1-if01-v1/spec.md"
VECTORS_REL = "docs/implementation/f02-g1-if01-v1/vectors.json"
SPEC = ROOT / SPEC_REL
DEFAULT_VECTORS = ROOT / VECTORS_REL

SPEC_VERSION = "f02-g1-if01-v1"
VECTORS_VERSION = 1
ORACLE_ID = "cyxia-f02-g1-if01-vectors-oracle"
ORACLE_VERSION = "1"
ARTIFACT_STATUS = "CANDIDATE_IMPLEMENTATION_SPEC"
FORMAL_VERDICT = "NOT_RUN"
GATE_EFFECT = "none"

MODEL_VERSION = 1
KNOWN_ISA_MASK = 0x1F
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
MAX_CPU_RECORDS = 1024

# Candidate wire layout, published in spec.md §6.  It is deliberately not an
# existing wire version and does not touch any default scheduler ABI.
SNAPSHOT_MAGIC = b"CXG1IF01"
SNAPSHOT_HEADER_BYTES = 128
SNAPSHOT_RECORD_BYTES = 40
SNAPSHOT_MAX_BYTES = SNAPSHOT_HEADER_BYTES + MAX_CPU_RECORDS * SNAPSHOT_RECORD_BYTES
SNAPSHOT_VERSION = 1

GAP_KINDS = (
    "semantic_fields",
    "authority",
    "lifecycle_and_linearization",
    "encoding_and_compatibility",
    "finite_capacity",
    "positive_negative_vectors",
    "independent_oracle",
    "migration_and_retirement",
)

REQUIRED_COVERAGE = frozenset(
    {
        "affinity",
        "authority",
        "billing_conservation",
        "cpu0",
        "duplicate_cpu",
        "empty_eligibility",
        "encoding",
        "finite_capacity",
        "four_cpu",
        "generation_exhaustion",
        "guest_pause",
        "isa",
        "lifecycle",
        "max_cpu_id",
        "migration_mid_failure",
        "one_cpu",
        "partition",
        "retirement",
        "sparse_cpu_id",
        "stale_epoch",
        "stale_generation",
        "two_cpu",
        "unknown_state",
        "zero_generation",
    }
)

MODES = frozenset(
    {
        "model",
        "observation",
        "generation",
        "lifecycle",
        "migration",
        "retirement",
        "billing",
        "encoding",
    }
)

ONLINE_VALUES = frozenset({"Online", "Offline", "Unknown"})
HEALTH_VALUES = frozenset({"Healthy", "Unhealthy", "Draining", "Suspect", "Unknown"})
ADMISSION_VALUES = frozenset({"Admitted", "NotAdmitted", "Unknown"})
STOP_PROOFS = frozenset({"reliable_stop", "guest_pause", "absent"})
LIFECYCLE_EVENTS = frozenset(
    {"BEGIN_DRAIN", "COMPLETE_DRAIN", "HARD_FAULT", "RESUME_FROM_PAUSE", "RECOVER_SUSPECT"}
)


class VectorError(Exception):
    """Invalid vector/spec material; maps to exit code 2."""


class EncodingError(Exception):
    """A profile cannot be encoded canonically; carries a reason token."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise VectorError(message)


def _is_u32(value) -> bool:
    return _is_int(value) and 0 <= value <= U32_MAX


def _is_u64(value) -> bool:
    return _is_int(value) and 0 <= value <= U64_MAX


_BASE_REASONS = frozenset(
    {
        "UnsupportedVersion",
        "ZeroProfileGeneration",
        "ZeroCpuGeneration",
        "DuplicateCpu",
        "ZeroTopologyEpoch",
        "ZeroConfigEpoch",
        "ZeroSnapshotSeq",
        "StaleTopologyEpoch",
        "StaleConfigEpoch",
        "StaleSnapshotSeq",
        "NoCandidate",
        "NotDeclared",
        "StaleProfileGeneration",
        "UnknownCpu",
        "StaleCpuGeneration",
        "Offline",
        "OnlineUnknown",
        "Unhealthy",
        "Draining",
        "Suspect",
        "HealthUnknown",
        "NotAdmitted",
        "AdmissionUnknown",
        "CapabilityUnclassified",
        "CapabilityUnknown",
        "UnknownIsaRequirement",
        "IsaIncompatible",
        "AffinityDenied",
        "PartitionDenied",
        "GENERATION_EXHAUSTED",
        "EPOCH_NOT_ADVANCED",
        "ILLEGAL_TRANSITION",
        "NO_RELIABLE_STOP_PROOF",
        "REVALIDATION_REQUIRED",
        "STOP_PROOF_IDENTITY_MISMATCH",
        "COMMIT_NOT_ATTEMPTED",
        "SERVICE_GENERATION_CHANGED",
        "AUTHORITY_GENERATION_CHANGED",
        "OWNER_EPOCH_NOT_MONOTONIC",
        "OLD_OBLIGATIONS_REMAIN",
        "BILLING_EMPTY_ELIGIBLE_SET",
        "BILLING_OVER_CAPACITY_BOUND",
        "RECOVERY_RESERVE_INVALID",
        "DUPLICATE_CHARGE",
        "BILLING_GENERATION_MIX",
        "UNKNOWN_METERING_NOT_RETAINED",
        "BILLING_OVER_GRANT",
        "TruncatedHeader",
        "BadMagic",
        "NonZeroFlags",
        "NonZeroReserved",
        "TooManyRecords",
        "BadRecordStride",
        "BadLength",
        "MissingConfigDigest",
        "BadDigest",
        "BadStateTag",
        "BadIsaTag",
        "NonCanonicalOrder",
    }
)


def is_valid_reason(reason) -> bool:
    if not isinstance(reason, str):
        return False
    if reason in _BASE_REASONS:
        return True
    prefix = "TARGET_NOT_ELIGIBLE:"
    if reason.startswith(prefix):
        return reason[len(prefix) :] in _BASE_REASONS
    return False


# --------------------------------------------------------------------------
# Value-level eligibility model (independent of Rust).
# --------------------------------------------------------------------------


def _isa(bits: int) -> dict:
    return {"known": True, "bits": bits}


def _record(
    cpu: int,
    generation: int,
    *,
    online: str = "Online",
    health: str = "Healthy",
    admission: str = "Admitted",
    isa_bits: int = 31,
    partition: int = 0,
) -> dict:
    return {
        "cpu": cpu,
        "generation": generation,
        "online": online,
        "health": health,
        "admission": admission,
        "isa": _isa(isa_bits),
        "partition": partition,
    }


def _profile(
    records: list,
    *,
    version: int = 1,
    generation: int = 7,
    topology_epoch: int = 3,
    config_epoch: int = 5,
    snapshot_seq: int = 11,
    config_digest: str | None = None,
) -> dict:
    profile = {
        "version": version,
        "generation": generation,
        "topology_epoch": topology_epoch,
        "config_epoch": config_epoch,
        "snapshot_seq": snapshot_seq,
        "records": records,
    }
    if config_digest is not None:
        profile["config_digest"] = config_digest
    return profile


def _request(
    cpu: int,
    generation: int,
    *,
    profile_generation: int = 7,
    required_features: int = 3,
    affinity: dict | None = None,
    partitions: dict | None = None,
) -> dict:
    return {
        "cpu": cpu,
        "profile_generation": profile_generation,
        "cpu_generation": generation,
        "required_features": required_features,
        "affinity": affinity or {"kind": "Any"},
        "partitions": partitions or {"kind": "Any"},
    }


def construction_error(profile: dict, observation: bool) -> str | None:
    """Recompute construction rejection exactly in the candidate gate order."""
    if observation:
        if profile["topology_epoch"] == 0:
            return "ZeroTopologyEpoch"
        if profile["config_epoch"] == 0:
            return "ZeroConfigEpoch"
        if profile["snapshot_seq"] == 0:
            return "ZeroSnapshotSeq"
    if profile["version"] != MODEL_VERSION:
        return "UnsupportedVersion"
    if profile["generation"] == 0:
        return "ZeroProfileGeneration"
    seen = set()
    for record in profile["records"]:
        if record["generation"] == 0:
            return "ZeroCpuGeneration"
        if record["cpu"] in seen:
            return "DuplicateCpu"
        seen.add(record["cpu"])
    return None


def authorize_model(profile: dict, request: dict) -> tuple[str, str | None]:
    """Recompute the exact first-failing-gate decision of the candidate model."""
    if request["profile_generation"] == 0:
        return "REJECT", "ZeroProfileGeneration"
    if request["profile_generation"] != profile["generation"]:
        return "REJECT", "StaleProfileGeneration"
    if request["cpu_generation"] == 0:
        return "REJECT", "ZeroCpuGeneration"
    record = next((r for r in profile["records"] if r["cpu"] == request["cpu"]), None)
    if record is None:
        return "REJECT", "UnknownCpu"
    if request["cpu_generation"] != record["generation"]:
        return "REJECT", "StaleCpuGeneration"

    if record["online"] == "Offline":
        return "REJECT", "Offline"
    if record["online"] == "Unknown":
        return "REJECT", "OnlineUnknown"

    if record["health"] == "Unhealthy":
        return "REJECT", "Unhealthy"
    if record["health"] == "Draining":
        return "REJECT", "Draining"
    if record["health"] == "Suspect":
        return "REJECT", "Suspect"
    if record["health"] == "Unknown":
        return "REJECT", "HealthUnknown"

    if record["admission"] == "NotAdmitted":
        return "REJECT", "NotAdmitted"
    if record["admission"] == "Unknown":
        return "REJECT", "AdmissionUnknown"

    isa = record["isa"]
    if not isa["known"]:
        return "REJECT", "CapabilityUnknown"
    provided = isa["bits"]
    if provided & ~KNOWN_ISA_MASK:
        return "REJECT", "CapabilityUnclassified"
    required = request["required_features"]
    if required & ~KNOWN_ISA_MASK:
        return "REJECT", "UnknownIsaRequirement"
    if (provided & required) != required:
        return "REJECT", "IsaIncompatible"

    affinity = request["affinity"]
    if affinity["kind"] == "Only" and request["cpu"] not in affinity["cpus"]:
        return "REJECT", "AffinityDenied"

    partitions = request["partitions"]
    if partitions["kind"] == "Only" and record["partition"] not in partitions["partitions"]:
        return "REJECT", "PartitionDenied"

    return "ALLOW", None


def evaluate_eligibility(profile: dict, request: dict, observation: bool, current: dict | None):
    error = construction_error(profile, observation)
    if error is not None:
        return "REJECT", error, None
    if observation:
        if current["topology_epoch"] != profile["topology_epoch"]:
            return "REJECT", "StaleTopologyEpoch", None
        if current["config_epoch"] != profile["config_epoch"]:
            return "REJECT", "StaleConfigEpoch", None
        if current["snapshot_seq"] != profile["snapshot_seq"]:
            return "REJECT", "StaleSnapshotSeq", None
    outcome, reason = authorize_model(profile, request)
    if observation and reason == "UnknownCpu":
        reason = "NoCandidate" if not profile["records"] else "NotDeclared"
    return outcome, reason, None


# --------------------------------------------------------------------------
# Candidate generation, lifecycle, migration, retirement and billing rules.
# --------------------------------------------------------------------------


def _evaluate_generation(generation: dict):
    current = generation["current"]
    if current == 0:
        return "REJECT", "ZeroCpuGeneration", None
    if generation["advance"]:
        if current >= U64_MAX:
            return "REJECT", "GENERATION_EXHAUSTED", None
        return "ALLOW", None, {"next_generation": current + 1}
    return "ALLOW", None, {"next_generation": current}


def _evaluate_lifecycle(lifecycle: dict):
    before = lifecycle["from"]
    after = lifecycle["to"]
    event = lifecycle["event"]
    stop = lifecycle["stop_proof"]
    transferred = lifecycle["owner_transferred"]
    revalidated = lifecycle["revalidation_done"]

    if before != after and not lifecycle["bump_topology_epoch"]:
        return "REJECT", "EPOCH_NOT_ADVANCED", None

    expected = dict(before)
    if event == "BEGIN_DRAIN":
        expected["health"] = "Draining"
        if before["online"] != "Online" or before["health"] != "Healthy" or after != expected:
            return "REJECT", "ILLEGAL_TRANSITION", None
        if transferred:
            return "REJECT", "NO_RELIABLE_STOP_PROOF", None
        return "ALLOW", None, {"state": after}
    if event == "COMPLETE_DRAIN":
        expected["online"] = "Offline"
        if before["health"] != "Draining" or after != expected:
            return "REJECT", "ILLEGAL_TRANSITION", None
        if stop != "reliable_stop":
            return "REJECT", "NO_RELIABLE_STOP_PROOF", None
        return "ALLOW", None, {"state": after}
    if event == "HARD_FAULT":
        expected["health"] = "Suspect"
        if before["online"] != "Online" or before["health"] != "Healthy" or after != expected:
            return "REJECT", "ILLEGAL_TRANSITION", None
        if transferred:
            return "REJECT", "NO_RELIABLE_STOP_PROOF", None
        return "ALLOW", None, {"state": after}
    if event == "RESUME_FROM_PAUSE":
        if after != before:
            return "REJECT", "ILLEGAL_TRANSITION", None
        if transferred and stop != "reliable_stop":
            return "REJECT", "NO_RELIABLE_STOP_PROOF", None
        if not revalidated:
            return "REJECT", "REVALIDATION_REQUIRED", None
        return "ALLOW", None, {"state": after}
    if event == "RECOVER_SUSPECT":
        expected["online"] = "Online"
        expected["health"] = "Healthy"
        if before["health"] != "Suspect" or after != expected:
            return "REJECT", "ILLEGAL_TRANSITION", None
        if stop != "reliable_stop":
            return "REJECT", "NO_RELIABLE_STOP_PROOF", None
        if not revalidated:
            return "REJECT", "REVALIDATION_REQUIRED", None
        return "ALLOW", None, {"state": after}
    raise VectorError(f"unknown lifecycle event: {event!r}")


def _migration_post(before: dict, service_generation: int, authority_generation: int, **overrides):
    post = {
        "owner_cpu": before["cpu"],
        "owner_cpu_generation": before["cpu_generation"],
        "owner_epoch": before["owner_epoch"],
        "service_generation": service_generation,
        "authority_generation": authority_generation,
        "outstanding_obligations": before["outstanding_obligations"],
    }
    post.update(overrides)
    return post


def _evaluate_migration(migration: dict):
    before = migration["owner_before"]
    service_generation = migration["service_generation"]
    authority_generation = migration["authority_generation"]
    stop = migration["stop_proof"]
    commit = migration["commit"]
    unchanged = _migration_post(before, service_generation, authority_generation)

    if stop["kind"] != "reliable_stop":
        return "REJECT", "NO_RELIABLE_STOP_PROOF", unchanged
    if stop["cpu"] != before["cpu"] or stop["cpu_generation"] != before["cpu_generation"]:
        return "REJECT", "STOP_PROOF_IDENTITY_MISMATCH", unchanged

    target = migration["target"]
    outcome, reason, _ = evaluate_eligibility(
        target["profile"], target["request"], True, target["current_epochs"]
    )
    if outcome != "ALLOW":
        return "REJECT", "TARGET_NOT_ELIGIBLE:" + reason, unchanged

    if not commit["attempted"]:
        return "REJECT", "COMMIT_NOT_ATTEMPTED", unchanged
    if commit["service_generation"] != service_generation:
        return "REJECT", "SERVICE_GENERATION_CHANGED", unchanged
    if commit["authority_generation"] != authority_generation:
        return "REJECT", "AUTHORITY_GENERATION_CHANGED", unchanged
    if commit["owner_epoch"] <= before["owner_epoch"]:
        return "REJECT", "OWNER_EPOCH_NOT_MONOTONIC", unchanged
    request = target["request"]
    moved = _migration_post(
        before,
        service_generation,
        authority_generation,
        owner_cpu=request["cpu"],
        owner_cpu_generation=request["cpu_generation"],
        owner_epoch=commit["owner_epoch"],
    )
    return "ALLOW", None, moved


def _evaluate_retirement(retirement: dict):
    obligations = retirement["outstanding_obligations"]
    post = {
        "retired": False,
        "outstanding_obligations": obligations,
        "service_generation": retirement["service_generation"],
        "authority_generation": retirement["authority_generation"],
    }
    if retirement["stop_proof"] != "reliable_stop":
        return "REJECT", "NO_RELIABLE_STOP_PROOF", post
    if obligations != 0:
        return "REJECT", "OLD_OBLIGATIONS_REMAIN", post
    post["retired"] = True
    return "ALLOW", None, post


def _evaluate_billing(billing: dict):
    if billing["eligible_cpu_count"] == 0:
        return "REJECT", "BILLING_EMPTY_ELIGIBLE_SET", None
    if (
        billing["cpu_budget_total_ns"]
        > billing["eligible_cpu_count"] * billing["accounting_period_ns"]
    ):
        return "REJECT", "BILLING_OVER_CAPACITY_BOUND", None
    if billing["recovery_cpu_reserve_ns"] > billing["cpu_budget_total_ns"]:
        return "REJECT", "RECOVERY_RESERVE_INVALID", None

    seen = set()
    for charge in billing["charges"]:
        if charge["charge_id"] in seen:
            return "REJECT", "DUPLICATE_CHARGE", None
        seen.add(charge["charge_id"])
        if (
            charge["service_generation"] != billing["service_generation"]
            or charge["authority_generation"] != billing["authority_generation"]
        ):
            return "REJECT", "BILLING_GENERATION_MIX", None

    if billing["unknown_charge_ns"] > 0 and not billing["retain_unknown_metering"]:
        return "REJECT", "UNKNOWN_METERING_NOT_RETAINED", None
    charged = sum(charge["ns"] for charge in billing["charges"]) + billing["unknown_charge_ns"]
    if charged > billing["cpu_budget_total_ns"]:
        return "REJECT", "BILLING_OVER_GRANT", None
    return "ALLOW", None, {
        "charged_ns": charged,
        "remaining_ns": billing["cpu_budget_total_ns"] - charged,
    }


# --------------------------------------------------------------------------
# Candidate snapshot encoding v1 (independent of any existing wire format).
# --------------------------------------------------------------------------

_ONLINE_TO_TAG = {"Unknown": 0, "Online": 1, "Offline": 2}
_HEALTH_TO_TAG = {"Unknown": 0, "Healthy": 1, "Unhealthy": 2, "Draining": 3, "Suspect": 4}
_ADMISSION_TO_TAG = {"Unknown": 0, "Admitted": 1, "NotAdmitted": 2}
_ONLINE_FROM_TAG = {value: key for key, value in _ONLINE_TO_TAG.items()}
_HEALTH_FROM_TAG = {value: key for key, value in _HEALTH_TO_TAG.items()}
_ADMISSION_FROM_TAG = {value: key for key, value in _ADMISSION_TO_TAG.items()}

_HEADER_FORMAT = "<8sHHIQQQQIIQ"
_RECORD_FORMAT = "<IIQBBBBIQQ"


def _config_digest_bytes(profile: dict) -> bytes:
    text = profile.get("config_digest")
    if not isinstance(text, str) or len(text) != 64:
        raise EncodingError("MissingConfigDigest")
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise EncodingError("MissingConfigDigest") from None
    if not any(raw):
        raise EncodingError("MissingConfigDigest")
    return raw


def encode_snapshot_v1(profile: dict) -> bytes:
    """Encode the canonical candidate snapshot layout (NOT an existing ABI)."""
    if profile["version"] != SNAPSHOT_VERSION:
        raise EncodingError("UnsupportedVersion")
    if profile["generation"] == 0:
        raise EncodingError("ZeroProfileGeneration")
    if profile["topology_epoch"] == 0:
        raise EncodingError("ZeroTopologyEpoch")
    if profile["config_epoch"] == 0:
        raise EncodingError("ZeroConfigEpoch")
    if profile["snapshot_seq"] == 0:
        raise EncodingError("ZeroSnapshotSeq")
    records = profile["records"]
    if len(records) > MAX_CPU_RECORDS:
        raise EncodingError("TooManyRecords")
    previous = -1
    for record in records:
        if record["generation"] == 0:
            raise EncodingError("ZeroCpuGeneration")
        if record["cpu"] < previous:
            raise EncodingError("NonCanonicalOrder")
        if record["cpu"] == previous:
            raise EncodingError("DuplicateCpu")
        previous = record["cpu"]

    header = struct.pack(
        _HEADER_FORMAT,
        SNAPSHOT_MAGIC,
        SNAPSHOT_VERSION,
        0,
        0,
        profile["generation"],
        profile["topology_epoch"],
        profile["config_epoch"],
        profile["snapshot_seq"],
        len(records),
        SNAPSHOT_RECORD_BYTES,
        0,
    )
    header += _config_digest_bytes(profile)
    assert len(header) == 96
    body = bytearray()
    for record in records:
        body += struct.pack(
            _RECORD_FORMAT,
            record["cpu"],
            record["partition"],
            record["generation"],
            _ONLINE_TO_TAG[record["online"]],
            _HEALTH_TO_TAG[record["health"]],
            _ADMISSION_TO_TAG[record["admission"]],
            1 if record["isa"]["known"] else 0,
            0,
            record["isa"]["bits"],
            0,
        )
    digest = hashlib.sha256(header + bytes(body)).digest()
    return header + digest + bytes(body)


def decode_snapshot_v1(data: bytes) -> tuple[dict | None, str | None]:
    """Decode/validate a candidate snapshot and return (profile, reason)."""
    if len(data) < SNAPSHOT_HEADER_BYTES:
        return None, "TruncatedHeader"
    (
        magic,
        version,
        flags,
        reserved,
        profile_generation,
        topology_epoch,
        config_epoch,
        snapshot_seq,
        count,
        stride,
        reserved2,
    ) = struct.unpack_from(_HEADER_FORMAT, data, 0)
    if magic != SNAPSHOT_MAGIC:
        return None, "BadMagic"
    if version != SNAPSHOT_VERSION:
        return None, "UnsupportedVersion"
    if flags != 0:
        return None, "NonZeroFlags"
    if reserved != 0 or reserved2 != 0:
        return None, "NonZeroReserved"
    if count > MAX_CPU_RECORDS:
        return None, "TooManyRecords"
    if stride != SNAPSHOT_RECORD_BYTES:
        return None, "BadRecordStride"
    if len(data) != SNAPSHOT_HEADER_BYTES + count * SNAPSHOT_RECORD_BYTES:
        return None, "BadLength"
    config_digest = data[64:96]
    if not any(config_digest):
        return None, "MissingConfigDigest"
    prefix = data[:96]
    stored_digest = data[96:128]
    body = data[128:]
    if hashlib.sha256(prefix + body).digest() != stored_digest:
        return None, "BadDigest"
    if profile_generation == 0:
        return None, "ZeroProfileGeneration"
    if topology_epoch == 0:
        return None, "ZeroTopologyEpoch"
    if config_epoch == 0:
        return None, "ZeroConfigEpoch"
    if snapshot_seq == 0:
        return None, "ZeroSnapshotSeq"

    records = []
    previous = -1
    for index in range(count):
        offset = SNAPSHOT_HEADER_BYTES + index * SNAPSHOT_RECORD_BYTES
        (
            cpu,
            partition,
            generation,
            online_tag,
            health_tag,
            admission_tag,
            isa_tag,
            reserved_a,
            isa_bits,
            reserved_b,
        ) = struct.unpack_from(_RECORD_FORMAT, data, offset)
        if reserved_a != 0 or reserved_b != 0:
            return None, "NonZeroReserved"
        if (
            online_tag not in _ONLINE_FROM_TAG
            or health_tag not in _HEALTH_FROM_TAG
            or admission_tag not in _ADMISSION_FROM_TAG
        ):
            return None, "BadStateTag"
        if isa_tag not in (0, 1):
            return None, "BadIsaTag"
        if generation == 0:
            return None, "ZeroCpuGeneration"
        if cpu < previous:
            return None, "NonCanonicalOrder"
        if cpu == previous:
            return None, "DuplicateCpu"
        previous = cpu
        if isa_tag == 0 and isa_bits != 0:
            return None, "BadIsaTag"
        records.append(
            {
                "cpu": cpu,
                "generation": generation,
                "online": _ONLINE_FROM_TAG[online_tag],
                "health": _HEALTH_FROM_TAG[health_tag],
                "admission": _ADMISSION_FROM_TAG[admission_tag],
                "isa": {"known": bool(isa_tag), "bits": isa_bits},
                "partition": partition,
            }
        )
    profile = {
        "version": version,
        "generation": profile_generation,
        "topology_epoch": topology_epoch,
        "config_epoch": config_epoch,
        "snapshot_seq": snapshot_seq,
        "config_digest": config_digest.hex(),
        "records": records,
    }
    return profile, None


def _mutate_snapshot(raw: bytes, mutation: dict) -> bytes:
    data = bytearray(raw)
    offset = mutation["offset"]
    replacement = bytes.fromhex(mutation["replacement_hex"])
    if offset < 0 or offset + len(replacement) > len(data):
        raise VectorError(f"mutation outside snapshot bytes: offset {offset}")
    data[offset : offset + len(replacement)] = replacement
    if mutation.get("recompute_digest"):
        digest = hashlib.sha256(bytes(data[:96]) + bytes(data[128:])).digest()
        data[96:128] = digest
    return bytes(data)


def _evaluate_encoding(case: dict):
    try:
        raw = encode_snapshot_v1(case["profile"])
    except EncodingError as error:
        return "REJECT", error.reason, None
    if "mutation" in case:
        raw = _mutate_snapshot(raw, case["mutation"])
    if "truncate_bytes" in case:
        cut = case["truncate_bytes"]
        raw = raw[: max(0, len(raw) - cut)]
    _, reason = decode_snapshot_v1(raw)
    if reason is not None:
        return "REJECT", reason, None
    return "ALLOW", None, None


# --------------------------------------------------------------------------
# Case evaluation and vector validation.
# --------------------------------------------------------------------------


def evaluate_case(case: dict):
    """Return (outcome, reason, post) for one validated vector case."""
    mode = case["mode"]
    if mode == "model":
        return evaluate_eligibility(case["profile"], case["request"], False, None)
    if mode == "observation":
        return evaluate_eligibility(
            case["profile"], case["request"], True, case["current_epochs"]
        )
    if mode == "generation":
        return _evaluate_generation(case["generation"])
    if mode == "lifecycle":
        return _evaluate_lifecycle(case["lifecycle"])
    if mode == "migration":
        return _evaluate_migration(case["migration"])
    if mode == "retirement":
        return _evaluate_retirement(case["retirement"])
    if mode == "billing":
        return _evaluate_billing(case["billing"])
    if mode == "encoding":
        return _evaluate_encoding(case)
    raise VectorError(f"unknown case mode: {mode!r}")


def _validate_triplet(state: dict, where: str) -> None:
    _require(isinstance(state, dict), f"{where}: state must be an object")
    _require(state.get("online") in ONLINE_VALUES, f"{where}: bad online state")
    _require(state.get("health") in HEALTH_VALUES, f"{where}: bad health state")
    _require(state.get("admission") in ADMISSION_VALUES, f"{where}: bad admission state")


def _validate_profile(profile, where: str, encoding: bool = False) -> None:
    _require(isinstance(profile, dict), f"{where}: profile must be an object")
    _require(isinstance(profile.get("version"), int), f"{where}: version")
    _require(_is_u64(profile.get("generation")), f"{where}: generation")
    _require(_is_u64(profile.get("topology_epoch")), f"{where}: topology_epoch")
    _require(_is_u64(profile.get("config_epoch")), f"{where}: config_epoch")
    _require(_is_u64(profile.get("snapshot_seq")), f"{where}: snapshot_seq")
    records = profile.get("records")
    _require(isinstance(records, list), f"{where}: records must be a list")
    _require(len(records) <= MAX_CPU_RECORDS, f"{where}: more than {MAX_CPU_RECORDS} records")
    for index, record in enumerate(records):
        rwhere = f"{where}.records[{index}]"
        _require(isinstance(record, dict), f"{rwhere}: record must be an object")
        _require(_is_u32(record.get("cpu")), f"{rwhere}: cpu must be u32")
        _require(_is_u64(record.get("generation")), f"{rwhere}: generation must be u64")
        _require(_is_u32(record.get("partition")), f"{rwhere}: partition must be u32")
        _require(record.get("online") in ONLINE_VALUES, f"{rwhere}: online")
        _require(record.get("health") in HEALTH_VALUES, f"{rwhere}: health")
        _require(record.get("admission") in ADMISSION_VALUES, f"{rwhere}: admission")
        isa = record.get("isa")
        _require(isinstance(isa, dict), f"{rwhere}: isa must be an object")
        _require(isinstance(isa.get("known"), bool), f"{rwhere}: isa.known must be bool")
        _require(_is_u64(isa.get("bits")), f"{rwhere}: isa.bits must be u64")
    if encoding:
        _require(isinstance(profile.get("config_digest"), str), f"{where}: config_digest")


def _validate_request(request, where: str) -> None:
    _require(isinstance(request, dict), f"{where}: request must be an object")
    _require(_is_u32(request.get("cpu")), f"{where}: request.cpu must be u32")
    _require(
        _is_u64(request.get("profile_generation")),
        f"{where}: request.profile_generation must be u64",
    )
    _require(
        _is_u64(request.get("cpu_generation")),
        f"{where}: request.cpu_generation must be u64",
    )
    _require(
        _is_u64(request.get("required_features")),
        f"{where}: request.required_features must be u64",
    )
    for key, list_key in (("affinity", "cpus"), ("partitions", "partitions")):
        constraint = request.get(key)
        _require(isinstance(constraint, dict), f"{where}: {key} must be an object")
        kind = constraint.get("kind")
        _require(kind in ("Any", "Only"), f"{where}: {key}.kind must be Any or Only")
        if kind == "Only":
            values = constraint.get(list_key)
            _require(isinstance(values, list), f"{where}: {key}.{list_key} must be a list")
            _require(len(values) <= MAX_CPU_RECORDS, f"{where}: {key} too large")
            _require(
                all(_is_u32(value) for value in values),
                f"{where}: {key}.{list_key} entries must be u32",
            )


def _validate_case(case, index: int) -> None:
    where = f"cases[{index}]"
    _require(isinstance(case, dict), f"{where}: case must be an object")
    _require(isinstance(case.get("id"), str) and case["id"], f"{where}: id")
    where = f"case {case['id']}"
    _require(case.get("mode") in MODES, f"{where}: unknown mode")
    _require(case.get("gap") in GAP_KINDS, f"{where}: unknown gap kind")
    _require(case.get("kind") in ("positive", "negative"), f"{where}: kind")
    _require(
        isinstance(case.get("note"), str) and len(case["note"]) >= 8,
        f"{where}: note must explain the case",
    )
    covers = case.get("covers")
    _require(
        isinstance(covers, list)
        and covers
        and all(isinstance(tag, str) and tag for tag in covers),
        f"{where}: covers",
    )
    expected = case.get("expected")
    _require(isinstance(expected, dict), f"{where}: expected")
    outcome = expected.get("outcome")
    _require(outcome in ("ALLOW", "REJECT"), f"{where}: expected.outcome")
    if outcome == "REJECT":
        _require(is_valid_reason(expected.get("reason")), f"{where}: expected.reason")
    else:
        _require("reason" not in expected, f"{where}: ALLOW must not carry a reason")
    wanted = "ALLOW" if case["kind"] == "positive" else "REJECT"
    _require(outcome == wanted, f"{where}: kind/outcome disagree")

    mode = case["mode"]
    if mode in ("model", "observation"):
        _validate_profile(case.get("profile"), where)
        _validate_request(case.get("request"), where)
        if mode == "observation":
            current = case.get("current_epochs")
            _require(isinstance(current, dict), f"{where}: current_epochs")
            for key in ("topology_epoch", "config_epoch", "snapshot_seq"):
                _require(_is_u64(current.get(key)), f"{where}: current_epochs.{key}")
        else:
            _require("current_epochs" not in case, f"{where}: model mode has no epochs")
    elif mode == "generation":
        generation = case.get("generation")
        _require(isinstance(generation, dict), f"{where}: generation")
        _require(_is_u64(generation.get("current")), f"{where}: generation.current")
        _require(isinstance(generation.get("advance"), bool), f"{where}: generation.advance")
    elif mode == "lifecycle":
        lifecycle = case.get("lifecycle")
        _require(isinstance(lifecycle, dict), f"{where}: lifecycle")
        _validate_triplet(lifecycle.get("from"), f"{where}.from")
        _validate_triplet(lifecycle.get("to"), f"{where}.to")
        _require(lifecycle.get("event") in LIFECYCLE_EVENTS, f"{where}: event")
        _require(isinstance(lifecycle.get("bump_topology_epoch"), bool), f"{where}: bump")
        _require(lifecycle.get("stop_proof") in STOP_PROOFS, f"{where}: stop_proof")
        _require(isinstance(lifecycle.get("owner_transferred"), bool), f"{where}: transfer")
        _require(isinstance(lifecycle.get("revalidation_done"), bool), f"{where}: revalidation")
    elif mode == "migration":
        migration = case.get("migration")
        _require(isinstance(migration, dict), f"{where}: migration")
        _require(_is_u64(migration.get("service_generation")), f"{where}: service_generation")
        _require(
            _is_u64(migration.get("authority_generation")), f"{where}: authority_generation"
        )
        before = migration.get("owner_before")
        _require(isinstance(before, dict), f"{where}: owner_before")
        _require(_is_u32(before.get("cpu")), f"{where}: owner_before.cpu")
        _require(_is_u64(before.get("cpu_generation")), f"{where}: owner_before.cpu_generation")
        _require(_is_u64(before.get("owner_epoch")), f"{where}: owner_before.owner_epoch")
        _require(
            _is_u64(before.get("outstanding_obligations")),
            f"{where}: owner_before.outstanding_obligations",
        )
        stop = migration.get("stop_proof")
        _require(isinstance(stop, dict), f"{where}: stop_proof")
        _require(stop.get("kind") in STOP_PROOFS, f"{where}: stop_proof.kind")
        _require(_is_u32(stop.get("cpu")), f"{where}: stop_proof.cpu")
        _require(_is_u64(stop.get("cpu_generation")), f"{where}: stop_proof.cpu_generation")
        target = migration.get("target")
        _require(isinstance(target, dict), f"{where}: target")
        _validate_profile(target.get("profile"), f"{where}.target")
        _validate_request(target.get("request"), f"{where}.target")
        current = target.get("current_epochs")
        _require(isinstance(current, dict), f"{where}: target.current_epochs")
        for key in ("topology_epoch", "config_epoch", "snapshot_seq"):
            _require(_is_u64(current.get(key)), f"{where}: target.current_epochs.{key}")
        commit = migration.get("commit")
        _require(isinstance(commit, dict), f"{where}: commit")
        _require(isinstance(commit.get("attempted"), bool), f"{where}: commit.attempted")
        _require(_is_u64(commit.get("owner_epoch")), f"{where}: commit.owner_epoch")
        _require(
            _is_u64(commit.get("service_generation")),
            f"{where}: commit.service_generation",
        )
        _require(
            _is_u64(commit.get("authority_generation")),
            f"{where}: commit.authority_generation",
        )
        _require(isinstance(expected.get("post"), dict), f"{where}: migration expects post")
    elif mode == "retirement":
        retirement = case.get("retirement")
        _require(isinstance(retirement, dict), f"{where}: retirement")
        _require(_is_u64(retirement.get("service_generation")), f"{where}: service_generation")
        _require(
            _is_u64(retirement.get("authority_generation")), f"{where}: authority_generation"
        )
        _require(_is_u32(retirement.get("cpu")), f"{where}: retirement.cpu")
        _require(_is_u64(retirement.get("cpu_generation")), f"{where}: cpu_generation")
        _require(retirement.get("stop_proof") in STOP_PROOFS, f"{where}: stop_proof")
        _require(
            _is_u64(retirement.get("outstanding_obligations")),
            f"{where}: outstanding_obligations",
        )
    elif mode == "billing":
        billing = case.get("billing")
        _require(isinstance(billing, dict), f"{where}: billing")
        _require(_is_u64(billing.get("eligible_cpu_count")), f"{where}: eligible_cpu_count")
        for key in (
            "accounting_period_ns",
            "cpu_budget_total_ns",
            "recovery_cpu_reserve_ns",
            "service_generation",
            "authority_generation",
            "unknown_charge_ns",
        ):
            _require(_is_u64(billing.get(key)), f"{where}: billing.{key}")
        _require(isinstance(billing.get("retain_unknown_metering"), bool), f"{where}: retain")
        charges = billing.get("charges")
        _require(isinstance(charges, list), f"{where}: charges")
        for index, charge in enumerate(charges):
            cwhere = f"{where}.charges[{index}]"
            _require(isinstance(charge, dict), f"{cwhere}: object")
            _require(isinstance(charge.get("charge_id"), str), f"{cwhere}: charge_id")
            _require(_is_u32(charge.get("cpu")), f"{cwhere}: cpu")
            _require(_is_u64(charge.get("cpu_generation")), f"{cwhere}: cpu_generation")
            _require(_is_u64(charge.get("ns")), f"{cwhere}: ns")
            _require(_is_u64(charge.get("service_generation")), f"{cwhere}: service_generation")
            _require(
                _is_u64(charge.get("authority_generation")),
                f"{cwhere}: authority_generation",
            )
    elif mode == "encoding":
        _validate_profile(case.get("profile"), where, encoding=True)
        if "mutation" in case:
            mutation = case["mutation"]
            _require(isinstance(mutation, dict), f"{where}: mutation")
            _require(_is_u64(mutation.get("offset")), f"{where}: mutation.offset")
            _require(
                isinstance(mutation.get("replacement_hex"), str),
                f"{where}: mutation.replacement_hex",
            )
            _require(
                isinstance(mutation.get("recompute_digest", False), bool),
                f"{where}: mutation.recompute_digest",
            )
        if "truncate_bytes" in case:
            _require(_is_u64(case["truncate_bytes"]), f"{where}: truncate_bytes")


def validate_vectors(data: dict) -> None:
    _require(isinstance(data, dict), "vector root must be an object")
    _require(
        data.get("artifact_status") == ARTIFACT_STATUS,
        "vector artifact_status must be CANDIDATE_IMPLEMENTATION_SPEC",
    )
    _require(data.get("spec_version") == SPEC_VERSION, "spec_version mismatch")
    _require(data.get("vectors_version") == VECTORS_VERSION, "vectors_version mismatch")
    _require(data.get("gap_kinds") == list(GAP_KINDS), "gap_kinds must list the eight gaps")
    _require(
        set(data.get("required_coverage", [])) == set(REQUIRED_COVERAGE),
        "required_coverage differs from the oracle's pinned coverage set",
    )
    oracle = data.get("oracle")
    _require(isinstance(oracle, dict), "oracle binding")
    _require(oracle.get("id") == ORACLE_ID, "oracle.id mismatch")
    _require(oracle.get("version") == ORACLE_VERSION, "oracle.version mismatch")
    constants = data.get("constants")
    _require(isinstance(constants, dict), "constants")
    _require(constants.get("model_version") == MODEL_VERSION, "constants.model_version")
    _require(
        constants.get("max_snapshot_records") == MAX_CPU_RECORDS,
        "constants.max_snapshot_records",
    )
    _require(
        constants.get("snapshot_header_bytes") == SNAPSHOT_HEADER_BYTES,
        "constants.snapshot_header_bytes",
    )
    _require(
        constants.get("snapshot_record_bytes") == SNAPSHOT_RECORD_BYTES,
        "constants.snapshot_record_bytes",
    )
    _require(
        constants.get("snapshot_max_bytes") == SNAPSHOT_MAX_BYTES,
        "constants.snapshot_max_bytes",
    )
    _require(constants.get("max_cpu_id") == U32_MAX, "constants.max_cpu_id")
    _require(constants.get("max_generation") == U64_MAX, "constants.max_generation")
    _require(constants.get("wire_version") == SNAPSHOT_VERSION, "constants.wire_version")

    cases = data.get("cases")
    _require(isinstance(cases, list), "cases must be a list")
    _require(len(cases) >= 20, "at least 20 cases are required")
    seen_ids = set()
    seen_gaps = set()
    seen_coverage = set()
    for index, case in enumerate(cases):
        _validate_case(case, index)
        _require(case["id"] not in seen_ids, f"duplicate case id: {case['id']}")
        seen_ids.add(case["id"])
        seen_gaps.add(case["gap"])
        seen_coverage.update(case["covers"])
    missing_gaps = set(GAP_KINDS) - seen_gaps
    _require(not missing_gaps, f"cases do not cover gap kinds: {sorted(missing_gaps)}")
    missing_coverage = set(REQUIRED_COVERAGE) - seen_coverage
    _require(not missing_coverage, f"cases miss required coverage: {sorted(missing_coverage)}")
    positives = sum(1 for case in cases if case["kind"] == "positive")
    negatives = len(cases) - positives
    _require(positives >= 8, "at least 8 positive cases are required")
    _require(negatives >= 8, "at least 8 negative cases are required")


def run_vectors(data: dict):
    """Validate and recompute every case.  Returns (summary, mismatches)."""
    validate_vectors(data)
    mismatches = []
    mode_counts = {}
    allow_count = 0
    for case in data["cases"]:
        mode_counts[case["mode"]] = mode_counts.get(case["mode"], 0) + 1
        outcome, reason, post = evaluate_case(case)
        expected = case["expected"]
        if outcome == "ALLOW":
            allow_count += 1
        ok = outcome == expected["outcome"]
        if ok and outcome == "REJECT":
            ok = reason == expected["reason"]
        if ok and "post" in expected:
            ok = post == expected["post"]
        if not ok:
            mismatches.append(
                {
                    "id": case["id"],
                    "expected": expected,
                    "actual": {
                        "outcome": outcome,
                        "reason": reason,
                        "post": post,
                    },
                }
            )
    summary = {
        "ok": not mismatches,
        "artifact_status": ARTIFACT_STATUS,
        "independent_review": FORMAL_VERDICT,
        "formal_freeze": FORMAL_VERDICT,
        "formal_verdict": FORMAL_VERDICT,
        "gate_effect": GATE_EFFECT,
        "g1_gate": "NOT_READY",
        "spec_version": data["spec_version"],
        "vectors_version": data["vectors_version"],
        "oracle_id": ORACLE_ID,
        "oracle_version": ORACLE_VERSION,
        "case_count": len(data["cases"]),
        "mode_counts": dict(sorted(mode_counts.items())),
        "allow_count": allow_count,
        "reject_count": len(data["cases"]) - allow_count,
        "mismatches": mismatches,
    }
    return summary, mismatches


def _sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def digests(vectors_path: Path) -> dict:
    paths = {
        "spec_sha256": ROOT / SPEC_REL,
        "vectors_sha256": vectors_path,
        "oracle_sha256": Path(__file__).resolve(),
        "freeze_register_sha256": ROOT
        / "docs/design/v0.30.3/contracts/g1/freeze_register.json",
        "profile_candidate_sha256": ROOT
        / "docs/design/v0.30.3/contracts/g1/profile_candidate.json",
        "unified_cpu_rs_sha256": ROOT / "crates/kernel-core/src/security/unified_cpu.rs",
        "unified_cpu_observation_rs_sha256": ROOT
        / "crates/kernel-core/src/security/unified_cpu_observation.rs",
    }
    return {name: _sha256_file(path) for name, path in paths.items()}


def load_vectors(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise VectorError(f"cannot read vectors file {path}: {error}") from None
    except json.JSONDecodeError as error:
        raise VectorError(f"vectors file is not valid JSON: {error}") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify CyxiaOS f02-g1-if01-v1 candidate vectors (preparation only)."
    )
    parser.add_argument("--vectors", default=str(DEFAULT_VECTORS))
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="print only one line (exit code still follows the documented codes)",
    )
    args = parser.parse_args(argv)
    vectors_path = Path(args.vectors).resolve()
    try:
        data = load_vectors(vectors_path)
        summary, mismatches = run_vectors(data)
        summary["digests"] = digests(vectors_path)
    except VectorError as error:
        print(json.dumps({"ok": False, "error": "invalid_vectors", "detail": str(error)}))
        return EXIT_INVALID
    except Exception as error:  # pragma: no cover - internal safety net
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "oracle_internal_error",
                    "detail": f"{type(error).__name__}: {error}",
                }
            )
        )
        return EXIT_INVALID

    if args.quiet:
        print(
            "ok={ok} cases={n} allow={a} reject={r} mismatches={m}".format(
                ok=str(summary["ok"]).lower(),
                n=summary["case_count"],
                a=summary["allow_count"],
                r=summary["reject_count"],
                m=len(mismatches),
            )
        )
    else:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return EXIT_OK if not mismatches else EXIT_MISMATCH


if __name__ == "__main__":
    sys.exit(main())

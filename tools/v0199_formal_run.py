#!/usr/bin/env python3
"""Freeze candidate Verdict v4 inputs and verify an independently pinned run.

The pre-run manifest pins expected inputs, including the checker and its
configuration. Capture custody and semantic adjudication happen afterward.
Printing a candidate digest does not authenticate it.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

if __package__:
    from . import design_archive
    from .check_prototype_evidence import exact_keys
    from .verify_v0199_a53_handoff import OPEN_DIRECTORY, _artifact
    from .verify_v0199_verdicts import (
        CLASSES, FIELDS, digest, hash_value, inventory, require, safe_file, sha_path, strict_json,
    )
    from .verify_v020_g0_freeze import (
        BASELINE as G1_BASELINE, G1_PARAMETER_BINDINGS as G1_BINDINGS, LOCK as G0_LOCK,
        ROOT, freeze_digest, registry_owners, verify as verify_g0,
    )
else:
    import design_archive
    from check_prototype_evidence import exact_keys
    from verify_v0199_a53_handoff import OPEN_DIRECTORY, _artifact
    from verify_v0199_verdicts import (
        CLASSES, FIELDS, digest, hash_value, inventory, require, safe_file, sha_path, strict_json,
    )
    from verify_v020_g0_freeze import (
        BASELINE as G1_BASELINE, G1_PARAMETER_BINDINGS as G1_BINDINGS, LOCK as G0_LOCK,
        ROOT, freeze_digest, registry_owners, verify as verify_g0,
    )


SCHEMA = "cyxia-verdict-pre-run/v1"
PLAN_SCHEMA = "cyxia-verdict-run-plan/v1"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
ARTIFACT_FIELDS = {"path", "bytes", "sha256"}
RUN_ARTIFACTS = ("security_profile", "rule_profile", "platform")
PROOF_ARTIFACTS = ("binary", "input", "checker", "checker_config")
RUN_PLAN_FIELDS = {"schema", "scope", "run_id", "source_commit", "source_tree", "proofs", *RUN_ARTIFACTS}
RUN_OPTIONAL = {"g1_prerequisite"}
PROOF_HASHES = {"design_hash", "security_profile_hash", "rule_hash", "binary_hash", "input_hash"}
PROOF_FIELDS = {"test_id", "proof_class", *FIELDS, *PROOF_ARTIFACTS}
EXTRA_ARTIFACTS = {"artifacts"}
G1_PREREQUISITE = "cyxia-g1-prerequisite/v1"
G1_EVIDENCE = {
    "abi_media_schema", "parameter_use", "native_restore", "native_gc",
    "native_file_transactions", "native_shared_resources", "d4_migration",
}

_RULE_HEADER = struct.Struct("<IHHQIIQ")
_RULE = struct.Struct("<IHHQHHHHII")
_PREDICATE = struct.Struct("<HB5sQ")
_RULE_VALUE = struct.Struct("<HHI")


def _uint(value, bits):
    return type(value) is int and 0 <= value < 1 << bits


def _source_id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) and value != "0" * 40


def _source_design(source_root, commit, tree):
    require(_source_id(commit) and _source_id(tree), "invalid source commit or tree")
    git = ["git", "--no-replace-objects", "-C", str(source_root)]
    try:
        actual = subprocess.check_output([*git, "rev-parse", f"{commit}^{{commit}}", f"{commit}^{{tree}}"],
                                         stderr=subprocess.DEVNULL, text=True, timeout=10).splitlines()
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("frozen source commit is unavailable") from error
    require(actual == [commit, tree], "source commit/tree mismatch")
    locked = frozen_source_blob(source_root, commit, G0_LOCK)
    require(locked == design_archive.legacy_file(ROOT, G0_LOCK).read_bytes(), "frozen source G0 lock differs from the verifier's lock")

    def read_source(path):
        return locked if path == G0_LOCK else frozen_source_blob(source_root, commit, path)

    return verify_g0(read_source=read_source)["baseline_sha256"]


def verify_artifact(root: Path, descriptor: dict, *, read_limit: int | None = None,
                    copy_to: Path | None = None) -> bytes | None:
    """Verify one pinned regular file, optionally retaining the hashed bytes."""
    require(read_limit is None or type(read_limit) is int and read_limit > 0, "invalid artifact read limit")
    fd = os.open(root, OPEN_DIRECTORY)
    try:
        if copy_to is None:
            body = _artifact(fd, descriptor, read_limit)
        else:
            with copy_to.open("xb") as sink:
                body = _artifact(fd, descriptor, read_limit, sink=sink)
    finally:
        os.close(fd)
    return None if body is None else bytes(body)


def frozen_source_blob(source_root, commit, path):
    git = ["git", "--no-replace-objects", "-C", str(source_root)]
    try:
        return subprocess.check_output(
            [*git, "cat-file", "blob", f"{commit}:{path}"],
            stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as error:
        if isinstance(error, subprocess.CalledProcessError) and Path(path).is_relative_to("docs/design"):
            # Never substitute the current checkout for the commit named by the proof.
            raw = frozen_source_blob(source_root, commit, design_archive.ARCHIVE)
            return design_archive.read_member(raw, path)
        raise ValueError(f"frozen source file is unavailable: {path}") from error


def verify_g1_prerequisite(run, input_root, *, source_root=ROOT):
    """Read the G1 adjudication bound by the independently pinned pre-run manifest."""
    if "g1_prerequisite" not in run:
        return {"status": "NOT_RUN", "reason": "G1 prerequisite absent from the frozen run"}
    anchor = run["g1_prerequisite"]
    exact_keys(anchor, ARTIFACT_FIELDS)
    evidence = strict_json(verify_artifact(input_root, anchor, read_limit=MAX_MANIFEST_BYTES))
    exact_keys(evidence, {"schema", "source_commit", "source_tree", "design_hash", "proofs"})
    require(evidence["schema"] == G1_PREREQUISITE and all(
        evidence[key] == run[key] for key in ("source_commit", "source_tree", "design_hash")
    ), "G1 prerequisite belongs to a different source or baseline")
    proofs = evidence["proofs"]
    exact_keys(proofs, G1_EVIDENCE)
    for name, proof in proofs.items():
        exact_keys(proof, {"status", "artifact"})
        require(proof["status"] == "PASS", f"G1 prerequisite is open: {name}")
        artifact = proof["artifact"]
        exact_keys(artifact, ARTIFACT_FIELDS)
        require(_uint(artifact["bytes"], 64) and artifact["bytes"] > 0, "empty G1 proof artifact")
        if name != "parameter_use":
            verify_artifact(input_root, artifact)
            continue
        parameters = strict_json(verify_artifact(input_root, artifact, read_limit=MAX_MANIFEST_BYTES))
        require(isinstance(parameters, dict) and all(
            parameters.get(key) == run[key] for key in ("source_commit", "source_tree")
        ), "G1 parameter report belongs to a different source")
        commit = run["source_commit"]
        baseline = frozen_source_blob(source_root, commit, G1_BASELINE)
        baseline_digest = digest(baseline)
        lock = strict_json(frozen_source_blob(source_root, commit, G0_LOCK))
        require(lock["baseline_sha256"] == freeze_digest(lock["sources"]) == run["design_hash"]
                and lock["sources"][G1_BASELINE] == baseline_digest,
                "frozen implementation baseline differs from the G0 lock")
        require(parameters["status"] == "PASS" and parameters["baseline_sha256"] == baseline_digest
                and parameters["closure_blockers"] == {} and parameters["unmapped_baseline_keys"] == []
                and _uint(parameters["registered_baseline_keys"], 32)
                and _uint(parameters["verified_registered_bindings"], 32)
                and parameters["registered_baseline_keys"] > 0
                and parameters["verified_registered_bindings"] == parameters["registered_baseline_keys"],
                "G1 parameter use is open or belongs to a different baseline")
        bindings = frozen_source_blob(source_root, commit, G1_BINDINGS)
        registry = strict_json(bindings)
        owners = registry_owners(baseline)
        require(parameters["bindings_sha256"] == digest(bindings)
                and parameters["registered_baseline_keys"] == len(owners)
                and registry["bindings"].keys() == owners.keys()
                and not registry.get("gaps"),
                "G1 parameter report does not bind the frozen registry")
    return {"status": "PASS", "evidence_sha256": anchor["sha256"]}


def _verify_rule_profile(raw):
    require(_RULE_HEADER.size <= len(raw) <= 64 * 1024, "invalid RuleProfile v2 size")
    magic, version, header, generation, count, size, reserved = _RULE_HEADER.unpack_from(raw)
    require((magic, version, header) == (0x43595255, 2, _RULE_HEADER.size)
            and generation > 0 and size == len(raw) and reserved == 0
            and 0 < count <= (len(raw) - header) // (_RULE.size + _RULE_VALUE.size),
            "invalid RuleProfile v2 header")
    offset, previous = header, 0
    for _ in range(count):
        require(offset + _RULE.size <= len(raw), "truncated RuleProfile v2 entry")
        rule, domain, kind, _, policy, predicates, values, zero, length, reserved = _RULE.unpack_from(raw, offset)
        expected_size = _RULE.size + predicates * _PREDICATE.size + values * _RULE_VALUE.size
        require(rule > previous and 1 <= domain <= 15 and kind == 1 and policy <= 2
                and not (policy == 1 and domain in (6, 11, 12, 14))
                and predicates <= 8 and 1 <= values <= 32 and zero == reserved == 0
                and length == expected_size and offset + length <= len(raw), "invalid RuleProfile v2 entry")
        values_at = offset + _RULE.size + predicates * _PREDICATE.size
        for field, compare, padding, _ in _PREDICATE.iter_unpack(raw[offset + _RULE.size:values_at]):
            require(1 <= field <= 7 and 1 <= compare <= 3 and not any(padding), "invalid RuleProfile v2 predicate")
        ordinals, ranks = set(), set()
        for ordinal, rank, reserved in _RULE_VALUE.iter_unpack(raw[values_at:offset + length]):
            require(ordinal != 0xFFFF and rank < values and reserved == 0
                    and ordinal not in ordinals and rank not in ranks, "invalid RuleProfile v2 value")
            ordinals.add(ordinal)
            ranks.add(rank)
        offset += length
        previous = rule
    require(offset == len(raw), "trailing RuleProfile v2 bytes")


def _security_profile_limits():
    # Independently encode the fixed fields in 安§0.8. Only generation and
    # the canonical RuleProfile digest vary in this version.
    raw = bytearray(256)
    struct.pack_into("<Q", raw, 48, 0xF)
    struct.pack_into("<4B2H2BHI", raw, 56, 16, 8, 64, 64, 256, 64, 8, 32, 128, 8192)
    struct.pack_into("<4B2H2BH7B", raw, 72, 16, 16, 64, 32, 2048, 4096, 32, 16, 256, 8, 32, 8, 8, 8, 1, 8)
    struct.pack_into("<5B6H3B3HB", raw, 91, 16, 4, 4, 32, 8, 1000, 60, 1500, 1526, 16384, 16384,
                     8, 8, 16, 30, 200, 3000, 5)
    struct.pack_into("<6H2BH6B2H", raw, 118, 3000, 1000, 16645, 300, 1000, 1000, 32, 16, 16,
                     4, 30, 5, 3, 24, 1, 8, 24)
    struct.pack_into("<5BHIH2B2HB3H3B", raw, 144, 16, 4, 8, 4, 32, 4096, 65536, 600, 32, 16, 256, 1000,
                     3, 100, 1000, 1000, 3, 8, 8)
    struct.pack_into("<5B7HBH11BIQBH", raw, 173, 16, 32, 4, 1, 5, 500, 1000, 250, 100, 100, 5, 50, 4, 30,
                     8, 17, 64, 32, 16, 16, 8, 4, 5, 2, 120, 1_048_576, 17_179_869_184, 1, 45)
    return bytes(raw[48:])


_SECURITY_PROFILE_LIMITS = _security_profile_limits()


def _verify_security_profile(raw, rule_hash):
    require(len(raw) == 256, "invalid SecurityProfile v3 size")
    magic, version, length, generation = struct.unpack_from("<IHHQ", raw)
    require((magic, version, length) == (0x43595350, 3, 256) and generation > 0
            and raw[48:] == _SECURITY_PROFILE_LIMITS, "invalid SecurityProfile v3 fixed fields")
    require(raw[16:48].hex() == rule_hash, "SecurityProfile rule hash does not match the canonical RuleProfile")


def _check_named_artifacts(objects):
    require(type(objects) is dict and len(objects) <= 64, "invalid extra proof artifacts")
    require(all(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name)
                and name not in PROOF_ARTIFACTS for name in objects), "invalid extra proof artifact name")


def load_frozen_run(raw: bytes, locked_digest: str, root: Path, *, source_root: Path | None = None) -> dict:
    """Check pre-run bytes against the approved digest and actual frozen inputs."""
    require(0 < len(raw) <= MAX_MANIFEST_BYTES, "invalid pre-run manifest size")
    require(digest(raw) == hash_value(locked_digest), "pre-run manifest not the locked input")
    try:
        run = strict_json(raw)
    except RecursionError as error:
        raise ValueError("pre-run manifest is too deeply nested") from error
    return _validate_run(run, Path(root), ROOT if source_root is None else Path(source_root))


def _validate_run(run, root, source_root):
    exact_keys(run, RUN_PLAN_FIELDS | {"design_hash", "inventory_sha256"}, RUN_OPTIONAL)
    require(run["schema"] == SCHEMA and run["scope"] in ("g4", "g5"), "invalid formal run schema or scope")
    require(_uint(run["run_id"], 64) and run["run_id"] != 0, "invalid frozen run ID")
    g4, g5, _, inventory_hash = inventory()
    require(run["inventory_sha256"] == inventory_hash, "wrong frozen proof inventory")
    required = g4 if run["scope"] == "g4" else g5
    require(type(run["proofs"]) is list and len(run["proofs"]) <= len(required), "invalid expected proof list")
    design = _source_design(source_root, run["source_commit"], run["source_tree"])
    require(run["design_hash"] == design, "wrong frozen G0 design hash")
    if "g1_prerequisite" in run:
        require(run["scope"] == "g4", "G1 prerequisite applies to the G4 release scope")
        verify_g1_prerequisite(run, root, source_root=source_root)
    rules = verify_artifact(root, run["rule_profile"], read_limit=64 * 1024)
    profile = verify_artifact(root, run["security_profile"], read_limit=256)
    _verify_rule_profile(rules)
    rule_hash = run["rule_profile"]["sha256"]
    profile_hash = run["security_profile"]["sha256"]
    _verify_security_profile(profile, rule_hash)

    verified = {run[name]["path"]: run[name] for name in ("rule_profile", "security_profile")}
    artifacts = [run["platform"]]
    seen = set()
    for proof in run["proofs"]:
        exact_keys(proof, PROOF_FIELDS, EXTRA_ARTIFACTS)
        name = proof["proof_class"]
        test = proof["test_id"]
        require(_uint(test, 32) and isinstance(name, str), "invalid frozen proof key")
        key = (test, CLASSES.get(name))
        require(key in required and key not in seen, "duplicate or unknown formal proof")
        seen.add(key)
        checker_id = proof["checker_id"]
        checker_version = proof["checker_version"]
        require(_uint(checker_id, 32) and checker_id >> 16 == test >> 16 and checker_id & 0xFFFF
                and _uint(checker_version, 32) and checker_version != 0, "invalid frozen checker identity")
        require(all(_uint(proof[field], 64) for field in FIELDS if field not in PROOF_HASHES
                    and field not in ("checker_id", "checker_version")), "invalid frozen epoch, seed or fault point")
        for name in PROOF_ARTIFACTS:
            exact_keys(proof[name], ARTIFACT_FIELDS)
        require((proof["design_hash"], proof["security_profile_hash"], proof["rule_hash"],
                 proof["binary_hash"], proof["input_hash"])
                == (design, profile_hash, rule_hash, proof["binary"]["sha256"], proof["input"]["sha256"]),
                "proof hashes do not bind frozen inputs")
        extra = proof.get("artifacts", {})
        _check_named_artifacts(extra)
        artifacts.extend(proof[name] for name in PROOF_ARTIFACTS)
        artifacts.extend(extra.values())
    for descriptor in artifacts:
        exact_keys(descriptor, ARTIFACT_FIELDS)
        path = descriptor["path"]
        require(isinstance(path, str), "invalid artifact path")
        if path in verified:
            require(descriptor == verified[path] and _uint(descriptor["bytes"], 64),
                    "inconsistent descriptor for frozen artifact")
        else:
            verify_artifact(root, descriptor)
            verified[path] = descriptor
    return run


def freeze_run(plan: dict, root: Path, *, source_root: Path = ROOT) -> bytes:
    """Build an immutable candidate from local artifacts and explicit scope.

    The plan uses the same proof identities and integer bindings as the run.
    Artifact descriptor positions contain relative paths in the plan.
    Derived hash fields are added here and cannot be supplied by the plan.
    """
    exact_keys(plan, RUN_PLAN_FIELDS, RUN_OPTIONAL)
    require(plan["schema"] == PLAN_SCHEMA and plan["scope"] in ("g4", "g5"), "invalid formal run plan")
    g4, g5, _, inventory_hash = inventory()
    require(type(plan["proofs"]) is list and len(plan["proofs"]) <= len(g4 if plan["scope"] == "g4" else g5),
            "invalid expected proof list")
    root = Path(root)
    source_root = Path(source_root)
    design = _source_design(source_root, plan["source_commit"], plan["source_tree"])
    descriptors = {}

    def describe(path):
        require(isinstance(path, str), "invalid frozen artifact path")
        if path not in descriptors:
            obj = safe_file(root, path)
            descriptors[path] = {"path": path, "bytes": obj.stat().st_size, "sha256": sha_path(obj)}
        return descriptors[path]

    run = {**plan, "schema": SCHEMA, "inventory_sha256": inventory_hash, "design_hash": design}
    for name in RUN_ARTIFACTS:
        run[name] = describe(plan[name])
    if "g1_prerequisite" in plan:
        run["g1_prerequisite"] = describe(plan["g1_prerequisite"])
    proofs = []
    for item in plan["proofs"]:
        exact_keys(item, PROOF_FIELDS - PROOF_HASHES, EXTRA_ARTIFACTS)
        proof = dict(item)
        for name in PROOF_ARTIFACTS:
            proof[name] = describe(item[name])
        if "artifacts" in item:
            _check_named_artifacts(item["artifacts"])
            proof["artifacts"] = {name: describe(path) for name, path in item["artifacts"].items()}
        proof.update(design_hash=design, security_profile_hash=run["security_profile"]["sha256"],
                     rule_hash=run["rule_profile"]["sha256"], binary_hash=proof["binary"]["sha256"],
                     input_hash=proof["input"]["sha256"])
        proofs.append(proof)
    run["proofs"] = proofs
    _validate_run(run, root, source_root)
    proofs.sort(key=lambda proof: (proof["test_id"], CLASSES[proof["proof_class"]]))
    raw = (json.dumps(run, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    require(len(raw) <= MAX_MANIFEST_BYTES, "pre-run manifest exceeds size limit")
    return raw


def _read_manifest(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    require(0 < len(raw) <= MAX_MANIFEST_BYTES, "invalid pre-run manifest size")
    return raw


def _publish_candidate(path, raw):
    with TemporaryDirectory(prefix=".verdict-run-", dir=path.parent) as temporary:
        candidate = Path(temporary) / "manifest.json"
        candidate.write_bytes(raw)
        os.link(candidate, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freeze = commands.add_parser("freeze", help="form a candidate before execution")
    freeze.add_argument("--plan", type=Path, required=True)
    freeze.add_argument("--output", type=Path, required=True)
    validate = commands.add_parser("validate", help="verify against an independently authenticated digest")
    validate.add_argument("--manifest", type=Path, required=True)
    validate.add_argument("--manifest-sha256", required=True)
    for command in (freeze, validate):
        command.add_argument("--input-root", type=Path, required=True)
        command.add_argument("--source-root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        if args.command == "freeze":
            plan = strict_json(_read_manifest(args.plan))
            raw = freeze_run(plan, args.input_root, source_root=args.source_root)
            _publish_candidate(args.output, raw)
            print(json.dumps({"candidate_sha256": digest(raw), "scope": plan["scope"], "run_id": plan["run_id"]}))
        else:
            run = load_frozen_run(_read_manifest(args.manifest), args.manifest_sha256, args.input_root,
                                  source_root=args.source_root)
            print(json.dumps({"manifest_sha256": args.manifest_sha256, "scope": run["scope"],
                              "run_id": run["run_id"], "frozen_proofs": len(run["proofs"])}))
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as error:
        print(f"Verdict pre-run freeze failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

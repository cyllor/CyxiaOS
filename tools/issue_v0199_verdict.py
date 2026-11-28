#!/usr/bin/env python3
"""Prepare capture custody, issue a Verdict v4, or replay a frozen archive."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

if __package__:
    from .v0199_formal_run import MAX_MANIFEST_BYTES, load_frozen_run, verify_artifact, verify_g1_prerequisite
    from .verify_v0199_verdicts import (CLASSES, FIELDS, NAMES, STABLE_CASES, VERDICT_GATES, aggregate,
                                        digest, encode, evidence_members, hash_value, require,
                                        safe_file, sha_path, strict_json)
else:
    from v0199_formal_run import MAX_MANIFEST_BYTES, load_frozen_run, verify_artifact, verify_g1_prerequisite
    from verify_v0199_verdicts import (CLASSES, FIELDS, NAMES, STABLE_CASES, VERDICT_GATES, aggregate,
                                       digest, encode, evidence_members, hash_value, require,
                                       safe_file, sha_path, strict_json)


CAPTURE_PLAN = "cyxia-verdict-capture-plan/v1"
CAPTURE_LOCK = "cyxia-verdict-capture-lock/v1"
D08 = (0x00050008, CLASSES["RUNTIME_QEMU"])
TOOLS = Path(__file__).resolve().parent
EMPTY_HASH = "0" * 64


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def read_lock(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    require(0 < len(raw) <= MAX_MANIFEST_BYTES, "invalid Verdict lock size")
    return raw


def require_fields(value, fields, label):
    require(isinstance(value, dict) and set(value) == set(fields), f"invalid {label} fields")


def key_of(row):
    test_id, proof_class = row["test_id"], row["proof_class"]
    require(type(test_id) is int and test_id in STABLE_CASES and proof_class in CLASSES,
            "unknown capture proof key")
    return test_id, CLASSES[proof_class]


def stem(key):
    return f"{key[0]:08x}-{key[1]}"


def proof_map(manifest):
    return {key_of(row): row for row in manifest["proofs"]}


def load_capture_lock(raw, expected_sha256, manifest, manifest_sha256):
    require(digest(raw) == hash_value(expected_sha256), "capture lock differs from the external pin")
    lock = strict_json(raw)
    require_fields(lock, ("schema", "run_id", "manifest_sha256", "proofs"), "capture lock")
    require(lock["schema"] == CAPTURE_LOCK and type(lock["run_id"]) is int
            and (lock["run_id"], lock["manifest_sha256"]) == (manifest["run_id"], manifest_sha256),
            "capture lock belongs to a different frozen run")
    require(isinstance(lock["proofs"], list), "invalid capture proof list")
    planned, captures = proof_map(manifest), {}
    for row in lock["proofs"]:
        require_fields(row, ("test_id", "proof_class", "evidence_count", "evidence_digest"), "capture proof")
        key = key_of(row)
        require(key in planned and key not in captures, "capture is duplicate or absent from frozen run")
        count = row["evidence_count"]
        require(type(count) is int and 0 < count < 2**32, "invalid captured evidence count")
        require(hash_value(row["evidence_digest"]) != EMPTY_HASH, "missing captured evidence digest")
        captures[key] = row
    return captures


def publish(path, raw, *, stage_dir=None):
    """Atomically publish once. An exact retry may reuse the immutable bytes."""
    parent = path.parent
    parent.mkdir(exist_ok=True)
    require(parent.is_dir() and not parent.is_symlink(), "invalid publication directory")
    # Stage outside evidence/ or verdicts/ when publishing an archive member.
    with TemporaryDirectory(prefix=".verdict-stage-", dir=stage_dir or parent) as stage:
        pending = Path(stage) / "candidate"
        with pending.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(pending, path)
        except FileExistsError:
            require(safe_file(parent, path.name).read_bytes() == raw,
                    "immutable publication already differs: " + path.name)


def seal_captures(manifest, manifest_sha256, selection, evidence_root):
    require_fields(selection, ("schema", "run_id", "proofs"), "capture plan")
    require(selection["schema"] == CAPTURE_PLAN and type(selection["run_id"]) is int
            and selection["run_id"] == manifest["run_id"] and isinstance(selection["proofs"], list),
            "capture plan belongs to a different frozen run")
    planned, envelopes = proof_map(manifest), {}
    for row in selection["proofs"]:
        require_fields(row, ("test_id", "proof_class", "files"), "capture selection")
        key = key_of(row)
        require(key in planned and key not in envelopes, "capture is duplicate or absent from frozen run")
        files = row["files"]
        require(isinstance(files, list) and 0 < len(files) < 2**32 and
                all(isinstance(name, str) for name in files) and len(set(files)) == len(files),
                "capture needs unique raw members")
        members, identities = [], set()
        for name in sorted(files, key=lambda path: path.encode("utf-8")):
            member = safe_file(evidence_root, name)
            metadata = member.stat()
            identity = (metadata.st_dev, metadata.st_ino)
            require(identity not in identities, "aliased physical evidence member")
            identities.add(identity)
            members.append({"path": name, "bytes": metadata.st_size, "sha256": sha_path(member)})
        envelope = json_bytes({"run_id": manifest["run_id"], "test_id": key[0], "proof_class": NAMES[key[1]],
                               "files": members})
        envelopes[key] = (envelope, len(members))
    rows = []
    for key, (envelope, count) in sorted(envelopes.items()):
        publish(evidence_root / "evidence" / f"{stem(key)}.json", envelope, stage_dir=evidence_root)
        rows.append({"test_id": key[0], "proof_class": NAMES[key[1]], "evidence_count": count,
                     "evidence_digest": digest(envelope)})
    return json_bytes({"schema": CAPTURE_LOCK, "run_id": manifest["run_id"],
                       "manifest_sha256": manifest_sha256, "proofs": rows})


def decide(key, proof, manifest, input_root, evidence_root, members, *, manifest_sha256):
    require(key == D08, "no registered semantic checker for " + STABLE_CASES[key[0]] + "/" + NAMES[key[1]])
    if __package__:
        from . import check_v0199_d08_verdict as checker
    else:
        import check_v0199_d08_verdict as checker

    require((proof["checker_id"], proof["checker_version"]) == (D08[0], 1)
            and sha_path(Path(checker.__file__)) == proof["checker"]["sha256"],
            "local semantic checker differs from the frozen implementation")
    named = {"plan": proof["input"], "reopen_elf": proof["binary"], "checker_config": proof["checker_config"],
             "security_profile": manifest["security_profile"], "rule_profile": manifest["rule_profile"],
             "platform": manifest["platform"]}
    artifacts = proof.get("artifacts", {})
    for name in ("qemu", "fresh_elf", "offline_config"):
        require(name in artifacts, "frozen D08 input is missing " + name)
        named[name] = artifacts[name]
    config = strict_json(verify_artifact(input_root, proof["checker_config"], read_limit=16_384))
    require_fields(config, ("schema", "python", "support_sha256"), "D08 checker configuration")
    require(config["schema"] == "cyxia-sec-d08-checker/v1", "wrong D08 checker configuration")
    python = config["python"]
    require(isinstance(python, list) and len(python) == 3 and all(type(part) is int and part >= 0 for part in python),
            "invalid frozen Python version")
    if sys.implementation.name != "cpython" or python != list(sys.version_info[:3]):
        return "NOT_RUN", 9
    support = config["support_sha256"]
    require_fields(support, checker.SUPPORT_SOURCES, "D08 checker source inventory")
    require(all(sha_path(TOOLS / name) == hash_value(sha256) for name, sha256 in support.items()),
            "local checker support code differs from the frozen configuration")
    if not members:
        return "NOT_RUN", 1
    # Give the checker the very bytes that were hashed, even when the source
    # directory is mutable. The archived inputs and records stay in place.
    with TemporaryDirectory(prefix="cyxia-verdict-check-") as working:
        work = Path(working)
        inputs, evidence = {}, {}
        for name, descriptor in named.items():
            inputs[name] = work / name
            verify_artifact(input_root, descriptor, copy_to=inputs[name])
        for index, name in enumerate(checker.EVIDENCE):
            if name in members:
                evidence[name] = work / f"capture-{index}"
                verify_artifact(evidence_root, members[name], copy_to=evidence[name])
        try:
            expected = {**proof, "run_id": manifest["run_id"], "pre_run_sha256": manifest_sha256}
            checker.judge_d08(expected, inputs, evidence)
        except checker.D08VerdictError as error:
            code = error.reason_code
            require(type(code) is int and code in (1, 2, 3, 4, 5, 6, 7, 9), "unrecognized semantic reason code")
            return ("FAIL" if code in (3, 4, 5, 6) else "NOT_RUN"), code
    return "PASS", 0


def verdict_for(key, proof, manifest, capture, input_root, evidence_root, members, *, manifest_sha256):
    status, reason = decide(key, proof, manifest, input_root, evidence_root, members,
                            manifest_sha256=manifest_sha256)
    return {"run_id": manifest["run_id"], "test_id": key[0], "proof_class": key[1], "status": status,
            "reason": reason, "evidence_count": 0 if capture is None else capture["evidence_count"],
            "evidence_digest": EMPTY_HASH if capture is None else capture["evidence_digest"],
            **{field: proof[field] for field in FIELDS}}


def issue_verdict(manifest, manifest_sha256, captures, key, input_root, evidence_root):
    planned = proof_map(manifest)
    require(key in planned, "requested proof is absent from the frozen run")
    capture = captures.get(key)
    members = {}
    if capture is not None:
        raw = safe_file(evidence_root, f"evidence/{stem(key)}.json").read_bytes()
        members = evidence_members(raw, evidence_root, manifest["run_id"], key, capture["evidence_count"],
                                   capture["evidence_digest"])
    verdict = verdict_for(key, planned[key], manifest, capture, input_root, evidence_root, members,
                          manifest_sha256=manifest_sha256)
    record = evidence_root / "verdicts" / f"{stem(key)}.bin"
    publish(record, encode(verdict), stage_dir=evidence_root)
    return record


def verify_archive(manifest, manifest_sha256, captures, capture_sha256, input_root, evidence_root,
                   *, source_root=TOOLS.parent):
    planned = proof_map(manifest)
    proofs = [{**proof, **captures.get(key, {})} for key, proof in sorted(planned.items())]
    # The projection only feeds the shared archive reader. Its two authorities
    # are the separately authenticated pre-run and capture locks.
    projection = json_bytes({"schema": "cyxia-frozen-verdict-run/v1", "run_id": manifest["run_id"],
                             "inventory_sha256": manifest["inventory_sha256"], "proofs": proofs})

    def check_verdict(key, actual, members):
        capture = captures.get(key)
        expected = verdict_for(key, planned[key], manifest, capture, input_root, evidence_root, members,
                               manifest_sha256=manifest_sha256)
        require(actual == expected, "Verdict differs from independent semantic replay")

    result = aggregate(projection, digest(projection), evidence_root, check_verdict=check_verdict)
    result.update(schema="cyxia-formal-verdict-report/v1", manifest_sha256=manifest_sha256,
                  capture_lock_sha256=capture_sha256, source_commit=manifest["source_commit"],
                  source_tree=manifest["source_tree"], required_gate=VERDICT_GATES[manifest["scope"]],
                  scope="independent proof replay and frozen release prerequisites")
    if manifest["scope"] == "g4":
        g1 = verify_g1_prerequisite(manifest, input_root, source_root=source_root)
        proof_status = result["G4_QEMU"]["status"]
        result["release"] = {
            "G1": g1,
            "status": proof_status if g1["status"] == "PASS" else "NOT_READY",
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--manifest", type=Path, required=True)
    common.add_argument("--manifest-sha256", required=True, help="independently authenticated pre-run SHA-256")
    common.add_argument("--input-root", type=Path, required=True)
    common.add_argument("--evidence-root", type=Path, required=True)
    common.add_argument("--source-root", type=Path, default=TOOLS.parent)
    commands = parser.add_subparsers(dest="command", required=True)
    seal = commands.add_parser("seal-captures", parents=[common], help="prepare a candidate capture lock")
    seal.add_argument("--capture-plan", type=Path, required=True)
    seal.add_argument("--output", type=Path, required=True)
    custody = argparse.ArgumentParser(add_help=False)
    custody.add_argument("--capture-lock", type=Path, required=True)
    custody.add_argument("--capture-lock-sha256", required=True, help="independently authenticated capture SHA-256")
    issue = commands.add_parser("issue", parents=[common, custody], help="adjudicate and publish one 320-byte record")
    issue.add_argument("--case", choices=sorted(STABLE_CASES.values()), required=True)
    issue.add_argument("--proof-class", choices=CLASSES, required=True)
    verify = commands.add_parser("verify", parents=[common, custody], help="replay adjudication and aggregate the proof gates")
    verify.add_argument("--output", type=Path, required=True)
    verify.add_argument("--proofs-only", action="store_true", help="return the proof result for component diagnosis")
    args = parser.parse_args()
    try:
        evidence_root = args.evidence_root.resolve(strict=True)
        require(evidence_root.is_dir(), "evidence root must be a directory")
        manifest = load_frozen_run(read_lock(args.manifest), args.manifest_sha256, args.input_root,
                                   source_root=args.source_root)
        if args.command == "seal-captures":
            raw = seal_captures(manifest, args.manifest_sha256, strict_json(read_lock(args.capture_plan)),
                                evidence_root)
            publish(args.output, raw)
            print(json.dumps({"candidate_capture_lock_sha256": digest(raw)}))
            return 0
        captures = load_capture_lock(read_lock(args.capture_lock), args.capture_lock_sha256,
                                     manifest, args.manifest_sha256)
        if args.command == "issue":
            test_id = next(test for test, name in STABLE_CASES.items() if name == args.case)
            record = issue_verdict(manifest, args.manifest_sha256, captures, (test_id, CLASSES[args.proof_class]),
                                   args.input_root, evidence_root)
            print(f"{record} {sha_path(record)}")
            return 0
        result = verify_archive(manifest, args.manifest_sha256, captures, args.capture_lock_sha256,
                                args.input_root, evidence_root, source_root=args.source_root)
        publish(args.output, json_bytes(result))
        print(json.dumps({key: result[key] for key in ("run_id", "required_gate", "G4_QEMU", "G5_ARCH", "release")
                          if key in result}))
        gate = result[result["required_gate"]] if args.proofs_only else result.get("release", result[result["required_gate"]])
        return int(gate["status"] != "PASS")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, struct.error) as error:
        parser.exit(2, f"Verdict v4: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())

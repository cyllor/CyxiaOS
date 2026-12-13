#!/usr/bin/env python3
"""Bind native build shards to one test tree and combine their verified evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile


SHARDS = ("arm", "x86", "cdcf-native", "cdcf-compat", "support")
JOBS = {shard: "native-" + shard for shard in SHARDS}
SCHEMA = "cyxia-native-build-shard/v1"
NATIVE = "payload/v0302-native/"
CASES = {
    "arm": {"aarch64-candidate": [NATIVE + "aarch64-build.log", NATIVE + "aarch64-elf.sha256"]},
    "x86": {
        "x86-candidate": ["payload/v0302-x86/" + name for name in
                          ("build-manifest.json", "build.log", "kernel.elf", "boot.bin")],
        "x86-build-profile": ["payload/v0302-x86/build-manifest.json"],
    },
    "support": {
        "workspace-closure": [NATIVE + name for name in ("workspace.json", "workspace-closure.json")],
        "aarch64-closure": [NATIVE + "aarch64-unknown-none-softfloat" + suffix for suffix in (".tree", ".json")],
        "x86-closure": [NATIVE + "x86_64-unknown-none" + suffix for suffix in (".tree", ".json")],
        "x86-os-runtime-closure": [NATIVE + "x86-os-runtime" + suffix for suffix in (".tree", ".json")],
        "local-echo-closure": [NATIVE + "local-echo" + suffix for suffix in (".tree", ".json")],
        "a06-register-build": [NATIVE + name for name in (
            "register-build-receipt.json", "register-build.sha256", "register-build/registers.elf",
            "register-build/build-manifest.json", "register-build/build.log")],
        "local-echo-build": [NATIVE + "local-echo-build.log", NATIVE + "local-echo-elf.sha256"],
    },
}
for _shard, _profiles in (
    ("cdcf-native", ("native-off", "native-on", "irq-off", "irq-storm-off")),
    ("cdcf-compat", ("linux-off", "linux-on", "port-off", "port-on")),
):
    CASES[_shard] = {
        profile: [NATIVE + "cdcf/" + profile + "/" + name for name in
                  ("cargo.jsonl", "build.log", "kernel.elf", "receipt.json", "SHA256SUMS")]
        for profile in _profiles
    }


class EvidenceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def read_json(path):
    require(path.is_file() and not path.is_symlink(), "missing or linked JSON: " + str(path))
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def context(source, tree, run_id, attempt):
    require(all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value)
                for value in (source, tree)), "invalid source or tree")
    require(isinstance(run_id, str) and re.fullmatch(r"[1-9][0-9]*", run_id), "invalid run ID")
    require(type(attempt) is int and attempt >= 1, "invalid producer attempt")
    return dict(source_sha=source, source_tree=tree, run_id=run_id, producer_attempt=attempt)


def ci_context():
    source, tree = subprocess.check_output(["git", "rev-parse", "HEAD", "HEAD^{tree}"], text=True).splitlines()
    require(source == os.environ["GITHUB_SHA"], "checkout does not match the tested GitHub SHA")
    return context(source, tree, os.environ["GITHUB_RUN_ID"], int(os.environ["GITHUB_RUN_ATTEMPT"]))


def artifact_name(shard, identity):
    require(shard in SHARDS, "unknown shard")
    return (f"v0302-native-{shard}-{identity['source_sha']}-"
            f"{identity['run_id']}-{identity['producer_attempt']}")


def begin(directory, shard, identity):
    require(shard in SHARDS, "unknown shard")
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "payload").mkdir()
    record = dict(schema=SCHEMA, shard=shard, artifact_name=artifact_name(shard, identity), **identity)
    write_json(directory / "identity.json", record)
    write_json(directory / "case-results.json", {})
    return record


def complete_case(directory, case):
    identity = read_json(directory / "identity.json")
    require(case in CASES[identity["shard"]], "case does not belong to this shard")
    results = read_json(directory / "case-results.json")
    require(case not in results, "duplicate completed case")
    results[case] = "PASS"
    write_json(directory / "case-results.json", results)


def safe_relative(name):
    require(isinstance(name, str) and name and "\\" not in name and "\n" not in name,
            "invalid evidence path")
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts and str(path) == name,
            "noncanonical or escaping evidence path")
    return path


def fingerprint(path):
    with path.open("rb") as stream:
        return dict(bytes=path.stat().st_size, sha256=hashlib.file_digest(stream, "sha256").hexdigest())


def inventory(directory):
    require(directory.is_dir() and not directory.is_symlink(), "missing or linked shard directory")
    files = {}
    for path in sorted(directory.rglob("*")):
        mode = path.lstat().st_mode
        require(not stat.S_ISLNK(mode), "linked evidence: " + str(path))
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "non-file evidence: " + str(path))
        name = path.relative_to(directory).as_posix()
        safe_relative(name)
        if name != "manifest.json":
            files[name] = fingerprint(path)
    return files


def required_files(shard):
    return {name for names in CASES[shard].values() for name in names}


def complete_payload(shard, files, results, directory):
    require(isinstance(results, dict) and set(results) == set(CASES[shard])
            and all(value == "PASS" for value in results.values()), "missing, skipped or failed cases")
    require(set(files) == required_files(shard) | {"identity.json", "case-results.json", "producer.log"},
            "missing or unexpected evidence files for " + shard)
    parents = {parent.as_posix() for name in files for parent in PurePosixPath(name).parents
               if parent != PurePosixPath(".")}
    observed = {path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_dir()}
    require(observed == parents, "missing or unexpected evidence directories")


def seal(directory, expected, result):
    identity = read_json(directory / "identity.json")
    shard = identity["shard"]
    require(shard in SHARDS, "unknown shard")
    require(all(identity.get(key) == value for key, value in expected.items()), "producer identity changed")
    require(identity.get("artifact_name") == artifact_name(shard, expected), "producer artifact identity changed")
    files = inventory(directory)
    results = read_json(directory / "case-results.json")
    errors = []
    if result != "success":
        errors.append("producer result: " + result)
    try:
        complete_payload(shard, files, results, directory)
    except EvidenceError as error:
        errors.append(str(error))
    manifest = dict(identity, status="FAIL" if errors else "PASS", case_results=results,
                    files=files, errors=errors)
    write_json(directory / "manifest.json", manifest)
    return manifest


def validate_shard(directory, shard, requested_name, expected):
    require(isinstance(requested_name, str) and requested_name, "missing producer artifact output")
    manifest = read_json(directory / "manifest.json")
    identity = read_json(directory / "identity.json")
    require(manifest.get("schema") == identity.get("schema") == SCHEMA, "wrong shard schema")
    require(manifest.get("shard") == identity.get("shard") == shard, "wrong or repeated shard")
    producer = context(manifest.get("source_sha"), manifest.get("source_tree"),
                       manifest.get("run_id"), manifest.get("producer_attempt"))
    require(all(producer[key] == expected[key] for key in ("source_sha", "source_tree", "run_id")),
            "shard source, tree or run mismatch")
    require(producer["producer_attempt"] <= expected["producer_attempt"], "future producer attempt")
    require(requested_name == manifest.get("artifact_name") == identity.get("artifact_name")
            == artifact_name(shard, producer), "producer attempt or artifact name mismatch")
    require(all(identity.get(key) == value for key, value in producer.items()), "manifest identity mismatch")
    require(manifest.get("status") == "PASS" and manifest.get("errors") == [], "failed shard")
    declared = manifest.get("files")
    require(isinstance(declared, dict), "missing file digest manifest")
    for name in declared:
        safe_relative(name)
    files = inventory(directory)
    require(files == declared, "evidence file set, size or digest mismatch")
    results = read_json(directory / "case-results.json")
    require(results == manifest.get("case_results"), "case result manifest mismatch")
    complete_payload(shard, files, results, directory)
    return manifest


def validate_needs(needs):
    require(isinstance(needs, dict) and set(needs) == set(JOBS.values()), "missing or extra shard jobs")
    for shard in SHARDS:
        job = needs[JOBS[shard]]
        require(job.get("result") == "success", "unsuccessful required producer: " + shard)
        name = job.get("outputs", {}).get("artifact-name")
        require(isinstance(name, str) and name, "missing producer artifact output: " + shard)


def aggregate(inputs, output, needs, expected):
    validate_needs(needs)
    require(inputs.is_dir() and not inputs.is_symlink()
            and {path.name for path in inputs.iterdir()} == set(SHARDS), "missing or extra shard directories")
    require(not output.exists() and not output.is_symlink(), "aggregate output already exists")
    verified = {}
    paths = {}
    for shard in SHARDS:
        job = needs[JOBS[shard]]
        require(job.get("result") == "success", "unsuccessful required producer: " + shard)
        name = job.get("outputs", {}).get("artifact-name")
        manifest = validate_shard(inputs / shard, shard, name, expected)
        verified[shard] = manifest
        for path, digest in manifest["files"].items():
            if not path.startswith("payload/"):
                continue
            relative = path[len("payload/"):]
            # Producers own disjoint files. Never let download order select the evidence.
            require(relative not in paths, "duplicate producer payload path: " + relative)
            paths[relative] = (inputs / shard / path, digest)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-aggregate-", dir=output.parent) as temporary:
        staging = Path(temporary) / "payload"
        staging.mkdir()
        for relative, (source, digest) in paths.items():
            destination = staging / safe_relative(relative)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            require(fingerprint(destination) == digest, "payload changed while aggregating: " + relative)
        native = staging / "v0302-native"
        (native / "source.txt").write_text(expected["source_sha"] + "\n" + expected["source_tree"] + "\n")
        (native / "run.txt").write_text(expected["run_id"] + "\n" + str(expected["producer_attempt"]) + "\n")
        write_json(native / "build-shards.json", dict(
            schema="cyxia-native-build-aggregate/v1", status="PASS", aggregation=expected,
            producers=verified, files=inventory(staging)))
        require(not output.exists(), "aggregate output appeared during validation")
        staging.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("begin")
    start.add_argument("--directory", type=Path, required=True)
    start.add_argument("--shard", choices=SHARDS, required=True)
    mark = commands.add_parser("complete")
    mark.add_argument("--directory", type=Path, required=True)
    mark.add_argument("--case", required=True)
    finish = commands.add_parser("seal")
    finish.add_argument("--directory", type=Path, required=True)
    finish.add_argument("--result", required=True)
    merge = commands.add_parser("aggregate")
    merge.add_argument("--inputs", type=Path, required=True)
    merge.add_argument("--output", type=Path, required=True)
    commands.add_parser("check-needs")
    args = parser.parse_args()
    if args.command == "begin":
        record = begin(args.directory, args.shard, ci_context())
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write("artifact-name=" + record["artifact_name"] + "\n")
    elif args.command == "complete":
        complete_case(args.directory, args.case)
    elif args.command == "seal":
        manifest = seal(args.directory, ci_context(), args.result)
        require(manifest["status"] == "PASS", "; ".join(manifest["errors"]))
    elif args.command == "check-needs":
        validate_needs(json.loads(os.environ["SHARD_NEEDS"], object_pairs_hook=unique_object))
    else:
        aggregate(args.inputs, args.output,
                  json.loads(os.environ["SHARD_NEEDS"], object_pairs_hook=unique_object), ci_context())


if __name__ == "__main__":
    main()

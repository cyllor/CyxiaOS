#!/usr/bin/env python3
"""Check this historical evidence bundle; do not execute product tests."""

import gzip
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def main():
    manifest = json.loads((ROOT / "host-evidence.json").read_text())
    originals = {}
    by_stored = {}
    for name, record in manifest["artifacts"].items():
        relative = Path(record["path"])
        require(not relative.is_absolute() and ".." not in relative.parts,
                f"invalid artifact path: {relative}")
        stored = (ROOT / relative).read_bytes()
        require(len(stored) == record["stored_bytes"], f"stored size: {name}")
        require(digest(stored) == record["stored_sha256"], f"stored hash: {name}")
        if record["encoding"] == "gzip":
            require(stored[:2] == b"\x1f\x8b", f"gzip header: {name}")
            require(int.from_bytes(stored[4:8], "little") == 0, f"gzip mtime: {name}")
            raw = gzip.decompress(stored)
        else:
            require(record["encoding"] == "identity", f"unknown encoding: {name}")
            raw = stored
        require(len(raw) == record["original_bytes"], f"original size: {name}")
        require(digest(raw) == record["original_sha256"], f"original hash: {name}")
        originals[name] = raw
        by_stored[record["path"]] = raw

    for pair in manifest["integrity"]["original_metadata_log_hash_checks"]:
        metadata = json.loads(by_stored[pair["metadata"]])
        log = by_stored[pair["log"]]
        if "log_sha256" in metadata:
            expected = metadata["log_sha256"]
        else:
            filename = Path(pair["log"]).name.removesuffix(".gz")
            matches = [row for row in metadata["validation"]
                       if Path(row["log"]).name == filename]
            require(len(matches) == 1, f"ambiguous metadata log: {filename}")
            expected = matches[0]["sha256"]
        require(digest(log) == expected, f"recorded log hash: {pair['log']}")

    x86 = json.loads(originals["x86-official.json"])
    x86_manifest_raw = originals["x86-official-artifacts/build-manifest.json"]
    x86_manifest = json.loads(x86_manifest_raw)
    require(digest(x86_manifest_raw) == x86["manifest_sha256"], "x86 manifest hash")
    require(x86_manifest["status"] == "BUILT_NOT_RUN", "x86 execution status")
    require(x86["returncode"] == x86["verification_returncode"] == 0,
            "x86 build/manifest return codes")

    workspace = json.loads(originals["workspace-host-compact.json"])
    require(workspace["source_head"] == manifest["source"]["local_test_commit"],
            "workspace source binding")
    require(workspace["returncode"] == 0, "workspace return code")
    summaries = re.findall(
        rb"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
        rb"(\d+) measured; (\d+) filtered out;",
        originals["workspace-host-compact.log"], re.M)
    counts = {"summary_count": len(summaries)}
    for index, name in enumerate(("status", "passed", "failed", "ignored", "measured", "filtered_out")):
        if index:
            counts[name] = sum(int(row[index]) for row in summaries)
    run = next(row for row in manifest["runs"] if row["id"] == "workspace-host-compact")
    require(counts == run["counts"], "workspace summary counts")
    require(all(row[0] == b"ok" for row in summaries), "workspace failed summary")

    equivalence = json.loads(originals["source-equivalence.json"])
    require(equivalence["local_source_commit"] == manifest["source"]["local_test_commit"],
            "equivalence local commit")
    require(equivalence["published_source_commit"] == manifest["source"]["published_source_commit"],
            "equivalence published commit")
    require(equivalence["identical_tree"] == manifest["source"]["identical_tree"],
            "equivalence source tree")

    listed = set()
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        expected, relative = line.split("  ", 1)
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "checksum path")
        require(relative not in listed, f"duplicate checksum: {relative}")
        require(digest((ROOT / path).read_bytes()) == expected, f"package hash: {relative}")
        listed.add(relative)
    actual = {str(path.relative_to(ROOT)) for path in ROOT.rglob("*")
              if path.is_file() and path.name != "SHA256SUMS"}
    require(actual == listed, "checksum inventory differs from bundle files")
    print(json.dumps({"integrity": "VERIFIED", "original_artifacts": len(originals),
                      "workspace_counts": counts, "x86_status": "BUILT_NOT_RUN",
                      "product_tests_reexecuted": False}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

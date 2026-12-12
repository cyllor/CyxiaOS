#!/usr/bin/env python3
"""Stage an already pinned runtime package as bounded immutable FILE extents.

This is a host transport and page preparation check. The resulting files do
not carry kernel authority and are never installed into a live G1 volume.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

if __package__:
    from . import chromium_runtime_package as package
else:
    import chromium_runtime_package as package

require = package.elf.require
EXTENT = 8 * 1024 * 1024
MAX_BYTES = EXTENT * 128


def stage_file(path, expected, directory):
    require(0 <= expected["bytes"] <= MAX_BYTES, "logical object outside the bounded source")
    full = sha256()
    size = 0
    extents = []
    with path.open("rb") as source:
        while chunk := source.read(EXTENT):
            size += len(chunk)
            require(size <= expected["bytes"], "source grew during staging")
            full.update(chunk)
            digest = sha256(chunk).hexdigest()
            part = directory / digest
            if not part.exists():
                with part.open("xb") as output:
                    output.write(chunk)
            extents.append(digest)
    require(size == expected["bytes"] and full.hexdigest() == expected["sha256"],
            "source identity changed while staging")
    return {"bytes": size, "sha256": full.hexdigest(), "extents": extents}


def verify(staged, source, digest, *, checker=None):
    package.verify_package(source, digest)
    graph = package.sdk.document(source / "closure.json")
    require(graph["closure_sha256"] == digest == package.elf.closure_digest(
        {k: v for k, v in graph.items() if k != "closure_sha256"}), "package changed")
    index = package.sdk.document(staged / "extents.json")
    inventory = graph["objects"] | graph["assets"]
    require(index.get("schema_version") == 1 and index.get("extent_bytes") == EXTENT
            and index.get("closure_sha256") == digest and set(index["files"]) == set(inventory),
            "segmented package inventory mismatch")
    seen, requests, names = set(), [], []
    for name, expected in sorted(inventory.items()):
        row = index["files"][name]
        size = expected["bytes"]
        require(0 <= size <= MAX_BYTES and (row["bytes"], row["sha256"]) == (size, expected["sha256"])
                and len(row["extents"]) == (size + EXTENT - 1) // EXTENT, "invalid extent count or identity")
        full = sha256()
        for number, key in enumerate(row["extents"]):
            require(isinstance(key, str) and len(key) == 64 and all(c in "0123456789abcdef" for c in key),
                    "invalid extent key")
            path = staged / key
            length = min(EXTENT, size - number * EXTENT)
            require(path.is_file() and not path.is_symlink() and path.stat().st_size == length,
                    "invalid extent size or kind")
            data = path.read_bytes()
            require(len(data) == length and sha256(data).hexdigest() == key, "extent digest mismatch")
            seen.add(key)
            full.update(data)
        require(full.hexdigest() == expected["sha256"], "logical digest mismatch")
        if name in graph["objects"]:
            role = ("interpreter" if name == "/lib/ld-linux-aarch64.so.1" else
                    "executable" if name in graph["entrypoints"] else "library")
            requests.append(" ".join((role, str(size), expected["sha256"], *row["extents"])))
            names.append(name)
    require({p.name for p in staged.iterdir()} == seen | {"extents.json"}, "unexpected extent files")
    report = dict(closure_sha256=digest, objects=len(names), assets=len(graph["assets"]),
                  bytes=sum(r["bytes"] for r in inventory.values()), distinct_extents=len(seen),
                  max_extents=max(len(r["extents"]) for r in index["files"].values()),
                  guest_execution=False, native_runtime_authorized=False)
    if checker:
        result = subprocess.run([checker, staged], text=True, capture_output=True, timeout=300,
                                input="\n".join(requests) + "\n")
        lines = result.stdout.splitlines()
        require(result.returncode == 0 and len(lines) == len(names),
                "page checker failed " + result.stderr[-512:])
        counts, failures = {}, {}
        for name, line in zip(names, lines, strict=True):
            fields = line.split()
            if fields[0] == "ok" and len(fields) == 4 and fields[1] == inventory[name]["sha256"]:
                counts[name] = {"pages": int(fields[2]), "pages_sha256": fields[3]}
            else:
                failures[name] = line
        report.update(staged_objects=len(counts), pages=sum(r["pages"] for r in counts.values()),
                      errors=failures, entrypoints={n: counts.get(n) for n in graph["entrypoints"]})
    return report


def stage(source, digest, output, checker=None):
    require(not os.path.lexists(output), "output must be new")
    package.verify_package(source, digest)
    graph = package.sdk.document(source / "closure.json")
    require(graph["closure_sha256"] == digest == package.elf.closure_digest(
        {k: v for k, v in graph.items() if k != "closure_sha256"}), "package changed")
    candidate = Path(tempfile.mkdtemp(prefix="cyx-segmented-", dir=output.parent))
    try:
        inventory = graph["objects"] | graph["assets"]
        entries = {name: stage_file(source / "rootfs" / name[1:], row, candidate)
                   for name, row in sorted(inventory.items())}
        with (candidate / "extents.json").open("x") as stream:
            json.dump(dict(schema_version=1, extent_bytes=EXTENT, closure_sha256=digest, files=entries),
                      stream, indent=2)
            stream.write("\n")
        report = verify(candidate, source, digest, checker=checker)
        require(not os.path.lexists(output), "output appeared during staging")
        candidate.rename(output)
        return report
    finally:
        if candidate.is_dir():
            shutil.rmtree(candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("stage", "verify"))
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--closure-sha256", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--checker", type=Path)
    args = parser.parse_args()
    if args.command == "stage":
        report = stage(args.package, args.closure_sha256, args.directory, args.checker)
    else:
        report = verify(args.directory, args.package, args.closure_sha256, checker=args.checker)
    print(json.dumps(report, indent=2))
    if report.get("errors"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

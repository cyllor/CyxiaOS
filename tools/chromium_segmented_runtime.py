#!/usr/bin/env python3
"""Stage an already pinned runtime package as bounded immutable FILE extents.

Stage or verify extents for any pinned package. export-browser-image also
checks that every dependency fits V4 and emits the unsigned manifest and
page-aligned FILE parts for offline signing. It refuses unhandled assets.
These operations grant no kernel authority and never modify a live G1 volume.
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
    from . import chromium_browser_image as browser
    from . import chromium_runtime_package as package
else:
    import chromium_browser_image as browser
    import chromium_runtime_package as package

require = package.elf.require
EXTENT = browser.MAX_CONTAINER_BYTES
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
    report, _, _ = _read_extents(staged, source, digest, checker)
    return report


def _read_extents(staged, source, digest, checker, *, export=False):
    package.verify_package(source, digest)
    graph = package.sdk.document(source / "closure.json")
    require(graph["closure_sha256"] == digest == package.elf.closure_digest(
        {k: v for k, v in graph.items() if k != "closure_sha256"}), "package changed")
    index = package.sdk.document(staged / "extents.json")
    inventory = graph["objects"] | graph["assets"]
    objects = {}
    if export:
        require(len(graph["entrypoints"]) == 1 and graph["entrypoints"][0] in graph["objects"],
                "browser image requires a single executable")
        require(not graph["assets"], "V4 cannot transport non-ELF assets")
        require(3 <= len(inventory) <= browser.BROWSER_IMAGE_OBJECTS, "V4 ELF object limit exceeded")
        require(sum(r["bytes"] for r in inventory.values()) <= browser.MAX_FILE_PARTS * EXTENT,
                "V4 FILE byte limit exceeded")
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
        pieces = []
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
            if export:
                pieces.append(data)
        require(full.hexdigest() == expected["sha256"], "logical digest mismatch")
        if export:
            objects[name] = b"".join(pieces)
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
    return report, graph, objects


def export_browser_image(staged, source, digest, output, bootstrap_sha256, *, checker=None):
    """Export a complete ELF-only closure. Never sign or install into a live catalog."""
    require(not os.path.lexists(output), "output must be new")
    require(len(bootstrap_sha256) == 64 and all(c in "0123456789abcdef" for c in bootstrap_sha256)
            and int(bootstrap_sha256, 16), "expected a nonzero bootstrap SHA-256")
    report, graph, objects = _read_extents(staged, source, digest, checker, export=True)
    require(not report.get("errors"), "page checker rejected runtime ELF")
    first = [graph["entrypoints"][0], browser.LOADER]
    require(browser.LOADER in objects, "missing pinned AArch64 interpreter")
    paths = first + sorted(objects.keys() - set(first))
    manifest, bundle, rows = browser.assemble(
        [(name, objects[name]) for name in paths], bytes.fromhex(bootstrap_sha256),
        segmented=True, browser_image=True)
    candidate = Path(tempfile.mkdtemp(prefix="cyx-browser-image-", dir=output.parent))
    try:
        (candidate / "dynamic-sdk-manifest.bin").write_bytes(manifest)
        parts = []
        for i, start in enumerate(range(0, len(bundle), EXTENT), 1):
            name = f"browser.{i:02d}.bundle"
            data = bundle[start:start + EXTENT]
            (candidate / name).write_bytes(data)
            parts.append(dict(file=name, bytes=len(data), sha256=sha256(data).hexdigest()))
        result = dict(kind="UNSIGNED_BROWSER_IMAGE_V4", closure_sha256=digest, objects=rows,
                      manifest_sha256=sha256(manifest).hexdigest(), bootstrap_sha256=bootstrap_sha256,
                      image_virtual_pages=sum(row["span"] // browser.PAGE for row in rows),
                      vm_page_limit=browser.BROWSER_IMAGE_PAGES, parts=parts,
                      guest_execution=False, native_runtime_authorized=False)
        (candidate / "image.json").write_text(json.dumps(result, indent=2) + "\n")
        require(not os.path.lexists(output), "output appeared during export")
        candidate.rename(output)
        return result
    finally:
        if candidate.is_dir():
            shutil.rmtree(candidate)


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
    parser.add_argument("command", choices=("stage", "verify", "export-browser-image"))
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--closure-sha256", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--checker", type=Path)
    parser.add_argument("--bootstrap-sha256", help="SHA-256 of the signed Linux bootstrap ELF")
    parser.add_argument("--output", type=Path, help="New output directory for the unsigned V4 manifest and G1 parts")
    args = parser.parse_args()
    if args.command == "export-browser-image":
        if not args.output or not args.bootstrap_sha256:
            parser.error("export-browser-image requires --bootstrap-sha256 and --output")
        report = export_browser_image(args.directory, args.package, args.closure_sha256, args.output,
                                      args.bootstrap_sha256, checker=args.checker)
    elif args.output or args.bootstrap_sha256:
        parser.error("--bootstrap-sha256 and --output only apply to export-browser-image")
    elif args.command == "stage":
        report = stage(args.package, args.closure_sha256, args.directory, args.checker)
    else:
        report = verify(args.directory, args.package, args.closure_sha256, checker=args.checker)
    print(json.dumps(report, indent=2))
    if report.get("errors"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

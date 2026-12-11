"""Fetch and install locked host tools and content_shell data from Chromium DEPS."""

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile

if __package__:
    from . import chromium_sdk as sdk
else:
    import chromium_sdk as sdk


# Directory relative to Chromium src and the corresponding local archive.
HOST_INPUTS = {
    "build/linux/debian_bullseye_amd64-sysroot": "debian_bullseye_amd64-sysroot.tar.xz",
    "third_party/rust-toolchain": "rust-toolchain.tar.xz",
    "third_party/node/linux": "node.tar.gz",
    "third_party/node/node_modules": "node-modules.tar.gz",
}
SHELL_INPUTS = {"third_party/test_fonts/test_fonts": "test-fonts.tar.gz"}
INPUT_GROUPS = {"host": HOST_INPUTS, "shell": SHELL_INPUTS}


def locked_inputs(deps, group="host"):
    paths = INPUT_GROUPS[group]
    data = Path(deps).read_bytes()
    expected = sdk.document(sdk.DEFAULT_LOCK)["chromium"]["deps_sha256"]
    sdk.require(hashlib.sha256(data).hexdigest() == expected, "Chromium DEPS differs from lock")
    tree = ast.parse(data, filename="Chromium DEPS")
    # DEPS includes executable expressions. Read only the selected literal GCS records.
    table, = (row.value for row in tree.body if isinstance(row, ast.Assign)
              and any(isinstance(name, ast.Name) and name.id == "deps" for name in row.targets))
    result = {}
    for key, value in zip(table.keys, table.values):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            continue
        path = key.value.removeprefix("src/")
        if path not in paths:
            continue
        record = ast.literal_eval(value)
        objects = record["objects"]
        if path == "third_party/rust-toolchain":
            objects = [obj for obj in objects if obj["object_name"].startswith("Linux_x64/")]
        obj, = objects
        sdk.require(record["dep_type"] == "gcs" and record["bucket"] in
                    ("chrome-linux-sysroot", "chromium-browser-clang", "chromium-nodejs", "chromium-fonts"),
                    "Unexpected Chromium build input source")
        result[path] = {"bucket": record["bucket"], "object_name": obj["object_name"],
                        "archive_sha256": obj["sha256sum"], "archive_bytes": obj["size_bytes"]}
    sdk.require(result.keys() == paths.keys(), "Missing build input in Chromium DEPS")
    return result


def fetch(deps, cache, group="host"):
    entries = locked_inputs(deps, group)
    for path, entry in entries.items():
        sdk.fetch_archive(Path(cache) / INPUT_GROUPS[group][path], entry)
    return entries


def additions(source, target):
    """Match existing release files and select non-overlapping missing subtrees."""
    if not os.path.lexists(target):
        yield (source, target)
        return
    if source.is_symlink():
        same = target.is_symlink() and target.readlink() == source.readlink()
    elif target.is_symlink():
        same = False
    elif source.is_dir() and target.is_dir():
        for child in source.iterdir():
            yield from additions(child, target / child.name)
        return
    else:
        same = (source.is_file() and target.is_file()
                and (stat.S_IMODE(source.stat().st_mode) & 0o111) == (stat.S_IMODE(target.stat().st_mode) & 0o111)
                and sdk.digest(source) == sdk.digest(target))
    sdk.require(same, "Build input conflicts with existing build-tree bytes: " + str(target))


def install(root, cache, group="host"):
    root = sdk.plain(root)
    cache = sdk.plain(cache)
    entries = locked_inputs(root / "DEPS", group)
    archives = INPUT_GROUPS[group]
    for path, entry in entries.items():
        sdk.verify_archive(cache / archives[path], entry)
    # Stage on the same filesystem. The caller owns the build tree exclusively.
    # Repeating after interruption only publishes the remaining verified paths.
    for path in entries:
        target = sdk.plain(root / path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".chromium-input-", dir=root) as temp:
            stage = Path(temp) / "payload"
            sdk.unpack(cache / archives[path], stage)
            for source, dest in list(additions(stage, target)):
                source.rename(dest)
    return {path: entry["archive_sha256"] for path, entry in entries.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    download = commands.add_parser("fetch")
    download.add_argument("--deps", type=Path, required=True)
    setup = commands.add_parser("install")
    setup.add_argument("--chromium-src", type=Path, required=True)
    for sub in (download, setup):
        sub.add_argument("--cache", type=Path, required=True)
        sub.add_argument("--group", choices=INPUT_GROUPS, default="host")
    args = parser.parse_args()
    try:
        result = (fetch(args.deps, args.cache, args.group) if args.command == "fetch"
                  else install(args.chromium_src, args.cache, args.group))
    except (ValueError, OSError, tarfile.TarError) as error:
        parser.exit(1, f"{error}\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()

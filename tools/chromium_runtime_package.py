#!/usr/bin/env python3
"""Stage AArch64 application ELF files, their runtime libraries and data into a rootfs.

The application directory is mounted at /app in the package. A GN runtime_deps
file supplies files and directories relative to the directory of content_shell
or chrome. When GN lists source-tree data outside its output directory, use the
checkout as --application and the corresponding /app/out/.../content_shell
as --entrypoint. --runtime-root is the target filesystem with the real loader
and libraries. No target process runs while creating the package.

One package can contain 32,768 virtual files and 16 GiB of logical bytes,
including hardlink aliases. Its ELF dependency graph retains its 1,024-file limit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import stat
import sys
import tempfile

if __package__:
    from . import chromium_runtime_closure as elf, chromium_sdk as sdk
else:
    import chromium_runtime_closure as elf
    import chromium_sdk as sdk


MAX_PACKAGE_FILES = 32_768
MAX_PACKAGE_BYTES = 16 * 1024 ** 3
MAX_GN_MANIFEST_BYTES = 16 * 1024 ** 2


def gn_entries(entrypoint, manifest):
    """Normalize GN declarations without asserting that build outputs exist."""
    with Path(manifest).open("rb") as stream:
        raw = stream.read(MAX_GN_MANIFEST_BYTES + 1)
    elf.require(len(raw) <= MAX_GN_MANIFEST_BYTES, "GN manifest exceeds its byte bound")
    base = posixpath.dirname(entrypoint)
    entries = {}
    for line in raw.decode("utf-8").splitlines():
        if not line:
            continue
        elf.require(not line.startswith("/") and "\0" not in line,
                    "GN runtime dependency must be relative to the build directory: " + line)
        virtual = posixpath.normpath(posixpath.join(base, line))
        elf.require(virtual.startswith("/app/"),
                    "GN input is outside /app; use the checkout as --application: " + line)
        entries[virtual] = entries.get(virtual, False) or line.endswith("/")
        elf.require(len(entries) <= MAX_PACKAGE_FILES, "GN runtime dependency list exceeds file bound")
    return entries


def gn_files(application, entrypoint, manifest):
    """Expand GN's line-oriented list without discarding declared directories."""
    result = set()
    expanded = set()

    def collect(virtual, ancestors, expect_directory=False):
        path = application / virtual[5:]
        if expect_directory or path.is_dir():
            real = path.resolve(strict=True)
            elf.require(real.is_relative_to(application) and real.is_dir(),
                        "GN directory is outside the application or missing: " + virtual)
            elf.require(real not in ancestors, "GN directory link cycle: " + virtual)
            if virtual in expanded:
                return
            expanded.add(virtual)
            elf.require(len(expanded) <= MAX_PACKAGE_FILES, "GN directory expansion exceeds directory bound")
            for child in real.iterdir():
                collect(virtual + "/" + child.name, ancestors | {real})
        else:
            result.add(virtual)
            elf.require(len(result) <= MAX_PACKAGE_FILES, "GN runtime dependency list exceeds file bound")

    for virtual, directory in gn_entries(entrypoint, manifest).items():
        collect(virtual, set(), directory)
    return sorted(result)


def copy_verified(source, destination, expected):
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as input_file, destination.open("xb") as output:
        while chunk := input_file.read(1024 * 1024):
            size += len(chunk)
            elf.require(size <= expected["bytes"], "Input grew during staging: " + str(source))
            digest.update(chunk)
            output.write(chunk)
    elf.require(size == expected["bytes"] and digest.hexdigest() == expected["sha256"],
                "Input changed during staging: " + str(source))
    destination.chmod(source.stat().st_mode & 0o777)


def verify_package(directory, expected_sha256):
    """Read back a staged package against an independently supplied closure digest."""
    directory = Path(directory)
    elf.require(isinstance(expected_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", expected_sha256),
                "Invalid expected closure SHA-256")
    graph = sdk.document(directory / "closure.json")
    recorded = graph.pop("closure_sha256", None)
    elf.require(recorded == expected_sha256 == elf.closure_digest(graph), "Runtime closure digest mismatch")
    elf.require(graph.get("kind") == "chromium.static_runtime_closure" and graph.get("schema_version") == 1,
                "Unsupported runtime package")
    files = graph["objects"] | graph["assets"]
    elf.require(0 < len(files) <= MAX_PACKAGE_FILES and len(files) == len(graph["objects"]) + len(graph["assets"]),
                "Invalid runtime package inventory")
    expected_dirs = set()
    for name in files:
        elf.target_path(name)
        expected_dirs.update(PurePosixPath(name).parents)
    root = directory / "rootfs"
    elf.require(root.is_dir() and not root.is_symlink(), "Missing regular rootfs directory")
    pending = [root]
    seen = set()
    identities = {}
    while pending:
        for path in pending.pop().iterdir():
            name = "/" + path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                elf.require(PurePosixPath(name) in expected_dirs, "Unregistered package directory: " + name)
                pending.append(path)
                continue
            elf.require(stat.S_ISREG(info.st_mode) and name in files, "Unregistered or nonregular package file: " + name)
            row = files[name]
            elf.require(info.st_size == row["bytes"] <= elf.MAX_ELF_BYTES, "Installed size differs: " + name)
            key = (info.st_dev, info.st_ino)
            if key not in identities:
                identities[key] = sdk.digest(path)
            elf.require(identities[key] == {"bytes": row["bytes"], "sha256": row["sha256"]},
                        "Installed digest differs: " + name)
            seen.add(name)
    missing = files.keys() - seen
    elf.require(not missing, "Missing package file: " + min(missing, default=""))
    return {"closure_sha256": recorded, "verified_paths": len(seen), "distinct_files": len(identities)}


def package(application, runtime_root, output, entrypoint="/app/content_shell", *,
            runtime_deps=None, extra_libraries=(), assets=()):
    application = Path(application).resolve(strict=True)
    runtime_root = Path(runtime_root).resolve(strict=True)
    output = Path(output).absolute()
    elf.require(elf.target_path(entrypoint).startswith("/app/"), "Entrypoint must be under /app/")
    elf.require(not os.path.lexists(output), "Output already exists: " + str(output))
    elf.rooted_file(application, entrypoint[4:])
    libraries, data = set(extra_libraries), set(assets)
    if runtime_deps is not None:
        for virtual in gn_files(application, entrypoint, runtime_deps):
            if virtual == entrypoint:
                continue
            with elf.rooted_file(application, virtual[4:]).open("rb") as stream:
                is_elf = stream.read(4) == b"\x7fELF"
            (libraries if is_elf else data).add(virtual)
    graph = elf.closure(runtime_root, application, [entrypoint], extra_libraries=sorted(libraries),
                        assets=sorted(data), allow_rpath=True, max_package_files=MAX_PACKAGE_FILES,
                        max_package_bytes=MAX_PACKAGE_BYTES)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".chromium-runtime-package-", dir=output.parent))
    try:
        rootfs = staging / "rootfs"
        installed = {}
        for virtual, expected in (graph["objects"] | graph["assets"]).items():
            source = (elf.rooted_file(application, virtual[4:]) if virtual.startswith("/app/")
                      else elf.rooted_file(runtime_root, virtual))
            destination = rootfs.joinpath(*PurePosixPath(virtual).parts[1:])
            info = source.stat()
            key = (info.st_dev, info.st_ino)
            if key in installed:
                first, identity = installed[key]
                elf.require(identity == expected["sha256"], "Alias changed before staging: " + virtual)
                destination.parent.mkdir(parents=True, exist_ok=True)
                os.link(first, destination)
            else:
                copy_verified(source, destination, expected)
                installed[key] = (destination, expected["sha256"])
        (staging / "closure.json").write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n")
        verify_package(staging, graph["closure_sha256"])
        elf.require(not os.path.lexists(output), "Output already exists: " + str(output))
        staging.rename(output)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return graph


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["verify"]:
        parser = argparse.ArgumentParser(description="Verify the installed rootfs against a saved runtime closure digest.")
        parser.add_argument("package", type=Path)
        parser.add_argument("--closure-sha256", required=True)
        args = parser.parse_args(argv[1:])
        try:
            checked = verify_package(args.package, args.closure_sha256)
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.exit(1, f"chromium-runtime-package: {error}\n")
        print(json.dumps(checked, indent=2))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--application", type=Path, required=True)
    parser.add_argument("--runtime-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--entrypoint", default="/app/content_shell")
    parser.add_argument("--runtime-deps", type=Path, help="GN build-relative runtime_deps file")
    parser.add_argument("--extra-library", action="append", default=[], help="Additional guest ELF path")
    parser.add_argument("--asset", action="append", default=[], help="Additional guest data file path")
    args = parser.parse_args(argv)
    try:
        graph = package(args.application, args.runtime_root, args.output, args.entrypoint,
                        runtime_deps=args.runtime_deps, extra_libraries=args.extra_library, assets=args.asset)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"chromium-runtime-package: {error}\n")
    print(json.dumps({"rootfs": str(args.output / "rootfs"), "entrypoint": args.entrypoint,
                      "elf_files": len(graph["objects"]), "data_files": len(graph["assets"]),
                      "runtime_execution": graph["runtime_execution"],
                      "closure_sha256": graph["closure_sha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

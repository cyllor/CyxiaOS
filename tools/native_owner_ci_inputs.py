"""Hand off verified Clang and pinned QEMU without Git config or a build tree."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess

if __package__:
    from . import chromium_sdk as sdk
    from . import linux_process_native_ci as build_ci
else:
    import chromium_sdk as sdk
    import linux_process_native_ci as build_ci

BINARY = "qemu-system-aarch64"
PACK = "qemu-source.pack"
LOGS = ("qemu-configure.log", "qemu-build.log")
MANIFEST = "qemu-manifest.json"

# Post-build provenance only. These fixed paths are never distributed, are
# not inputs to restore, and do not prove which invocation produced a binary.
BUILD_FILES = ("build.ninja", "compile_commands.json",
               "meson-info/intro-compilers.json", "meson-info/intro-buildoptions.json")
PATH_TOOLS = ("cc", "ld", "ninja")
MAX_OBSERVED_BYTES = 128 * 1024 * 1024

# Meson 1.9 introspection emits a list of typed option rows. Keep only
# documented, unqualified built-in choices; descriptions, paths, flags,
# machine-specific and subproject options never enter this projection.
MESON_OPTIONS_FILE = "meson-info/intro-buildoptions.json"
MAX_MESON_OPTIONS_BYTES = 1 << 20
MESON_OPTIONS = {
    "buildtype": ("core", "combo", ("plain", "debug", "debugoptimized", "release", "minsize", "custom")),
    "optimization": ("core", "combo", ("plain", "0", "g", "1", "2", "3", "s")),
    "debug": ("core", "boolean", None),
    "default_library": ("core", "combo", ("shared", "static", "both")),
    "b_lto": ("base", "boolean", None),
    "b_lto_mode": ("base", "combo", ("default", "thin")),
    "b_lto_threads": ("base", "integer", (-1, 4096)),
    "b_ndebug": ("base", "combo", ("true", "false", "if-release")),
    "b_pie": ("base", "boolean", None),
    "b_staticpic": ("base", "boolean", None),
    "b_pch": ("base", "boolean", None),
    "unity": ("core", "combo", ("on", "off", "subprojects")),
    "unity_size": ("core", "integer", (2, 65536)),
    "strip": ("core", "boolean", None),
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def meson_option_projection(build, identity):
    """Allowlisted post-build semantics, not a proof of effective compiler flags."""
    unavailable = {"status": "UNAVAILABLE"}
    if identity.get("status") != "OBSERVED":
        return unavailable
    try:
        path = build / MESON_OPTIONS_FILE
        resolved = path.resolve(strict=True)
        if path.is_symlink() or not resolved.is_relative_to(build) or not resolved.is_file():
            return unavailable
        with resolved.open("rb") as stream:
            raw = stream.read(MAX_MESON_OPTIONS_BYTES + 1)
        if (not 0 < len(raw) <= MAX_MESON_OPTIONS_BYTES
                or len(raw) != identity["bytes"] or sha256(raw).hexdigest() != identity["sha256"]):
            return unavailable
        rows = json.loads(raw, object_pairs_hook=unique_object)
        if type(rows) is not list:
            return unavailable
        result = {name: unavailable for name in MESON_OPTIONS}
        seen = set()
        for row in rows:
            if type(row) is not dict or type(row.get("name")) is not str:
                return unavailable
            name = row["name"]
            if name not in MESON_OPTIONS:
                continue
            if name in seen:
                return unavailable
            seen.add(name)
            section, kind, allowed = MESON_OPTIONS[name]
            if row.get("section") != section or row.get("machine") != "any" or row.get("type") != kind:
                continue
            value = row.get("value")
            valid = ((kind == "boolean" and type(value) is bool)
                     or (kind == "combo" and type(value) is str and value in allowed)
                     or (kind == "integer" and type(value) is int and allowed[0] <= value <= allowed[1]))
            if valid:
                result[name] = {"status": "OBSERVED", "value": value}
        return {"status": "OBSERVED" if any(v["status"] == "OBSERVED" for v in result.values()) else "UNAVAILABLE",
                "options": result}
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return unavailable


def observed_digest(path, *, within=None):
    """Hash only a bounded regular file; never export its path or contents."""
    try:
        path = Path(path)
        resolved = path.resolve(strict=True)
        if within is not None and (path.is_symlink() or not resolved.is_relative_to(within)):
            return {"status": "UNAVAILABLE"}
        if not resolved.is_file():
            return {"status": "UNAVAILABLE"}
        size = resolved.stat().st_size
        if not 0 < size <= MAX_OBSERVED_BYTES:
            return {"status": "UNAVAILABLE"}
        # A fixed, bounded read also rejects a file changing size while read.
        value = sha256()
        observed = 0
        with resolved.open("rb") as stream:
            while chunk := stream.read(1 << 20):
                observed += len(chunk)
                if observed > MAX_OBSERVED_BYTES:
                    return {"status": "UNAVAILABLE"}
                value.update(chunk)
        if observed != size:
            return {"status": "UNAVAILABLE"}
        return {"status": "OBSERVED", "bytes": observed, "sha256": value.hexdigest()}
    except (OSError, RuntimeError):
        return {"status": "UNAVAILABLE"}


def build_observation(source):
    """Optional, non-authoritative observation of post-build host inputs."""
    try:
        root = source.resolve(strict=True)
        build_path = root / "build"
        build = build_path.resolve(strict=True)
        if build_path.is_symlink() or build.parent != root or not build.is_dir():
            raise OSError("build directory is not a direct source child")
    except (OSError, RuntimeError):
        files = {name: {"status": "UNAVAILABLE"} for name in BUILD_FILES}
        projection = {"status": "UNAVAILABLE"}
    else:
        files = {name: observed_digest(build / name, within=build) for name in BUILD_FILES}
        projection = meson_option_projection(build, files[MESON_OPTIONS_FILE])
    tools = {}
    for name in PATH_TOOLS:
        try:
            path = shutil.which(name)
        except OSError:
            path = None
        tools[name] = observed_digest(path) if path is not None else {"status": "UNAVAILABLE"}
    return {
        "authoritative": False,
        "interpretation": "POST_BUILD_DIGESTS_NOT_INVOCATION_OR_REPRODUCIBILITY_PROOF",
        "generated_files": files,
        "meson_unqualified_options": projection,
        "path_tools": tools,
    }


def package(source, dist):
    binary = source / "build" / BINARY
    identity = build_ci.qemu_identity(source, binary)
    # The producer cloned --depth=1. Only upstream objects reachable from
    # that commit are needed for offline checkout, pc-bios and git diff.
    with (dist / PACK).open("xb") as output:
        subprocess.run(["git", "pack-objects", "--stdout", "--revs"], cwd=source,
                       input=b"HEAD\n", stdout=output, check=True)
    shutil.copyfile(binary, dist / BINARY)
    build_ci.write_json(dist / MANIFEST, {
        "identity": identity,
        "build_observation": build_observation(source),
        "producer": {key: os.environ.get(key) for key in
                     ("EXPECTED_SOURCE", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")},
        "files": {name: build_ci.digest(dist / name) for name in (PACK, *LOGS)},
    })


def verify(dist):
    files = {BINARY, PACK, *LOGS, MANIFEST}
    build_ci.require(not dist.is_symlink() and {p.name for p in dist.iterdir()} == files
                     and all(p.is_file() and not p.is_symlink() for p in dist.iterdir()),
                     "unexpected QEMU distribution contents")
    actual = build_ci.digest(dist / MANIFEST)
    receipt = json.loads((dist / MANIFEST).read_text())
    identity = receipt["identity"]
    build_ci.require(identity["upstream"] == build_ci.QEMU_COMMIT
                     and identity["patches"] == build_ci.QEMU_PATCHES
                     and identity["binary_sha256"] == build_ci.digest(dist / BINARY)
                     and receipt["files"] == {name: build_ci.digest(dist / name) for name in (PACK, *LOGS)},
                     "QEMU distribution identity changed")
    return actual


def restore(dist, source, evidence, expected):
    build_ci.require(verify(dist) == expected, "QEMU manifest differs from producer output")
    source.mkdir()
    build_ci.git("init", "-q", cwd=source)
    with (dist / PACK).open("rb") as stream:
        subprocess.run(["git", "index-pack", "--stdin"], cwd=source, stdin=stream,
                       stdout=subprocess.DEVNULL, check=True)
    (source / ".git/shallow").write_text(build_ci.QEMU_COMMIT + "\n")
    build_ci.git("checkout", "--quiet", "--detach", build_ci.QEMU_COMMIT, cwd=source)
    for name, digest in build_ci.QEMU_PATCHES.items():
        patch = build_ci.ROOT / "tools/qemu" / name
        build_ci.require(build_ci.digest(patch) == digest, "QEMU patch identity changed")
        build_ci.git("apply", "--check", str(patch), cwd=source)
        build_ci.git("apply", str(patch), cwd=source)
    binary = source / "build" / BINARY
    binary.parent.mkdir()
    shutil.copyfile(dist / BINARY, binary)
    identity = build_ci.qemu_identity(source, binary)
    build_ci.require((source / "pc-bios").is_dir()
                     and identity == json.loads((dist / MANIFEST).read_text())["identity"],
                     "QEMU source or binary differs from producer")
    binary.chmod(0o755)

    for name in (BINARY, *LOGS, MANIFEST):
        shutil.copyfile(dist / name, evidence / name)
    (evidence / "qemu-applied.patch").write_text(build_ci.git("diff", "--binary", "HEAD", cwd=source) + "\n")
    (evidence / "qemu-upstream.txt").write_text(identity["upstream"] + "\n")
    (evidence / "qemu-patches.sha256").write_text("".join(
        f"{digest}  tools/qemu/{name}\n" for name, digest in identity["patches"].items()))
    (evidence / "qemu-binary.sha256").write_text(f"{identity['binary_sha256']}  {evidence / BINARY}\n")


def install_clang(archive, root, evidence, lock=sdk.DEFAULT_LOCK):
    sdk.verify_archive(archive, sdk.lock_inputs(lock)["clang"])
    tool = sdk.document(lock)["tools"]["clang"]
    sdk.unpack(archive, root)
    actual = sdk.digest(archive)
    build_ci.require(actual == {"sha256": tool["archive_sha256"], "bytes": tool["archive_bytes"]},
                     "Clang archive changed during extraction")
    build_ci.write_json(evidence / "clang.json", {
        "lock": tool, "actual_archive_bytes": actual["bytes"], "actual_archive_sha256": actual["sha256"],
        "clang_sha256": build_ci.digest(root / "bin/clang"),
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("package", "verify", "restore", "fetch-clang", "install-clang"))
    operation = parser.parse_args().operation
    temp = Path(os.environ["RUNNER_TEMP"])
    source = temp / "native-owner-qemu"
    inputs = temp / "native-owner-inputs"
    dist = inputs / "qemu"
    evidence = Path("artifacts/native-owner-native/tools")
    if operation == "fetch-clang":
        sdk.fetch_archive(inputs / "clang.tar.xz", sdk.lock_inputs()["clang"])
    elif operation == "install-clang":
        install_clang(inputs / "clang.tar.xz", temp / "native-owner-clang", evidence)
    elif operation == "package":
        package(source, dist)
    elif operation == "verify":
        print(verify(dist))
    else:
        restore(dist, source, evidence, os.environ["QEMU_MANIFEST_SHA256"])


if __name__ == "__main__":
    main()

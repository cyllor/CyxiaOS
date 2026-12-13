"""Distribute the two exact RT QEMU variants without Git config or build trees."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

if __package__:
    from . import linux_process_native_ci as build_ci
else:
    import linux_process_native_ci as build_ci

BINARY = "qemu-system-aarch64"
PACK = "qemu-source.pack"
MANIFEST = "qemu-manifest.json"
LOGS = ("qemu-configure.log", "qemu-build.log")
METADATA = ("source.txt", "design-source.txt", "rt-design-check.log")
VARIANTS = {
    "pmu": ("cyxia-per-vcpu-pmu.patch",),
    "production": ("cyxia-per-vcpu-pmu.patch", "cyxia-mttcg-cntpct.patch"),
}


def patches(variant):
    return {name: build_ci.QEMU_PATCHES[name] for name in VARIANTS[variant]}


def binding(attempt):
    source = build_ci.git("rev-parse", "HEAD", cwd=build_ci.ROOT)
    build_ci.require(source == os.environ["GITHUB_SHA"], "RT input source differs from checkout")
    return {
        "source_commit": source,
        "source_tree": build_ci.git("rev-parse", "HEAD^{tree}", cwd=build_ci.ROOT),
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": attempt,
    }


def identity(source, binary, variant):
    build_ci.require(build_ci.git("rev-parse", "HEAD", cwd=source) == build_ci.QEMU_COMMIT,
                     "RT QEMU upstream commit changed")
    build_ci.require(binary.resolve() == (source / "build" / BINARY).resolve(),
                     "RT QEMU binary differs from supplied source build")
    changed = set()
    expected_patches = patches(variant)
    for name, expected in expected_patches.items():
        patch = build_ci.ROOT / "tools/qemu" / name
        build_ci.require(build_ci.digest(patch) == expected, "RT QEMU patch changed: " + name)
        subprocess.run(["git", "apply", "--reverse", "--check", str(patch)], cwd=source,
                       check=True, capture_output=True, timeout=30)
        changed.update(line.split(" b/", 1)[1] for line in patch.read_text().splitlines()
                       if line.startswith("diff --git "))
    build_ci.require(set(build_ci.git("diff", "--name-only", "HEAD", cwd=source).splitlines()) == changed,
                     "RT QEMU changes differ from selected variant")
    subprocess.run(["git", "diff", "--check"], cwd=source,
                   check=True, capture_output=True, timeout=30)
    return {"upstream": build_ci.QEMU_COMMIT, "patches": expected_patches,
            "changed_source_sha256": {name: build_ci.digest(source / name) for name in sorted(changed)},
            "binary_sha256": build_ci.digest(binary)}


def package(source, dist, metadata, variant):
    binary = source / "build" / BINARY
    actual = identity(source, binary, variant)
    with (dist / PACK).open("xb") as output:
        subprocess.run(["git", "pack-objects", "--stdout", "--revs"], cwd=source,
                       input=b"HEAD\n", stdout=output, check=True)
    shutil.copyfile(binary, dist / BINARY)
    for name in METADATA:
        shutil.copyfile(metadata / name, dist / name)
    build_ci.write_json(dist / MANIFEST, {
        "variant": variant, "identity": actual,
        "producer": binding(os.environ["GITHUB_RUN_ATTEMPT"]),
        "files": {name: build_ci.digest(dist / name) for name in (PACK, *LOGS, *METADATA)},
    })


def verify(dist, variant, attempt):
    files = {BINARY, PACK, *LOGS, *METADATA, MANIFEST}
    build_ci.require(not dist.is_symlink() and {p.name for p in dist.iterdir()} == files
                     and all(p.is_file() and not p.is_symlink() for p in dist.iterdir()),
                     "unexpected RT QEMU distribution contents")
    receipt = json.loads((dist / MANIFEST).read_text())
    actual = receipt["identity"]
    build_ci.require(receipt["variant"] == variant
                     and receipt["producer"] == binding(attempt)
                     and actual["upstream"] == build_ci.QEMU_COMMIT
                     and actual["patches"] == patches(variant)
                     and actual["binary_sha256"] == build_ci.digest(dist / BINARY)
                     and receipt["files"] == {
                         name: build_ci.digest(dist / name) for name in (PACK, *LOGS, *METADATA)},
                     "RT QEMU distribution identity changed")
    return build_ci.digest(dist / MANIFEST)


def restore(dist, source, evidence, variant, expected, attempt):
    build_ci.require(verify(dist, variant, attempt) == expected,
                     "RT QEMU manifest differs from producer output")
    source.mkdir()
    build_ci.git("init", "-q", cwd=source)
    with (dist / PACK).open("rb") as stream:
        subprocess.run(["git", "index-pack", "--stdin"], cwd=source, stdin=stream,
                       stdout=subprocess.DEVNULL, check=True)
    (source / ".git/shallow").write_text(build_ci.QEMU_COMMIT + "\n")
    build_ci.git("checkout", "--quiet", "--detach", build_ci.QEMU_COMMIT, cwd=source)
    for name, digest in patches(variant).items():
        patch = build_ci.ROOT / "tools/qemu" / name
        build_ci.require(build_ci.digest(patch) == digest, "RT QEMU patch identity changed")
        build_ci.git("apply", "--check", str(patch), cwd=source)
        build_ci.git("apply", str(patch), cwd=source)
    binary = source / "build" / BINARY
    binary.parent.mkdir()
    shutil.copyfile(dist / BINARY, binary)
    actual = identity(source, binary, variant)
    build_ci.require((source / "pc-bios").is_dir()
                     and actual == json.loads((dist / MANIFEST).read_text())["identity"],
                     "RT QEMU source or binary differs from producer")
    binary.chmod(0o755)
    evidence.mkdir(parents=True, exist_ok=True)
    for name in (BINARY, *LOGS, *METADATA, MANIFEST):
        shutil.copyfile(dist / name, evidence / name)
    (evidence / "qemu-applied.patch").write_text(build_ci.git("diff", "--binary", "HEAD", cwd=source) + "\n")
    (evidence / "qemu-upstream.txt").write_text(actual["upstream"] + "\n")
    (evidence / "qemu.sha256").write_text(f"{actual['binary_sha256']}  {evidence / BINARY}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("package", "verify", "restore"))
    parser.add_argument("--variant", choices=VARIANTS, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    if args.operation == "package":
        package(args.source, args.dist, args.evidence, args.variant)
    elif args.operation == "verify":
        print(verify(args.dist, args.variant, os.environ["GITHUB_RUN_ATTEMPT"]))
    else:
        restore(args.dist, args.source, args.evidence, args.variant,
                os.environ["RT_QEMU_MANIFEST_SHA256"], os.environ["RT_INPUTS_ATTEMPT"])


if __name__ == "__main__":
    main()

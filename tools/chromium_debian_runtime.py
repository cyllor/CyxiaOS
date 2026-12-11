#!/usr/bin/env python3
"""Verify a fixed Debian signature/index/package chain and stage real arm64 libs.

No package scripts run and no host package is installed. The resulting rootfs is
an immutable input candidate, not an authorized native RuntimeBundle.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __package__:
    from . import chromium_sdk as sdk
    from . import chromium_runtime_closure as elf
else:
    import chromium_sdk as sdk
    import chromium_runtime_closure as elf

DEFAULT_LOCK = sdk.ROOT / "ports/chromium/runtime_sources.lock.json"


class DebianOrigin(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        parsed = urlparse(url)
        sdk.require(parsed.scheme == "https" and parsed.hostname == "deb.debian.org"
                    and parsed.port in (None, 443) and parsed.username is None,
                    "Debian download redirected outside its fixed origin")
        return super().redirect_request(request, fp, code, message, headers, url)


def checked(path, row):
    path = sdk.plain(path)
    sdk.require(sdk.digest(path) == {"bytes": int(row["bytes"]), "sha256": row["sha256"]},
                "Runtime input byte identity changed: " + str(path))


def signature(inrelease, key_paths, fingerprints):
    """Validate only pinned public keys in a fresh empty GnuPG home."""
    gpg = shutil.which("gpg")
    sdk.require(gpg is not None, "gpg is required to authenticate the frozen Debian metadata")
    with tempfile.TemporaryDirectory(prefix="chromium-debian-auth-") as tmp:
        home = Path(tmp)
        keyring = home / "archive.gpg"
        raw_keys = bytearray()
        for key in key_paths:
            command = [gpg, "--batch", "--no-options", "--homedir", tmp, "--dearmor", "--output", "-", str(key)]
            result = subprocess.run(command, capture_output=True, timeout=30)
            sdk.require(result.returncode == 0, "Cannot decode pinned Debian public key")
            raw_keys.extend(result.stdout)
        keyring.write_bytes(raw_keys)
        command = [gpg, "--batch", "--no-options", "--no-autostart", "--homedir", tmp,
                   "--no-default-keyring", "--keyring", str(keyring), "--status-fd=1", "--verify", str(inrelease)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        valid = []
        for line in result.stdout.splitlines():
            fields = line.split()
            if fields[:2] == ["[GNUPG:]", "VALIDSIG"]:
                valid.append(fields[-1])
        sdk.require(result.returncode == 0 and set(valid) == set(fingerprints)
                    and len(valid) == len(fingerprints), "Debian InRelease signature verification failed")
        return {"status": "VERIFIED", "primary_fingerprints": sorted(valid),
                "gpg_binary": sdk.digest(gpg), "status_log": result.stdout}


def authenticated_inputs(lock_path=DEFAULT_LOCK):
    lock_path = sdk.plain(lock_path)
    lock = sdk.document(lock_path)
    sdk.require(lock.get("kind") == "chromium.debian_runtime_inputs"
                and lock.get("schema_version") == 1 and lock.get("architecture") == "arm64"
                and lock.get("runtime_approval") == "UNBOUND" and lock.get("native_execution") == "NOT_RUN",
                "Invalid Debian runtime input scope")
    directory = lock_path.parent / "runtime-provenance"
    inrelease = directory / sdk.archive_path(lock["inrelease"]["path"])
    checked(inrelease, lock["inrelease"])
    keys = []
    for row in lock["keyrings"]:
        key = directory / sdk.archive_path(row["path"])
        checked(key, row)
        keys.append(key)
    signatures = signature(inrelease, keys, [x["fingerprint"] for x in lock["keyrings"]])
    lines = inrelease.read_text().splitlines()
    for expected in ("Origin: Debian", "Codename: " + lock["codename"], "Date: " + lock["release_date"]):
        sdk.require(lines.count(expected) == 1, "Signed Debian release identity mismatch")
    matches = [line.split() for line in lines if len(line.split()) == 3
               and len(line.split()[0]) == 64 and line.split()[2] == lock["package_index"]["relative_path"]]
    sdk.require(matches == [[lock["package_index"]["sha256"], str(lock["package_index"]["bytes"]),
                             lock["package_index"]["relative_path"]]], "Package index is not bound by signed Release")
    return lock, signatures


def download(url, destination, row):
    destination = sdk.plain(destination)
    if destination.exists():
        checked(destination, row)
        return
    sdk.require(url.startswith("https://deb.debian.org/debian/"), "Unsupported Debian input origin")
    handle, tmp = tempfile.mkstemp(prefix="runtime-download-", dir=destination.parent)
    try:
        with os.fdopen(handle, "wb") as output, build_opener(DebianOrigin()).open(
                Request(url, headers={"Accept-Encoding": "identity"}), timeout=60) as response:
            sdk.require(response.status == 200, "Runtime download did not return 200")
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                sdk.require(size <= int(row["bytes"]), "Runtime download exceeds locked bound")
                output.write(chunk)
        checked(tmp, row)
        os.replace(tmp, destination)
    finally:
        Path(tmp).unlink(missing_ok=True)


def validate_index(index, lock, *, max_packages=64):
    checked(index, lock["package_index"])
    with lzma.open(index, "rb") as stream:
        raw = stream.read(128 * 1024 * 1024 + 1)
    sdk.require(len(raw) <= 128 * 1024 * 1024, "Uncompressed Packages index exceeds bound")
    wanted = {x["Package"]: x for x in lock["packages"]}
    sdk.require(type(max_packages) is int and 0 < max_packages <= 256
                and len(wanted) == len(lock["packages"]) <= max_packages, "Invalid package set")
    observed = {}
    for stanza in raw.decode().split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if line and not line[0].isspace():
                key, sep, value = line.partition(": ")
                sdk.require(sep and key not in fields, "Invalid package index field")
                fields[key] = value
        name = fields.get("Package")
        if name in wanted:
            sdk.require(name not in observed and all(fields.get(k, "") == v for k, v in wanted[name].items()),
                        "Locked package differs from authenticated Packages: " + name)
            observed[name] = wanted[name]
    sdk.require(set(observed) == set(wanted), "Authenticated Packages lacks a required runtime package")
    return observed


def fetch(cache, lock_path=DEFAULT_LOCK, *, max_packages=64):
    cache = sdk.plain(cache)
    cache.mkdir(parents=True, exist_ok=True)
    lock, signatures = authenticated_inputs(lock_path)
    index = cache / "Packages-arm64.xz"
    download(lock["package_index"]["url"], index, lock["package_index"])
    validate_index(index, lock, max_packages=max_packages)
    for row in lock["packages"]:
        relative = sdk.archive_path(row["Filename"])
        download(lock["origin"] + relative, cache / Path(relative).name,
                 {"bytes": int(row["Size"]), "sha256": row["SHA256"]})
    return {"status": "DEBIAN_RUNTIME_INPUTS_AUTHENTICATED", "signatures": signatures,
            "lock_sha256": sdk.digest(lock_path)["sha256"], "packages": lock["packages"]}


def data_member(raw):
    """Decode the bounded .deb ar container; no maintainer scripts are run."""
    sdk.require(raw.startswith(b"!<arch>\n") and len(raw) <= 64 * 1024 * 1024, "Invalid Debian ar archive")
    offset, members = 8, {}
    while offset < len(raw):
        sdk.require(offset + 60 <= len(raw), "Truncated ar header")
        header = raw[offset:offset + 60]
        sdk.require(header[58:60] == b"`\n", "Invalid ar header")
        name = header[:16].decode("ascii").strip().rstrip("/")
        sdk.require(name and "/" not in name and name not in members, "Unsupported/repeated ar member")
        size = int(header[48:58].decode("ascii").strip())
        start = offset + 60
        sdk.require(size >= 0 and start + size <= len(raw), "Truncated ar member")
        members[name] = raw[start:start + size]
        offset = start + size + size % 2
    sdk.require(offset == len(raw) and members.get("debian-binary") == b"2.0\n", "Unsupported Debian package version")
    selected = [x for x in members if x.startswith("data.tar")]
    sdk.require(len(selected) == 1 and selected[0] in ("data.tar", "data.tar.gz", "data.tar.xz"),
                "Unsupported Debian data compression")
    return members[selected[0]]


def assemble(cache, output, lock_path=DEFAULT_LOCK, *, max_packages=64):
    cache, output = sdk.plain(cache), sdk.plain(output, fresh=True)
    lock, signatures = authenticated_inputs(lock_path)
    validate_index(cache / "Packages-arm64.xz", lock, max_packages=max_packages)
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".chromium-runtime-", dir=output.parent))
    try:
        root = stage / "rootfs"
        root.mkdir()
        for row in lock["packages"]:
            package = cache / Path(row["Filename"]).name
            checked(package, {"bytes": int(row["Size"]), "sha256": row["SHA256"]})
            archive = stage / "data.tar"
            archive.write_bytes(data_member(package.read_bytes()))
            part = stage / "package"
            sdk.unpack(archive, part)
            for directory, dirs, names in os.walk(part, followlinks=False):
                for name in sorted(dirs + names):
                    source = Path(directory) / name
                    relative = source.relative_to(part)
                    target = root / relative
                    if source.is_dir() and not source.is_symlink():
                        sdk.require(not target.is_symlink(), "Package directory collides with prior link")
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        sdk.require(not target.exists() and not target.is_symlink(), "Runtime packages overlap files")
                        # No package may write through a previous package's link.
                        sdk.plain(target.parent)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if source.is_symlink():
                            target.symlink_to(source.readlink())
                        else:
                            shutil.copy2(source, target)
            shutil.rmtree(part)
            archive.unlink()
        sdk.require(lock.get("usrmerge") == {"/lib": "usr/lib"}, "Unsupported runtime root layout")
        (root / "lib").symlink_to("usr/lib")
        loader = elf.rooted_file(root, "/lib/ld-linux-aarch64.so.1")
        libc = elf.rooted_file(root, "/lib/aarch64-linux-gnu/libc.so.6")
        for path in (loader, libc):
            elf.inspect_elf(path.read_bytes())
        receipt = {"schema_version": 1, "kind": "chromium.real_runtime_inputs",
                   "status": "SIGNED_PACKAGES_MATERIALIZED_NOT_RUN", "target": "aarch64-linux-gnu",
                   "lock_sha256": sdk.digest(lock_path)["sha256"], "packages": lock["packages"],
                   "signatures": signatures, "tree": sdk.tree_identity(root),
                   "loader": sdk.digest(loader), "libc": sdk.digest(libc),
                   "package_scripts_executed": False, "native_runtime_authorized": False,
                   "runtime_execution": "NOT_RUN", "content_shell_closure": "NOT_RUN"}
        sdk.require({k: receipt["tree"][k] for k in ("sha256", "file_count", "bytes")} == lock["materialized_tree"],
                    "Runtime materialization differs from its pinned real package tree")
        (stage / "runtime-receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        os.rename(stage, output)
        return receipt
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify_runtime(runtime, lock_path=DEFAULT_LOCK):
    runtime = sdk.plain(runtime)
    receipt = sdk.document(runtime / "runtime-receipt.json")
    lock, signatures = authenticated_inputs(lock_path)
    sdk.require(receipt.get("kind") == "chromium.real_runtime_inputs"
                and receipt.get("status") == "SIGNED_PACKAGES_MATERIALIZED_NOT_RUN"
                and receipt.get("runtime_execution") == "NOT_RUN"
                and receipt.get("native_runtime_authorized") is False
                and receipt.get("package_scripts_executed") is False
                and receipt.get("lock_sha256") == sdk.digest(lock_path)["sha256"]
                and receipt.get("packages") == lock["packages"], "Runtime receipt scope or input identity mismatch")
    sdk.require(receipt["signatures"]["primary_fingerprints"] == signatures["primary_fingerprints"]
                and receipt["tree"] == sdk.tree_identity(runtime / "rootfs"), "Runtime byte tree changed")
    sdk.require({k: receipt["tree"][k] for k in ("sha256", "file_count", "bytes")} == lock["materialized_tree"],
                "Runtime receipt is not bound to the pinned package materialization")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch", "assemble", "verify"))
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--runtime", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch":
            sdk.require(args.cache is not None, "fetch requires --cache")
            report = fetch(args.cache, args.lock)
        elif args.command == "assemble":
            sdk.require(args.cache is not None and args.output is not None, "assemble requires --cache and --output")
            report = assemble(args.cache, args.output, args.lock)
        else:
            sdk.require(args.runtime is not None, "verify requires --runtime")
            report = verify_runtime(args.runtime, args.lock)
        print(json.dumps({k: v for k, v in report.items() if k != "tree"}, indent=2, sort_keys=True))
        return 0
    except (sdk.SdkError, elf.ClosureError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("chromium-debian-runtime: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

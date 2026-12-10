#!/usr/bin/env python3
"""Materialize the locked Chromium AArch64 SDK and inspect actual runtime bytes.

fetch is the only network operation. assemble, verify and closure are offline;
probe executes the hash-verified host compiler, never the target program.
Receipts are evidence inputs, not native RuntimeBundle installation authority.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __package__:
    from . import chromium_runtime_closure as elf
else:
    import chromium_runtime_closure as elf

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCK = ROOT / "ports/chromium/upstream.lock.json"
MATERIALIZATION_LOCK = ROOT / "ports/chromium/sdk_materialization.lock.json"
MAX_TREE_FILES = 100000
MAX_TREE_BYTES = 4 * 1024 * 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024


class SdkError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise SdkError(message)


def digest(path):
    h = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            require(size <= MAX_TREE_BYTES, "File exceeds SDK bound")
            h.update(chunk)
    return {"bytes": size, "sha256": h.hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def document(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 64 * 1024 * 1024,
            "Invalid receipt/lock file")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def lock_inputs(lock_path=DEFAULT_LOCK):
    lock = document(lock_path)
    clang = lock["tools"]["clang"]
    sysroot = lock["sysroots"]["arm64"]
    selected = {"chromium_commit": lock["chromium"]["commit"],
                "v8_commit": lock["v8"]["commit"],
                "libcxx_revision": lock["dependencies"]["libcxx_revision"],
                "clang": {k: clang[k] for k in ("bucket", "object_name", "archive_bytes", "archive_sha256", "package_version")},
                "sysroot": {k: sysroot[k] for k in ("bucket", "object_name", "archive_bytes", "archive_sha256", "name")}}
    for entry in (selected["clang"], selected["sysroot"]):
        require(type(entry["archive_bytes"]) is int and 0 < entry["archive_bytes"] <= MAX_ARCHIVE_BYTES,
                "Invalid locked archive size")
        require(len(entry["archive_sha256"]) == 64
                and all(c in "0123456789abcdef" for c in entry["archive_sha256"]), "Invalid archive digest")
        require(entry["bucket"] in ("chromium-browser-clang", "chrome-linux-sysroot")
                and not entry["object_name"].startswith("/")
                and all(x not in ("", ".", "..") for x in entry["object_name"].split("/")),
                "Unsupported archive origin")
    return selected


def plain(path, *, fresh=False):
    path = Path(path).absolute()
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), "Symlink in SDK input/output path")
    if fresh:
        require(not path.exists(), "Output already exists: " + str(path))
    return path


class FixedOrigin(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        parsed = urlparse(url)
        require(parsed.scheme == "https" and parsed.hostname == "storage.googleapis.com"
                and parsed.port in (None, 443) and parsed.username is None,
                "SDK download redirected outside its pinned origin")
        return super().redirect_request(request, fp, code, message, headers, url)


def verify_archive(path, entry):
    path = plain(path)
    require(path.is_file() and path.stat().st_size == entry["archive_bytes"], "Archive length mismatch")
    require(digest(path) == {"bytes": entry["archive_bytes"], "sha256": entry["archive_sha256"]},
            "Archive SHA256 mismatch")


def fetch(cache, lock_path=DEFAULT_LOCK):
    cache = plain(cache)
    cache.mkdir(parents=True, exist_ok=True)
    inputs = lock_inputs(lock_path)
    paths = {}
    for name in ("clang", "sysroot"):
        entry = inputs[name]
        final = cache / (entry["archive_sha256"] + ".tar.xz")
        if final.exists():
            verify_archive(final, entry)
        else:
            url = "https://storage.googleapis.com/" + entry["bucket"] + "/" + entry["object_name"]
            handle, temporary = tempfile.mkstemp(prefix="download-", dir=cache)
            try:
                with os.fdopen(handle, "wb") as output, build_opener(FixedOrigin()).open(
                        Request(url, headers={"Accept-Encoding": "identity"}), timeout=60) as response:
                    require(response.status == 200, "SDK download did not return 200")
                    size = 0
                    while chunk := response.read(1024 * 1024):
                        size += len(chunk)
                        require(size <= entry["archive_bytes"], "SDK download exceeds locked size")
                        output.write(chunk)
                verify_archive(temporary, entry)
                os.replace(temporary, final)
            finally:
                Path(temporary).unlink(missing_ok=True)
        paths[name] = str(final)
    return {"status": "SDK_ARCHIVES_VERIFIED", "inputs": inputs, "archives": paths}


def archive_path(value):
    while value.startswith("./"):
        value = value[2:]
    require(value and not value.startswith("/") and "\0" not in value
            and all(part not in ("", ".", "..") for part in value.rstrip("/").split("/")),
            "Unsafe archive path")
    return value.rstrip("/")


def unpack(archive, output):
    """Extract normal files first, then bounded internal links; never tar.extract."""
    output = plain(output, fresh=True)
    output.mkdir()
    links = []
    seen = set()
    total = 0
    with tarfile.open(archive, "r:*") as source:
        for member in source:
            if member.name in (".", "./") and member.isdir():
                continue
            name = archive_path(member.name)
            require(name not in seen and len(seen) < MAX_TREE_FILES, "Repeated/excessive archive member")
            seen.add(name)
            path = output / name
            require(not member.mode & 0o6000, "Privileged archive mode")
            require(member.isdir() or member.isfile() or member.issym() or member.islnk(),
                    "Special archive file is unsupported")
            path.parent.mkdir(parents=True, exist_ok=True)
            if member.isdir():
                path.mkdir(exist_ok=True)
            elif member.isfile():
                total += member.size
                require(member.size >= 0 and total <= MAX_TREE_BYTES, "Expanded archive exceeds bound")
                data = source.extractfile(member)
                require(data is not None, "Missing archive member bytes")
                with path.open("xb") as target:
                    shutil.copyfileobj(data, target, 1024 * 1024)
                require(path.stat().st_size == member.size, "Truncated archive member")
                path.chmod(0o755 if member.mode & 0o111 else 0o644)
            else:
                links.append((name, member.linkname, member.islnk()))
    # Link paths cannot be ancestors of another archive member: all directories
    # and regular files above were written before any link was materialized.
    for name, link, hard in links:
        path = output / name
        require(not path.exists() and not path.is_symlink(), "Archive link replaces an extracted path")
        require(link and "\0" not in link, "Empty or invalid archive link")
        target = (archive_path(link) if hard else
                  posixpath.normpath(link.lstrip("/") if link.startswith("/") else
                                     posixpath.join(posixpath.dirname(name), link)))
        require(target not in ("", ".", "..") and not target.startswith("../") and not target.startswith("/"),
                "Archive link escapes root")
        if hard:
            real = output / target
            require(real.is_file() and not real.is_symlink(), "Hard link target is not an extracted regular file")
            os.link(real, path)
        else:
            # Absolute target paths must not resolve through the host filesystem
            # when the cross compiler reads the sysroot.
            path.symlink_to(posixpath.relpath(target, posixpath.dirname(name) or "."))
    return tree_identity(output)


def tree_identity(root):
    root = plain(root)
    require(root.is_dir(), "Missing SDK directory")
    files = {}
    size = 0
    for directory, dirs, names in os.walk(root, followlinks=False):
        for name in sorted(dirs + names):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            require(len(files) < MAX_TREE_FILES, "SDK tree exceeds file bound")
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                link = str(path.readlink())
                require(not link.startswith("/"), "SDK symlink reaches host absolute path")
                normalized = posixpath.normpath(posixpath.join(posixpath.dirname(relative), link))
                require(normalized != ".." and not normalized.startswith("../"), "SDK symlink escapes root")
                # Resolve existing links fully to catch chains that escape through
                # an earlier link. Dangling SDK development symlinks are retained
                # in the receipt but cannot satisfy an actual closure dependency.
                resolved = path.resolve(strict=False)
                require(resolved.is_relative_to(root), "SDK symlink chain escapes root")
                files[relative] = {"kind": "symlink", "target": link}
            elif stat.S_ISREG(mode):
                item = digest(path)
                size += item["bytes"]
                require(size <= MAX_TREE_BYTES, "SDK tree exceeds byte bound")
                files[relative] = {"kind": "file", "executable": bool(mode & 0o111), **item}
            else:
                require(stat.S_ISDIR(mode), "Unexpected SDK filesystem object")
    return {"files": files, "file_count": len(files), "bytes": size,
            "sha256": hashlib.sha256(canonical(files)).hexdigest()}


def verify_materialization(inputs, trees):
    bound = document(MATERIALIZATION_LOCK)
    require(bound.get("kind") == "chromium.sdk_materialization" and bound.get("schema_version") == 1
            and bound.get("inputs_sha256") == hashlib.sha256(canonical(inputs)).hexdigest(),
            "SDK materialization lock does not match the selected inputs")
    for name in ("clang", "sysroot"):
        require({k: trees[name][k] for k in ("sha256", "file_count", "bytes")} == bound["trees"][name],
                "SDK extracted bytes differ from the independently pinned materialization: " + name)


def assemble(output, clang_archive, sysroot_archive, lock_path=DEFAULT_LOCK):
    output = plain(output, fresh=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    inputs = lock_inputs(lock_path)
    verify_archive(clang_archive, inputs["clang"])
    verify_archive(sysroot_archive, inputs["sysroot"])
    staging = Path(tempfile.mkdtemp(prefix=".chromium-sdk-", dir=output.parent))
    try:
        trees = {"clang": unpack(clang_archive, staging / "clang"),
                 "sysroot": unpack(sysroot_archive, staging / "sysroot")}
        verify_materialization(inputs, trees)
        for path in ("bin/clang", "bin/ld.lld"):
            require((staging / "clang" / path).is_file(), "Pinned compiler archive misses " + path)
        for path in ("/usr/include/stdio.h", "/lib/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu/libc.so.6"):
            elf.rooted_file(staging / "sysroot", path)
        # Chromium deliberately strips these sysroot libraries into link-time
        # stubs. They are build inputs, never a source of executable runtime.
        for path in ("/lib/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu/libc.so.6"):
            raw = elf.rooted_file(staging / "sysroot", path).read_bytes()
            require(raw[:7] == b"\x7fELF\x02\x01\x01" and raw[18:20] == b"\xb7\0",
                    "SDK link library is not AArch64 ELF")
        receipt = {"schema_version": 1, "kind": "chromium.target_sdk",
                   "status": "SDK_MATERIALIZED_NOT_RUNTIME_APPROVAL", "target": "aarch64-linux-gnu",
                   "source_classification": "SOURCE_PORT", "inputs": inputs,
                   "inputs_sha256": hashlib.sha256(canonical(inputs)).hexdigest(), "trees": trees,
                   "runtime_authorized": False, "native_execution": "NOT_RUN",
                   "chromium_libcxx_built": "NOT_RUN",
                   "sysroot_runtime_use": "FORBIDDEN_LINK_TIME_STUBS_REQUIRE_SEPARATE_RUNTIME"}
        (staging / "sdk-receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        os.rename(staging, output)
        return receipt
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def verify_sdk(sdk, lock_path=DEFAULT_LOCK):
    """Public build-plan API: rehash all SDK inputs; return the bound receipt."""
    sdk = plain(sdk)
    receipt = document(sdk / "sdk-receipt.json")
    inputs = lock_inputs(lock_path)
    require(receipt.get("schema_version") == 1 and receipt.get("kind") == "chromium.target_sdk"
            and receipt.get("status") == "SDK_MATERIALIZED_NOT_RUNTIME_APPROVAL"
            and receipt.get("target") == "aarch64-linux-gnu"
            and receipt.get("runtime_authorized") is False
            and receipt.get("native_execution") == "NOT_RUN", "Invalid SDK receipt scope")
    require(receipt.get("inputs") == inputs
            and receipt.get("inputs_sha256") == hashlib.sha256(canonical(inputs)).hexdigest(),
            "SDK inputs differ from the current source lock")
    for name in ("clang", "sysroot"):
        require(tree_identity(sdk / name) == receipt["trees"][name], "SDK tree changed: " + name)
    verify_materialization(inputs, receipt["trees"])
    return receipt


def probe(sdk, output, lock_path=DEFAULT_LOCK, *, runtime=None, runtime_lock=None):
    sdk, output = plain(sdk), plain(output, fresh=True)
    receipt = verify_sdk(sdk, lock_path)
    output.mkdir(parents=True)
    source = output / "sdk-probe.c"
    source.write_text("#include <stdio.h>\n#include <stdlib.h>\n"
                      "static _Thread_local int tls_value = 7;\n"
                      "int main(void) { void *p = malloc(32); if (!p) return 2; "
                      "printf(\"cyxiaos-sdk:%d\\n\", tls_value); free(p); return 0; }\n")
    compiler = sdk / "clang/bin/clang"
    argv = [str(compiler), "--target=aarch64-linux-gnu", "--sysroot=" + str(sdk / "sysroot"),
            "--gcc-toolchain=" + str(sdk / "sysroot/usr"), "-fuse-ld=lld", "-fPIE", "-pie",
            "-Wl,-z,relro,-z,now,-z,noexecstack", str(source), "-o", str(output / "sdk-probe")]
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TMPDIR")}
    env.update({"LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"})
    result = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=120)
    (output / "compiler.stdout").write_text(result.stdout)
    (output / "compiler.stderr").write_text(result.stderr)
    require(result.returncode == 0, "Pinned AArch64 compiler failed; see compiler.stderr")
    if __package__:
        from . import chromium_debian_runtime as debian
    else:
        import chromium_debian_runtime as debian
    verified = None
    runtime_identity = None
    if runtime is not None:
        runtime_receipt = debian.verify_runtime(runtime, runtime_lock or debian.DEFAULT_LOCK)
        runtime_identity = runtime_receipt["tree"]["sha256"]
        verified = elf.closure(Path(runtime) / "rootfs", output, ["/app/sdk-probe"])
    else:
        elf.inspect_elf((output / "sdk-probe").read_bytes())
    verify_sdk(sdk, lock_path)
    report = {"schema_version": 1, "kind": "chromium.sdk_cross_link_probe", "status": "CROSS_LINKED_NOT_RUN",
              "sdk_inputs_sha256": receipt["inputs_sha256"], "command": argv,
              "compiler_identity": digest(compiler), "source": digest(source),
              "elf": digest(output / "sdk-probe"), "closure": verified,
              "runtime_tree_sha256": runtime_identity,
              "target_execution": "NOT_RUN", "libcxx_coverage": "NOT_COVERED_BY_C_PROBE"}
    (output / "probe-receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch", "assemble", "verify", "probe", "closure"))
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--clang-archive", type=Path)
    parser.add_argument("--sysroot-archive", type=Path)
    parser.add_argument("--application", type=Path)
    parser.add_argument("--runtime", type=Path, help="Separately authenticated actual runtime; SDK link stubs are forbidden")
    parser.add_argument("--runtime-lock", type=Path)
    parser.add_argument("--entrypoint", action="append", default=[])
    parser.add_argument("--extra-library", action="append", default=[])
    parser.add_argument("--asset", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch":
            require(args.cache is not None, "--cache is required")
            result = fetch(args.cache, args.lock)
        elif args.command == "assemble":
            require(all((args.output, args.clang_archive, args.sysroot_archive)), "assemble needs archives and --output")
            result = assemble(args.output, args.clang_archive, args.sysroot_archive, args.lock)
        elif args.command == "verify":
            require(args.sdk is not None, "--sdk is required")
            result = verify_sdk(args.sdk, args.lock)
        elif args.command == "probe":
            require(args.sdk is not None and args.output is not None, "probe needs --sdk and --output")
            result = probe(args.sdk, args.output, args.lock, runtime=args.runtime, runtime_lock=args.runtime_lock)
        else:
            require(args.sdk is not None and args.application is not None and args.output is not None
                    and args.runtime is not None, "closure needs --sdk, --runtime, --application and --output")
            sdk_receipt = verify_sdk(args.sdk, args.lock)
            if __package__:
                from . import chromium_debian_runtime as debian
            else:
                import chromium_debian_runtime as debian
            runtime_receipt = debian.verify_runtime(args.runtime, args.runtime_lock or debian.DEFAULT_LOCK)
            result = elf.closure(args.runtime / "rootfs", args.application, args.entrypoint,
                                 extra_libraries=args.extra_library, assets=args.asset)
            result["sdk_inputs_sha256"] = sdk_receipt["inputs_sha256"]
            result["runtime_tree_sha256"] = runtime_receipt["tree"]["sha256"]
            output = plain(args.output, fresh=True)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps({k: v for k, v in result.items() if k not in ("trees", "objects", "closure")},
                         indent=2, sort_keys=True))
        return 0
    except (SdkError, elf.ClosureError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("chromium-sdk: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

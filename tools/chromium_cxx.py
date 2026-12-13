#!/usr/bin/env python3
"""Build the pinned Chromium Linux C++ runtime with real target dependencies.

This finite standalone recipe consumes the exact upstream Linux source list and
configuration. It is a cross-build probe, separate from a full Chromium GN build
and from execution on CyxiaOS. No host C++ headers or libraries are substituted.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from time import sleep
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, build_opener

if __package__:
    from . import chromium_sdk as sdk
    from . import chromium_debian_runtime as debian
    from . import chromium_runtime_closure as elf
else:
    import chromium_sdk as sdk
    import chromium_debian_runtime as debian
    import chromium_runtime_closure as elf

DEFAULT_LOCK = sdk.ROOT / "ports/chromium/cxx_sources.lock.json"
MAX_SOURCE_ARCHIVE_BYTES = 64 * 1024 * 1024
SOURCE_IDENTITY = "FIXED_GIT_TREE_AND_MATERIALIZED_SHA256"
SOURCE_RETRY_DELAYS = (1, 2, 8)
SOURCE_OPEN_ATTEMPTS = len(SOURCE_RETRY_DELAYS) + 1


def git_object(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).digest()


def git_tree(root):
    """Reconstruct Git tree identity from archive files, modes and symlinks."""
    root = Path(root)
    rows = []
    for path in root.iterdir():
        name = path.name.encode()
        if path.is_symlink():
            mode, value, key = b"120000", git_object("blob", os.fsencode(path.readlink())), name
        elif path.is_dir():
            mode, value, key = b"40000", git_tree(path), name + b"/"
        else:
            sdk.require(path.is_file() and path.stat().st_size <= sdk.MAX_TREE_BYTES, "Invalid C++ source file")
            mode = b"100755" if path.stat().st_mode & 0o111 else b"100644"
            value, key = git_object("blob", path.read_bytes()), name
        rows.append((key, mode + b" " + name + b"\0" + value))
    return git_object("tree", b"".join(row[1] for row in sorted(rows)))


def config_bytes(row, lock_path=DEFAULT_LOCK):
    """Read a fixed upstream file; one whitespace-bearing snapshot is armored.

    The repository whitespace gate stays unchanged. Decode the exact original
    bytes before checking the original lock or supplying a compiler input.
    """
    path = Path(lock_path).parent / "cxx-upstream" / sdk.archive_path(row["path"])
    if row["path"] == "buildtools/third_party/libc++/__assertion_handler":
        sdk.require(not path.exists() and not path.is_symlink(), "Ambiguous upstream config representation")
        path = path.with_name(path.name + ".b64")
        sdk.plain(path)
        sdk.require(path.is_file() and path.stat().st_size <= 64 * 1024,
                    "Invalid armored upstream config")
        encoded = path.read_bytes()
        raw = base64.b64decode(encoded.strip(), validate=True)
        sdk.require(encoded == base64.b64encode(raw) + b"\n", "Noncanonical upstream config armor")
    else:
        sdk.plain(path)
        sdk.require(path.is_file() and path.stat().st_size <= 1024 * 1024,
                    "Invalid upstream config file")
        raw = path.read_bytes()
    sdk.require(elf.identity(raw) == {"bytes": row["bytes"], "sha256": row["sha256"]},
                "Upstream config byte identity changed: " + row["path"])
    return raw


def load_lock(lock_path=DEFAULT_LOCK, upstream_lock=sdk.DEFAULT_LOCK):
    lock = sdk.document(lock_path)
    upstream = sdk.document(upstream_lock)
    sdk.require(lock.get("schema_version") == 2 and lock.get("kind") == "chromium.cxx_runtime_source_inputs"
                and lock["chromium_commit"] == upstream["chromium"]["commit"]
                and lock["deps_sha256"] == upstream["chromium"]["deps_sha256"], "C++ inputs differ from locked Chromium DEPS")
    sources = {row["name"]: row for row in lock["sources"]}
    sdk.require(len(lock["sources"]) == 4 and set(sources) == {"libcxx", "libcxxabi", "libunwind", "llvm-libc"}
                and sources["libcxx"]["revision"] == upstream["dependencies"]["libcxx_revision"],
                "Unexpected C++ source set")
    for row in lock["sources"]:
        expected_repo = "libc" if row["name"] == "llvm-libc" else row["name"]
        expected_url = ("https://chromium.googlesource.com/external/github.com/llvm/llvm-project/"
                        + expected_repo + ".git/+archive/" + row["revision"] + ".tar.gz")
        sdk.require(re.fullmatch("[0-9a-f]{40}", row["revision"]) is not None
                    and re.fullmatch("[0-9a-f]{40}", row["git_tree"]) is not None
                    and row["url"] == expected_url, "C++ source origin is not a fixed upstream revision")
        tree = row["materialized"]
        observed = row["first_observed_archive"]
        sdk.require(set(tree) == {"sha256", "bytes", "file_count"}
                    and re.fullmatch("[0-9a-f]{64}", tree["sha256"]) is not None
                    and type(tree["bytes"]) is int and 0 < tree["bytes"] <= sdk.MAX_TREE_BYTES
                    and type(tree["file_count"]) is int and 0 < tree["file_count"] <= sdk.MAX_TREE_FILES,
                    "Invalid fixed C++ materialized source identity")
        sdk.require(set(observed) == {"sha256", "bytes"}
                    and re.fullmatch("[0-9a-f]{64}", observed["sha256"]) is not None
                    and type(observed["bytes"]) is int and 0 < observed["bytes"] <= MAX_SOURCE_ARCHIVE_BYTES,
                    "Invalid first-observed C++ transport identity")
    for row in lock["chromium_config"]:
        config_bytes(row, lock_path)
    return lock


class SourceOrigin(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        parsed = urlparse(url)
        sdk.require(parsed.scheme == "https" and parsed.hostname == "chromium.googlesource.com"
                    and parsed.port in (None, 443) and parsed.username is None, "C++ source redirect changed origin")
        return super().redirect_request(request, fp, code, message, headers, url)


def open_source(url):
    """Retry only an unavailable HTTP origin, before accepting response bytes."""
    opener = build_opener(SourceOrigin())
    for attempt in range(1, SOURCE_OPEN_ATTEMPTS + 1):
        try:
            return opener.open(url, timeout=60), attempt
        except HTTPError as error:
            retry = error.code in (502, 503, 504) and attempt < SOURCE_OPEN_ATTEMPTS
            error.close()
            if not retry:
                raise
            delay = SOURCE_RETRY_DELAYS[attempt - 1]
            header = (error.headers or {}).get("Retry-After")
            if header is not None:
                # Never retry earlier than requested or hold a CI worker indefinitely.
                if not re.fullmatch(r"[0-9]{1,3}", header) or int(header) > 60:
                    raise
                delay = max(delay, int(header))
            sleep(delay)
    raise sdk.SdkError("C++ source origin retry bound exhausted")


def verify_source_tree(root, row, tree=None):
    """Source identity is independent of Gitiles' generated tar metadata."""
    root = sdk.plain(root)
    tree = sdk.tree_identity(root) if tree is None else tree
    sdk.require(git_tree(root).hex() == row["git_tree"], "C++ source differs from upstream Git tree: " + row["name"])
    actual = {key: tree[key] for key in ("sha256", "bytes", "file_count")}
    sdk.require(actual == row["materialized"], "C++ source differs from fixed materialized identity: " + row["name"])
    return actual


def unpack_source(archive, output, row):
    archive = sdk.plain(archive)
    sdk.require(archive.is_file() and 0 < archive.stat().st_size <= MAX_SOURCE_ARCHIVE_BYTES,
                "C++ archive exceeds fixed transport bound or is empty")
    transport = sdk.digest(archive)
    tree = sdk.unpack(archive, output)
    materialized = verify_source_tree(output, row, tree)
    # The transport digest is an observation, never an authorization for source.
    sdk.require(sdk.digest(archive) == transport, "C++ archive changed during verification")
    return {"archive": transport, "git_tree": row["git_tree"], "materialized": materialized,
            "source_identity": SOURCE_IDENTITY}


def verify_source_archive(archive, row):
    with tempfile.TemporaryDirectory(prefix=".cxx-verify-", dir=Path(archive).parent) as tmp:
        return unpack_source(archive, Path(tmp) / "source", row)


def fetch(cache, lock_path=DEFAULT_LOCK):
    cache = sdk.plain(cache)
    cache.mkdir(parents=True, exist_ok=True)
    lock = load_lock(lock_path)
    archives = {}
    for row in lock["sources"]:
        output = cache / (row["name"] + ".tar.gz")
        if output.exists():
            archives[row["name"]] = verify_source_archive(output, row)
            archives[row["name"]]["transport_attempts"] = 0
            continue
        fd, tmp = tempfile.mkstemp(prefix="cxx-source-", dir=cache)
        try:
            with os.fdopen(fd, "wb") as destination:
                response, attempts = open_source(row["url"])
                with response:
                    sdk.require(response.status == 200, "C++ source download failed")
                    size = 0
                    while chunk := response.read(1024 * 1024):
                        size += len(chunk)
                        sdk.require(size <= MAX_SOURCE_ARCHIVE_BYTES, "C++ archive exceeds fixed transport bound")
                        destination.write(chunk)
            # Publish no cache entry until both independent fixed source
            # identities pass, even when the HTTP origin/revision is correct.
            archives[row["name"]] = verify_source_archive(tmp, row)
            archives[row["name"]]["transport_attempts"] = attempts
            os.replace(tmp, output)
        finally:
            Path(tmp).unlink(missing_ok=True)
    return {"status": "CXX_SOURCE_ARCHIVES_VERIFIED", "lock_sha256": sdk.digest(lock_path)["sha256"],
            "source_identity": SOURCE_IDENTITY, "archives": archives}


def prepare(cache, output, lock_path=DEFAULT_LOCK):
    cache, output = sdk.plain(cache), sdk.plain(output, fresh=True)
    lock = load_lock(lock_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".chromium-cxx-", dir=output.parent))
    try:
        trees, archives = {}, {}
        for row in lock["sources"]:
            archive = cache / (row["name"] + ".tar.gz")
            checked = unpack_source(archive, stage / row["name"], row)
            trees[row["name"]] = checked["materialized"]
            archives[row["name"]] = checked["archive"]
        config = stage / "config"
        config.mkdir()
        for name in ("__config_site", "__assertion_handler"):
            row = next(x for x in lock["chromium_config"] if x["path"].endswith("/" + name))
            (config / name).write_bytes(config_bytes(row, lock_path))
        receipt = {"schema_version": 1, "kind": "chromium.cxx_source_closure", "status": "SOURCE_TREES_VERIFIED_NOT_BUILT",
                   "lock_sha256": sdk.digest(lock_path)["sha256"], "sources": lock["sources"],
                   "trees": trees, "transport_archives": archives, "source_identity": SOURCE_IDENTITY,
                   "config": sdk.tree_identity(config), "native_execution": "NOT_RUN"}
        (stage / "cxx-source-receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        os.rename(stage, output)
        return receipt
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify_config(config_root, expected, lock):
    config_root = sdk.plain(config_root)
    names = {"__config_site", "__assertion_handler"}
    config = sdk.tree_identity(config_root)
    sdk.require(set(config["files"]) == names and {p.name for p in config_root.iterdir()} == names
                and all(row["kind"] == "file" for row in config["files"].values()),
                "C++ configuration include directory contains an undeclared header or link")
    sdk.require(config == expected, "C++ configuration tree differs from its receipt")
    for name in names:
        row = next(x for x in lock["chromium_config"] if x["path"].endswith("/" + name))
        debian.checked(config_root / name, row)


def verify_sources(sources, lock_path=DEFAULT_LOCK):
    sources = sdk.plain(sources)
    lock = load_lock(lock_path)
    receipt = sdk.document(sources / "cxx-source-receipt.json")
    sdk.require(receipt.get("kind") == "chromium.cxx_source_closure"
                and receipt.get("status") == "SOURCE_TREES_VERIFIED_NOT_BUILT"
                and receipt.get("lock_sha256") == sdk.digest(lock_path)["sha256"]
                and receipt.get("sources") == lock["sources"]
                and receipt.get("source_identity") == SOURCE_IDENTITY
                and receipt.get("native_execution") == "NOT_RUN", "C++ source receipt scope/input mismatch")
    for row in lock["sources"]:
        actual = verify_source_tree(sources / row["name"], row)
        sdk.require(receipt["trees"].get(row["name"]) == actual, "C++ source tree receipt mismatch: " + row["name"])
    verify_config(sources / "config", receipt["config"], lock)
    return receipt


def header_flags(sources):
    """For consumers after verify_sources: explicit target C++ include roots."""
    sources = Path(sources).absolute()
    return ["-nostdinc++", "-isystem", str(sources / "libcxx/include"),
            "-isystem", str(sources / "libcxxabi/include"), "-I" + str(sources / "config"),
            "-D_LIBCPP_INSTRUMENTED_WITH_ASAN=0", "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"]


def selected_sources(lock_path=DEFAULT_LOCK):
    """The fixed non-component Linux, no-sanitizer selection from bound GN lists."""
    load_lock(lock_path)
    result = {}
    for name, upstream in (("libcxx", "libc++"), ("libcxxabi", "libc++abi")):
        path = Path(lock_path).parent / "cxx-upstream/buildtools/third_party" / upstream / "BUILD.gn"
        text = "\n".join(line for line in path.read_text().splitlines() if not line.lstrip().startswith("#"))
        matches = re.findall('"//third_party/' + re.escape(upstream) + '/src/([^"\n]+\\.cpp)"', text)
        result[name] = sorted({p for p in matches if "/win32/" not in p})
    sdk.require(len(result["libcxx"]) == 49 and len(result["libcxxabi"]) == 17,
                "Pinned Linux C++ source denominator changed; review the recipe")
    return result


CXX_PROBE = r'''#include <string>
#include <vector>
#include <thread>
#include <stdexcept>
#include <charconv>
#include <cstdio>
thread_local int tls_value = 11;
int main() {
  std::vector<std::string> values = {"cyxiaos", "runtime"};
  int joined = 0;
  std::thread worker([&] { joined = 7; });
  worker.join();
  double parsed = 0;
  constexpr char number[] = "2.5";
  auto result = std::from_chars(number, number + sizeof(number) - 1, parsed);
  try { throw std::runtime_error(values[1]); }
  catch (const std::exception& error) {
    std::printf("%s %d %d %.1f %s\n", values[0].c_str(), joined, tls_value, parsed, error.what());
  }
  return result.ec == std::errc() && joined == 7 ? 0 : 2;
}
'''


def build(sdk_root, sources, runtime, output, *, jobs=4, lock_path=DEFAULT_LOCK):
    sdk_root, sources, runtime, output = map(sdk.plain, (sdk_root, sources, runtime, output))
    sdk.plain(output, fresh=True)
    sdk.require(type(jobs) is int and 1 <= jobs <= 8, "C++ build jobs must be 1..8")
    sdk_receipt = sdk.verify_sdk(sdk_root)
    source_receipt = verify_sources(sources, lock_path)
    runtime_receipt = debian.verify_runtime(runtime)
    selected = selected_sources(lock_path)
    output.mkdir(parents=True)
    (output / "objects").mkdir()
    (output / "logs").mkdir()
    compiler = sdk_root / "clang/bin/clang++"
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "TMPDIR")}
    env.update({"LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"})
    target = [str(compiler), "--target=aarch64-linux-gnu", "--sysroot=" + str(sdk_root / "sysroot"),
              "--gcc-toolchain=" + str(sdk_root / "sysroot/usr")]
    common = [*target, "-std=c++26", "-O2", "-fPIC", "-ffunction-sections", "-fdata-sections",
              "-fstrict-aliasing", "-Wno-pragma-clang-attribute", "-Wno-ignored-attributes",
              *header_flags(sources), "-I" + str(sources / "libcxx/src"), "-I" + str(sources / "llvm-libc"),
              "-DLIBC_NAMESPACE=__llvm_libc_cr", "-D_LIBCPP_BUILDING_LIBRARY",
              "-D_LIBCPP_DISABLE_VISIBILITY_ANNOTATIONS", "-D_LIBCXXABI_DISABLE_VISIBILITY_ANNOTATIONS"]

    def compile_one(pair):
        name, relative = pair
        obj = output / "objects" / (name + "-" + relative.replace("/", "-") + ".o")
        definitions = (["-DLIBCXX_BUILDING_LIBCXXABI"] if name == "libcxx" else
                       ["-DLIBCXXABI_SILENT_TERMINATE", "-D_LIBCXXABI_USE_FUTEX"])
        command = [*common, *definitions, "-c", str(sources / name / relative), "-o", str(obj)]
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
        (output / "logs" / (obj.name + ".log")).write_text(result.stdout + result.stderr)
        row = {"component": name, "source": relative, "command": command, "exit_code": result.returncode}
        if result.returncode == 0:
            raw = obj.read_bytes()
            sdk.require(raw[:7] == b"\x7fELF\x02\x01\x01" and raw[16:20] == b"\x01\0\xb7\0",
                        "Compiler output is not AArch64 ET_REL")
            row.update({"object": str(obj), **elf.identity(raw)})
        return row

    pairs = [(name, p) for name, paths in selected.items() for p in paths]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as workers:
        rows = list(workers.map(compile_one, pairs))
    (output / "compile-commands.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    sdk.require(all(row["exit_code"] == 0 for row in rows), "Target C++ compilation failed; preserve logs and source denominator")
    archives = {}
    for name in selected:
        archive = output / (name + ".a")
        command = [str(sdk_root / "clang/bin/llvm-ar"), "rcsD", str(archive),
                   *(row["object"] for row in rows if row["component"] == name)]
        subprocess.run(command, env=env, capture_output=True, check=True, timeout=60)
        archives[name] = {"command": command, **sdk.digest(archive)}
    source = output / "cxx-probe.cc"
    source.write_text(CXX_PROBE)
    command = [*target, "-fuse-ld=lld", "-fPIE", "-pie", "-std=c++23", "-nostdlib++",
               *header_flags(sources), str(source), "-Wl,--start-group", str(output / "libcxx.a"),
               str(output / "libcxxabi.a"), "-Wl,--end-group", "-lpthread", "-ldl", "-lm",
               "-Wl,-z,relro,-z,now,-z,noexecstack", "-o", str(output / "cxx-probe")]
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
    (output / "link.log").write_text(result.stdout + result.stderr)
    sdk.require(result.returncode == 0, "Target C++ link failed; see link.log")
    graph = elf.closure(runtime / "rootfs", output, ["/app/cxx-probe"])
    # Protect against concurrent mutation of any consumed tree while compiling.
    sdk.verify_sdk(sdk_root)
    verify_sources(sources, lock_path)
    debian.verify_runtime(runtime)
    receipt = {"schema_version": 1, "kind": "chromium.cxx_target_runtime_build",
               "status": "CXX_RUNTIME_CROSS_LINKED_NOT_RUN", "sdk_inputs_sha256": sdk_receipt["inputs_sha256"],
               "cxx_source_lock_sha256": source_receipt["lock_sha256"], "source_count": len(rows),
               "runtime_tree_sha256": runtime_receipt["tree"]["sha256"], "archives": archives,
               "probe_command": command, "probe": sdk.digest(output / "cxx-probe"), "closure": graph,
               "probe_source": sdk.digest(source), "target_execution": "NOT_RUN",
               "native_runtime_authorized": False, "full_chromium_gn_build": "NOT_RUN",
               "unwinder": "pinned Debian arm64 libgcc_s.so.1; upstream Linux use_custom_libunwind=false",
               "libunwind_source": "Pinned and Git-tree-verified, not compiled or linked for this Linux configuration",
               "scope": "49 libc++ and 17 libc++abi upstream Linux source files; C++23 link probe including TLS, threads, exceptions and floating conversion"}
    (output / "cxx-build-receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch", "prepare", "verify", "build"))
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--sources", type=Path)
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch":
            sdk.require(args.cache is not None, "fetch requires --cache")
            report = fetch(args.cache, args.lock)
        elif args.command == "prepare":
            sdk.require(args.cache is not None and args.output is not None, "prepare requires --cache and --output")
            report = prepare(args.cache, args.output, args.lock)
        elif args.command == "verify":
            sdk.require(args.sources is not None, "verify requires --sources")
            report = verify_sources(args.sources, args.lock)
        else:
            sdk.require(all((args.sdk, args.sources, args.runtime, args.output)), "build requires --sdk, --sources, --runtime and --output")
            report = build(args.sdk, args.sources, args.runtime, args.output, jobs=args.jobs, lock_path=args.lock)
        print(json.dumps({k: v for k, v in report.items() if k not in ("trees", "config", "closure", "archives")}, indent=2))
        return 0
    except (sdk.SdkError, elf.ClosureError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("chromium-cxx: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

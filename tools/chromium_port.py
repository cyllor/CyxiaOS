#!/usr/bin/env python3
"""Prepare the pinned Chromium/V8 source port and build its native content_shell or chrome.

build-plan emits reviewable GN/Ninja commands without executing them.
build-content-shell consumes a full release archive or synchronized gclient
checkout and runs pinned build tools on Linux x64 or opted-in macOS arm64.
jit-inventory host-checks the BA-02 candidate JIT junction inventory against
the bound source slice; it claims no target build, JIT execution or gate result.
"""
from __future__ import annotations

import argparse
import ast
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __package__:
    from . import chromium_va_layout as va_layout
    from .range_download import retry_delay
else:
    import chromium_va_layout as va_layout
    from range_download import retry_delay


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCK = ROOT / "ports/chromium/upstream.lock.json"
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_SLICE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
SOURCE_OPEN_ATTEMPTS = 4
SOURCE_FETCH_SECONDS = 600
REPOSITORIES = {"chromium": "chromium/src", "v8": "v8/v8"}
GITHUB_MIRRORS = {"chromium": "chromium/chromium", "v8": "v8/v8"}

# BA-02 candidate: the JIT junction inventory is a host-checkable source artifact.
# It never claims a target build, JIT execution or physical cache evidence.
JIT_INVENTORY_NAME = "jit_write_inventory.json"
MAX_JIT_ITEMS = 512
JIT_LIFECYCLE_ROWS = (
    "allocation_and_codegen",
    "code_write_scope",
    "optimization_recompile_relocation_deopt",
    "wasm_enabled_paths",
    "cache_page_table_sync",
    "gc_and_code_retirement",
)
JIT_PROTOCOL_PHASES = (
    "allocate", "write", "seal", "publish", "execute", "modify", "patch",
    "retire", "sync", "entry_switch", "metadata",
)


class PortError(ValueError):
    """The requested source preparation contract cannot be satisfied."""


def require(condition, message):
    if not condition:
        raise PortError(message)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "Duplicate JSON key: " + name)
        result[name] = value
    return result


def digest_value(value, size=64):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(size) + r"}", value),
            "Invalid fixed digest/commit")
    return value


def relative_path(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_./+\-]+", value),
            "Invalid relative source path")
    path = PurePosixPath(value)
    require(not path.is_absolute() and value == path.as_posix()
            and all(part not in ("", ".", "..") for part in value.split("/")),
            "Source path escapes its declared root")
    return path


def checked_file(root, relative, limit=MAX_FILE_BYTES):
    root, relative = Path(root), relative_path(relative)
    require(root.is_dir() and not root.is_symlink(), "Source root must be a real directory")
    current = root
    for part in relative.parts:
        current = current / part
        require(not current.is_symlink(), "Symlinks are not accepted: " + str(current))
    require(current.is_file(), "Missing regular file: " + str(current))
    require(stat.S_ISREG(current.stat().st_mode), "Not a regular file: " + str(current))
    require(current.stat().st_size <= limit, "File exceeds source slice bound")
    raw = current.read_bytes()
    require(len(raw) <= limit, "File exceeds source slice bound")
    return raw


def read_json(root, relative):
    raw = checked_file(root, relative, MAX_MANIFEST_BYTES)
    try:
        value = json.loads(raw, object_pairs_hook=unique_object)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise PortError("Invalid JSON: " + str(relative)) from error
    require(isinstance(value, dict), "Manifest must be a JSON object")
    return value, raw


def entry_key(entry):
    require(isinstance(entry, dict), "Source entry must be an object")
    repository = entry.get("repository")
    require(repository in REPOSITORIES, "Unknown source repository")
    return repository + "/" + str(relative_path(entry.get("path")))


def validate_bytes(entry, raw, *, git_blob=False):
    require(type(entry.get("bytes")) is int and 0 <= entry["bytes"] <= MAX_FILE_BYTES,
            "Invalid source byte count")
    require(len(raw) == entry["bytes"] and sha256(raw) == entry["sha256"],
            "Source size/SHA256 mismatch: " + entry_key(entry))
    if git_blob:
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(blob == entry["git_blob_sha"], "Git blob identity mismatch: " + entry_key(entry))


def validate_patch_paths(raw, postimages):
    """Keep Git application within the two-sided, already inventoried source files."""
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise PortError("The source patch must be UTF-8 text") from error
    current, in_header, seen = None, False, set()
    for line in lines:
        if line.startswith("diff --git "):
            fields = line.split()
            require(len(fields) == 4 and fields[2].startswith("a/") and fields[3].startswith("b/"),
                    "Unexpected Git patch path header")
            before, after = fields[2][2:], fields[3][2:]
            relative_path(before)
            relative_path(after)
            require(before == after and "v8/" + before in postimages and before not in seen,
                    "Patch addresses an undeclared or renamed file")
            current, in_header = before, True
            seen.add(before)
        elif line.startswith("@@"):
            in_header = False
        elif in_header:
            require(not line.startswith(("rename ", "copy ", "new file ", "deleted file ", "GIT binary patch")),
                    "Only text changes to declared existing files are supported")
            if line.startswith(("--- ", "+++ ")):
                prefix = "a/" if line.startswith("--- ") else "b/"
                require(line[4:] == prefix + current, "Patch content header differs from declared file")
    require(seen, "Patch contains no declared Git text changes")


def validate_jit_inventory(jit, entries, *, v8_commit, chromium_commit):
    """Structural validation of the BA-02 candidate junction inventory.

    Host-only: bindings to the fixed commits and the inventoried source slice
    are enforced; no build, runtime or gate claim is accepted or produced.
    """
    require(isinstance(jit, dict) and jit.get("schema_version") == 1
            and jit.get("kind") == "v8.jit_write_inventory",
            "Expected v8.jit_write_inventory schema 1")
    require(jit.get("status") == "CANDIDATE_NOT_FROZEN",
            "JIT write inventory must stay CANDIDATE_NOT_FROZEN until the design package freezes it")
    require(jit.get("v8_commit") == v8_commit and jit.get("chromium_commit") == chromium_commit,
            "JIT write inventory is not bound to the locked Chromium/V8 commits")
    junctions = jit.get("junctions")
    require(isinstance(junctions, list) and 1 <= len(junctions) <= MAX_JIT_ITEMS,
            "JIT inventory must contain 1..512 bounded junctions")

    def anchor(item, what):
        require(isinstance(item, dict), "JIT " + what + " must be an object")
        repository = item.get("repository")
        require(repository in REPOSITORIES, "JIT " + what + " has an unknown repository")
        key = repository + "/" + str(relative_path(item.get("path")))
        require(key in entries, "JIT " + what + " file is not in the source slice: " + key)
        require(type(item.get("line")) is int and item["line"] >= 1,
                "JIT " + what + " needs a 1-based source line")
        digest_value(item.get("line_sha256"))
        require(isinstance(item.get("symbol"), str) and item["symbol"],
                "JIT " + what + " needs a source symbol")
        branch = item.get("platform_branch")
        if branch is not None:
            require(isinstance(branch, dict) and isinstance(branch.get("condition"), str)
                    and branch["condition"], "JIT platform branch needs its directive text")
            require(type(branch.get("line")) is int and branch["line"] >= 1,
                    "JIT platform branch needs a 1-based directive line")
            digest_value(branch.get("line_sha256"))
        return key

    seen, covered = set(), set()
    for junction in junctions:
        jid = junction.get("id") if isinstance(junction, dict) else None
        require(isinstance(jid, str) and re.fullmatch(r"JIT-[AWMSCR][0-9]{2}", jid),
                "Invalid JIT junction id")
        require(jid not in seen, "Duplicate JIT junction id: " + jid)
        seen.add(jid)
        anchor(junction, "junction")
        require(junction.get("lifecycle_row") in JIT_LIFECYCLE_ROWS,
                "JIT junction has an unknown lifecycle row: " + jid)
        require(junction.get("protocol_phase") in JIT_PROTOCOL_PHASES,
                "JIT junction has an unknown protocol phase: " + jid)
        require(type(junction.get("enabled_on_target")) is bool,
                "JIT junction must state enabled_on_target: " + jid)
        for field in ("behavior", "native_obligation"):
            require(isinstance(junction.get(field), str) and junction[field],
                    "JIT junction missing " + field + ": " + jid)
        if junction["enabled_on_target"]:
            covered.add(junction["lifecycle_row"])
    require(covered == set(JIT_LIFECYCLE_ROWS),
            "JIT inventory must cover all six design 5.3.2 lifecycle rows with enabled junctions")
    for name in ("disabled_platform_branches", "configuration_evidence"):
        items = jit.get(name)
        require(isinstance(items, list) and len(items) <= MAX_JIT_ITEMS,
                "JIT inventory " + name + " must be a bounded list")
        for item in items:
            anchor(item, name)
    features = jit.get("features")
    require(isinstance(features, dict), "JIT inventory must carry a features decision record")
    wasm = features.get("wasm_scope")
    require(isinstance(wasm, dict) and wasm.get("decision") in ("ENABLED", "DISABLED"),
            "features.wasm_scope must decide ENABLED or DISABLED")
    require(wasm.get("status") == "CANDIDATE_UNBOUND",
            "features.wasm_scope stays CANDIDATE_UNBOUND until the BrowserProfile freezes it")
    require(isinstance(wasm.get("rationale"), str) and wasm["rationale"],
            "features.wasm_scope needs a rationale")
    require(isinstance(wasm.get("evidence"), list) and wasm["evidence"],
            "features.wasm_scope needs evidence references")
    return jit


def verify_jit_bytes(jit, files, *, evidence_files=None):
    """Verify every recorded junction/branch/evidence anchor against real bytes.

    `files` maps inventory keys to source bytes (upstream originals or patch
    postimages). Any line drift, symbol mismatch or branch-text mismatch fails
    closed; the inventory may not silently survive a source change.
    `evidence_files` optionally supplies the upstream originals for the
    configuration_evidence anchors, which record pre-patch upstream defaults
    and stay bound to the original bytes even when a patch rewrites the file.
    """
    def check(item, what, source):
        key = item["repository"] + "/" + item["path"]
        require(key in source, "JIT " + what + " file missing from verified bytes: " + key)
        lines = source[key].split(b"\n")
        line = item["line"]
        require(line <= len(lines), "JIT " + what + " line beyond end of file: " + key)
        raw_line = lines[line - 1]
        require(sha256(raw_line) == item["line_sha256"],
                "JIT " + what + " line drift: " + key + ":" + str(line))
        try:
            text = raw_line.decode("utf-8")
        except UnicodeError as error:
            raise PortError("JIT anchor line is not UTF-8: " + key) from error
        symbol_anchor = item["symbol"].split("::")[-1]
        require(symbol_anchor in text,
                "JIT symbol not at recorded line: " + key + ":" + str(line) + " " + item["symbol"])
        branch = item.get("platform_branch")
        if branch is not None:
            directive_line = branch["line"]
            require(directive_line <= len(lines),
                    "JIT branch directive beyond end of file: " + key)
            raw_directive = lines[directive_line - 1]
            require(sha256(raw_directive) == branch["line_sha256"],
                    "JIT branch directive drift: " + key + ":" + str(directive_line))
            try:
                directive = raw_directive.decode("utf-8").strip()
            except UnicodeError as error:
                raise PortError("JIT branch directive is not UTF-8: " + key) from error
            require(directive == branch["condition"].strip(),
                    "JIT platform branch text mismatch: " + key + ":" + str(directive_line))

    for junction in jit["junctions"]:
        check(junction, "junction", files)
    for item in jit.get("disabled_platform_branches", []):
        check(item, "disabled branch", files)
    evidence_source = files if evidence_files is None else evidence_files
    for item in jit.get("configuration_evidence", []):
        check(item, "configuration evidence", evidence_source)


@dataclass
class Contract:
    path: Path
    lock: dict
    lock_sha256: str
    inventory: dict
    inventory_sha256: str
    entries: dict
    postimages: dict
    patches: list
    jit_inventory: dict | None = None
    jit_inventory_sha256: str | None = None


def load_contract(lock_path=DEFAULT_LOCK):
    path = Path(lock_path).absolute()
    lock, lock_raw = read_json(path.parent, path.name)
    require(lock.get("schema_version") == 1 and lock.get("port_kind") == "SOURCE_PORT",
            "Expected Chromium SOURCE_PORT lock schema 1")
    require(lock.get("target", {}).get("os") == "linux"
            and lock.get("target", {}).get("cpu") == "arm64", "Expected AArch64 Linux-persona source port")
    if "sandbox_profiles" in lock:
        profiles = lock["sandbox_profiles"]
        require(isinstance(profiles, dict), "Sandbox profile reference must be an object")
        relative_path(profiles.get("path"))
        digest_value(profiles.get("sha256"))
        for name in ("default_build_plan_profile", "experimental_profile"):
            if name in profiles:
                require(isinstance(profiles[name], str) and re.fullmatch(r"[a-z0-9-]+", profiles[name]),
                        "Invalid sandbox profile selector: " + name)
    for repository in REPOSITORIES:
        digest_value(lock.get(repository, {}).get("commit"), 40)
    inventory_ref = lock.get("source_inventory", {})
    inventory_path = str(relative_path(inventory_ref.get("path")))
    inventory, inventory_raw = read_json(path.parent, inventory_path)
    digest_value(inventory_ref.get("sha256"))
    require(sha256(inventory_raw) == inventory_ref["sha256"], "Source inventory SHA256 mismatch")
    require(inventory.get("schema_version") == 1, "Unsupported source inventory schema")
    raw_entries = inventory.get("entries")
    require(isinstance(raw_entries, list) and 1 <= len(raw_entries) <= 256,
            "Source inventory must contain 1..256 bounded files")
    entries = {}
    for entry in raw_entries:
        key = entry_key(entry)
        require(key not in entries, "Duplicate source entry: " + key)
        require(entry.get("commit") == lock[entry["repository"]]["commit"],
                "Source entry commit differs from upstream lock: " + key)
        digest_value(entry.get("sha256"))
        digest_value(entry.get("git_blob_sha"), 40)
        require(type(entry.get("bytes")) is int and 0 <= entry["bytes"] <= MAX_FILE_BYTES,
                "Invalid source byte count")
        expected_url = ("https://chromium.googlesource.com/" + REPOSITORIES[entry["repository"]]
                        + "/+/" + entry["commit"] + "/" + entry["path"])
        require(entry.get("source_url") in (expected_url, expected_url + "?format=TEXT"),
                "Source URL is not bound to its fixed commit/path")
        if "mirror_url" in entry:
            expected_mirror = ("https://github.com/" + GITHUB_MIRRORS[entry["repository"]]
                               + "/blob/" + entry["commit"] + "/" + entry["path"])
            require(isinstance(entry["mirror_url"], str) and unquote(entry["mirror_url"]) == expected_mirror,
                    "Mirror URL is not bound to the same fixed commit/path")
        entries[key] = entry
    require(sum(entry["bytes"] for entry in entries.values()) <= MAX_SLICE_BYTES,
            "Source slice exceeds 64 MiB")
    require("chromium/DEPS" in entries, "Chromium DEPS must be present in the source slice")
    require(entries["chromium/DEPS"]["sha256"] == lock["chromium"].get("deps_sha256"),
            "Chromium DEPS differs from the upstream lock")
    postimages = {}
    for entry in inventory.get("postimages", []):
        key = entry_key(entry)
        require(key in entries and key not in postimages, "Unknown or duplicate patch postimage: " + key)
        digest_value(entry.get("sha256"))
        require(type(entry.get("bytes")) is int and 0 <= entry["bytes"] <= MAX_FILE_BYTES,
                "Invalid patch postimage size")
        postimages[key] = entry
    patches = []
    for patch in lock["v8"].get("patches", []):
        require(isinstance(patch, dict) and patch.get("strip") == 1,
                "This V8 patch series requires explicit strip=1")
        name = str(relative_path(patch.get("path")))
        digest_value(patch.get("sha256"))
        raw = checked_file(path.parent, name)
        require(sha256(raw) == patch["sha256"], "Patch SHA256 mismatch: " + name)
        validate_patch_paths(raw, postimages)
        patches.append({**patch, "raw": raw})
    require(patches and postimages, "The bounded port requires a patch and fixed postimages")
    jit_inventory, jit_sha = None, None
    jit_ref = inventory.get("jit_write_inventory")
    if jit_ref is not None:
        require(isinstance(jit_ref, dict)
                and str(relative_path(jit_ref.get("path"))) == JIT_INVENTORY_NAME,
                "JIT write inventory reference must name " + JIT_INVENTORY_NAME)
        digest_value(jit_ref.get("sha256"))
        jit, jit_raw = read_json(path.parent, JIT_INVENTORY_NAME)
        require(sha256(jit_raw) == jit_ref["sha256"], "JIT write inventory SHA256 mismatch")
        validate_jit_inventory(jit, entries, v8_commit=lock["v8"]["commit"],
                               chromium_commit=lock["chromium"]["commit"])
        jit_inventory, jit_sha = jit, sha256(jit_raw)
    elif (path.parent / JIT_INVENTORY_NAME).exists():
        raise PortError("jit_write_inventory.json exists without a source_inventory binding")
    return Contract(path, lock, sha256(lock_raw), inventory, sha256(inventory_raw), entries,
                    postimages, patches, jit_inventory, jit_sha)


def slice_files(root):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "Source root must be a real directory")
    result = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Symlink in source slice: " + str(path))
        if path.is_file():
            result.add(path.relative_to(root).as_posix())
        else:
            require(path.is_dir(), "Special file in source slice: " + str(path))
    return result


def source_bytes(contract, source_root):
    require(slice_files(source_root) == set(contract.entries),
            "Source slice is incomplete or contains unexpected files; use a dedicated slice directory")
    result = {}
    for key, entry in contract.entries.items():
        raw = checked_file(source_root, key)
        validate_bytes(entry, raw, git_blob=True)
        result[key] = raw
    # DEPS is Python-shaped data. Parse syntax only: never exec/eval it, resolve
    # Var(), or import any upstream module. A self-consistent file hash cannot
    # substitute for checking the Chromium-to-V8 dependency relationship.
    try:
        deps = ast.parse(result["chromium/DEPS"].decode("utf-8"), filename="fixed Chromium DEPS")
    except (SyntaxError, UnicodeError) as error:
        raise PortError("Fixed Chromium DEPS is not valid Python source data") from error
    revisions = []
    for node in ast.walk(deps):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value == "v8_revision":
                    require(isinstance(value, ast.Constant) and isinstance(value.value, str),
                            "DEPS v8_revision must be a literal fixed commit")
                    revisions.append(value.value)
    require(revisions == [contract.lock["v8"]["commit"]],
            "Chromium DEPS must contain exactly one v8_revision matching the locked V8 commit")
    if contract.jit_inventory is not None:
        verify_jit_bytes(contract.jit_inventory, result)
    return result


def base_report(contract, status):
    report = {
        "schema_version": 1, "status": status, "port_kind": "SOURCE_PORT",
        "chromium_commit": contract.lock["chromium"]["commit"],
        "v8_commit": contract.lock["v8"]["commit"],
        "source_lock_sha256": contract.lock_sha256,
        "source_inventory_sha256": contract.inventory_sha256,
        "full_chromium_checkout": False, "target_built": False,
        "guest_execution": False, "native_sandbox_validated": False,
    }
    if contract.jit_inventory is not None:
        report["jit_write_inventory_sha256"] = contract.jit_inventory_sha256
        report["jit_junction_count"] = len(contract.jit_inventory["junctions"])
    return report


def verify_slice(contract, source_root):
    files = source_bytes(contract, source_root)
    return {**base_report(contract, "SOURCE_SLICE_VERIFIED_NOT_BUILT"),
            "source_root": str(Path(source_root).absolute()), "file_count": len(files),
            "source_bytes": sum(map(len, files.values())), "network": False}


def new_stage(output, source_root=None):
    output = Path(output).absolute()
    require(not output.exists() and not output.is_symlink(), "Output must be a fresh path: " + str(output))
    require(not any(parent.is_symlink() for parent in output.parents),
            "Output ancestors cannot be symlinks")
    if source_root is not None:
        require(not output.resolve().is_relative_to(Path(source_root).resolve()),
                "Output cannot be inside input source slice")
    output.parent.mkdir(parents=True, exist_ok=True)
    require(not output.parent.is_symlink(), "Output parent cannot be a symlink")
    require(shutil.disk_usage(output.parent).free >= 2 * MAX_SLICE_BYTES,
            "At least 128 MiB free space is required for bounded source preparation")
    return output, Path(tempfile.mkdtemp(prefix=".chromium-slice-", dir=output.parent))


def publish(stage, output, report):
    (stage / "receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    require(not output.exists() and not output.is_symlink(), "Output appeared during preparation")
    stage.rename(output)
    return report


def git_environment():
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1", GIT_ATTR_NOSYSTEM="1")
    return env


def prepare_slice(contract, source_root, output):
    files = source_bytes(contract, source_root)
    git = shutil.which("git")
    require(git is not None, "git is required to apply the fixed V8 patch")
    output, stage = new_stage(output, source_root)
    try:
        tree = stage / "source"
        for key, raw in files.items():
            target = tree / key
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        applied = []
        # Git otherwise discovers the enclosing CyxiaOS worktree and can silently
        # skip paths outside the caller's repository prefix, even with --no-index.
        patch_env = {**git_environment(), "GIT_CEILING_DIRECTORIES": str(stage)}
        for index, patch in enumerate(contract.patches):
            patch_file = stage / ("patch-" + str(index) + ".diff")
            patch_file.write_bytes(patch["raw"])
            common = [git, "-c", "core.hooksPath=" + os.devnull,
                      "apply", "--no-index", "--whitespace=error-all", "-p1"]
            for extra in (["--check"], []):
                completed = subprocess.run([*common, *extra, str(patch_file)], cwd=tree / "v8",
                                           env=patch_env, capture_output=True, text=True, timeout=30)
                require(completed.returncode == 0, "Fixed patch application failed: " + completed.stderr.strip())
            patch_file.unlink()
            applied.append({"path": patch["path"], "sha256": patch["sha256"]})
        require(slice_files(tree) == set(contract.entries), "Patch changed the declared source file closure")
        outputs = []
        post_bytes = {}
        for key, original in contract.entries.items():
            expected = contract.postimages.get(key, original)
            raw = checked_file(tree, key)
            validate_bytes(expected, raw)
            post_bytes[key] = raw
            outputs.append({"path": key, "bytes": len(raw), "sha256": sha256(raw)})
        # Junction anchors are recorded against upstream bytes; a patch that
        # shifts or rewrites an inventoried line must fail closed, not silently
        # invalidate the inventory. Configuration evidence records pre-patch
        # upstream defaults and stays bound to the original bytes.
        if contract.jit_inventory is not None:
            verify_jit_bytes(contract.jit_inventory, post_bytes, evidence_files=files)
        report = {**base_report(contract, "SOURCE_SLICE_PREPARED_NOT_BUILT"),
                  "source_root": str(output / "source"), "network": False,
                  "file_count": len(files), "patches": applied, "outputs": outputs}
        return publish(stage, output, report)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


class FixedHTTPSRedirects(HTTPRedirectHandler):
    def __init__(self, hostname="chromium.googlesource.com"):
        super().__init__()
        self.hostname = hostname

    def redirect_request(self, request, response, code, message, headers, new_url):
        parsed = urlsplit(new_url)
        require(parsed.scheme == "https" and parsed.hostname == self.hostname
                and not parsed.username and not parsed.password and not parsed.fragment,
                "Source redirect left the fixed HTTPS origin")
        return super().redirect_request(request, response, code, message, headers, new_url)


class SourceFetcher:
    """Use one fixed origin and one deadline for a complete Chromium/V8 slice."""

    def __init__(self, origin, user_agent, opener=None):
        require(origin in ("gitiles", "github-mirror"), "Unknown source origin")
        self.gitiles = origin == "gitiles"
        self.host = "chromium.googlesource.com" if self.gitiles else "raw.githubusercontent.com"
        self.client = opener or build_opener(FixedHTTPSRedirects(self.host))
        self.user_agent = user_agent
        self.wait_left = 180
        self.deadline = time.monotonic() + SOURCE_FETCH_SECONDS

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        require(seconds > 0, "Source fetch deadline exceeded")
        return seconds

    def _open(self, url):
        for attempt in range(SOURCE_OPEN_ATTEMPTS):
            request = Request(url, headers={"User-Agent": self.user_agent})
            try:
                return self.client.open(request, timeout=min(30, self.remaining()))
            except HTTPError as error:
                error.close()
                if error.code not in (429, 502, 503, 504) or attempt + 1 == SOURCE_OPEN_ATTEMPTS:
                    raise
                header = error.headers.get("Retry-After") if error.headers else None
                delay = retry_delay(header, attempt, time.time())
                if error.code == 429 and not header:
                    delay = 15 * 2 ** attempt
                if delay > self.wait_left or delay >= self.remaining():
                    raise
                self.wait_left -= delay
                print(f"{self.host} returned HTTP {error.code}, waiting {delay:g}s before retrying", file=sys.stderr)
                time.sleep(delay)

    def _download(self, entry):
        suffix = entry["commit"] + "/" + entry["path"]
        if self.gitiles:
            url = ("https://chromium.googlesource.com/" + REPOSITORIES[entry["repository"]]
                   + "/+/" + suffix + "?format=TEXT")
            limit = 4 * ((entry["bytes"] + 2) // 3) + 4096
        else:
            url = "https://raw.githubusercontent.com/" + GITHUB_MIRRORS[entry["repository"]] + "/" + suffix
            limit = entry["bytes"]
        with self._open(url) as response:
            raw = response.read(limit + 1)
        self.remaining()
        require(len(raw) <= limit, "Source response exceeds fixed file bound")
        if self.gitiles:
            try:
                raw = base64.b64decode(b"".join(raw.split()), validate=True)
            except ValueError as error:
                raise PortError("Invalid Gitiles TEXT encoding") from error
        validate_bytes(entry, raw, git_blob=True)
        return raw, url

    def fetch_into(self, entries, root):
        # Serial requests pause the whole origin on backoff. Keep validated files
        # in the private stage while retrying only the pending request.
        urls = []
        for key, entry in entries.items():
            raw, url = self._download(entry)
            target = root / key
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            urls.append(url)
        return urls


def fetch_slice(contract, output, *, opener=None, source="gitiles"):
    """Explicit bounded retrieval; a mirror is selected, never an implicit fallback."""
    if source == "github-mirror":
        require(all("mirror_url" in row for row in contract.entries.values()),
                "The selected source entry has no fixed mirror")
    fetcher = SourceFetcher(source, "CyxiaOS-source-slice/1", opener)
    output, stage = new_stage(output)
    try:
        urls = fetcher.fetch_into(contract.entries, stage / "source")
        source_bytes(contract, stage / "source")
        report = {**base_report(contract, "SOURCE_SLICE_FETCHED_NOT_BUILT"),
                  "source_root": str(output / "source"), "network": True,
                  "source_origin": source, "download_urls": urls,
                  "source_code_executed": False, "file_count": len(contract.entries)}
        fetcher.remaining()
        return publish(stage, output, report)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def inventory(contract):
    names = ("git", "clang", "clang++", "rustc", "cargo", "gn", "ninja", "qemu-system-aarch64")
    return {**base_report(contract, "SOURCE_SLICE_INVENTORY_NOT_BUILT"), "network": False,
            "tools": {name: shutil.which(name) for name in names},
            "source_file_count": len(contract.entries),
            "source_bytes": sum(entry["bytes"] for entry in contract.entries.values()),
            "free_disk_bytes": shutil.disk_usage(ROOT).free}


def jit_inventory_report(contract, source_root=None):
    """Host check of the BA-02 candidate junction inventory (no gate claim)."""
    require(contract.jit_inventory is not None,
            "No jit_write_inventory.json is bound to this source lock")
    jit = contract.jit_inventory
    enabled = [j for j in jit["junctions"] if j["enabled_on_target"]]
    report = {**base_report(contract, "JIT_INVENTORY_STRUCTURE_VERIFIED"), "network": False,
              "junction_count": len(jit["junctions"]),
              "enabled_junction_count": len(enabled),
              "disabled_platform_branch_count": len(jit.get("disabled_platform_branches", [])),
              "lifecycle_rows_covered": sorted({j["lifecycle_row"] for j in enabled}),
              "wasm_scope": jit["features"]["wasm_scope"]["decision"],
              "wasm_scope_status": jit["features"]["wasm_scope"]["status"],
              "target_v8_built": False, "jit_runtime_execution": False,
              "physical_cache_evidence": False,
              "verification_note": "CANDIDATE host source inspection only; no gate or BP-T17 result."}
    if source_root is not None:
        files = source_bytes(contract, source_root)
        report = {**report, "status": "JIT_INVENTORY_SOURCE_VERIFIED_NOT_BUILT",
                  "source_root": str(Path(source_root).absolute()),
                  "source_file_count": len(files)}
    return report


def target_gn_args(sysroot, profile_args):
    return {
        "target_os": "linux", "target_cpu": "arm64", "is_debug": False,
        "is_component_build": False, "is_clang": True, "use_lld": True,
        "use_sysroot": True, "target_sysroot": str(sysroot),
        "use_custom_libcxx": True, "use_ozone": True, "ozone_auto_platforms": False,
        "ozone_platform": "x11", "ozone_platform_x11": True, "ozone_platform_wayland": False,
        "ozone_platform_headless": False,
        "v8_enable_sandbox": True, "v8_cyxiaos_require_secure_sandbox": True,
        **profile_args,
    }


def format_gn_args(args):
    # A dollar in a filesystem path is literal, even inside a GN string.
    return "".join(name + " = " + json.dumps(value, ensure_ascii=False).replace("$", "\\$") + "\n"
                   for name, value in args.items())


def selected_profile(contract, requested, kernel):
    if kernel is not None:
        return requested or "cyxiaos-arm64-small-va"
    return requested or contract.lock.get("sandbox_profiles", {}).get(
        "default_build_plan_profile", "upstream-linux-arm64")


def build_plan(contract, *, chromium_src=None, sysroot=None, gn="gn", ninja="ninja",
               out_dir="out/CyxiaOSArm64", sandbox_profile=None, target_sdk=None, native_runtime=False,
               browser_kernel=None, browser_fixture=None, browser_capture=None,
               browser_package=None, closure_sha256=None, target="content_shell"):
    """Emit real commands and explicit unmet prerequisites, without a build claim."""
    if __package__:
        from . import chromium_content_shell_build as shell_build
    else:
        import chromium_content_shell_build as shell_build
    spec = shell_build.target_spec(target)
    missing = []
    source = Path(chromium_src).absolute() if chromium_src else None
    sdk = Path(sysroot).absolute() if sysroot else None
    sdk_receipt = None
    sdk_issue = None
    if target_sdk is not None:
        # A directory name or headers alone never establish compiler/sysroot
        # identity. Recheck the complete materialized trees and locked inputs.
        if __package__:
            from . import chromium_sdk
        else:
            import chromium_sdk
        try:
            sdk_root = Path(target_sdk).absolute()
            sdk_receipt = chromium_sdk.verify_sdk(sdk_root, contract.path)
            verified_root = sdk_root / "sysroot"
            require(sdk is None or sdk == verified_root,
                    "--sysroot differs from the verified target SDK")
            sdk = verified_root
        except (chromium_sdk.SdkError, OSError, ValueError, KeyError) as error:
            sdk_issue = str(error)
            sdk_receipt = None
    if source is None or not (source / ".git").exists():
        missing.append("A complete Chromium checkout at the fixed commit; the prepared slice cannot be built")
    else:
        git = shutil.which("git")
        if git:
            head = subprocess.run([git, "-C", str(source), "rev-parse", "HEAD"],
                                  env=git_environment(), capture_output=True, text=True, timeout=15)
            if head.returncode or head.stdout.strip() != contract.lock["chromium"]["commit"]:
                missing.append("Full Chromium checkout HEAD must match upstream.lock.json")
        else:
            missing.append("git is required to verify the complete checkout")
    if sdk_receipt is None:
        missing.append("Verified AArch64 CyxiaOS target SDK and its build receipt"
                       + (": " + sdk_issue if sdk_issue else ""))
    for name, command in (("GN", gn), ("Ninja", ninja)):
        if shutil.which(command) is None:
            missing.append(name + " matching the pinned tool identity")
    # These are release gates, not pretend successes inferred from a file/directory name.
    missing.append("Complete fixed DEPS closure, target C++ runtime and toolchain verification")
    if contract.lock.get("target", {}).get("native_runtime_state") != "VERIFIED":
        missing.append("CyxiaOS native process sandbox, startup/IPC and executable-memory contracts remain UNBOUND")
    if browser_kernel is None:
        missing.append("A native V8 address-space layout that admits the complete sandbox reservation")
    selected = selected_profile(contract, sandbox_profile, browser_kernel)
    layout = None
    profile_args = {"v8_cyxiaos_small_va_sandbox": False}
    if "sandbox_profiles" in contract.lock:
        layout = va_layout.report(contract, selected, browser_kernel=browser_kernel,
                                  browser_fixture=browser_fixture, browser_capture=browser_capture,
                                  browser_package=browser_package, closure_sha256=closure_sha256)
        profile_args = layout["gn_args"]
        missing.extend("VA/runtime: " + reason for reason in layout["blockers"])
    else:
        require(selected == "upstream-linux-arm64" and all(value is None for value in
                (browser_kernel, browser_fixture, browser_capture, browser_package, closure_sha256)),
                "This source lock has no selected sandbox profile")
    args = target_gn_args(sdk or "/REQUIRED/CYXIAOS_AARCH64_SYSROOT", profile_args)
    if sdk_receipt is not None:
        args["clang_base_path"] = str(Path(target_sdk).absolute() / "clang")
        args["use_remoteexec"] = False
    runtime_adapters = None
    if native_runtime:
        if __package__:
            from . import chromium_runtime
        else:
            import chromium_runtime
        adapter_paths = [contract.path.parent / Path(f).name
                         for f in chromium_runtime.adapters_for(target)]
        adapters = [chromium_runtime.load_adapter(p, contract) for p in adapter_paths]
        runtime_adapters = chromium_runtime.identities(adapters)
        args["cyxia_native_runtime"] = True
        # No default provider or host fallback. The eventual provider is a
        # separate reviewed build input, not a self-authorizing flag.
        missing.append("Reviewed target RuntimeOwner/JitOwner provider and complete native transport remain UNBOUND")
        if source is not None and source.is_dir():
            try:
                for adapter in adapters:
                    rows = {**adapter["_postimages"],
                            **{o["destination"]: o for o in adapter["_overlays"]}}
                    for path, row in rows.items():
                        raw = checked_file(source, path)
                        require(len(raw) == row["bytes"] and sha256(raw) == row["sha256"],
                                "Runtime adapter not installed at its exact postimage: " + path)
            except (PortError, OSError) as error:
                missing.append(str(error))
        else:
            missing.append("Runtime adapters must be installed in the full fixed Chromium checkout")
    gn_args = format_gn_args(args)
    return {**base_report(contract, "BUILD_PLAN_NOT_EXECUTED"),
            "cwd": str(source) if source else "/REQUIRED/FULL_CHROMIUM_CHECKOUT",
            "gn_args": gn_args, "commands": [[gn, "gen", out_dir, "--args=" + gn_args],
                                               [ninja, "-C", out_dir, spec["ninja_target"]]],
            "commands_executed": False, "ready_to_build": not missing,
            "target": target, "sandbox_profile": selected, "layout_check": layout,
            "target_sdk": ({"status": sdk_receipt["status"],
                            "inputs_sha256": sdk_receipt["inputs_sha256"],
                            "path": str(Path(target_sdk).absolute()),
                            "sysroot_runtime_use": sdk_receipt["sysroot_runtime_use"],
                            "runtime_authorized": False} if sdk_receipt else None),
            "runtime_adapters": runtime_adapters,
            "missing_prerequisites": missing,
            "execution_note": "This plan does not grant native execution or sandbox acceptance."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("inventory", "verify", "fetch-slice", "prepare", "build-plan",
                                            "layout-check", "jit-inventory", "build-content-shell"))
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--process-class", choices=va_layout.PROCESS_CLASSES,
                        help="Candidate process class for layout-check ELF mappings")
    parser.add_argument("--elf-map", nargs=3, action="append", metavar=("PURPOSE", "BIAS", "ELF"),
                        help="Check an image-loader or libc mapping at a decimal or 0x-prefixed bias. Repeat for each ELF.")
    parser.add_argument("--output", type=Path, help="Fresh output directory for preparation or a full build")
    parser.add_argument("--source", choices=("gitiles", "github-mirror"), default="gitiles",
                        help="Explicit origin for fetch-slice; no automatic mirror fallback")
    parser.add_argument("--chromium-src", type=Path, help="Complete gclient checkout at the locked Chromium commit")
    parser.add_argument("--source-archive", type=Path, help="Official locked chromium-VERSION.tar.xz source release")
    parser.add_argument("--prepare-only", action="store_true", help="Materialize and patch full sources without compiling")
    parser.add_argument("--resume", action="store_true", help="Reuse this builder's prepared --output and incremental objects")
    parser.add_argument("--jobs", type=int, help="Maximum concurrent Ninja jobs for a full build")
    parser.add_argument("--mac-host", type=Path, help="Verified Apple Silicon host tools for build-content-shell")
    parser.add_argument("--generate-only", action="store_true", help="Generate and check GN without running Ninja")
    parser.add_argument("--host-inputs", type=Path, help="Cache of pinned build-host dependencies for full builds")
    parser.add_argument("--shell-inputs", type=Path, help="Cache of DEPS-pinned data required by content_shell")
    parser.add_argument("--target", choices=("content_shell", "chrome"), default="content_shell",
                        help="Chromium product target for build-content-shell/build-plan")
    parser.add_argument("--sysroot", type=Path, help="Target sysroot root containing usr/include and usr/lib")
    parser.add_argument("--target-sdk", type=Path, help="Materialized, byte-verified SDK; does not authorize native runtime")
    parser.add_argument("--native-runtime", action="store_true", help="Select the explicit native JIT/launcher source adapters")
    parser.add_argument("--gn", default="gn")
    parser.add_argument("--ninja", default="ninja")
    parser.add_argument("--wayland", action="store_true", help="Build the selected target with native Ozone Wayland")
    parser.add_argument("--prepared-lock", type=Path, help="Original source lock before a kernel evidence refresh")
    parser.add_argument("--out-dir")
    parser.add_argument("--sandbox-profile", help="Explicit source configuration; defaults to the locked upstream layout")
    parser.add_argument("--browser-kernel", type=Path,
                        help="Read the linked AArch64 browser profile (selects the small-VA sandbox)")
    parser.add_argument("--browser-fixture", type=Path, help="Public test fixture for a capture recheck")
    parser.add_argument("--browser-capture", type=Path, help="Raw 3072-page browser-profile QEMU capture")
    parser.add_argument("--browser-package", type=Path, help="Verify and size a staged Chromium rootfs")
    parser.add_argument("--closure-sha256", help="Independently pinned runtime closure digest")
    args = parser.parse_args(argv)
    try:
        browser = {key: getattr(args, key) for key in ("browser_kernel", "browser_fixture",
                   "browser_capture", "browser_package", "closure_sha256")}
        require(args.command in ("layout-check", "build-plan") or all(v is None for v in browser.values()),
                "Browser kernel inputs apply only to layout-check and build-plan")
        require(args.command == "build-content-shell" or not (args.mac_host or args.generate_only),
                "--mac-host and --generate-only are only valid for build-content-shell")
        require(args.command == "build-content-shell" or not (args.wayland or args.prepared_lock),
                "--wayland and --prepared-lock are only valid for build-content-shell")
        require(args.command in ("build-content-shell", "build-plan") or args.target == "content_shell",
                "--target applies only to build-content-shell and build-plan")
        if args.out_dir is None and args.wayland:
            args.out_dir = "out/CyxiaOSWaylandArm64"
        if args.out_dir is None:
            args.out_dir = "out/CyxiaOSMacArm64" if args.mac_host else "out/CyxiaOSArm64"
        if args.elf_map or args.process_class:
            require(args.command == "layout-check" and args.elf_map and args.process_class,
                    "layout-check requires --process-class and --elf-map together for ELF mappings")
        contract = load_contract(args.lock)
        if args.command in ("verify", "prepare"):
            require(args.source_root is not None, "--source-root is required")
        if args.command in ("prepare", "fetch-slice"):
            require(args.output is not None, "--output must name a fresh directory")
        if args.command == "inventory":
            report = inventory(contract)
        elif args.command == "verify":
            report = verify_slice(contract, args.source_root)
        elif args.command == "fetch-slice":
            report = fetch_slice(contract, args.output, source=args.source)
        elif args.command == "prepare":
            report = prepare_slice(contract, args.source_root, args.output)
        elif args.command == "layout-check":
            selected = selected_profile(contract, args.sandbox_profile, args.browser_kernel)
            report = va_layout.report(contract, selected, **browser)
            if args.elf_map:
                report["process_elf_geometry"] = va_layout.check_process_elf_mappings(args.process_class, args.elf_map)
            report = {**base_report(contract, report["status"]), **report, "network": False}
        elif args.command == "jit-inventory":
            report = jit_inventory_report(contract, args.source_root)
        elif args.command == "build-content-shell":
            if __package__:
                from . import chromium_content_shell_build as shell_build
            else:
                import chromium_content_shell_build as shell_build
            report = shell_build.build(
                contract, source=args.chromium_src, archive=args.source_archive, target_sdk=args.target_sdk,
                output=args.output, gn=args.gn, ninja=args.ninja, out_dir=args.out_dir,
                sandbox_profile=args.sandbox_profile, prepare_only=args.prepare_only,
                resume=args.resume, jobs=args.jobs, host_inputs=args.host_inputs, shell_inputs=args.shell_inputs,
                mac_host=args.mac_host, generate_only=args.generate_only, wayland=args.wayland,
                prepared_lock=args.prepared_lock, target=args.target)
        else:
            report = build_plan(contract, chromium_src=args.chromium_src, sysroot=args.sysroot,
                                gn=args.gn, ninja=args.ninja, out_dir=args.out_dir,
                                sandbox_profile=args.sandbox_profile, target_sdk=args.target_sdk,
                                native_runtime=args.native_runtime, target=args.target, **browser)
        print(json.dumps(report, indent=2, sort_keys=True))
        if args.command == "layout-check" and not report["native_ready"]:
            return 2
        return 0
    except (ValueError, va_layout.LayoutError, OSError, subprocess.SubprocessError) as error:
        print("chromium-port: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Build the pinned, complete content_shell and retain a resumable build record.

This driver runs host build tools only. A successful result is an AArch64 ELF
and a verified runtime package; it never grants native execution authority.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

if __package__:
    from . import chromium_content_shell_build as build
    from . import chromium_content_shell_host as host
    from . import chromium_debian_runtime as runtime
    from . import chromium_port as port
    from . import chromium_runtime_package as package
    from . import chromium_sdk as sdk
else:
    import chromium_content_shell_build as build
    import chromium_content_shell_host as host
    import chromium_debian_runtime as runtime
    import chromium_port as port
    import chromium_runtime_package as package
    import chromium_sdk as sdk


ROOT = Path(__file__).resolve().parents[1]
GIB = 1024 ** 3
MIN_FREE_BYTES = 40 * GIB
MAX_CHECKPOINT_BYTES = 24 * GIB
MAX_CHECKPOINT_ARCHIVE_BYTES = 6 * GIB
MAX_CHECKPOINT_FILES = 300_000
OUT = "out/CyxiaOSArm64"
PROFILE = "cyxiaos-arm64-small-va"
RUNTIME_LOCK = ROOT / "ports/chromium/content_shell_runtime_sources.lock.json"


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    build.write_receipt(path, value)


def identity(path, bound=MAX_CHECKPOINT_BYTES):
    digest, size = hashlib.sha256(), 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            sdk.require(size <= bound, "File exceeds its byte bound: " + str(path))
            digest.update(chunk)
    return {"bytes": size, "sha256": digest.hexdigest()}


def source_identity(expected):
    sdk.require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None, "Expected source must be a full SHA")
    actual = build.git(ROOT, "rev-parse", "HEAD")
    sdk.require(actual == expected, "Source commit differs from the requested build")
    sdk.require(not build.git(ROOT, "status", "--porcelain", "--untracked-files=no"),
                "Tracked source changes predate the build")
    return {"commit": actual, "tree": build.git(ROOT, "rev-parse", "HEAD^{tree}")}


def require_checkpoint_run(record, run_id, expected_commit):
    """Bind server-provided provenance separately from artifact metadata."""
    sdk.require(str(record["id"]) == str(run_id) and record["head_sha"] == expected_commit
                and record["path"] == ".github/workflows/chromium-content-shell.yml",
                "GitHub run provenance differs from the requested source/workflow")


class BuildOrigin(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        parsed = urlparse(url)
        sdk.require(parsed.scheme == "https" and parsed.hostname in
                    ("chrome-infra-packages.appspot.com", "storage.googleapis.com")
                    and parsed.port in (None, 443) and parsed.username is None,
                    "Build tool download left its official origin")
        return super().redirect_request(request, fp, code, message, headers, url)


def ninja_tool(cache):
    """CIPD tag selects an archive; the independently pinned ELF selects bytes."""
    cache.mkdir(parents=True, exist_ok=True)
    binary = cache / "ninja"
    if binary.exists():
        sdk.require(binary.is_file() and not binary.is_symlink()
                    and identity(binary, 8 * 1024 ** 2)["sha256"] == build.NINJA_PIN[2],
                    "Cached Ninja differs from the pinned binary")
        binary.chmod(0o755)
        return binary
    url = ("https://chrome-infra-packages.appspot.com/dl/" + build.NINJA_PIN[0]
           + "linux-amd64/+/" + build.NINJA_PIN[1])
    with tempfile.TemporaryDirectory(prefix="ninja-", dir=cache) as tmp:
        archive = Path(tmp) / "ninja.zip"
        with build_opener(BuildOrigin()).open(Request(url, headers={"Accept-Encoding": "identity"}),
                                              timeout=60) as response, archive.open("xb") as output:
            sdk.require(response.status == 200, "Ninja download did not return 200")
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                sdk.require(size <= 8 * 1024 ** 2, "Ninja archive exceeds its bound")
                output.write(chunk)
        with zipfile.ZipFile(archive) as source:
            rows = [row for row in source.infolist() if row.filename == "ninja"]
            sdk.require(len(rows) == 1 and rows[0].file_size <= 8 * 1024 ** 2
                        and not stat.S_ISLNK(rows[0].external_attr >> 16), "Invalid Ninja archive member")
            raw = source.read(rows[0])
        sdk.require(hashlib.sha256(raw).hexdigest() == build.NINJA_PIN[2], "Ninja binary SHA-256 mismatch")
        staged = Path(tmp) / "ninja"
        staged.write_bytes(raw)
        staged.chmod(0o755)
        staged.rename(binary)
        write_json(cache / "ninja-receipt.json", {"binary": identity(binary), "archive": identity(archive),
                                                "cipd_package": build.NINJA_PIN[0],
                                                "cipd_version": build.NINJA_PIN[1]})
    return binary


def backend_paths(wayland=False):
    """Keep the native Wayland target and its receipts separate from X11."""
    return (build.WAYLAND_OUT, "build/wayland") if wayland else (OUT, "build")


def checkpoint_output(binding):
    out_dir = binding.get("output_directory", OUT)
    sdk.require(out_dir in (OUT, build.WAYLAND_OUT), "Unknown incremental output directory")
    return out_dir


def checkpoint_binding(work, source, *, wayland=False):
    prepared = sdk.document(work / "build/source-receipt.json")
    out_dir, _ = backend_paths(wayland)
    binding = {"source": source, "source_lock_sha256": prepared["source_lock_sha256"],
               "release": prepared["source"], "port": prepared["port"],
               "output_directory": out_dir, "sandbox_profile": PROFILE,
               "build_root": str(work / "build/src"), "sdk_root": str(work / "sdk")}
    if wayland:
        binding.update(backend="wayland", resource_policy=build.policy.receipt())
    return binding


def stabilize_input_times(work, source, *, wayland=False):
    """Give reverified inputs the same time on each exact-source runner.

    Never change object/dependency-log times here. Checkpoints bind the complete
    source commit and policy; a different build must use its own output tree.
    """
    epoch = int(build.git(ROOT, "show", "-s", "--format=%ct", source["commit"]))
    sdk.require(0 < epoch < (1 << 63) // 1_000_000_000, "Invalid source timestamp")
    stamp = epoch * 1_000_000_000

    def retime(root, name, expected=None, *, sdk_input=False):
        # The pinned SDK contains valid POSIX names such as getty@.service and
        # escaped systemd unit names. Its verified archive paths have
        # a different alphabet from our deliberately narrow source overlays.
        relative = sdk.archive_path(name) if sdk_input else port.relative_path(name)
        sdk.require(str(relative) == name, "Non-canonical input path: " + name)
        path = root / relative
        sdk.require(path.resolve() == path and path.is_file(), "Input is not a regular file: " + name)
        if expected is not None:
            sdk.require(identity(path)["sha256"] == expected, "Input bytes changed: " + name)
        info = path.stat()
        os.utime(path, ns=(info.st_atime_ns, stamp), follow_symlinks=False)

    receipt = sdk.verify_sdk(work / "sdk")
    sdk_files = 0
    for name, tree in receipt["trees"].items():
        for relative, row in tree["files"].items():
            if row["kind"] == "file":
                retime(work / "sdk", name + "/" + relative, sdk_input=True)
                sdk_files += 1
    prepared = sdk.document(work / "build/source-receipt.json")
    overlays = prepared["port"]["overlays"]
    for row in overlays:
        retime(work / "build/src", row["path"], row["sha256"])
    policy_files = 0
    if wayland:
        pins, patch = build.policy.load_policy()
        cache = work / "build/wayland/native-policy"
        with tempfile.TemporaryDirectory(prefix="verified-policy-", dir=work) as tmp:
            staged = Path(tmp)
            build.policy.stage(work / "build/src", staged, pins, patch)
            for name, expected in pins["post"].items():
                target = cache / port.relative_path(name)
                sdk.require(target.resolve() == target, "Unexpected policy cache path")
                if not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    package.copy_verified(staged / name, target, expected)
                retime(cache, name, expected["sha256"])
                policy_files += 1
    return {"source_commit": source["commit"], "source_epoch_ns": stamp,
            "sdk_files": sdk_files, "port_overlays": len(overlays), "wayland_policy_files": policy_files}


class BoundedWriter:
    """Bound and hash the compressed bytes, including the closing gzip trailer."""
    def __init__(self, stream, limit):
        self.stream, self.limit, self.written = stream, limit, 0
        self.digest = hashlib.sha256()

    def write(self, data):
        sdk.require(self.written + len(data) <= self.limit,
                    "Compressed checkpoint exceeds its byte bound")
        count = self.stream.write(data)
        sdk.require(count == len(data), "Short write of compressed checkpoint")
        self.digest.update(data)
        self.written += count
        return count

    def identity(self):
        return {"bytes": self.written, "sha256": self.digest.hexdigest()}

    def tell(self):
        return self.written

    def flush(self):
        self.stream.flush()


def save_checkpoint(work, output, binding):
    directory = work / "build/src" / checkpoint_output(binding)
    if not directory.is_dir():
        return None
    entries = [directory, *directory.rglob("*")]
    sdk.require(len(entries) <= MAX_CHECKPOINT_FILES, "Incremental output exceeds its file bound")
    total = 0
    for path in entries:
        info = path.lstat()
        sdk.require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode),
                    "Special file in incremental output")
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
    sdk.require(total <= MAX_CHECKPOINT_BYTES, "Incremental output exceeds its byte bound")
    output.mkdir(parents=True, exist_ok=True)
    archive = output / "incremental.tar.gz"
    temporary = output / "incremental.tar.gz.part"
    try:
        with temporary.open("xb") as output_file:
            writer = BoundedWriter(output_file, MAX_CHECKPOINT_ARCHIVE_BYTES)
            with tarfile.open(fileobj=writer, mode="w:gz", compresslevel=1) as stream:
                total = 0
                for path in entries:
                    row = stream.gettarinfo(path, arcname=path.relative_to(work / "build/src").as_posix())
                    # st_mtime's float loses nanoseconds. Ninja stores exact ns
                    # in .ninja_deps and treats upward rounding as a stale object.
                    row.pax_headers["CYXIA.mtime_ns"] = str(path.lstat().st_mtime_ns)
                    total += row.size
                    if row.isfile():
                        with path.open("rb") as source:
                            stream.addfile(row, source)
                    else:
                        stream.addfile(row)
        digest = writer.identity()
        temporary.rename(archive)
        report = {"schema_version": 1, "kind": "chromium.content_shell_incremental",
                  "binding": binding, "archive": digest, "expanded_bytes": total,
                  "file_count": len(entries), "timestamp_precision": "nanoseconds-v1",
                  "runtime_authorized": False, "guest_execution": False}
        write_json(output / "checkpoint.json", report)
        return report
    finally:
        temporary.unlink(missing_ok=True)


def restore_checkpoint(directory, work, binding):
    record = sdk.document(directory / "checkpoint.json")
    sdk.require(record.get("schema_version") == 1
                and record.get("kind") == "chromium.content_shell_incremental"
                and record.get("binding") == binding and record.get("runtime_authorized") is False
                and record.get("guest_execution") is False, "Incremental checkpoint belongs to different inputs")
    archive = directory / "incremental.tar.gz"
    sdk.require(identity(archive, MAX_CHECKPOINT_ARCHIVE_BYTES) == record.get("archive"),
                "Incremental checkpoint digest mismatch")
    out_dir = checkpoint_output(binding)
    destination = work / "build/src" / out_dir
    sdk.require(not os.path.lexists(destination), "Incremental output already exists")
    # Stage into an empty directory. Python's data filter rechecks link targets
    # against the extraction root; our path rule additionally confines all
    # archive entries to the one GN output directory.
    with tempfile.TemporaryDirectory(prefix="checkpoint-", dir=work) as tmp:
        stage = Path(tmp)
        with tarfile.open(archive, "r:gz") as stream:
            members, count, total = [], 0, 0
            seen = set()
            for row in stream:
                path = PurePosixPath(row.name)
                sdk.require(not path.is_absolute() and path.as_posix() == row.name
                            and ".." not in path.parts and (row.name == out_dir or row.name.startswith(out_dir + "/"))
                            and row.name not in seen, "Unexpected incremental archive path")
                sdk.require(row.isdir() or row.isfile() or row.issym() or row.islnk(),
                            "Special incremental archive member")
                if row.issym() or row.islnk():
                    link = PurePosixPath(row.linkname)
                    sdk.require(not link.is_absolute() and ".." not in link.parts,
                                "Incremental link must stay within the output tree")
                seen.add(row.name)
                count += 1
                total += row.size
                sdk.require(count <= MAX_CHECKPOINT_FILES and 0 <= total <= MAX_CHECKPOINT_BYTES,
                            "Incremental archive exceeds its bounds")
                members.append(row)
            sdk.require(total == record.get("expanded_bytes") and count == record.get("file_count"),
                        "Incremental archive inventory differs from its receipt")
            precise = record.get("timestamp_precision") == "nanoseconds-v1"
            if precise:
                for row in members:
                    stamp = row.pax_headers.get("CYXIA.mtime_ns", "")
                    sdk.require(re.fullmatch(r"-?[0-9]{1,19}", stamp) is not None
                                and -(1 << 63) <= int(stamp) < (1 << 63),
                                "Invalid exact incremental timestamp")
            stream.extractall(stage, members=members, filter="data")
            if precise:
                # Even an exact decimal PAX mtime is converted to float by
                # tarfile.utime; restore ns explicitly before publishing files.
                for row in reversed(members):
                    stamp = int(row.pax_headers["CYXIA.mtime_ns"])
                    os.utime(stage / row.name, ns=(stamp, stamp), follow_symlinks=False)
        destination.parent.mkdir(parents=True, exist_ok=True)
        (stage / out_dir).rename(destination)
    return record["archive"]


def live_process_group(group):
    """Return whether the build group could still have a writer."""
    if sys.platform == "darwin":
        # Darwin has no procfs. Require the whole group to disappear, even
        # when the leader is already reaped. Propagate unexpected OS errors.
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            # An exiting orphan can briefly yield EPERM after SIGKILL. Keep
            # waiting for ESRCH under stop_build_group's existing deadline.
            return True
        return True
    # Linux zombies cannot write. Keep checking the full table for errors.
    found = False
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            raw = (entry / "stat").read_text(errors="replace")
        except (FileNotFoundError, ProcessLookupError):
            continue
        # Do not turn an unreadable or malformed process table into a claim of
        # quiescence. The caller must then retain logs without a checkpoint.
        _, separator, tail = raw.rpartition(")")
        fields = tail.split()
        sdk.require(separator and len(fields) >= 3, "Cannot inspect build process group")
        if int(fields[2]) == group and fields[0] not in ("Z", "X", "x"):
            found = True
    return found


def stop_build_group(process):
    """Reap the leader and confirm that its group has no remaining writers."""
    def kill_group():
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    # The leader may have exited in response to SIGINT while a compiler ignored
    # it. Kill the original group even when process.returncode is already set.
    kill_group()
    process.wait(timeout=30)
    deadline = time.monotonic() + 30
    while live_process_group(process.pid):
        sdk.require(time.monotonic() < deadline, "Build process group did not stop")
        # Darwin may still list an exiting orphan but refuse a second
        # SIGKILL. Wait for disappearance after the initial group signal.
        if sys.platform != "darwin":
            kill_group()
        time.sleep(0.01)


def invoke_build(argv, log, timeout_seconds):
    """Stop the entire GN/Ninja process group before recording a checkpoint."""
    with log.open("w") as stream:
        process = subprocess.Popen(argv, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        timed_out = False
        try:
            process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        finally:
            stop_build_group(process)
        return {"argv": argv, "returncode": process.returncode, "timed_out": timed_out,
                "process_group_stopped": True}


def collect(work, output, report):
    out_dir, records = backend_paths(report.get("backend") == "wayland")
    for relative in (records + "/build-receipt.json", "build/source-receipt.json", records + "/gn.log",
                     "build/gn-sysroots.log", records + "/ninja.log", records + "/runtime-deps-targets.txt",
                     "sdk/sdk-receipt.json", "runtime/runtime-receipt.json", "package/closure.json",
                     "tools/ninja-receipt.json"):
        path = work / relative
        if path.is_file():
            destination = output / "evidence" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)
    if report.get("target_built"):
        for name in ("content_shell", "content_shell.runtime_deps", "args.gn"):
            path = work / "build/src" / out_dir / name
            sdk.require(path.is_file() and not path.is_symlink(), "Missing recorded target output: " + name)
            destination = output / "target" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            expected = (report["binary"] if name == "content_shell" else
                        report["runtime_deps"] if name == "content_shell.runtime_deps" else identity(path))
            package.copy_verified(path, destination, expected)


def run(args):
    work, output = sdk.plain(args.work), sdk.plain(args.output)
    wayland = getattr(args, "wayland", False)
    out_dir, records = backend_paths(wayland)
    work.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema_version": 1, "kind": "chromium.content_shell_build_run", "status": "FAIL",
              "target_built": False, "runtime_package_verified": False, "guest_execution": False,
              "runtime_authorized": False, "browser_execution": "NOT_RUN", "stage": "source",
              "production_acceptance": False, "formal_gate_status_changed": False,
              "backend": "wayland" if wayland else "x11", "target": "content_shell",
              "source_classification": "SOURCE_PORT", "output_directory": out_dir}
    binding = None
    checkpoint_safe = True
    with (work / ".ci.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sdk.require(args.jobs > 0 and 0 < args.build_seconds <= 18_000, "Invalid build resource bounds")
            report["source"] = source_identity(args.expected_commit)
            report["stage"] = "capacity"
            report["free_disk_bytes"] = shutil.disk_usage(work).free
            report["minimum_free_bytes"] = (12 * GIB if (work / "build/source-receipt.json").is_file()
                                             else MIN_FREE_BYTES)
            sdk.require(report["free_disk_bytes"] >= report["minimum_free_bytes"],
                        "Insufficient free space for the complete source and incremental output")
            contract = port.load_contract()
            report["source_lock_sha256"] = contract.lock_sha256
            cache = work / "inputs"
            cache.mkdir(exist_ok=True)
            report["stage"] = "sdk"
            if (work / "sdk").exists():
                sdk.verify_sdk(work / "sdk")
            else:
                archives = sdk.fetch(cache)["archives"]
                sdk.assemble(work / "sdk", archives["clang"], archives["sysroot"])
            report["stage"] = "source-prepare"
            prepared = work / "build/source-receipt.json"
            archive = None
            if not prepared.exists():
                pin = build.SOURCE_RELEASE
                archive = sdk.fetch_archive(cache / ("chromium-" + pin["version"] + ".tar.xz"),
                                            {"bucket": "chromium-browser-official",
                                             "object_name": "chromium-" + pin["version"] + ".tar.xz",
                                             "archive_bytes": pin["bytes"], "archive_sha256": pin["sha256"]})
            build.build(contract, source=None, archive=archive, target_sdk=None, output=work / "build",
                        gn="gn", ninja="ninja", out_dir=out_dir, sandbox_profile=PROFILE,
                        prepare_only=True, resume=prepared.exists())
            # The authenticated source receipt retains the release identity;
            # freeing this owned archive leaves headroom for object files.
            if archive is not None:
                archive.unlink()
            report["stage"] = "input-timestamps"
            report["input_timestamps"] = stabilize_input_times(work, report["source"], wayland=wayland)
            binding = checkpoint_binding(work, report["source"], wayland=wayland)
            if wayland:
                report["resource_policy"] = binding["resource_policy"]
            report["stage"] = "build-tools"
            ninja = ninja_tool(work / "tools")
            host.fetch(work / "build/src/DEPS", work / "shell-inputs", "shell")
            if args.checkpoint is not None:
                report["restored_checkpoint"] = restore_checkpoint(sdk.plain(args.checkpoint), work, binding)
            report["stage"] = "compile"
            write_json(output / "summary.json", report)
            command = [sys.executable, "-B", str(ROOT / "tools/chromium_port.py"), "build-content-shell",
                       "--resume", "--output", str(work / "build"), "--target-sdk", str(work / "sdk"),
                       "--gn", str(work / "build/src/buildtools/linux64/gn"), "--ninja", str(ninja),
                       "--shell-inputs", str(work / "shell-inputs"), "--sandbox-profile", PROFILE,
                       "--jobs", str(args.jobs)]
            if wayland:
                command.extend(["--wayland", "--out-dir", out_dir])
            checkpoint_safe = False
            report["build_command"] = invoke_build(command, output / "build.log", args.build_seconds)
            sdk.require(report["build_command"].get("process_group_stopped") is True,
                        "Build process group did not stop")
            checkpoint_safe = True
            sdk.require(not report["build_command"]["timed_out"], "Build time budget reached; incremental output retained")
            sdk.require(report["build_command"]["returncode"] == 0, "content_shell build failed; see retained logs")
            built = sdk.document(work / records / "build-receipt.json")
            sdk.require(built.get("status") == "CONTENT_SHELL_BUILT" and built.get("target_built") is True
                        and built.get("runtime_authorized") is False and built.get("guest_execution") is False,
                        "Builder did not produce a complete target receipt")
            if wayland:
                sdk.require(built.get("resource_policy") == binding["resource_policy"]
                            and built.get("gn_args", {}).get("ozone_platform") == "wayland"
                            and built.get("gn_args", {}).get("ozone_platform_headless") is False
                            and built.get("ozone_wayland", {}).get("target") ==
                            "//ui/ozone/platform/wayland:wayland",
                            "Builder did not produce the bound native Wayland target")
                report["ozone_wayland"] = built["ozone_wayland"]
            binary = work / "build/src" / out_dir / "content_shell"
            sdk.require(identity(binary) == {key: built["binary"][key] for key in ("bytes", "sha256")},
                        "Built content_shell bytes changed")
            dependencies = work / "build/src" / out_dir / "content_shell.runtime_deps"
            sdk.require(identity(dependencies) == {key: built["runtime_deps"][key] for key in ("bytes", "sha256")},
                        "Built content_shell runtime dependencies changed")
            report.update(target_built=True, binary=built["binary"], runtime_deps=built["runtime_deps"],
                          stage="runtime-inputs")
            write_json(output / "summary.json", report)
            if (work / "runtime").exists():
                runtime.verify_runtime(work / "runtime", RUNTIME_LOCK)
            else:
                runtime.fetch(cache, RUNTIME_LOCK, max_packages=256)
                runtime.assemble(cache, work / "runtime", RUNTIME_LOCK, max_packages=256)
            report["stage"] = "runtime-package"
            graph = package.package(work / "build/src", work / "runtime/rootfs", work / "package",
                                    "/app/" + out_dir + "/content_shell",
                                    runtime_deps=work / "build/src" / out_dir / "content_shell.runtime_deps")
            report["package_verification"] = package.verify_package(work / "package", graph["closure_sha256"])
            report["runtime_sources_lock_sha256"] = sdk.digest(RUNTIME_LOCK)["sha256"]
            with tarfile.open(output / "content-shell-package.tar.gz", "w:gz", compresslevel=1) as stream:
                stream.add(work / "package", arcname="content-shell-package")
            report["package_archive"] = identity(output / "content-shell-package.tar.gz")
            report.update(status="CONTENT_SHELL_PACKAGED_NOT_RUN", runtime_package_verified=True, stage="complete")
            sdk.require(source_identity(args.expected_commit) == report["source"], "Source changed during the build")
        except (ValueError, OSError, KeyError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
            report.update(status="FAIL", error=str(error))
        finally:
            try:
                collect(work, output, report)
                if not checkpoint_safe:
                    report["checkpoint_blocked"] = "Build process group quiescence was not established"
                elif binding is not None and not report["runtime_package_verified"]:
                    report["incremental_checkpoint"] = save_checkpoint(work, output / "checkpoint", binding)
            except (ValueError, OSError, KeyError, tarfile.TarError) as error:
                report["retention_error"] = str(error)
                report["status"] = "FAIL"
            write_json(output / "summary.json", report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--wayland", action="store_true", help="Build the native COSMIC Wayland content_shell")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--build-seconds", type=int, default=18_000)
    args = parser.parse_args(argv)
    try:
        report = run(args)
    except (ValueError, OSError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "CONTENT_SHELL_PACKAGED_NOT_RUN" else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build, PUBLIC-sign and run a fixed native dynamic SDK or epoll closure.

The existing dynamic fixture owns all guest assertions and authority checks.
This driver binds its exact SDK/runtime, source, two kernel builds, real
lifecycle roster, pinned patched QEMU and raw capture. No browser gate changes.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

if __package__:
    from . import linux_process_native_ci as build_ci
    from . import native_dynamic_sdk_fixture as fixture
else:
    import linux_process_native_ci as build_ci
    import native_dynamic_sdk_fixture as fixture

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "tools/native_dynamic_sdk_fixture.py"
WORKFLOW = ".github/workflows/native-dynamic-sdk.yml"
FEATURE = fixture.FEATURE
TARGET = build_ci.TARGET
COMPETING_FEATURES = frozenset(("v0303-group-parallel-trial", "v0303-group-arena-trial",
                                "v0303-native-fork-vm-trial", "v0303-jit-tombstone-trial",
                                "v0303-segmented-runtime-trial", "v0303-browser-image-trial"))
require = build_ci.require


def source_inputs():
    sources = build_ci.source_inputs()
    for name in build_ci.git("ls-files", "-z", "tests/host", WORKFLOW).split("\0"):
        if name:
            sources[name] = build_ci.digest(ROOT / name)
    return dict(sorted(sources.items()))


def checked_build(messages, target, *, signed, feature=FEATURE):
    result = build_ci.checked_build(messages, target, signed=signed)
    features = set(result["features"])
    conflicts = COMPETING_FEATURES if feature == FEATURE else (
        COMPETING_FEATURES - {"v0303-jit-tombstone-trial"})
    require(feature in (FEATURE, "v0303-dynamic-channel-trial")
            and feature in features and not features & conflicts,
            "kernel does not have the requested isolated dynamic feature profile")
    if feature == FEATURE:
        require(not features & {"v0303-dynamic-thread-trial", "v0303-dynamic-channel-trial"},
                "one-context SDK capture cannot consume a threaded kernel")
    else:
        require({FEATURE, "v0303-browser-runtime-trial", "v0303-jit-tombstone-trial",
                 "v0303-dynamic-thread-trial", "v0303-dynamic-channel-trial"} <= features,
                "dynamic epoll capture requires the full existing channel feature closure")
    return result


def check_run(result, verified, *, workload, kernel_sha, qemu_sha, judge_sha, prepared):
    channel = workload.case == "dynamic-epoll"
    oracle = "BROWSER_LIBRARIES_CAPTURE_ORACLE_ONLY" if channel else "DYNAMIC_SDK_CAPTURE_ORACLE_ONLY"
    reports = {"dynamic-sdk", "jit", "runtime", "ipc", "epoll"} if channel else {"dynamic-sdk"}
    require(verified.get("status") == "PASS"
            and verified.get("kind") == oracle
            and verified.get("native_execution_evidence") == "NOT_VERIFIED_BY_THIS_RECHECK"
            and verified.get("production_authority") is False,
            "dynamic raw recheck has the wrong evidence scope")
    require(result.get("kind") == workload.run_kind and result.get("status") == "PASS"
            and result.get("timeout_seconds") == 120 and result.get("diagnostic_only") is not True
            and result.get("guest_execution") is True and result.get("qemu_started") is True
            and result.get("production_acceptance") is False and result.get("control_plane") == "off"
            and result.get("feature") == workload.feature and result.get("qemu_exit") == 0,
            "dynamic SDK guest did not complete its bounded trial")
    require(result.get("kernel", {}).get("sha256") == kernel_sha
            and result.get("qemu", {}).get("sha256") == qemu_sha
            and result.get("judge_sha256") == judge_sha,
            "dynamic evidence belongs to another kernel, emulator or judge")
    protected, native = verified.get("report", {}), verified.get("native_reports", {})
    require(protected.get("status") == "PASS" and protected.get("state") == 4
            and result.get("report") == protected and result.get("native_reports") == native
            and set(native) == reports
            and native["dynamic-sdk"].get("status") == "PASS"
            and native["dynamic-sdk"].get("production_acceptance") is False
            and native["dynamic-sdk"].get("browser_execution") == "NOT_RUN",
            "dynamic raw reports differ from the run verdict or scope")
    require(result.get("linux_package") == prepared["outputs"]["catalog/linux-process.elf"]
            and result.get("offline_config") == prepared["outputs"]["catalog/offline-config.bin"]
            and result.get("native_inputs") == prepared["native_inputs"]
            and result.get("task_service_supply") == prepared["task_service_supply"]
            and result.get("workload_contract") == prepared["workload_contract"]
            and result.get("seed") == prepared["genesis"],
            "dynamic run inputs, seed or workload differ from preparation")
    require(all(result.get("transport", {}).get(name) == 0
                for name in ("lost", "corrupt", "pending_bytes")),
            "dynamic UART evidence is incomplete")
    require(not result.get("terminal_failure"), "dynamic terminal failure cannot pass")


def _check_extended_origin(original):
    require(original.get("kind") == fixture.DynamicWorkload.run_kind
            and original.get("status") == "FAIL" and original.get("timeout_seconds") == 120
            and original.get("diagnostic_only") is not True and original.get("feature") == FEATURE,
            "extended diagnosis requires the failed standard dynamic receipt")


def check_extended_inputs(original, *, kernel, qemu):
    """Bind on-disk binaries to the failed 120-second run before replay."""
    _check_extended_origin(original)
    for name, path in (("kernel", kernel), ("qemu", qemu)):
        expected = original.get(name, {})
        require(fixture.process_fixture.identity(path)
                == {field: expected.get(field) for field in ("sha256", "bytes")},
                "extended diagnostic binary differs from the standard run: " + name)


def check_extended_run(result, original):
    """Check replay identity and scope without granting standard CI authority."""
    _check_extended_origin(original)
    require(result.get("kind") == "NATIVE_DYNAMIC_SDK_EXTENDED_DIAGNOSTIC"
            and result.get("diagnostic_only") is True
            and result.get("qualifies_for_standard_ci") is False
            and result.get("standard_timeout_seconds") == 120
            and result.get("timeout_seconds") == 360,
            "extended diagnostic receipt has the wrong scope or deadline")
    for name, fields in (("kernel", ("sha256", "bytes")),
                         ("qemu", ("sha256", "bytes", "version"))):
        actual, expected = result.get(name, {}), original.get(name, {})
        require(all(field in actual and field in expected and actual[field] == expected[field]
                    for field in fields),
                "extended diagnostic identity differs from the standard run: " + name)
    for name in ("linux_package", "offline_config", "seed", "native_inputs",
                 "task_service_supply", "workload_contract", "feature", "judge_sha256"):
        require(name in result and name in original and result[name] == original[name],
                "extended diagnostic input differs from the standard run: " + name)


def stop_command_group(process):
    """Retire every child before a failed command's disk evidence is copied."""
    for signum in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, signum)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            continue
    process.wait(timeout=5)
    # wait() only reaps the direct child. A killed QEMU grandchild may still
    # be completing its exit after that wait; do not copy its disk yet.
    deadline = time.monotonic() + 5
    while command_group_alive(process.pid):
        require(time.monotonic() < deadline, "owned command descendants did not retire")
        time.sleep(0.01)


def command_group_alive(group):
    if Path("/proc").is_dir():
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            except (FileNotFoundError, ProcessLookupError):
                continue
            if int(fields[2]) == group and fields[0] not in ("Z", "X"):
                return True
        return False
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    return True


def execute(command, *, env, stdout, stderr, timeout):
    process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                               start_new_session=True)
    try:
        code = process.wait(timeout=timeout)
    except BaseException:
        stop_command_group(process)
        raise
    if code != 0:
        stop_command_group(process)
    return code


def run(args):
    output, target = args.output.resolve(), args.target_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    case = getattr(args, "case", "dynamic-sdk")
    if case == "dynamic-epoll":
        if __package__:
            from .native_browser_runtime_fixture import EpollWorkload
        else:
            from native_browser_runtime_fixture import EpollWorkload
        workload = EpollWorkload({})
    else:
        require(case == "dynamic-sdk", "unknown dynamic workload")
        workload = fixture.DynamicWorkload({})
    driver = workload.judge_file
    mode = ["--epoll"] if case == "dynamic-epoll" else []
    report = {"schema_version": 1, "kind": "NATIVE_DYNAMIC_SDK_CI",
              "status": "FAIL", "proof_class": "RUNTIME_QEMU", "case": case,
              "feature": workload.feature, "guest_execution": False, "production_acceptance": False,
              "browser_execution": "NOT_RUN", "native_ready": False,
              "formal_gate_status_changed": False, "commands": []}

    def invoke(label, command, env, timeout=1200):
        row = {"label": label, "argv": [str(value) for value in command],
               "timeout_seconds": timeout, "status": "STARTED"}
        report["commands"].append(row)
        build_ci.write_json(output / "summary.json", report)
        with (output / (label + ".jsonl")).open("xb") as stdout, \
                (output / (label + ".log")).open("xb") as stderr:
            try:
                code = execute(row["argv"], env=env, stdout=stdout, stderr=stderr, timeout=timeout)
                row.update(status="COMPLETED", returncode=code)
                require(code == 0, label + " failed; see retained command logs")
            except subprocess.TimeoutExpired:
                row["status"] = "TIMEOUT"
                raise
        build_ci.write_json(output / "summary.json", report)

    try:
        require(not target.exists(), "dynamic target directory must be new")
        require(build_ci.git("rev-parse", "HEAD") == args.expected_commit,
                "checkout does not match the requested dynamic CI commit")
        require(not build_ci.git("status", "--porcelain", "--untracked-files=no"),
                "tracked source changes predate dynamic CI capture")
        before = source_inputs()
        required = (workload.source, *workload.extra_sources, Path(__file__).resolve(), ROOT / WORKFLOW)
        require(all(str(path.relative_to(ROOT)) in before for path in required),
                "dynamic source, fixture and workflow must be tracked")
        build_ci.write_json(output / "source-inputs.json", before)
        report.update(source_commit=args.expected_commit, source_tree=build_ci.git("rev-parse", "HEAD^{tree}"),
                      source_manifest_sha256=build_ci.digest(output / "source-inputs.json"))
        env = os.environ.copy()
        for name in list(env):
            if name.startswith(("CYXIA_", "CARGO_PROFILE_")) or name in (
                    "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
                env.pop(name)
        if "CYXIA_DYNAMIC_RUNNER" in os.environ:
            env["CYXIA_DYNAMIC_RUNNER"] = os.environ["CYXIA_DYNAMIC_RUNNER"]
        inputs = output / "fixture"
        sdk, runtime = args.sdk.resolve(), args.runtime.resolve()
        clang = sdk / "clang/bin/clang"
        env.update(RUSTC=str(args.rustc.resolve()), CYXIA_CC=str(clang),
                   CYXIA_CONTROL_PLANE="off", CYXIA_STARTUP_CATALOG_DIR=str(inputs / "catalog"),
                   CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0",
                   CYXIA_PINNED_QEMU_FIRMWARE=str(args.qemu_source.resolve() / "pc-bios"))
        invoke("verify-sdk", [sys.executable, "-B", ROOT / "tools/chromium_sdk.py",
                              "verify", "--sdk", sdk], env)
        invoke("verify-runtime", [sys.executable, "-B", ROOT / "tools/chromium_debian_runtime.py",
                                  "verify", "--runtime", runtime], env)
        report["sdk"] = json.loads((output / "verify-sdk.jsonl").read_text())
        report["runtime"] = json.loads((output / "verify-runtime.jsonl").read_text())
        tools = {}
        for name, path, flag in (("rustc", args.rustc, "-vV"), ("cargo", args.cargo, "--version"),
                                 ("clang", clang, "--version"), ("qemu", args.qemu, "--version")):
            version = subprocess.check_output([str(path.resolve()), flag], text=True, timeout=15, env=env)
            tools[name] = {"path": str(path.resolve()), "sha256": build_ci.digest(path), "version": version}
        require(tools["rustc"]["version"].startswith("rustc 1.95.0 ")
                and tools["cargo"]["version"].startswith("cargo 1.95.0 "), "Rust toolchain is not pinned")
        require(tools["qemu"]["version"].splitlines()[0] ==
                "QEMU emulator version 10.2.2 (v10.2.2-dirty)", "dynamic QEMU version differs")
        report["tools"] = tools
        report["qemu_source"] = build_ci.qemu_identity(args.qemu_source.resolve(), args.qemu.resolve())
        build_ci.write_json(output / "qemu-source.json", report["qemu_source"])
        (output / "qemu-applied.patch").write_text(build_ci.git("diff", "--binary", "HEAD", cwd=args.qemu_source) + "\n")
        if case == "dynamic-sdk":
            invoke("cross-link-probe", [sys.executable, "-B", ROOT / "tools/chromium_sdk.py", "probe",
                                       "--sdk", sdk, "--runtime", runtime, "--output", output / "c-probe"], env)
        application = (["--image", output / "c-probe/sdk-probe",
                        "--libc", runtime / "rootfs/lib/aarch64-linux-gnu/libc.so.6"]
                       if case == "dynamic-sdk" else mode)
        invoke("prepare", [sys.executable, "-B", driver, "prepare", "--output", inputs,
                           "--clang", clang, "--rustc", args.rustc.resolve(),
                           "--loader", runtime / "rootfs/lib/ld-linux-aarch64.so.1",
                           *application], env)
        prepared = json.loads((inputs / "prepare.json").read_text())
        require(prepared.get("kind") == workload.input_kind and prepared.get("feature") == workload.feature
                and prepared.get("production_authority") is False and prepared.get("guest_execution") is False
                and prepared.get("test_signing_key") == "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1"
                and prepared.get("lifecycle_signature") == "NOT_CREATED",
                "expected a fresh separate PUBLIC dynamic input before lifecycle signing")
        build = [args.cargo.resolve(), "build", "--locked", "--offline", "--release",
                 "-p", "cyxia-kernel", "--target", TARGET, "--features", workload.feature,
                 "--message-format=json-render-diagnostics"]
        invoke("unsigned-build", build, env)
        unsigned = checked_build(output / "unsigned-build.jsonl", target, signed=False, feature=workload.feature)
        (output / "lifecycle-message.bin").write_bytes(Path(unsigned["message"]).read_bytes())
        invoke("sign-lifecycle", [sys.executable, "-B", build_ci.FIXTURE, "sign-lifecycle",
                                  "--fixture", inputs, "--message", unsigned["message"]], env, timeout=60)
        invoke("signed-build", build, env)
        signed = checked_build(output / "signed-build.jsonl", target, signed=True, feature=workload.feature)
        kernel = Path(signed["executable"])
        build_ci.check_rebuild(unsigned, signed, (inputs / "catalog/lifecycle-packages.sig").read_bytes(),
                               kernel.read_bytes())
        workload.validate_inputs(inputs / "catalog", prepared, kernel.read_bytes())
        report["builds"] = {"unsigned": unsigned, "signed": signed}
        report["task_service_supply"] = prepared["task_service_supply"]
        shutil.copy2(kernel, output / "kernel.elf")
        require(source_inputs() == before, "dynamic source changed during the signed builds")
        charge_env = {**env, "CYX_DYNAMIC_METADATA_CASE": case, "CYX_DYNAMIC_METADATA_ELF": str(output / "kernel.elf"),
                      "CYX_DYNAMIC_METADATA_EVIDENCE_DIR": str(output / "metadata-charge")}
        invoke("signed-metadata-charge", [sys.executable, "-B", "-m", "unittest", "-v",
            "tests.host.test_dynamic_vm_metadata.DynamicVmMetadataTests."
            "test_signed_elf_passes_actual_startup_charge_gate"], charge_env, timeout=180)
        require(source_inputs() == before, "dynamic source changed during the metadata charge check")
        timing = ["--timeout", "120"] if case == "dynamic-sdk" else []
        invoke("guest", [sys.executable, "-B", driver, "run", "--qemu", args.qemu.resolve(),
                         "--qemu-source", args.qemu_source.resolve(), "--kernel", output / "kernel.elf",
                         "--fixture", inputs, "--output", output / "guest", *timing, *mode],
               env, timeout=180)
        invoke("recheck-capture", [sys.executable, "-B", driver, "verify-capture",
                                   "--kernel", output / "kernel.elf", "--fixture", inputs,
                                   "--capture", output / "guest", *mode], env, timeout=60)
        result = json.loads((output / "guest/run.json").read_text())
        verified = json.loads((output / "recheck-capture.jsonl").read_text())
        check_run(result, verified, workload=workload, kernel_sha=signed["elf_sha256"],
                  qemu_sha=tools["qemu"]["sha256"], judge_sha=before[str(driver.relative_to(ROOT))],
                  prepared=prepared)
        require(json.loads((output / "guest/qemu-source.json").read_text()) == report["qemu_source"],
                "guest QEMU source differs from the pre-build verified identity")
        invoke("recheck-sdk", [sys.executable, "-B", ROOT / "tools/chromium_sdk.py",
                               "verify", "--sdk", sdk], env)
        invoke("recheck-runtime", [sys.executable, "-B", ROOT / "tools/chromium_debian_runtime.py",
                                   "verify", "--runtime", runtime], env)
        require(json.loads((output / "recheck-sdk.jsonl").read_text()) == report["sdk"]
                and json.loads((output / "recheck-runtime.jsonl").read_text()) == report["runtime"]
                and source_inputs() == before and build_ci.digest(args.qemu) == tools["qemu"]["sha256"],
                "dynamic source, toolchain, runtime or emulator changed during execution")
        report.update(status="PASS", guest_execution=True, protected_report=verified["report"],
                      native_reports=verified["native_reports"], native_inputs=prepared["native_inputs"],
                      run_sha256=build_ci.digest(output / "guest/run.json"), inputs_unchanged=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        receipt = output / "guest/run.json"
        if receipt.exists():
            try:
                captured = json.loads(receipt.read_text())
                require(isinstance(captured, dict), "dynamic guest receipt must be an object")
                report["guest_execution"] = captured.get("guest_execution") is True
                report["guest_result_status"] = captured.get("status", "INVALID")
                report["run_sha256"] = build_ci.digest(receipt)
                for name, value in captured.items():
                    if name.startswith(("terminal_", "failure_", "native_observation")):
                        report[name] = value
                if "error" in captured:
                    report["guest_error"] = captured["error"]
            except (OSError, ValueError, TypeError):
                report.update(status="FAIL", error="invalid dynamic guest receipt")
        build_ci.write_json(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    native = commands.add_parser("run")
    for name in ("output", "target-dir", "rustc", "cargo", "sdk", "runtime", "qemu", "qemu-source"):
        native.add_argument("--" + name, type=Path, required=True)
    native.add_argument("--expected-commit", required=True)
    native.add_argument("--case", choices=("dynamic-sdk", "dynamic-epoll"), default="dynamic-sdk")
    args = parser.parse_args()
    try:
        result = run(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, "dynamic SDK CI: " + str(error) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

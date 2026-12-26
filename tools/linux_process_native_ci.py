#!/usr/bin/env python3
"""Run the repository's PUBLIC Linux-process fixture on a fresh release build.

The fixture from this checkout owns all workload counters and guest verdicts.
This driver only binds its two builds, public lifecycle signature, patched
emulator and raw evidence. It grants no production or browser qualification.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-none-softfloat"
FEATURE = "v0303-linux-process-trial"
FIXTURE = ROOT / "tools/v0303_linux_process_fixture.py"
WORKLOADS = ("process", "thread", "exec")
QEMU_COMMIT = "f8ed81651e61d9c2166df6121ce2af0f44f06b3e"
QEMU_PATCHES = {
    "cyxia-per-vcpu-pmu.patch": "b92d2ce14bca13cae43338729de3226c1ad9f469dc9947e1bd5c465d753876fd",
    "cyxia-mttcg-cntpct.patch": "9c9afb3949157b11298c0ee5af35adefda588f026f5d38cd5a91ecdf4b5070aa",
}
REQUIRED_CFGS = {"cyxia_startup_catalog", "cyxia_signed_resident",
                 "cyxia_business_package", "cyxia_business_task_services", "cyxia_linux_process",
                 "cyxia_control_plane_disabled"}
REQUIRED_FEATURES = {FEATURE, "v0303-linux-vm-trial", "v0303-browser-vm-trial",
                     "v0303-vm-table-trial", "v0302-candidate", "prototype-memory",
                     "v020-production"}
FORBIDDEN_FEATURES = {"v020-production-diagnostic", "v020-el1-kaslr",
                      "v0303-window-selftest", "v0303-asid-retire-selftest"}
DEFAULT_BOARD_FEATURES = {"default", "v0199-local-native", "legacy-desktop",
                          "selftest", "smp-selftest", "v020-production",
                          "v0303-realtime", FEATURE, "prototype-memory",
                          "v040-ipc-wait-bridge-trial",
                          "v040-cap-validate-native-gate-trial", "v040-role-handoff"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    value = sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def git(*arguments, cwd=ROOT):
    return subprocess.check_output(["git", *arguments], cwd=cwd, text=True, timeout=30).strip()


def source_inputs():
    names = git("ls-files", "-z").split("\0")
    prefixes = ("kernel/", "crates/", "user/", "vendor/", "ports/", "tools/", ".cargo/")
    exact = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
             ".github/workflows/linux-process-native.yml"}
    return {name: digest(ROOT / name) for name in names
            if name and (name.startswith(prefixes) or name in exact)}


def checked_build(messages, target_dir, *, signed, profile="vm"):
    """Select the sole kernel and its own build script; never glob stale OUT_DIRs."""
    rows = [json.loads(line) for line in messages.read_text().splitlines()]
    finished = [row for row in rows if row.get("reason") == "build-finished"]
    require(len(finished) == 1 and finished[0].get("success") is True,
            "missing successful compiler completion")
    kernels = [row for row in rows if row.get("reason") == "compiler-artifact"
               and row.get("target", {}).get("name") == "cyxia-kernel"
               and row.get("executable")]
    require(len(kernels) == 1, "expected one exact kernel compiler artifact")
    kernel = kernels[0]
    require(isinstance(kernel.get("package_id"), str) and bool(kernel["package_id"]),
            "kernel package identity is missing")
    require(Path(kernel.get("manifest_path", "")).resolve() == ROOT / "kernel/Cargo.toml",
            "kernel compiler artifact belongs to another package")
    expected = target_dir.resolve() / TARGET / "release/cyxia-kernel"
    require(Path(kernel["executable"]).resolve() == expected and expected.is_file(),
            "kernel executable is outside the fresh release target")
    require(kernel.get("target", {}).get("kind") == ["bin"]
            and kernel.get("profile", {}).get("test") is False,
            "expected a real release kernel, not a test artifact")
    features = set(kernel.get("features", []))
    require((profile == "vm" and REQUIRED_FEATURES <= features
             and not features & FORBIDDEN_FEATURES)
            or (profile == "default-board" and features == DEFAULT_BOARD_FEATURES),
            "kernel feature profile changed")
    scripts = [row for row in rows if row.get("reason") == "build-script-executed"
               and row.get("package_id") == kernel.get("package_id")]
    require(len(scripts) == 1, "kernel build script identity is missing or ambiguous")
    script = scripts[0]
    cfgs = set(script.get("cfgs", []))
    require(REQUIRED_CFGS <= cfgs and
            ("cyxia_lifecycle_package_signature" in cfgs) is signed,
            "kernel lifecycle signature or control-plane profile changed")
    out_dir = Path(script["out_dir"]).resolve()
    require(out_dir.is_relative_to(target_dir.resolve() / TARGET / "release/build"),
            "lifecycle OUT_DIR is outside the current target build")
    message = out_dir / "startup-catalog/lifecycle-packages-to-sign.bin"
    require(message.is_file(), "current kernel did not produce its lifecycle roster")
    return {"executable": str(expected), "message": str(message),
            "package_id": kernel["package_id"], "cfgs": sorted(cfgs),
            "features": sorted(features), "elf_sha256": digest(expected),
            "message_sha256": digest(message)}


def check_rebuild(before, after, signature, kernel):
    require(before["message_sha256"] == after["message_sha256"],
            "lifecycle roster changed after public signing")
    require(before["package_id"] == after["package_id"]
            and before["features"] == after["features"],
            "signed rebuild changed its package or feature identity")
    require(len(signature) == 64 and signature in kernel,
            "final kernel does not embed the actual public lifecycle signature")
    require(before["elf_sha256"] != after["elf_sha256"],
            "signed rebuild reused the unsigned kernel")


def check_run(result, verified, *, kernel_sha, qemu_sha, judge_sha, prepared, workload="process"):
    require(workload in WORKLOADS
            and result.get("kind") == "NATIVE_QEMU_PROTECTED_LINUX_" + workload.upper()
            and result.get("status") == "PASS"
            and result.get("guest_execution") is True
            and result.get("qemu_started") is True
            and result.get("production_acceptance") is False
            and result.get("control_plane") == "off"
            and result.get("feature") == FEATURE and result.get("qemu_exit") == 0,
            "guest did not complete the bounded Linux process trial")
    require(result.get("kernel", {}).get("sha256") == kernel_sha
            and result.get("qemu", {}).get("sha256") == qemu_sha
            and result.get("judge_sha256") == judge_sha,
            "guest evidence belongs to different kernel, QEMU or fixture bytes")
    expected = result.get("report")
    if workload in ("thread", "exec"):
        require(result.get("native_reports") == {"clear_tid_bytes": 4}
                and isinstance(expected, dict) and "proof_class" not in expected
                and "clear_tid_bytes" not in expected, "missing or invalid clear_tid observation")
        expected = {**expected, **result["native_reports"]}
        if workload == "exec":
            # Only the complete run above may attest guest execution.
            expected["proof_class"] = "REPORT_ONLY"
    require(expected == verified and verified.get("status") == "PASS",
            "protected raw report differs from the fixture's own verdict")
    require(result.get("linux_package") == prepared["outputs"]["catalog/linux-process.elf"]
            and result.get("offline_config") == prepared["outputs"]["catalog/offline-config.bin"],
            "guest used different prepared inputs")
    # Older #283 has no workload_contract; its own verify-report still enforces
    # the 15-call workload. #285's richer contract is consumed without replacing it.
    if "workload_contract" in prepared:
        require(result.get("workload_contract") == prepared["workload_contract"],
                "guest workload contract differs from this fixture")
    transport = result.get("transport", {})
    require(all(transport.get(name) == 0 for name in ("lost", "corrupt", "pending_bytes")),
            "guest UART evidence is incomplete")


def qemu_identity(source, binary):
    require(git("rev-parse", "HEAD", cwd=source) == QEMU_COMMIT,
            "QEMU upstream commit changed")
    require(binary.resolve() == (source / "build/qemu-system-aarch64").resolve(),
            "QEMU binary is not the supplied source build")
    changed = set()
    for name, expected in QEMU_PATCHES.items():
        patch = ROOT / "tools/qemu" / name
        require(digest(patch) == expected, "pinned QEMU patch changed: " + name)
        subprocess.run(["git", "apply", "--reverse", "--check", str(patch)],
                       cwd=source, check=True, capture_output=True, timeout=30)
        changed.update(line.split(" b/", 1)[1] for line in patch.read_text().splitlines()
                       if line.startswith("diff --git "))
    require(set(git("diff", "--name-only", "HEAD", cwd=source).splitlines()) == changed,
            "QEMU tracked changes differ from the two known patches")
    subprocess.run(["git", "diff", "--check"], cwd=source,
                   check=True, capture_output=True, timeout=30)
    return {"upstream": QEMU_COMMIT, "patches": QEMU_PATCHES,
            "changed_source_sha256": {name: digest(source / name) for name in sorted(changed)},
            "binary_sha256": digest(binary)}


def run(args):
    workload = args.workload
    driver = ROOT / f"tools/v0303_linux_{workload}_fixture.py"
    profile = "vm" if workload == "process" else "default-board"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    target = args.target_dir.resolve()
    report = {"schema_version": 1, "status": "FAIL", "proof_class": "RUNTIME_QEMU",
              "guest_execution": False, "production_acceptance": False,
              "browser_execution": "NOT_RUN", "native_ready": False,
              "formal_gate_status_changed": False, "commands": []}

    def invoke(label, command, env, timeout=1200):
        row = {"label": label, "argv": [str(value) for value in command],
               "timeout_seconds": timeout, "status": "STARTED"}
        report["commands"].append(row)
        write_json(output / "summary.json", report)
        with (output / (label + ".jsonl")).open("wb") as stdout, \
                (output / (label + ".log")).open("wb") as stderr:
            try:
                done = subprocess.run(row["argv"], cwd=ROOT, env=env,
                                      stdout=stdout, stderr=stderr, timeout=timeout)
                row.update(status="COMPLETED", returncode=done.returncode)
                require(done.returncode == 0, label + " failed; see retained command logs")
            except subprocess.TimeoutExpired:
                row["status"] = "TIMEOUT"
                raise
        write_json(output / "summary.json", report)

    try:
        require(not target.exists(), "target directory must be new")
        require(git("rev-parse", "HEAD") == args.expected_commit,
                "checkout does not match the requested CI commit")
        require(not git("status", "--porcelain", "--untracked-files=no"),
                "tracked source changes predate CI capture")
        before = source_inputs()
        write_json(output / "source-inputs.json", before)
        report.update(source_commit=args.expected_commit, source_tree=git("rev-parse", "HEAD^{tree}"),
                      source_manifest_sha256=digest(output / "source-inputs.json"))
        env = os.environ.copy()
        for name in list(env):
            if name.startswith("CYXIA_") or name.startswith("CARGO_PROFILE_") or name in (
                    "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
                env.pop(name)
        fixture = output / "fixture"
        env.update(RUSTC=str(args.rustc.resolve()), CYXIA_CC=str(args.clang.resolve()),
                   CYXIA_CONTROL_PLANE="off", CYXIA_STARTUP_CATALOG_DIR=str(fixture / "catalog"),
                   CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0",
                   CYXIA_PINNED_QEMU_FIRMWARE=str(args.qemu_source.resolve() / "pc-bios"))
        tools = {}
        for name, path, flag in (("rustc", args.rustc, "-vV"), ("cargo", args.cargo, "--version"),
                                 ("clang", args.clang, "--version"), ("qemu", args.qemu, "--version")):
            version = subprocess.check_output([str(path.resolve()), flag], text=True, timeout=15, env=env)
            tools[name] = {"path": str(path.resolve()), "sha256": digest(path), "version": version}
        require(tools["rustc"]["version"].startswith("rustc 1.95.0 ")
                and tools["cargo"]["version"].startswith("cargo 1.95.0 "), "Rust toolchain is not pinned")
        require(tools["qemu"]["version"].splitlines()[0] ==
                "QEMU emulator version 10.2.2 (v10.2.2-dirty)", "patched QEMU version differs")
        report["tools"] = tools
        report["qemu_source"] = qemu_identity(args.qemu_source.resolve(), args.qemu.resolve())
        write_json(output / "qemu-source.json", report["qemu_source"])
        (output / "qemu-applied.patch").write_text(git("diff", "--binary", "HEAD", cwd=args.qemu_source) + "\n")
        report.update(workload=workload, build_profile=profile)
        invoke("prepare", [sys.executable, "-B", driver, "prepare", "--output", fixture,
                           "--clang", args.clang.resolve(), "--rustc", args.rustc.resolve()], env)
        prepared = json.loads((fixture / "prepare.json").read_text())
        require(prepared.get("production_authority") is False
                and prepared.get("test_signing_key") == "PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1"
                and prepared.get("lifecycle_signature") == "NOT_CREATED",
                "expected the isolated PUBLIC fixture before lifecycle signing")
        # The VM stress case needs the extended geometry. Neither profile
        # explicitly enables Linux process support. Cargo defaults must do it.
        features = "v0303-linux-vm-trial" if profile == "vm" else "prototype-memory"
        build = [args.cargo.resolve(), "build", "--locked", "--offline", "--release",
                 "-p", "cyxia-kernel", "--target", TARGET, "--features", features,
                 "--message-format=json-render-diagnostics"]
        invoke("unsigned-build", build, env)
        unsigned = checked_build(output / "unsigned-build.jsonl", target, signed=False, profile=profile)
        (output / "lifecycle-message.bin").write_bytes(Path(unsigned["message"]).read_bytes())
        invoke("sign-lifecycle", [sys.executable, "-B", FIXTURE, "sign-lifecycle", "--fixture", fixture,
                                  "--message", unsigned["message"]], env, timeout=60)
        invoke("signed-build", build, env)
        signed = checked_build(output / "signed-build.jsonl", target, signed=True, profile=profile)
        kernel = Path(signed["executable"])
        check_rebuild(unsigned, signed, (fixture / "catalog/lifecycle-packages.sig").read_bytes(),
                      kernel.read_bytes())
        report["builds"] = {"unsigned": unsigned, "signed": signed}
        shutil.copy2(kernel, output / "kernel.elf")
        require(source_inputs() == before, "source inputs changed during the signed builds")
        invoke("guest", [sys.executable, "-B", driver, "run", "--qemu", args.qemu.resolve(),
                         "--kernel", output / "kernel.elf", "--fixture", fixture,
                         "--output", output / "guest", "--timeout", "60"], env, timeout=120)
        invoke("recheck-report", [sys.executable, "-B", driver, "verify-report",
                                  "--report", output / "guest/report.bin"], env, timeout=30)
        result = json.loads((output / "guest/run.json").read_text())
        verified = json.loads((output / "recheck-report.jsonl").read_text())
        check_run(result, verified, kernel_sha=signed["elf_sha256"], qemu_sha=tools["qemu"]["sha256"],
                  judge_sha=before[driver.relative_to(ROOT).as_posix()], prepared=prepared,
                  workload=workload)
        require(source_inputs() == before and digest(args.qemu) == tools["qemu"]["sha256"],
                "source or emulator changed during execution")
        report.update(status="PASS", guest_execution=True, protected_report=verified,
                      run_sha256=digest(output / "guest/run.json"), inputs_unchanged=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        # A failed guest is still an executed experiment. Never label it NOT_RUN
        # merely because its subprocess returned failure before result checking.
        guest_receipt = output / "guest/run.json"
        if guest_receipt.exists():
            try:
                captured = json.loads(guest_receipt.read_text())
                require(isinstance(captured, dict), "guest receipt must be an object")
                report["guest_execution"] = captured.get("guest_execution") is True
                report["guest_result_status"] = captured.get("status", "INVALID")
                report["run_sha256"] = digest(guest_receipt)
            except (OSError, ValueError, TypeError):
                report.update(status="FAIL", error="invalid retained guest receipt")
        write_json(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "target-dir", "rustc", "cargo", "clang", "qemu", "qemu-source"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--workload", choices=WORKLOADS, default="process")
    args = parser.parse_args()
    try:
        report = run(args)
    except (OSError, ValueError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps({"status": report["status"], "error": report.get("error"),
                      "summary": str(args.output / "summary.json")}, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

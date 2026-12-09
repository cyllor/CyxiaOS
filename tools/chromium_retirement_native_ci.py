#!/usr/bin/env python3
"""Build five isolated ASID/FrameMeta fixtures and run all 15 native cases.

Each case runs on 1, 2 and 4 vCPUs. Source manifests, the embedded (unexecuted)
Echo dependency, compiler artifacts and every QMP receipt stay bound to the
same inputs. This diagnostic is neither production Linux retirement nor a
Chromium/V8 run, formal gate or physical-hardware cache measurement.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from chromium_window_native_ci import digest, sources as common_sources
from verify_chromium_retirement_native import CASES, inspect_fixture
from verify_v0199_sec_n import GUEST_ELF

ROOT = Path(__file__).resolve().parents[1]
CPU_COUNTS = (1, 2, 4)
FEATURE_BASE = "v0303-asid-retire-selftest"
FORBIDDEN_CFGS = {
    "cyxia_startup_catalog", "cyxia_business_package", "cyxia_file_owner_package",
    "cyxia_lifecycle_package_signature",
}


def feature_for(case):
    if case not in CASES:
        raise ValueError("unknown retirement case")
    return FEATURE_BASE if case == "complete" else "v0303-asid-retire-" + case


def sources():
    selected = common_sources()
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT,
    ).decode().split("\0")
    # Echo consumes all of its crate/build inputs and the checked-in ring
    # patch, not only selected Rust suffixes. common_sources already covers
    # the net-transport fixtures, kernel, core crates and tooling inputs.
    for name in names:
        if name and name.startswith(("user/", "vendor/")):
            selected[name] = digest(ROOT / name)
    return dict(sorted(selected.items()))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def checked_artifact(messages, feature):
    rows = [json.loads(line) for line in messages.read_text().splitlines()]
    finished = [row for row in rows if row.get("reason") == "build-finished"]
    if len(finished) != 1 or finished[0].get("success") is not True:
        raise ValueError("kernel build lacks its successful compiler completion")
    artifacts = [row for row in rows if row.get("reason") == "compiler-artifact"
                 and row.get("target", {}).get("name") == "cyxia-kernel"
                 and row.get("executable")]
    if len(artifacts) != 1:
        raise ValueError("retirement build must produce one exact kernel executable")
    artifact = artifacts[0]
    actual = set(artifact.get("features", []))
    selectors = {feature_for(case) for case in CASES}
    expected = {FEATURE_BASE, feature}
    if actual & selectors != expected or not {"prototype-memory", "v020-production-frame-pool"} <= actual:
        raise ValueError("actual kernel compiler artifact has the wrong retirement feature profile")
    cfgs = {cfg for row in rows if row.get("reason") == "build-script-executed"
            and "cyxia-kernel" in row.get("package_id", "") for cfg in row["cfgs"]}
    if cfgs & FORBIDDEN_CFGS:
        raise ValueError("retirement fixture received production enrollment inputs")
    return artifact, sorted(cfgs)


def run(output, qemu_sha256):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    before = sources()
    write_json(output / "source-inputs.json", before)
    base_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    configurations = [
        {"scenario": case, "status": "NOT_RUN", "feature": feature_for(case),
         "runs": [{"cpus": cpus, "status": "NOT_RUN"} for cpus in CPU_COUNTS]}
        for case in CASES
    ]
    report = {
        "status": "FAIL", "proof_class": "RUNTIME_QEMU", "formal_verdict": False,
        "scope": "bounded user-ASID retirement and canonical dynamic-frame reclamation",
        "base_commit": base_commit,
        "source_manifest_sha256": digest(output / "source-inputs.json"),
        "source_binding": "complete kernel/crates/tools/user/vendor input directories plus Cargo configuration",
        "configurations": configurations, "planned_native_runs": len(CASES) * len(CPU_COUNTS),
        "attempted_native_runs": 0, "passed_native_runs": 0,
        "browser_execution": "NOT_RUN", "real_hardware_validation": "NOT_RUN",
        "production_linux_retirement_proven": False,
        "transport": "bounded-foreground-mailbox", "cpu_stop_used_as_asid_ack": False,
        "publication_contract": {
            "binding_key": "v8.publication_contract", "status": "CANDIDATE",
            "runtime_validation": "NOT_RUN", "migration_ack_real_core": "NOT_RUN",
            "note": ("WP-08 candidate only; each run receipt carries the host-side "
                     "publication_contract_candidate derived by the verifier. No target JIT "
                     "run, physical cache evidence or real core migration is claimed."),
        },
    }
    try:
        rustc = shutil.which(os.environ.get("RUSTC", "rustc"))
        if rustc is None:
            raise ValueError("retirement matrix requires an available Rust compiler")
        compiler = subprocess.check_output([rustc, "-vV"], text=True, timeout=15)
        if not compiler.startswith("rustc 1.95.0 "):
            raise ValueError("native retirement matrix requires Rust 1.95.0")
        (output / "rustc.txt").write_text(compiler)
        compiler_digest = digest(Path(rustc))
        cargo = shutil.which("cargo")
        if cargo is None:
            raise ValueError("retirement matrix requires Cargo")
        cargo_version = subprocess.check_output([cargo, "--version"], text=True, timeout=15).strip()
        cargo_digest = digest(Path(cargo))
        qemu = shutil.which("qemu-system-aarch64")
        if not qemu or digest(Path(qemu)) != qemu_sha256:
            raise ValueError("retirement matrix requires the supplied QEMU executable identity")
        qemu_version = subprocess.check_output([qemu, "--version"], text=True, timeout=15).splitlines()[0]
        if not qemu_version.startswith("QEMU emulator version 10.2.2"):
            raise ValueError("retirement matrix requires QEMU 10.2.2")
        report["toolchain"] = {
            "rustc": {"path": rustc, "sha256": compiler_digest, "version": compiler},
            "cargo": {"path": cargo, "sha256": cargo_digest, "version": cargo_version},
            "qemu": {"path": qemu, "sha256": qemu_sha256, "version": qemu_version},
        }
        report["qemu_sha256"] = qemu_sha256
        custom_target = os.environ.get("CARGO_TARGET_DIR")
        if custom_target and (ROOT / custom_target).resolve() != (ROOT / "target").resolve():
            raise ValueError("embedded Echo include_bytes requires this repository's target directory")
        # Use the existing builder and its fixed public fixture identities.
        # Its child-specific guest RUSTFLAGS do not leak into the kernel build.
        guest_command = [
            sys.executable, "-B", "-c",
            "import sys; sys.path.insert(0, 'tools'); "
            "from verify_v0199_sec_n import build_guest; build_guest()",
        ]
        guest_log = output / "embedded-echo-build.log"
        guest_env = dict(os.environ)
        guest_env["RUSTC"] = rustc
        with guest_log.open("wb") as log:
            result = subprocess.run(guest_command, cwd=ROOT, env=guest_env,
                                    stdout=log, stderr=subprocess.STDOUT)
        report["embedded_guest"] = {
            "build_command": guest_command, "build_exit_code": result.returncode,
            "build_log_sha256": digest(guest_log), "executed": False,
            "purpose": "existing include_bytes build dependency; no Echo guest run",
        }
        if result.returncode:
            raise ValueError("embedded Echo dependency build failed")
        guest = ROOT / GUEST_ELF
        if not guest.is_file() or guest.is_symlink():
            raise ValueError("missing regular embedded Echo ELF after build_guest")
        guest_digest = digest(guest)
        (output / "embedded-local-echo.elf").write_bytes(guest.read_bytes())
        report["embedded_guest"].update(
            path=GUEST_ELF, sha256=guest_digest, bytes=guest.stat().st_size,
            archived_name="embedded-local-echo.elf",
        )
        kernel_env = dict(os.environ)
        kernel_env.pop("RUSTFLAGS", None)
        kernel_env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        kernel_env["RUSTC"] = rustc

        def unchanged():
            if (before != sources() or digest(guest) != guest_digest
                    or digest(Path(rustc)) != compiler_digest or digest(Path(cargo)) != cargo_digest
                    or digest(Path(qemu)) != qemu_sha256
                    or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != base_commit):
                raise ValueError("source, embedded guest, compiler, QEMU or base commit changed during retirement matrix")

        unchanged()
        for entry in configurations:
            case, feature = entry["scenario"], entry["feature"]
            command = [cargo, "build", "--locked", "--offline", "-p", "cyxia-kernel",
                       "--target", "aarch64-unknown-none-softfloat", "--no-default-features",
                       "--features", feature, "--message-format=json-render-diagnostics"]
            entry.update(status="BUILDING", build_command=command,
                         kernel_rustflags="workspace .cargo/config.toml; caller overrides removed")
            messages = output / (case + "-build.jsonl")
            build_log = output / (case + "-build.log")
            with messages.open("wb") as stdout, build_log.open("wb") as stderr:
                result = subprocess.run(command, cwd=ROOT, env=kernel_env, stdout=stdout, stderr=stderr)
            entry.update(build_exit_code=result.returncode,
                         build_jsonl_sha256=digest(messages), build_log_sha256=digest(build_log))
            if result.returncode:
                entry["status"] = "BUILD_FAILED"
                raise ValueError(case + ": target build failed")
            artifact, cfgs = checked_artifact(messages, feature)
            write_json(output / (case + "-compiler-artifact.json"), artifact)
            elf = output / (case + ".elf")
            elf.write_bytes(Path(artifact["executable"]).read_bytes())
            identity, _locations, probe, maintenance = inspect_fixture(elf.read_bytes())
            if identity["case"] != CASES.index(case):
                raise ValueError(case + ": compiled read-only profile selects another scenario")
            entry.update(status="BUILT", features=artifact["features"], cfgs=cfgs,
                         elf_sha256=digest(elf), elf_bytes=elf.stat().st_size,
                         embedded_guest_sha256=guest_digest,
                         probe_machine_code=probe, maintenance_machine_code=maintenance)
            unchanged()
            for run_entry in entry["runs"]:
                cpus = run_entry["cpus"]
                destination = output / (case + "-" + str(cpus) + "cpu")
                command = [sys.executable, "-B", str(ROOT / "tools/verify_chromium_retirement_native.py"),
                           "--elf", str(elf), "--output", str(destination),
                           "--qemu-sha256", qemu_sha256, "--cpus", str(cpus),
                           "--timeout", "30", "--qmp-stdio"]
                report["attempted_native_runs"] += 1
                with (output / (destination.name + ".log")).open("wb") as log:
                    result = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
                receipt = destination / "summary.json"
                observed = json.loads(receipt.read_text()) if receipt.is_file() else {}
                run_entry.update(command=command, exit_code=result.returncode,
                                 status=observed.get("status", "NO_RECEIPT"),
                                 receipt=str(receipt.relative_to(output)),
                                 receipt_sha256=digest(receipt) if receipt.is_file() else None)
                if (result.returncode or observed.get("status") != "PASS"
                        or observed.get("proof_class") != "RUNTIME_QEMU"
                        or observed.get("formal_verdict") is not False
                        or observed.get("inputs_unchanged") is not True
                        or observed.get("elf_sha256") != entry["elf_sha256"]
                        or observed.get("qemu_sha256") != qemu_sha256
                        or observed.get("vcpu_count") != cpus
                        or observed.get("identity", {}).get("case") != CASES.index(case)
                        or observed.get("retirement", {}).get("scenario") != case
                        or len(observed.get("retirement", {}).get("cpus", [])) != cpus
                        or observed.get("production_linux_retirement_proven") is not False
                        or observed.get("publication_contract_candidate", {}).get("status") != "CANDIDATE"
                        or observed.get("publication_contract_candidate", {}).get("formal_verdict") is not False
                        or observed.get("publication_contract_candidate", {}).get("migration_ack", {}).get("real_core_migration") != "NOT_RUN"
                        or observed.get("jit_inventory_binding", {}).get("status") not in ("CANDIDATE", "BLOCKED")
                        or observed.get("jit_inventory_binding", {}).get("target_jit_run") is not False):
                    entry["status"] = "RUN_FAILED"
                    raise ValueError(destination.name + ": " + observed.get("error", "native receipt mismatch"))
                unchanged()
                if digest(elf) != entry["elf_sha256"]:
                    raise ValueError(case + ": archived kernel ELF changed during the run")
                report["passed_native_runs"] += 1
                print(destination.name + " PASS", flush=True)
            entry["status"] = "PASS"
        unchanged()
        if report["passed_native_runs"] != report["planned_native_runs"]:
            raise ValueError("incomplete fixed native retirement matrix")
        report.update(status="PASS", inputs_unchanged=True, native_runs=15)
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    write_json(output / "summary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--qemu-sha256", required=True)
    args = parser.parse_args()
    report = run(args.output, args.qemu_sha256)
    print(json.dumps({key: report[key] for key in
                      ("status", "native_runs", "planned_native_runs", "passed_native_runs", "error")
                      if key in report}))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

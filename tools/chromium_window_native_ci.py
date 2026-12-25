#!/usr/bin/env python3
"""Build and execute the fixed eight-case native window diagnostic matrix.

Every guest uses the isolated unsigned fixture. The exact ELFs, compiler
messages, source identities, QMP transcripts and distinct stop/window facts
remain in a fresh output directory. This is neither a browser nor G5 gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CASES = ("roundtrip", "l3-ro", "copy-closed", "table-closed",
         "maintenance-closed", "bridge-fault", "maintenance-fault", "callback-fault")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    files = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT,
    ).decode().split("\0")
    selected = {
        name for name in files if name and (
            # Build scripts also consume JSON policy/profile files, reference
            # C/headers, license texts and approved firmware. Bind the complete
            # repository input directories, not only compiled source suffixes.
            name.startswith(("kernel/", "crates/", ".cargo/", "tools/"))
            or name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml")
        )
    }
    return {name: digest(ROOT / name) for name in sorted(selected)}


def receipt_required_pass(receipt, exit_code):
    """Accept a timing-only FAIL only with explicit completed necessary checks."""
    timing = receipt.get("owner_uart", {}).get("timing", {})
    dma = receipt.get("dma")
    return (exit_code == 0 and receipt.get("required_status") == "PASS"
            and timing.get("status") in ("PASS", "FAIL")
            and timing.get("blocking") is False
            and receipt.get("status") == timing["status"]
            and isinstance(dma, dict) and dma.get("complete") is True
            and all(type(dma.get(key)) is int and dma[key] == 0
                    for key in ("registered_mask", "confirmed_mask", "unknown_mask"))
            and dma.get("devices") == [])


def run(output, qemu_sha256):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    before = sources()
    (output / "source-inputs.json").write_text(json.dumps(before, indent=2) + "\n")
    report = {
        "status": "FAIL", "required_status": "FAIL", "proof_class": "RUNTIME_QEMU", "formal_verdict": False,
        "scope": "CPU0 window leases in 1/4-CPU stop topologies",
        "base_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_manifest_sha256": digest(output / "source-inputs.json"),
        "configurations": [], "required_failures": [], "product_timeouts": [], "table_frame_reclamation_proven": False,
        "browser_execution": "NOT_RUN", "real_hardware_validation": "NOT_RUN",
    }
    try:
        rustc = os.environ.get("RUSTC", "rustc")
        compiler = subprocess.check_output([rustc, "-vV"], text=True, timeout=15)
        if not compiler.startswith("rustc 1.95.0 "):
            raise ValueError("native window matrix requires Rust 1.95.0")
        (output / "rustc.txt").write_text(compiler)
        qemu = shutil.which("qemu-system-aarch64")
        if not qemu or digest(Path(qemu)) != qemu_sha256:
            raise ValueError("native window matrix requires the supplied QEMU identity")
        report["qemu_sha256"] = qemu_sha256
        for case in CASES:
            feature = "v0303-window-selftest" + ("" if case == "roundtrip" else "-" + case)
            command = ["cargo", "build", "--locked", "--offline", "-p", "cyxia-kernel",
                       "--target", "aarch64-unknown-none-softfloat", "--no-default-features",
                       "--features", feature, "--message-format=json-render-diagnostics"]
            messages = output / (case + "-build.jsonl")
            with messages.open("wb") as stdout, (output / (case + "-build.log")).open("wb") as stderr:
                subprocess.run(command, cwd=ROOT, stdout=stdout, stderr=stderr, check=True)
            rows = [json.loads(line) for line in messages.read_text().splitlines()]
            artifacts = [row for row in rows if row.get("reason") == "compiler-artifact"
                         and row.get("target", {}).get("name") == "cyxia-kernel" and row.get("executable")]
            if len(artifacts) != 1 or feature not in artifacts[0]["features"]:
                raise ValueError("native fixture feature missing from actual compiler artifact")
            cfgs = {cfg for row in rows if row.get("reason") == "build-script-executed"
                    and "cyxia-kernel" in row.get("package_id", "") for cfg in row["cfgs"]}
            if cfgs & {"cyxia_startup_catalog", "cyxia_business_package", "cyxia_lifecycle_package_signature"}:
                raise ValueError("native fixture received production enrollment inputs")
            elf = output / (case + ".elf")
            elf.write_bytes(Path(artifacts[0]["executable"]).read_bytes())
            entry = {"scenario": case, "build_command": command, "features": artifacts[0]["features"],
                     "cfgs": sorted(cfgs), "elf_sha256": digest(elf), "runs": []}
            report["configurations"].append(entry)
            for cpus in (1, 4):
                destination = output / (case + "-" + str(cpus) + "cpu")
                command = [sys.executable, "-B", str(ROOT / "tools/verify_chromium_window_native.py"),
                           "--elf", str(elf), "--output", str(destination),
                           "--qemu-sha256", qemu_sha256, "--cpus", str(cpus),
                           "--timeout", "30", "--qmp-stdio"]
                with (output / (destination.name + ".log")).open("wb") as log:
                    result = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
                receipt = destination / "summary.json"
                observed = json.loads(receipt.read_text()) if receipt.is_file() else {}
                entry["runs"].append({"cpus": cpus, "command": command, "exit_code": result.returncode,
                                      "status": observed.get("status", "NO_RECEIPT"),
                                      "required_status": observed.get("required_status", "NOT_RUN"),
                                      "owner_uart_timing": observed.get("owner_uart", {}).get("timing"),
                                      "receipt_sha256": digest(receipt) if receipt.is_file() else None})
                if (not receipt_required_pass(observed, result.returncode)
                        or observed.get("elf_sha256") != entry["elf_sha256"]
                        or observed.get("qemu_sha256") != qemu_sha256
                        or observed.get("vcpu_count") != cpus
                        or observed.get("identity", {}).get("case") != CASES.index(case)
                        or observed.get("window", {}).get("scenario") != case):
                    report["required_failures"].append({"scenario": destination.name,
                                                        "error": observed.get("error", "native run failed")})
                    print(destination.name + " required FAIL", flush=True)
                else:
                    timing = observed["owner_uart"]["timing"]
                    if timing["status"] == "FAIL":
                        report["product_timeouts"].append({"scenario": destination.name, **timing})
                    print(destination.name + " required PASS; UART timing " + timing["status"], flush=True)
            if before != sources():
                raise ValueError("sources changed during the native window matrix")
        report.update(inputs_unchanged=True, native_runs=sum(len(e["runs"]) for e in report["configurations"]))
        if not report["required_failures"] and report["native_runs"] == 16:
            report["required_status"] = "PASS"
            report["status"] = "FAIL" if report["product_timeouts"] else "PASS"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--qemu-sha256", required=True)
    args = parser.parse_args()
    report = run(args.output, args.qemu_sha256)
    print(json.dumps({key: report[key] for key in ("status", "native_runs", "error") if key in report}))
    return int(report["required_status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

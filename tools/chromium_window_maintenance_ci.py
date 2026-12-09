#!/usr/bin/env python3
"""Check linked window maintenance and terminal vectors without running a guest."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if __package__:
    from .check_v0199_el1_vectors import inspect as inspect_vectors
    from .chromium_va_layout import REFERENCE_SOURCES
    from .doctor import llvm_dir
else:
    from check_v0199_el1_vectors import inspect as inspect_vectors
    from chromium_va_layout import REFERENCE_SOURCES
    from doctor import llvm_dir

ROOT = Path(__file__).resolve().parents[1]
# The public compile fixtures deliberately lack lifecycle-package approval.
# Their signing-input branches reject before the business window consumer and
# LTO can discard the leaf. Do not fabricate authorization to retain that code.
# The ordinary diagnostic retains a real consumer; the extra KASLR build uses
# an explicit --undefined link option only to inspect the actual assembly leaf.
CONFIGURATIONS = (("default", 1, False), ("diagnostic", 1, True),
                  ("catalog", 8, False), ("trial", 8, False),
                  ("kaslr", 8, False), ("static", 8, False),
                  ("kaslr-retained", 8, True))
CHECKERS = ("tools/chromium_window_maintenance_ci.py",
            "tools/check_chromium_window_maintenance.py",
            "tools/check_v0199_el1_vectors.py", "tools/check_v0199_el1_fp.py",
            "tools/check_elf.py", "tools/elf64.py", "tools/doctor.py")
KASLR_SOURCES = ("kernel/src/arch/aarch64/boot/kaslr.S",
                "kernel/src/arch/aarch64/boot/kaslr.rs",
                "kernel/src/arch/aarch64/boot.rs")


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def inputs():
    return {name: identity((ROOT / name).read_bytes())
            for name in sorted(set(REFERENCE_SOURCES) | set(CHECKERS) | set(KASLR_SOURCES))}


BASE_NEGATIVES = frozenset((
    "readonly-range-omits-last-maintenance-leaf", "bridge-array-loses-one-cpu-page",
    "bootstrap-exceeds-identity-page", "ram-mapping-overlaps-maintenance-reservation",
))
TRANSITION_NEGATIVES = frozenset((
    "missing-entry-tlbi", "missing-exit-tlbi", "missing-local-tlbi-completion",
    "restore-maintenance-instead-of-normal-root", "write-neighbor-descriptor",
    "conflict-branch-skips-cleanup",
))


def verify_negative_controls(checked):
    expected = BASE_NEGATIVES | (TRANSITION_NEGATIVES if checked["transition"]["present"] else frozenset())
    controls = checked.get("negative_controls", {})
    cases = controls.get("cases", [])
    names = [case.get("name") for case in cases]
    if (controls.get("scope") != "ACTUAL_ELF_CHECKER_NEGATIVE_CONTROLS_NOT_GUEST_EXECUTION"
            or controls.get("passed") != len(expected) or len(names) != len(expected)
            or set(names) != expected
            or any(case.get("guest_execution") is not False or case.get("stale_disassembly_used") is not False
                   or not case.get("rejection") for case in cases)):
        raise ValueError("Incomplete linked-artifact negative controls")
    return len(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--rustc", default=os.environ.get("RUSTC", "rustc"))
    args = parser.parse_args()
    artifacts = args.artifact_root.resolve()
    output = artifacts / "window-maintenance"
    output.mkdir(parents=True, exist_ok=False)
    before = inputs()
    objdump = llvm_dir(rustc=(args.rustc,)) / "llvm-objdump"
    objdump_identity = identity(objdump.read_bytes())
    report = {"scope": "LINKED_WINDOW_MAINTENANCE_AND_TERMINAL_VECTORS",
              "status": "FAIL", "input_sha256": before,
              "objdump": {"path": str(objdump), **objdump_identity},
              "configurations": [], "guest_execution": False,
              "hardware_permissions_executed": False, "hardware_tlb_completion": False,
              "browser_execution": "NOT_RUN", "formal_verdict": False}
    try:
        for name, paths, required in CONFIGURATIONS:
            elf = artifacts / (name + ".elf")
            raw = elf.read_bytes()
            build_log = (artifacts / (name + "-build.jsonl")).read_bytes()
            build_rows = [json.loads(line) for line in build_log.splitlines()]
            cfgs = {cfg for row in build_rows if row.get("reason") == "build-script-executed"
                    and "cyxia-kernel" in row.get("package_id", "") for cfg in row["cfgs"]}
            if paths == 8 and "cyxia_lifecycle_package_signature" in cfgs:
                raise ValueError("Compile-only fixture unexpectedly contains lifecycle approval")
            disassembly = output / (name + "-objdump.txt")
            command = [str(objdump), "--disassemble", "--disassemble-zeroes",
                       "--mcpu=cortex-a53", str(elf)]
            with disassembly.open("wb") as stdout:
                subprocess.run(command, stdout=stdout, check=True, timeout=60)
            decoded = disassembly.read_bytes()
            vectors = inspect_vectors(raw, decoded.decode("utf-8"), linked_kernel=True)
            (output / (name + "-vectors.json")).write_text(json.dumps({
                "scope": "LINKED_TERMINAL_VECTOR_ORACLE_NOT_EXECUTION",
                "elf": identity(raw), "disassembly": identity(decoded),
                "objdump": objdump_identity, "result": vectors,
                "guest_execution": False, "formal_verdict": False}, indent=2) + "\n")
            maintenance = [sys.executable, "-B", str(ROOT / "tools/check_chromium_window_maintenance.py"),
                           "--elf", str(elf), "--paths", str(paths),
                           "--disassembly", str(disassembly),
                           "--self-test",
                           "--output", str(output / (name + "-maintenance.json"))]
            if required:
                maintenance.append("--require-trampoline")
            with (output / (name + "-maintenance.log")).open("wb") as log:
                subprocess.run(maintenance, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=60)
            checked = json.loads((output / (name + "-maintenance.json")).read_text())
            if (checked.get("status") != "PASS"
                    or checked.get("elf_sha256") != identity(raw)["sha256"]
                    or checked.get("maintenance_paths") != paths
                    or (required and not checked.get("transition_instructions_verified"))):
                raise ValueError("Maintenance receipt does not bind this linked profile: " + name)
            try:
                expected_mutants = verify_negative_controls(checked)
            except ValueError as error:
                raise ValueError(str(error) + ": " + name) from error
            if identity(elf.read_bytes()) != identity(raw):
                raise ValueError("ELF changed during structural checks: " + name)
            compressed = gzip.compress(decoded, mtime=0)
            (output / (name + "-objdump.txt.gz")).write_bytes(compressed)
            disassembly.unlink()
            report["configurations"].append({"name": name, "paths": paths,
                "trampoline_required": required, "elf": identity(raw),
                "build_log": identity(build_log), "actual_cfgs": sorted(cfgs),
                "linker_retained_leaf_only": name == "kaslr-retained",
                "business_consumer_reachability_proven": False,
                "objdump_command": command, "maintenance_command": maintenance,
                "disassembly": identity(decoded), "compressed_disassembly": identity(compressed),
                "vectors": vectors["status"], "maintenance": "PASS",
                "maintenance_instruction_check": checked["transition_instructions_verified"],
                "checker_negative_controls": expected_mutants})
        if before != inputs() or identity(objdump.read_bytes()) != objdump_identity:
            raise ValueError("Source or disassembler changed during structural checks")
        report.update(status="PASS", inputs_unchanged=True)
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "configurations": len(report["configurations"]),
                      "error": report.get("error"), "guest_execution": False}))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())

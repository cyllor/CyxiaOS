"""KernelMetadata aggregate gate for every signed native combination.

The boot admission gate charges the whole KernelMetadata aggregate against the
frozen 512 KiB row. An image whose aggregate exceeds that row can never pass
``check_charges`` at boot, so it must be rejected before it is signed, not after
a Guest is launched. The compile-time aggregate gate in the kernel build rejects
over-limit combinations during the unsigned build; this host check is the CI
counterpart that reads the *actual* charge out of the produced signed ELF and
re-runs the unchanged production admission function on it.

It deliberately does not estimate the charge from feature-disabled constants:
the value comes from the immutable ``V0303_KERNEL_METADATA_REPORT`` embedded in
the complete AArch64 ELF, and the limit/admission logic is the real
``control_pool_v0199`` source. No capacity, budget or criterion is changed here.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "crates/kernel-core/src"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "host"))
import elf64  # noqa: E402

LIMIT_BYTES = 576 * 1024


def _clear_quarantine(binary):
    # macOS Gatekeeper otherwise delays/kills a freshly linked unsigned binary;
    # clearing the attribute is a no-op on Linux CI and on clean volumes.
    try:
        subprocess.run(["xattr", "-c", str(binary)], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def report_from_elf(path, name="V0303_KERNEL_METADATA_REPORT", words=4):
    raw = path.read_bytes()
    decoded = elf64.decode(raw)
    if decoded["machine"] != 183:
        raise ValueError("expected an actual AArch64 kernel")
    loads = [s for s in decoded["segments"] if s["type"] == 1]
    symbol = elf64.symbol(raw, name, loads)
    size = words * 8
    if symbol["size"] != size:
        raise ValueError("metadata report size differs")
    locations = [s["offset"] + symbol["va"] - s["va"] for s in loads
                 if s["va"] <= symbol["va"] and symbol["va"] + size <= s["va"] + s["size"]]
    if len(locations) != 1:
        raise ValueError("metadata report must be backed by unique ELF bytes")
    return struct.unpack_from(f"<{words}Q", raw, locations[0])


def block(source, signature, attributes=False):
    start = source.index(signature)
    if attributes:
        line = source.rfind("\n", 0, start) + 1
        while line > 0:
            previous = source.rfind("\n", 0, line - 1) + 1
            if not source[previous:line].strip().startswith("#["):
                break
            line = previous
        start = line
    opening = source.index("{", start)
    depth = 1
    for at in range(opening + 1, len(source)):
        depth += (source[at] == "{") - (source[at] == "}")
        if depth == 0:
            return source[start:at + 1]
    raise ValueError(f"unterminated item: {signature}")


class KernelMetadataGateTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CYX_METADATA_GATE_ELF"),
                         "needs a complete signed AArch64 ELF")
    def test_signed_elf_aggregate_passes_frozen_startup_gate(self):
        elf = Path(os.environ["CYX_METADATA_GATE_ELF"]).resolve()
        report = report_from_elf(elf)
        self.assertEqual(report[:2], (0x4359584D45544131, 1))
        self.assertEqual(report[3], LIMIT_BYTES)
        actual_bytes = report[2]
        owner = (CORE / "control_plane/mod.rs").read_text()
        pool = (CORE / "control_plane/control_pool_v0199.rs").read_text().split("#[cfg(test)]", 1)[0]
        media = (CORE / "security/file_media_unified_v1.rs").read_text()
        snapshot = re.search(r"pub const SNAP_MGMT_CONTROL_KIB: u32 = \d+;", media).group(0)
        source = "\n".join((
            "#![allow(dead_code)]",
            "mod security { pub mod file_media_unified_v1 {", snapshot, "}}",
            "mod control_plane {", block(owner, "pub enum Error {", True),
            "pub mod control_pool_v0199 {", pool, "}}",
            "#[test] fn signed_aggregate_admission() {",
            "use control_plane::control_pool_v0199::{Row, check_charges};",
            f"let actual_bytes = {actual_bytes}usize;",
            'println!("signed_kernel_metadata={} limit={}", actual_bytes, Row::KernelMetadata.limit_bytes());',
            "assert_eq!(Row::KernelMetadata.limit_bytes(), 576 * 1024, \"owner-approved metadata row\");",
            "assert_eq!(check_charges(&[(Row::KernelMetadata, actual_bytes)]), Ok(()),",
            '"the complete signed kernel must pass its unchanged startup gate");', "}",
        ))
        with tempfile.TemporaryDirectory(prefix="cyx-metadata-gate-") as temp:
            directory = Path(os.environ.get("CYX_METADATA_GATE_EVIDENCE_DIR", temp))
            directory.mkdir(parents=True, exist_ok=True)
            path, binary = directory / "signed-charge.rs", directory / "signed-charge"
            path.write_text(source)
            command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                       str(path), "-o", str(binary)]
            compiled = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
            (directory / "signed-charge-compile.log").write_text(compiled.stdout + compiled.stderr)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            _clear_quarantine(binary)
            run_command = [str(binary), "--nocapture"]
            result = subprocess.run(run_command, capture_output=True, text=True, timeout=60)
            (directory / "signed-charge-run.log").write_text(result.stdout + result.stderr)
            (directory / "signed-charge-receipt.json").write_text(json.dumps({
                "kind": "HOST_KERNEL_METADATA_AGGREGATE_GATE_WITH_COMPLETE_AARCH64_ELF_REPORT",
                "guest_execution": False, "formal_verdict": False,
                "elf": str(elf), "elf_sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
                "report": report, "actual_bytes": actual_bytes, "limit_bytes": LIMIT_BYTES,
                "over_limit_bytes": max(0, actual_bytes - LIMIT_BYTES),
                "command": command, "compile_exit": compiled.returncode,
                "run_command": run_command, "run_exit": result.returncode,
            }, indent=2) + "\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_frozen_limit_and_over_limit_rejection(self):
        # The gate criterion itself: exactly the frozen row passes, one byte
        # over is Exhausted. This binds the unchanged production admission.
        owner = (CORE / "control_plane/mod.rs").read_text()
        pool = (CORE / "control_plane/control_pool_v0199.rs").read_text().split("#[cfg(test)]", 1)[0]
        media = (CORE / "security/file_media_unified_v1.rs").read_text()
        snapshot = re.search(r"pub const SNAP_MGMT_CONTROL_KIB: u32 = \d+;", media).group(0)
        source = "\n".join((
            "#![allow(dead_code)]",
            "mod security { pub mod file_media_unified_v1 {", snapshot, "}}",
            "mod control_plane {", block(owner, "pub enum Error {", True),
            "pub mod control_pool_v0199 {", pool, "}}",
            "#[test] fn gate_boundary() {",
            "use control_plane::control_pool_v0199::{Row, check_charges};",
            "use control_plane::Error;",
            "assert_eq!(Row::KernelMetadata.limit_bytes(), 589824);",
            "assert_eq!(check_charges(&[(Row::KernelMetadata, 589824)]), Ok(()));",
            "assert_eq!(check_charges(&[(Row::KernelMetadata, 589825)]), Err(Error::Exhausted));",
            "}",
        ))
        with tempfile.TemporaryDirectory(prefix="cyx-metadata-gate-boundary-") as temp:
            path, binary = Path(temp) / "boundary.rs", Path(temp) / "boundary"
            path.write_text(source)
            compiled = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024",
                                       "--test", str(path), "-o", str(binary)],
                                      cwd=ROOT, capture_output=True, text=True, timeout=180)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            _clear_quarantine(binary)
            result = subprocess.run([str(binary), "--nocapture"], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
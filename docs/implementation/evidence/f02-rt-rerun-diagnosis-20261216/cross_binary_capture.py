#!/usr/bin/env python3
"""Diagnostic cross-binary capture: current HEAD kernel on the final-5 CI QEMU.

NOT a formal verifier run: attestation is intentionally bypassed because the
executed binary is a re-signed copy of the CI build 2b2212ff (same two-patch
source, different build), not the qemu-exact source build. Purpose: isolate
the L9 rebuild factor from the reproducible Decision 500us startup overrun.
The original rt-rerun evidence is untouched; this writes a new OUT only.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, "/Users/robin/CyxiaOS-V0.30.3-Code/tools")
import verify_v0303_realtime_default as v

KERNEL = Path("/Volumes/CyxiaOS-v0303-Cache/rt-rerun-20261216/periodic-on/kernel.elf")
FIXTURE = Path("/Volumes/CyxiaOS-v0303-Cache/rt-rerun-20261216/periodic-on/fixture")
QEMU = Path("/Volumes/CyxiaOS-v0303-Cache/rt-diag-20261216/qemu-2b2212ff")
SOURCE = Path("/Users/robin/cyxia-native/qemu-exact-20261106")
OUT = Path("/Volumes/CyxiaOS-v0303-Cache/rt-diag-20261216/cross-binary-2b2212ff/capture")

OUT.parent.mkdir(parents=True, exist_ok=True)
result = v.capture(QEMU, SOURCE, KERNEL, FIXTURE, OUT, "periodic", "on")
print(json.dumps({"status": result.get("status"), "error": result.get("error"),
                  "kernel_sha256": result.get("kernel_sha256"),
                  "qemu_sha256": result.get("qemu_sha256")}, indent=1))
